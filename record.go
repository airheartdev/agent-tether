package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

const maxRecordedSessionBytes = 4 << 20

// RecordedRequest is one CLI model request captured during offline fixture recording.
type RecordedRequest struct {
	Turn     int             `json:"turn"`
	Route    string          `json:"route"`
	Query    string          `json:"query"`
	Body     json.RawMessage `json:"body"`
	Expected Conversation    `json:"expected"`
}

// RecordedSession pairs captured requests with the launch mode used to record them
// so merged fixtures can be reverified against previously recorded sessions.
type RecordedSession struct {
	Profile      string            `json:"profile,omitempty"`
	Version      string            `json:"version,omitempty"`
	Model        string            `json:"model,omitempty"`
	ModelNeutral bool              `json:"model_neutral,omitempty"`
	Captures     []RecordedRequest `json:"captures"`
}

// RecordOptions configures an offline fixture recording run against a pinned CLI sandbox.
type RecordOptions struct {
	Profile string
	// Runtime is the admitted runtime the recording runs under. The zero
	// value is gVisor ("runsc").
	Runtime        AdmittedRuntime
	Model          string
	ModelNeutral   bool
	Config         Config
	Registry       *Registry
	Starter        Starter
	Base           *Fixture
	VerifySessions []RecordedSession
	Authority      Authority
}

type contextAuthority struct{}

func (contextAuthority) Check(ctx context.Context) error      { return context.Cause(ctx) }
func (contextAuthority) CheckLease(ctx context.Context) error { return context.Cause(ctx) }

type recordingCodec struct {
	policy  Policy
	encoder *wireCodec

	mu                  sync.Mutex
	discoveredNamespace string
	captures            []RecordedRequest
}

func (c *recordingCodec) ToolName(name string) string { return c.policy.Prefix + name }

func (c *recordingCodec) neutralModelLaunch() bool { return c.encoder.modelNeutral }

func (c *recordingCodec) launchWireModel(model string) string {
	return c.encoder.launchWireModel(model)
}

func (c *recordingCodec) Encode(a Answer) (json.RawMessage, error) {
	enc := c.encoder
	if c.policy.CodecName() == "codex" {
		c.mu.Lock()
		ns := c.discoveredNamespace
		c.mu.Unlock()
		if ns != "" && enc.fixture.Namespace != ns {
			clone := &wireCodec{
				policy:       enc.policy,
				fixture:      enc.fixture.clone(),
				label:        enc.label,
				attemptModel: enc.attemptModel,
				thinking:     enc.thinking,
				modelNeutral: enc.modelNeutral,
				idGen:        enc.idGen,
			}
			clone.fixture.Namespace = ns
			enc = clone
		}
	}
	return enc.Encode(a)
}

func (c *recordingCodec) Verify(route, query string, body json.RawMessage, expected Conversation) error {
	expectedQuery := "none"
	if c.policy.Query != "" {
		expectedQuery = "beta"
	}
	if route != c.policy.Path || query != expectedQuery {
		return ErrAuxiliary
	}
	var x fields
	if err := StrictDecode(body, &x); err != nil {
		return fmt.Errorf("record model envelope: %w: %w", ErrRequest, err)
	}
	var discoveredNS string
	if c.policy.CodecName() == "codex" {
		discoveredNS = extractCodexNamespace(c.policy, x, expected.Input.Tools)
	}
	c.mu.Lock()
	if discoveredNS != "" && c.discoveredNamespace == "" {
		c.discoveredNamespace = discoveredNS
	}
	c.captures = append(c.captures, RecordedRequest{
		Turn:     len(c.captures) + 1,
		Route:    route,
		Query:    query,
		Body:     bytes.Clone(body),
		Expected: expected.clone(),
	})
	c.mu.Unlock()
	return nil
}

func (c *recordingCodec) snapshot() []RecordedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]RecordedRequest, len(c.captures))
	for i, cap := range c.captures {
		out[i] = RecordedRequest{
			Turn:     cap.Turn,
			Route:    cap.Route,
			Query:    cap.Query,
			Body:     bytes.Clone(cap.Body),
			Expected: cap.Expected.clone(),
		}
	}
	return out
}

// DefaultRecordModel returns the default model name used when recording a profile.
func DefaultRecordModel(codecName string) string {
	switch codecName {
	case "claude":
		return "claude-sonnet-4-6"
	case "codex":
		return "gpt-4.1"
	default:
		return "default"
	}
}

// normalizeRecordStarter pins a Docker starter to the local daemon socket and,
// when the caller left it unpinned, to the recording runtime.
func normalizeRecordStarter(starter Starter, runtimeName string) (Starter, error) {
	var d Docker
	switch s := starter.(type) {
	case nil:
	case Docker:
		d = s
	case *Docker:
		if s != nil {
			d = *s
		}
	default:
		return starter, nil
	}
	if d.RequireRuntime == "" {
		d.RequireRuntime = runtimeName
	}
	return d.resolveLocal()
}

func validateBaseFixtureIdentity(p Policy, base *Fixture) error {
	if base == nil {
		return nil
	}
	if (base.Profile != "" && base.Profile != p.ID) ||
		(base.Version != "" && base.Version != p.Version) ||
		(base.Codec != "" && base.Codec != p.CodecName()) {
		return fmt.Errorf("base fixture %s@%s (%s) does not match profile %s@%s (%s): %w", base.Profile, base.Version, base.Codec, p.ID, p.Version, p.CodecName(), ErrConfig)
	}
	return nil
}

func validateRecordedConversation(c Conversation) error {
	if err := c.Input.Validate(); err != nil {
		return fmt.Errorf("expected input: %w: %w", ErrConfig, err)
	}
	if len(c.History) >= c.Input.MaxTurns {
		return fmt.Errorf("expected history exceeds max_turns: %w", ErrConfig)
	}
	seenIDs := make(map[string]bool, len(c.History))
	for i, h := range c.History {
		a := h.Answer
		if !utf8.ValidString(a.Text) || !utf8.ValidString(a.Model) {
			return fmt.Errorf("expected history %d invalid UTF-8: %w", i+1, ErrConfig)
		}
		if err := a.Usage.Validate(); err != nil {
			return fmt.Errorf("expected history %d usage: %w: %w", i+1, ErrConfig, err)
		}
		if len(a.Thinking) > 0 {
			if !c.Input.thinkingEnabled() {
				return fmt.Errorf("expected history %d thinking without opt-in: %w", i+1, ErrConfig)
			}
			for _, tb := range a.Thinking {
				if err := tb.validate(); err != nil {
					return fmt.Errorf("expected history %d thinking: %w: %w", i+1, ErrConfig, err)
				}
			}
		}
		call := a.Call
		if call == nil || call.ID == "" || !utf8.ValidString(call.ID) {
			return fmt.Errorf("expected history %d missing tool call: %w", i+1, ErrConfig)
		}
		if seenIDs[call.ID] {
			return fmt.Errorf("expected history %d duplicate tool call id %q: %w", i+1, call.ID, ErrConfig)
		}
		seenIDs[call.ID] = true
		if !slices.ContainsFunc(c.Input.Tools, func(t Definition) bool { return t.Name == call.Name }) {
			return fmt.Errorf("expected history %d unknown tool %q: %w", i+1, call.Name, ErrConfig)
		}
		if err := objectWithLimit(call.Arguments, MaxFrame); err != nil {
			return fmt.Errorf("expected history %d tool arguments: %w: %w", i+1, ErrConfig, err)
		}
		if !utf8.ValidString(h.Result.Text) || len(h.Result.Text) > MaxFrame || h.Result.Stop {
			return fmt.Errorf("expected history %d invalid tool result: %w", i+1, ErrConfig)
		}
	}
	return nil
}

func canonicalRecordedConversations(model string) [2]Conversation {
	scenario := NewSyntheticScenario(model, nil, nil)
	call := Call{
		ID:        scenario.ExpectedCall.ID,
		Name:      scenario.ExpectedCall.Name,
		Arguments: bytes.Clone(scenario.ExpectedCall.Arguments),
	}
	turn1 := Conversation{
		Input: scenario.Input,
	}.clone()
	turn2 := Conversation{
		Input: scenario.Input,
		History: []Exchange{{
			Answer: Answer{Call: &call},
			Result: ToolResult{Text: scenario.ToolOutput},
		}},
	}.clone()
	return [2]Conversation{turn1, turn2}
}

func thinkingConfigsEqual(a, b *ThinkingConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func callsEqual(a, b *Call) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ID == b.ID && a.Name == b.Name && Equivalent(a.Arguments, b.Arguments)
}

func conversationsEqual(got, want Conversation) bool {
	if got.Input.Instructions != want.Input.Instructions ||
		!slices.Equal(got.Input.Parts, want.Input.Parts) ||
		got.Input.Model != want.Input.Model ||
		got.Input.MaxTokens != want.Input.MaxTokens ||
		got.Input.MaxTurns != want.Input.MaxTurns ||
		!thinkingConfigsEqual(got.Input.Thinking, want.Input.Thinking) ||
		len(got.Input.Seed) != 0 || len(want.Input.Seed) != 0 ||
		len(got.Input.Attachments) != 0 || len(want.Input.Attachments) != 0 ||
		len(got.Input.Tools) != len(want.Input.Tools) {
		// A recorded session has neither a seed nor attachments.
		return false
	}
	for i := range got.Input.Tools {
		gt, wt := got.Input.Tools[i], want.Input.Tools[i]
		if gt.Name != wt.Name || gt.Description != wt.Description || !Equivalent(gt.Schema, wt.Schema) {
			return false
		}
	}
	if len(got.History) != len(want.History) {
		return false
	}
	for i := range got.History {
		gh, wh := got.History[i], want.History[i]
		if gh.Answer.Model != wh.Answer.Model ||
			gh.Answer.Text != wh.Answer.Text ||
			!slices.Equal(gh.Answer.Thinking, wh.Answer.Thinking) ||
			!reflect.DeepEqual(gh.Answer.Usage, wh.Answer.Usage) ||
			!callsEqual(gh.Answer.Call, wh.Answer.Call) ||
			!toolResultsEqual(gh.Result, wh.Result) {
			return false
		}
	}
	return true
}

func toolResultsEqual(a, b ToolResult) bool {
	return a.Text == b.Text && a.Stop == b.Stop && a.IsError == b.IsError && structuredEqual(a.Structured, b.Structured)
}

// structuredEqual treats an absent and a JSON null structured result as equal,
// since a recorded session round-trips a nil RawMessage as null.
func structuredEqual(a, b json.RawMessage) bool {
	absent := func(r json.RawMessage) bool {
		t := bytes.TrimSpace(r)
		return len(t) == 0 || bytes.Equal(t, []byte("null"))
	}
	if absent(a) || absent(b) {
		return absent(a) && absent(b)
	}
	return Equivalent(a, b)
}

func validateRecordedSessionCaptures(model string, captures []RecordedRequest) error {
	if strings.TrimSpace(model) == "" || !utf8.ValidString(model) {
		return fmt.Errorf("recorded session model is invalid: %w", ErrConfig)
	}
	canonical := canonicalRecordedConversations(model)
	if len(captures) != len(canonical) {
		return fmt.Errorf("recorded session must contain %d scripted turns, got %d: %w", len(canonical), len(captures), ErrConfig)
	}
	for i, cap := range captures {
		if cap.Turn != i+1 || cap.Route == "" || cap.Query == "" || len(cap.Body) == 0 {
			return fmt.Errorf("recorded capture %d is invalid: %w", i+1, ErrConfig)
		}
		if len(cap.Body) > MaxFrame {
			return fmt.Errorf("recorded capture %d body: %w", i+1, ErrSize)
		}
		if err := objectWithLimit(cap.Body, MaxFrame); err != nil {
			return fmt.Errorf("recorded capture %d body: %w: %w", i+1, ErrConfig, err)
		}
		if err := validateRecordedConversation(cap.Expected); err != nil {
			return fmt.Errorf("recorded capture %d: %w", i+1, err)
		}
		if !conversationsEqual(cap.Expected, canonical[i]) {
			return fmt.Errorf("recorded capture %d expected conversation does not match canonical turn %d for model %q: %w", i+1, i+1, model, ErrConfig)
		}
	}
	return nil
}

func validateRecordedSession(s RecordedSession) error {
	if !ValidProfileID(s.Profile) || !ValidVersion(s.Version) {
		return ErrConfig
	}
	return validateRecordedSessionCaptures(s.Model, s.Captures)
}

func validateVerifySessions(p Policy, sessions []RecordedSession) error {
	expectedQuery := "none"
	if p.Query != "" {
		expectedQuery = "beta"
	}
	for i, prior := range sessions {
		if prior.Profile != "" && prior.Profile != p.ID {
			return fmt.Errorf("prior session %d profile %q does not match %q: %w", i+1, prior.Profile, p.ID, ErrConfig)
		}
		if prior.Version != "" && prior.Version != p.Version {
			return fmt.Errorf("prior session %d version %q does not match %q: %w", i+1, prior.Version, p.Version, ErrConfig)
		}
		if err := validateRecordedSessionCaptures(prior.Model, prior.Captures); err != nil {
			return fmt.Errorf("prior session %d: %w", i+1, err)
		}
		for j, cap := range prior.Captures {
			if cap.Route != p.Path || cap.Query != expectedQuery {
				return fmt.Errorf("prior session %d capture %d route/query (%q, %q) does not match policy (%q, %q): %w", i+1, j+1, cap.Route, cap.Query, p.Path, expectedQuery, ErrConfig)
			}
		}
	}
	return nil
}

func decodeRecordedSessionBytes(name string, b []byte) (RecordedSession, error) {
	var s RecordedSession
	if err := StrictDecodeWithLimit(b, &s, maxRecordedSessionBytes); err != nil {
		return RecordedSession{}, fmt.Errorf("decode recorded session %s: %w", name, err)
	}
	if err := validateRecordedSession(s); err != nil {
		return RecordedSession{}, err
	}
	return s, nil
}

// FormatRecordedSession serializes a RecordedSession with profile and version
// identity metadata for offline reverification across recording invocations.
func FormatRecordedSession(s RecordedSession) ([]byte, error) {
	if err := validateRecordedSession(s); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("format recorded session: %w", err)
	}
	b = append(b, '\n')
	if _, err := decodeRecordedSessionBytes(fixtureKey(s.Profile, s.Version), b); err != nil {
		return nil, fmt.Errorf("validate formatted recorded session: %w", err)
	}
	return b, nil
}

// DecodeRecordedSession strictly decodes and validates serialized RecordedSession JSON bytes.
func DecodeRecordedSession(b []byte) (RecordedSession, error) {
	return decodeRecordedSessionBytes("session", b)
}

// LoadRecordedSessionFile reads and strictly decodes a saved RecordedSession JSON file.
func LoadRecordedSessionFile(path string) (RecordedSession, error) {
	f, err := os.Open(path)
	if err != nil {
		return RecordedSession{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRecordedSessionBytes+1))
	if err != nil {
		return RecordedSession{}, err
	}
	return decodeRecordedSessionBytes(path, b)
}

// VerifyFixtureSessions verifies fix against every captured turn in sessions
// under the registered codec factory for p.
func VerifyFixtureSessions(p Policy, fix Fixture, sessions []RecordedSession) error {
	if !ValidProfileID(p.ID) || !ValidVersion(p.Version) || len(sessions) == 0 {
		return ErrConfig
	}
	if err := validateBaseFixtureIdentity(p, &fix); err != nil {
		return err
	}
	if err := validateVerifySessions(p, sessions); err != nil {
		return err
	}
	reg := NewCodecRegistry()
	for si, sess := range sessions {
		verifier, err := reg.Build(CodecSpec{Policy: p, Fixture: fix, Model: sess.Model, ModelNeutral: sess.ModelNeutral})
		if err != nil {
			return fmt.Errorf("compile recorded fixture for session %d: %w", si+1, err)
		}
		for _, cap := range sess.Captures {
			if err := verifier.Verify(cap.Route, cap.Query, cap.Body, cap.Expected); err != nil {
				return fmt.Errorf("reverify session %d turn %d: %w", si+1, cap.Turn, err)
			}
		}
	}
	return nil
}

// RecordFixture runs a pinned CLI profile against a scripted in-process host in
// a networkless sandbox, extracts reviewable fixture data from the captured
// requests, and self-verifies the extracted fixture against every captured turn.
func RecordFixture(ctx context.Context, opts RecordOptions) (Fixture, []RecordedRequest, error) {
	if opts.Profile == "" {
		return Fixture{}, nil, fmt.Errorf("record fixture: no profile named: %w", ErrConfig)
	}
	// Recording launches a container, so the admitted runtime is asked again
	// here, and its refusal is returned as it is: a runtime refused in
	// production stays ErrRuntimePinned for the caller.
	if err := opts.Runtime.containerised(); err != nil {
		return Fixture{}, nil, fmt.Errorf("record fixture: runtime %q for profile %q: %w", opts.Runtime.Name(), opts.Profile, err)
	}
	if err := opts.Config.Validate(); err != nil {
		return Fixture{}, nil, fmt.Errorf("record fixture: config for profile %q: %w", opts.Profile, err)
	}
	reg := opts.Registry
	if reg == nil {
		reg = NewRegistry()
	}
	// The policy digest sent in the start frame is bound to the architecture
	// of the box. The Docker starter runs in the daemon's architecture, which
	// can differ from the host's; any other starter is taken to run natively.
	arch := runtime.GOARCH
	switch opts.Starter.(type) {
	case nil, Docker, *Docker:
		var archErr error
		if arch, archErr = dockerTargetArch(ctx); archErr != nil {
			return Fixture{}, nil, archErr
		}
	}
	p, digest, err := reg.LoadForArch(opts.Profile, arch)
	if err != nil {
		return Fixture{}, nil, err
	}
	if !ValidProfileID(p.ID) || !ValidVersion(p.Version) {
		return Fixture{}, nil, ErrConfig
	}
	codecKind := p.CodecName()
	if codecKind != "claude" && codecKind != "codex" {
		return Fixture{}, nil, fmt.Errorf("recording is only supported for claude and codex codecs: %w", ErrConfig)
	}
	model := opts.Model
	if model == "" {
		model = DefaultRecordModel(codecKind)
	}
	if err := validateBaseFixtureIdentity(p, opts.Base); err != nil {
		return Fixture{}, nil, err
	}
	if err := validateVerifySessions(p, opts.VerifySessions); err != nil {
		return Fixture{}, nil, err
	}
	starter, err := normalizeRecordStarter(opts.Starter, opts.Runtime.Name())
	if err != nil {
		return Fixture{}, nil, err
	}
	auth := opts.Authority
	if auth == nil {
		auth = contextAuthority{}
	}

	// Build an encoder using the profile's policy and any base fixture wire-model
	// configuration without requiring pre-existing fingerprints.
	var baseFixture Fixture
	if opts.Base != nil {
		baseFixture = opts.Base.clone()
	}
	baseFixture.Profile = p.ID
	baseFixture.Version = p.Version
	baseFixture.Codec = codecKind
	enc := &wireCodec{
		policy:       p.clone(),
		label:        model,
		modelNeutral: opts.ModelNeutral,
		fixture:      baseFixture,
	}
	rec := &recordingCodec{policy: p.clone(), encoder: enc}

	scenario := NewSyntheticScenario(model, nil, nil)
	h := Host{
		Profile: Profile{
			ID:      p.ID,
			Policy:  digest,
			Runtime: opts.Runtime,
			Config:  opts.Config,
			Codec:   rec,
			Starter: starter,
		},
		Authority: auth,
		Model:     scenario.ModelCallback(nil),
		Tool:      scenario.ToolCallback(nil),
	}
	if _, err := h.Run(ctx, scenario.Input); err != nil {
		return Fixture{}, rec.snapshot(), err
	}
	captures := rec.snapshot()
	fix, err := extractFixtureWithMode(p, model, captures, opts.Base, opts.ModelNeutral)
	if err != nil {
		return Fixture{}, captures, err
	}
	// Self-verify: the extracted fixture must accept every captured turn under the registered codec factory.
	if err := VerifyFixtureSessions(p, fix, []RecordedSession{{
		Profile:      p.ID,
		Version:      p.Version,
		Model:        model,
		ModelNeutral: opts.ModelNeutral,
		Captures:     captures,
	}}); err != nil {
		return Fixture{}, captures, fmt.Errorf("self-verify recorded fixture: %w", err)
	}
	if len(opts.VerifySessions) > 0 {
		if err := VerifyFixtureSessions(p, fix, opts.VerifySessions); err != nil {
			return Fixture{}, captures, fmt.Errorf("reverify prior sessions: %w", err)
		}
	}
	return fix, captures, nil
}

var (
	recordBillingRe = regexp.MustCompile(`^x-anthropic-billing-header: cc_version=([0-9A-Za-z._-]+)\.([a-zA-Z0-9]+); cc_entrypoint=([^;]+);$`)
	linuxKernelRe   = regexp.MustCompile(`(?m)([^\n]*?Linux )([0-9]+\.[0-9]+[A-Za-z0-9._+-]*)`)
	isoDateTokenRe  = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	digitsTokenRe   = regexp.MustCompile(`[0-9]+`)
	decimalTokenRe  = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)?`)
)

func quoteRegexLiteral(s string) string {
	s = regexp.QuoteMeta(s)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	return s
}

func generalizeToken(sample string, tokenRe *regexp.Regexp, tokenPattern string) string {
	indices := tokenRe.FindAllStringIndex(sample, -1)
	if len(indices) == 0 {
		return "^" + quoteRegexLiteral(sample) + "$"
	}
	var b strings.Builder
	b.WriteByte('^')
	pos := 0
	for _, idx := range indices {
		b.WriteString(quoteRegexLiteral(sample[pos:idx[0]]))
		b.WriteString(tokenPattern)
		pos = idx[1]
	}
	b.WriteString(quoteRegexLiteral(sample[pos:]))
	b.WriteByte('$')
	return b.String()
}

func preserveAnchoredPattern(fieldName, existingPattern, sample string, tokenRe *regexp.Regexp, tokenPattern string) (string, error) {
	if existingPattern != "" {
		re, err := regexp.Compile(existingPattern)
		if err != nil {
			return "", fmt.Errorf("compile base %s: %w: %w", fieldName, ErrConfig, err)
		}
		if !re.MatchString(sample) {
			return "", fmt.Errorf("recorded %s conflicts with base fixture pattern: %w", fieldName, ErrRequest)
		}
		return existingPattern, nil
	}
	return generalizeToken(sample, tokenRe, tokenPattern), nil
}

func preserveKernelPattern(existingPattern, existingReplacement, envText string) (string, string, error) {
	if existingPattern != "" {
		re, err := regexp.Compile(existingPattern)
		if err != nil {
			return "", "", fmt.Errorf("compile base kernel_pattern: %w: %w", ErrConfig, err)
		}
		if (existingPattern == `^$` && linuxKernelRe.MatchString(envText)) || (existingPattern != `^$` && !re.MatchString(envText)) {
			return "", "", fmt.Errorf("recorded kernel environment conflicts with base fixture kernel pattern: %w", ErrRequest)
		}
		return existingPattern, existingReplacement, nil
	}
	if m := linuxKernelRe.FindStringSubmatch(envText); m != nil {
		return regexp.QuoteMeta(m[1]) + `[A-Za-z0-9._+-]+`, m[1] + "KERNEL", nil
	}
	return `^$`, "", nil
}

func preserveCodexDatePattern(existingPattern, existingReplacement, envText string) (string, string, error) {
	if existingPattern != "" {
		re, err := regexp.Compile(existingPattern)
		if err != nil {
			return "", "", fmt.Errorf("compile base date_pattern: %w: %w", ErrConfig, err)
		}
		if (existingPattern == `^$` && isoDateTokenRe.MatchString(envText)) || (existingPattern != `^$` && !re.MatchString(envText)) {
			return "", "", fmt.Errorf("recorded date environment conflicts with base fixture date pattern: %w", ErrRequest)
		}
		return existingPattern, existingReplacement, nil
	}
	if isoDateTokenRe.MatchString(envText) {
		return `[0-9]{4}-[0-9]{2}-[0-9]{2}`, "DATE", nil
	}
	return `^$`, "", nil
}

func extractCodexNamespace(p Policy, x fields, wantTools []Definition) string {
	tools := rows(x["tools"])
	if len(wantTools) > 0 {
		for _, t := range tools {
			if str(t["type"]) != "namespace" || str(t["name"]) == "" {
				continue
			}
			declared := map[string]bool{}
			for _, f := range rows(t["tools"]) {
				if eqWithLimit(f["type"], "function", MaxFrame) && str(f["name"]) != "" {
					declared[str(f["name"])] = true
				}
			}
			matchedAll := true
			for _, want := range wantTools {
				if !declared[p.Prefix+want.Name] {
					matchedAll = false
					break
				}
			}
			if matchedAll {
				return str(t["name"])
			}
		}
	}
	for _, t := range tools {
		if str(t["type"]) == "namespace" && str(t["name"]) != "" {
			return str(t["name"])
		}
	}
	return ""
}

func extractCodexWallSample(captures []RecordedRequest) string {
	for i := len(captures) - 1; i >= 0; i-- {
		var body fields
		if StrictDecode(captures[i].Body, &body) != nil {
			continue
		}
		for _, item := range rows(body["input"]) {
			if !eqWithLimit(item["type"], "function_call_output", MaxFrame) {
				continue
			}
			out := rows(item["output"])
			if len(out) >= 1 {
				if text := str(out[0]["text"]); text != "" {
					return text
				}
			}
		}
	}
	return ""
}

// ExtractFixture derives a deterministic Fixture from recorded CLI requests.
func ExtractFixture(p Policy, model string, captures []RecordedRequest, base *Fixture) (Fixture, error) {
	return extractFixtureWithMode(p, model, captures, base, false)
}

func extractFixtureWithMode(p Policy, model string, captures []RecordedRequest, base *Fixture, modelNeutral bool) (Fixture, error) {
	if !ValidProfileID(p.ID) || !ValidVersion(p.Version) {
		return Fixture{}, ErrConfig
	}
	if err := validateBaseFixtureIdentity(p, base); err != nil {
		return Fixture{}, err
	}
	if len(captures) == 0 {
		return Fixture{}, fmt.Errorf("no requests captured: %w", ErrRequest)
	}
	var x fields
	if err := StrictDecode(captures[0].Body, &x); err != nil {
		return Fixture{}, fmt.Errorf("decode captured turn 1: %w", err)
	}
	var fix Fixture
	if base != nil {
		fix = base.clone()
	}
	fix.Profile = p.ID
	fix.Version = p.Version
	fix.Codec = p.CodecName()

	switch p.CodecName() {
	case "claude":
		return extractClaudeFixture(fix, model, x)
	case "codex":
		return extractCodexFixture(p, fix, model, x, captures, modelNeutral)
	default:
		return Fixture{}, ErrConfig
	}
}

func extractClaudeFixture(fix Fixture, model string, x fields) (Fixture, error) {
	sys := rows(x["system"])
	if len(sys) != 3 {
		return Fixture{}, fmt.Errorf("expected 3 system blocks, got %d: %w", len(sys), ErrRequest)
	}
	billingText := str(sys[0]["text"])
	if fix.BillingPattern != "" {
		re, err := regexp.Compile(fix.BillingPattern)
		if err != nil {
			return Fixture{}, fmt.Errorf("compile base billing_pattern: %w: %w", ErrConfig, err)
		}
		if !re.MatchString(billingText) {
			return Fixture{}, fmt.Errorf("recorded billing header conflicts with base fixture pattern: %w", ErrRequest)
		}
	} else if m := recordBillingRe.FindStringSubmatch(billingText); m != nil {
		fix.BillingPattern = fmt.Sprintf(`^x-anthropic-billing-header: cc_version=%s\.[a-zA-Z0-9]+; cc_entrypoint=%s;$`, regexp.QuoteMeta(m[1]), regexp.QuoteMeta(m[3]))
	} else {
		fix.BillingPattern = "^" + regexp.QuoteMeta(billingText) + "$"
	}
	sdkText := str(sys[1]["text"])
	if fix.SDKIdentity != "" {
		if sdkText != fix.SDKIdentity {
			return Fixture{}, fmt.Errorf("recorded sdk_identity conflicts with base fixture: %w", ErrRequest)
		}
	} else {
		fix.SDKIdentity = sdkText
	}

	messages := rows(x["messages"])
	if len(messages) < 1 {
		return Fixture{}, fmt.Errorf("missing user message: %w", ErrRequest)
	}
	parts := rows(messages[0]["content"])
	if len(parts) < 4 {
		return Fixture{}, fmt.Errorf("expected at least 4 content parts, got %d: %w", len(parts), ErrRequest)
	}

	envText := str(parts[0]["text"])
	var err error
	fix.KernelPattern, fix.KernelReplacement, err = preserveKernelPattern(fix.KernelPattern, fix.KernelReplacement, envText)
	if err != nil {
		return Fixture{}, err
	}
	fix.CounterPattern, err = preserveAnchoredPattern("counter_pattern", fix.CounterPattern, str(parts[2]["text"]), digitsTokenRe, `[0-9]+`)
	if err != nil {
		return Fixture{}, err
	}
	fix.DatePattern, err = preserveAnchoredPattern("date_pattern", fix.DatePattern, str(parts[3]["text"]), isoDateTokenRe, `[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	if err != nil {
		return Fixture{}, err
	}

	normalizedEnv, err := fix.normalizeClaudeEnv(envText)
	if err != nil {
		return Fixture{}, err
	}
	envHash := fingerprint(normalizedEnv)
	if fix.EnvironmentHash == "" {
		fix.EnvironmentHash = envHash
	}
	if fix.Models == nil {
		fix.Models = map[string]ModelFixture{}
	}
	mf := ModelFixture{
		Reminder: str(parts[1]["text"]),
	}
	if wireModel := str(x["model"]); wireModel != "" && wireModel != model {
		mf.WireModel = wireModel
	}
	if envHash != fix.EnvironmentHash {
		mf.EnvironmentHash = envHash
	}
	fix.Models[model] = mf
	return fix, nil
}

func extractCodexFixture(p Policy, fix Fixture, model string, x fields, captures []RecordedRequest, modelNeutral bool) (Fixture, error) {
	items := rows(x["input"])
	if len(items) < 3 {
		return Fixture{}, fmt.Errorf("expected at least 3 input items, got %d: %w", len(items), ErrRequest)
	}
	devBlocks := rows(items[0]["content"])
	envBlocks := rows(items[1]["content"])
	if len(devBlocks) != 2 || len(envBlocks) != 1 {
		return Fixture{}, fmt.Errorf("unexpected codex preamble structure: %w", ErrRequest)
	}
	envText := str(envBlocks[0]["text"])
	var err error
	fix.DatePattern, fix.DateReplacement, err = preserveCodexDatePattern(fix.DatePattern, fix.DateReplacement, envText)
	if err != nil {
		return Fixture{}, err
	}
	if wallSample := extractCodexWallSample(captures); wallSample != "" {
		fix.WallPattern, err = preserveAnchoredPattern("wall_pattern", fix.WallPattern, wallSample, decimalTokenRe, `[0-9]+(?:\.[0-9]+)?`)
		if err != nil {
			return Fixture{}, err
		}
	}
	discoveredNS := extractCodexNamespace(p, x, captures[0].Expected.Input.Tools)
	if fix.Namespace == "" {
		if discoveredNS != "" {
			fix.Namespace = discoveredNS
		} else {
			fix.Namespace = "mcp__tools"
		}
	} else if discoveredNS != "" && discoveredNS != fix.Namespace {
		return Fixture{}, fmt.Errorf("recorded codex namespace %q conflicts with base fixture namespace %q: %w", discoveredNS, fix.Namespace, ErrRequest)
	}

	wireModel := str(x["model"])
	skillsHash := fingerprint(str(devBlocks[0]["text"]))
	permsHash := fingerprint(str(devBlocks[1]["text"]))
	normalizedEnv, err := fix.normalizeCodexEnv(envText)
	if err != nil {
		return Fixture{}, err
	}
	envHash := fingerprint(normalizedEnv)

	pinnedPolicy := policyPinnedModel(p.Args)
	templateWire := defaultPolicyLaunchModel(p, model, true)
	existingPinnedWire := fix.WireModel
	if fix.Pinned != nil && fix.Pinned.WireModel != "" {
		existingPinnedWire = fix.Pinned.WireModel
	}

	if fix.SkillsHash == "" {
		isPinnedMode := false
		switch {
		case !modelNeutral && existingPinnedWire != "" && wireModel == existingPinnedWire:
			fix.WireModel = existingPinnedWire
			isPinnedMode = true
		case !modelNeutral && pinnedPolicy != "" && wireModel == pinnedPolicy:
			fix.WireModel = pinnedPolicy
			isPinnedMode = true
		case !modelNeutral && wireModel != "" && wireModel != templateWire && fix.Models[model].WireModel != wireModel:
			fix.WireModel = wireModel
			isPinnedMode = true
		default:
			fix.WireModel = ""
		}
		fix.SkillsHash = skillsHash
		fix.PermissionsHash = permsHash
		fix.EnvironmentHash = envHash
		if isPinnedMode {
			fix.Pinned = nil
			return fix, nil
		}
		if wireModel != "" && wireModel != templateWire {
			if fix.Models == nil {
				fix.Models = map[string]ModelFixture{}
			}
			fix.Models[model] = ModelFixture{WireModel: wireModel}
		} else if fix.Models != nil {
			delete(fix.Models, model)
			if len(fix.Models) == 0 {
				fix.Models = nil
			}
		}
		return fix, nil
	}

	// Merging into an existing fixture: keep pinned-mode overrides in fix.Pinned
	// and neutral/pass-through per-model overrides in fix.Models so the two modes
	// never collide even when the requested model equals the pinned model.
	isPinnedMode := !modelNeutral && (existingPinnedWire != "" || pinnedPolicy != "") &&
		(wireModel == existingPinnedWire || wireModel == pinnedPolicy || (wireModel != "" && wireModel != templateWire))
	if isPinnedMode {
		if existingPinnedWire != "" && wireModel != "" && wireModel != existingPinnedWire {
			return Fixture{}, fmt.Errorf("recorded codex pinned wire model %q conflicts with base fixture wire model %q: %w", wireModel, existingPinnedWire, ErrRequest)
		}
		if wireModel != "" {
			fix.WireModel = wireModel
		}
		var mf ModelFixture
		changed := false
		if skillsHash != fix.SkillsHash {
			mf.SkillsHash = skillsHash
			changed = true
		}
		if permsHash != fix.PermissionsHash {
			mf.PermissionsHash = permsHash
			changed = true
		}
		if envHash != fix.EnvironmentHash {
			mf.EnvironmentHash = envHash
			changed = true
		}
		if changed {
			fix.Pinned = &mf
		} else {
			fix.Pinned = nil
		}
		return fix, nil
	}

	var mf ModelFixture
	changed := false
	if wireModel != "" && wireModel != templateWire {
		mf.WireModel = wireModel
		changed = true
	}
	if skillsHash != fix.SkillsHash {
		mf.SkillsHash = skillsHash
		changed = true
	}
	if permsHash != fix.PermissionsHash {
		mf.PermissionsHash = permsHash
		changed = true
	}
	if envHash != fix.EnvironmentHash {
		mf.EnvironmentHash = envHash
		changed = true
	}
	if changed {
		if fix.Models == nil {
			fix.Models = map[string]ModelFixture{}
		}
		fix.Models[model] = mf
	} else if fix.Models != nil {
		delete(fix.Models, model)
		if len(fix.Models) == 0 {
			fix.Models = nil
		}
	}
	return fix, nil
}

// FormatFixture serializes a Fixture as deterministic, reviewable JSON with a trailing newline.
func FormatFixture(f Fixture) ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("format fixture: %w", err)
	}
	b = append(b, '\n')
	if _, err := decodeFixtureBytes(fixtureKey(f.Profile, f.Version), b); err != nil {
		return nil, fmt.Errorf("validate formatted fixture: %w", err)
	}
	return b, nil
}
