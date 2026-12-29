package agenttether

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
)

type inputValidator interface {
	ValidateInput(Input) error
}

type attemptCodec interface {
	forAttempt(model string) Codec
}

type neutralLaunchCodec interface {
	neutralModelLaunch() bool
}

type wireModelCodec interface {
	launchWireModel(model string) string
}

type reasoningSlot struct {
	callID string
	index  int
	digest [32]byte
}

func thinkingBlockDigest(tb ThinkingBlock) [32]byte {
	h := sha256.New()
	if tb.Redacted {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	var lenBuf [8]byte
	for _, s := range []string{tb.Text, tb.Signature, tb.Data} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

type wireFingerprints struct {
	claudeEnv   string
	codexPerm   string
	codexSkills string
	codexEnv    string
}

var defaultWireFingerprints = wireFingerprints{
	claudeEnv:   "3bef95a6d9b97e4b91b28eddc871f8aaa040b19c9d07d640ba9e98404f8df5d5",
	codexPerm:   "29dad5ed6993c5e717376e0a1c84d54ab60ee593510916ac6cee4295e803315d",
	codexSkills: "9abda8efbba4e425f3f1aab5545525bb91f52d7910b7105bf239870f92a419df",
	codexEnv:    environmentHash,
}

type wireCodec struct {
	policy                Policy
	fixture               Fixture
	label                 string
	attemptModel          string
	thinking              bool
	requireActiveThinking bool
	modelNeutral          bool
	idGen                 func() string
	maxFrame              int
	devMode               bool
	fp                    wireFingerprints

	billing *regexp.Regexp
	kernel  *regexp.Regexp
	counter *regexp.Regexp
	date    *regexp.Regexp
	wall    *regexp.Regexp

	// Attempt-scoped replay state: nil on shared Profile codecs, initialized
	// only on per-attempt clones returned by forAttempt().
	mu           sync.Mutex
	reasoningIDs map[reasoningSlot]string
}

// fingerprints returns the request fingerprints verified for model: explicit
// overrides first, then the model-specific and versioned fixture hashes, then
// the built-in defaults for codecs constructed without a fixture.
func (c *wireCodec) fingerprints(model string) wireFingerprints {
	fp := defaultWireFingerprints
	if c.fixture.EnvironmentHash != "" {
		if c.policy.CodecName() == "claude" {
			fp.claudeEnv = c.fixture.EnvironmentHash
		} else {
			fp.codexEnv = c.fixture.EnvironmentHash
		}
	}
	if c.fixture.PermissionsHash != "" {
		fp.codexPerm = c.fixture.PermissionsHash
	}
	if c.fixture.SkillsHash != "" {
		fp.codexSkills = c.fixture.SkillsHash
	}
	if c.policy.CodecName() == "claude" {
		if mf, ok := c.fixture.Models[c.effectiveModel(model)]; ok && mf.EnvironmentHash != "" {
			fp.claudeEnv = mf.EnvironmentHash
		}
	} else if mf, ok := c.codexModelFixture(model); ok {
		if mf.PermissionsHash != "" {
			fp.codexPerm = mf.PermissionsHash
		}
		if mf.SkillsHash != "" {
			fp.codexSkills = mf.SkillsHash
		}
		if mf.EnvironmentHash != "" {
			fp.codexEnv = mf.EnvironmentHash
		}
	}
	if c.fp.claudeEnv != "" {
		fp.claudeEnv = c.fp.claudeEnv
	}
	if c.fp.codexPerm != "" {
		fp.codexPerm = c.fp.codexPerm
	}
	if c.fp.codexSkills != "" {
		fp.codexSkills = c.fp.codexSkills
	}
	if c.fp.codexEnv != "" {
		fp.codexEnv = c.fp.codexEnv
	}
	return fp
}

// Pattern accessors fall back to the built-in CLI patterns for codecs
// constructed without a compiled fixture (dev mode and direct construction).
func (c *wireCodec) billingPattern() *regexp.Regexp {
	if c.billing != nil {
		return c.billing
	}
	return defaultBillingPattern(c.policy.Version)
}

var (
	// noBilling matches nothing: a codec whose policy pins no valid CLI
	// version accepts no billing header.
	noBilling       = regexp.MustCompile(`\A\z.`)
	billingPatterns sync.Map // CLI version -> *regexp.Regexp
)

// defaultBillingPattern is the billing header the CLI version pinned by the
// loaded policy sends, for a codec built without a compiled fixture.
func defaultBillingPattern(version string) *regexp.Regexp {
	if !ValidVersion(version) {
		return noBilling
	}
	if re, ok := billingPatterns.Load(version); ok {
		return re.(*regexp.Regexp)
	}
	re := regexp.MustCompile(`^x-anthropic-billing-header: cc_version=` + regexp.QuoteMeta(version) + `\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`)
	billingPatterns.Store(version, re)
	return re
}

func (c *wireCodec) counterPattern() *regexp.Regexp {
	if c.counter != nil {
		return c.counter
	}
	return counter
}

func (c *wireCodec) wallPattern() *regexp.Regexp {
	if c.wall != nil {
		return c.wall
	}
	return wall
}

func (c *wireCodec) claudeDatePattern() *regexp.Regexp {
	if c.date != nil {
		return c.date
	}
	return dateWrapper
}

func (c *wireCodec) normalizeClaudeKernel(text string) string {
	if c.kernel != nil {
		return normalizeWithPattern(text, c.kernel, c.fixture.KernelReplacement)
	}
	return kernel.ReplaceAllString(text, "OS Version: Linux KERNEL")
}

func (c *wireCodec) normalizeCodexDate(text string) string {
	if c.date != nil {
		return normalizeWithPattern(text, c.date, c.fixture.DateReplacement)
	}
	return dateValue.ReplaceAllString(text, "DATE")
}

func (c *wireCodec) sdkIdentity() string {
	if c.fixture.SDKIdentity != "" {
		return c.fixture.SDKIdentity
	}
	return defaultClaudeSDKIdentity
}

func (c *wireCodec) neutralModelLaunch() bool { return c.modelNeutral }

func (c *wireCodec) WithActiveThinkingRequired() (Codec, error) {
	if c == nil || !c.thinking {
		return nil, ErrConfig
	}
	clone := c.copyShared()
	clone.policy = c.policy.clone()
	clone.fixture = c.fixture.clone()
	clone.requireActiveThinking = true
	return clone, nil
}

// copyShared copies the immutable codec configuration without attempt-scoped
// replay state.
func (c *wireCodec) copyShared() *wireCodec {
	return &wireCodec{
		policy:                c.policy,
		fixture:               c.fixture,
		label:                 c.label,
		attemptModel:          c.attemptModel,
		thinking:              c.thinking,
		requireActiveThinking: c.requireActiveThinking,
		modelNeutral:          c.modelNeutral,
		idGen:                 c.idGen,
		maxFrame:              c.maxFrame,
		devMode:               c.devMode,
		fp:                    c.fp,
		billing:               c.billing,
		kernel:                c.kernel,
		counter:               c.counter,
		date:                  c.date,
		wall:                  c.wall,
	}
}

func (c *wireCodec) forAttempt(model string) Codec {
	clone := c.copyShared()
	clone.attemptModel = c.label
	if clone.attemptModel == "" {
		clone.attemptModel = model
	}
	clone.reasoningIDs = make(map[reasoningSlot]string)
	return clone
}
func (c *wireCodec) effectiveModel(model string) string {
	if model != "" {
		return model
	}
	return c.label
}

func (c *wireCodec) rememberReasoningID(callID string, index int, tb ThinkingBlock, itemID string) {
	if callID == "" || itemID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reasoningIDs == nil {
		return
	}
	c.reasoningIDs[reasoningSlot{
		callID: callID,
		index:  index,
		digest: thinkingBlockDigest(tb),
	}] = itemID
}

func (c *wireCodec) expectedReasoningID(callID string, index int, tb ThinkingBlock) string {
	if tb.ID != "" {
		return tb.ID
	}
	if callID == "" {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reasoningIDs == nil {
		return ""
	}
	return c.reasoningIDs[reasoningSlot{
		callID: callID,
		index:  index,
		digest: thinkingBlockDigest(tb),
	}]
}

func newWireCodec(spec CodecSpec) (*wireCodec, error) {
	thinking := spec.Thinking || spec.Policy.AllowThinking
	if spec.RequireActiveThinking && !thinking {
		return nil, ErrConfig
	}
	c := &wireCodec{
		policy:                spec.Policy.clone(),
		fixture:               spec.Fixture.clone(),
		label:                 spec.Model,
		thinking:              thinking,
		requireActiveThinking: spec.RequireActiveThinking,
		modelNeutral:          spec.ModelNeutral,
		maxFrame:              spec.MaxFrame,
	}
	kind := c.policy.CodecName()
	var err error
	switch kind {
	case "claude":
		if c.fixture.BillingPattern == "" || c.fixture.SDKIdentity == "" || c.fixture.KernelPattern == "" || c.fixture.EnvironmentHash == "" || c.fixture.CounterPattern == "" || c.fixture.DatePattern == "" {
			return nil, ErrConfig
		}
		if c.billing, err = regexp.Compile(c.fixture.BillingPattern); err != nil {
			return nil, fmt.Errorf("compile billing pattern: %w: %w", ErrConfig, err)
		}
		if c.kernel, err = regexp.Compile(c.fixture.KernelPattern); err != nil {
			return nil, fmt.Errorf("compile kernel pattern: %w: %w", ErrConfig, err)
		}
		if c.counter, err = regexp.Compile(c.fixture.CounterPattern); err != nil {
			return nil, fmt.Errorf("compile counter pattern: %w: %w", ErrConfig, err)
		}
		if c.date, err = regexp.Compile(c.fixture.DatePattern); err != nil {
			return nil, fmt.Errorf("compile date pattern: %w: %w", ErrConfig, err)
		}
	case "codex":
		if c.fixture.PermissionsHash == "" || c.fixture.SkillsHash == "" || c.fixture.EnvironmentHash == "" || c.fixture.DatePattern == "" || c.fixture.WallPattern == "" {
			return nil, ErrConfig
		}
		if c.date, err = regexp.Compile(c.fixture.DatePattern); err != nil {
			return nil, fmt.Errorf("compile date pattern: %w: %w", ErrConfig, err)
		}
		if c.wall, err = regexp.Compile(c.fixture.WallPattern); err != nil {
			return nil, fmt.Errorf("compile wall pattern: %w: %w", ErrConfig, err)
		}
	default:
		return nil, ErrConfig
	}
	return c, nil
}

// Builtin binds a verified binary policy and its codec to a trusted image for runtime.GOARCH.
// rt is the admitted runtime (RuntimePolicy.Admit); its zero value is
// DefaultProductionRuntime ("runsc"). An empty
// label creates a model-neutral profile that accepts the model named on each
// attempt's Input.
func Builtin(id string, rt AdmittedRuntime, label string, cfg Config) (Profile, error) {
	return BuiltinForArch(id, rt, label, runtime.GOARCH, cfg)
}

// BuiltinForArch binds a verified binary policy for the specified target architecture
// ("arm64" or "amd64") and its codec to a trusted image. rt is the admitted
// runtime (RuntimePolicy.Admit); its zero value is DefaultProductionRuntime
// ("runsc"). The returned Profile pins its Docker starter to rt.
func BuiltinForArch(id string, rt AdmittedRuntime, label, arch string, cfg Config) (Profile, error) {
	return builtinRegistry.ProfileForArch(id, rt, label, arch, cfg)
}

func (c *wireCodec) frameLimit() int {
	if c.maxFrame > 0 {
		return c.maxFrame
	}
	return DefaultMaxFrame
}

// boundCodec returns codec carrying the run's resolved frame limit. The
// built-in codec is copied when the limit differs, so the profile's shared
// codec is never changed; any other codec owns its own bounds. The copy
// carries no attempt-scoped state, so bind before forAttempt.
func boundCodec(codec Codec, maxFrame int) Codec {
	w, ok := codec.(*wireCodec)
	if !ok || w.frameLimit() == maxFrame {
		return codec
	}
	bound := w.copyShared()
	bound.maxFrame = maxFrame
	return bound
}
func (c *wireCodec) ToolName(name string) string { return c.policy.Prefix + name }

func (c *wireCodec) namespace() string {
	if c.fixture.Namespace != "" {
		return c.fixture.Namespace
	}
	return "mcp__tools"
}

func (c *wireCodec) ValidateInput(in Input) error {
	if c.label != "" && c.label != in.Model {
		return ErrInput
	}
	if in.thinkingEnabled() && !c.thinking {
		return ErrInput
	}
	if c.policy.CodecName() == "codex" {
		if !CodexPartsValid(len(in.Seed), len(in.Parts)) {
			return ErrInput
		}
	}
	return nil
}

type RequestFault struct{ Category string }

func (e *RequestFault) Error() string { return "model request failed verification: " + e.Category }
func (e *RequestFault) Unwrap() error { return ErrRequest }

type raw = json.RawMessage
type fields = map[string]json.RawMessage

func names(x fields, names string) bool {
	allowed := strings.Fields(names)
	for k := range x {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}
func str(x raw) string {
	var s string
	if json.Unmarshal(x, &s) != nil {
		return ""
	}
	return s
}
func decodeString(x raw) (string, bool) {
	trimmed := bytes.TrimSpace(x)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(trimmed, &s) != nil {
		return "", false
	}
	return s, true
}
func rows(x raw) []fields {
	var r []fields
	if json.Unmarshal(x, &r) != nil {
		return nil
	}
	return r
}
func eqWithLimit(x raw, v any, maxFrame int) bool {
	b, e := json.Marshal(v)
	return e == nil && EquivalentWithLimit(b, x, maxFrame)
}
func fingerprint(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func (c *wireCodec) Verify(route, query string, body raw, v Conversation) error {
	maxFrame := c.frameLimit()
	expected := "none"
	if c.policy.Query != "" {
		expected = "beta"
	}
	if route != c.policy.Path || query != expected {
		return ErrAuxiliary
	}
	var x fields
	if err := StrictDecodeWithLimit(body, &x, maxFrame); err != nil {
		return fmt.Errorf("model envelope: %w: %w", ErrRequest, err)
	}
	if (c.label != "" && v.Input.Model != c.label) || !eqWithLimit(x["stream"], true, maxFrame) {
		return &RequestFault{"settings"}
	}
	if c.policy.CodecName() == "claude" {
		return c.messages(x, v, maxFrame)
	}
	return c.responses(x, v, maxFrame)
}

func (c *wireCodec) tools(wire []fields, want []Definition) bool {
	maxFrame := c.frameLimit()
	if wire == nil {
		return false
	}
	seen := map[string]bool{}
	check := func(t fields, field string) bool {
		name, ok := decodeString(t["name"])
		if !ok || seen[name] {
			return false
		}
		seen[name] = true
		for _, d := range want {
			if name == c.ToolName(d.Name) {
				return eqWithLimit(t["description"], d.Description, maxFrame) && c.matchesSchema(t[field], d.Schema)
			}
		}
		return false
	}
	ns := c.namespace()
	namespace := false
	for _, t := range wire {
		if c.policy.CodecName() == "claude" {
			if !names(t, "name description input_schema cache_control") || !check(t, "input_schema") {
				return false
			}
		} else if eqWithLimit(t["type"], "namespace", maxFrame) && eqWithLimit(t["name"], ns, maxFrame) {
			if namespace || rows(t["tools"]) == nil || !names(t, "name type description tools") {
				return false
			}
			namespace = true
			for _, f := range rows(t["tools"]) {
				if !names(f, "name description parameters type strict") || !eqWithLimit(f["type"], "function", maxFrame) || !check(f, "parameters") {
					return false
				}
			}
		} else if name, ok := decodeString(t["name"]); !ok || !names(t, "name description parameters type strict") || !eqWithLimit(t["type"], "function", maxFrame) || !slices.Contains(c.policy.Discard, name) {
			return false
		}
	}
	return len(seen) == len(want)
}

var (
	kernel             = regexp.MustCompile(`OS Version: Linux [A-Za-z0-9._+-]+`)
	counter            = regexp.MustCompile(`^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`)
	dateWrapper        = regexp.MustCompile(`^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`)
	wall               = regexp.MustCompile(`^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`)
	devClaudeWorkDir   = regexp.MustCompile(`(?m)^ - Primary working directory: [^\n]+$`)
	devClaudePlatform  = regexp.MustCompile(`(?m)^ - Platform: (?:darwin|win32|linux)$`)
	devClaudeShell     = regexp.MustCompile(`(?m)^ - Shell: [^\n]+$`)
	devClaudeOSVersion = regexp.MustCompile(`(?m)^ - OS Version: (?:Darwin|Linux|Windows|Windows_NT) [^\n]+$`)
	devCodexSkillRoot  = regexp.MustCompile("(?m)^- `r0` = `[^\\n`]+[/\\\\]skills[/\\\\]\\.system`$")
	devCodexSkillFile  = regexp.MustCompile(`\(file: r0\\([A-Za-z0-9._-]+)\\SKILL\.md\)`)
	devCodexCwd        = regexp.MustCompile(`<cwd>([^<\n]+)</cwd>`)
	devCodexRoot       = regexp.MustCompile(`<root>([^<\n]+)</root>`)
	devCodexShell      = regexp.MustCompile(`<shell>[^<\n]+</shell>`)
	devCodexTimezone   = regexp.MustCompile(`<timezone>[^<\n]+</timezone>`)
)

func normalizeDevClaudeReminder(text string) string {
	s := strings.ReplaceAll(text, "\r\n", "\n")
	s = devClaudeWorkDir.ReplaceAllString(s, " - Primary working directory: /tmp/cli")
	s = devClaudePlatform.ReplaceAllString(s, " - Platform: linux")
	s = devClaudeShell.ReplaceAllString(s, " - Shell: bash")
	s = devClaudeOSVersion.ReplaceAllString(s, " - OS Version: Linux KERNEL")
	return s
}

func normalizeDevCodexSkills(text string) string {
	s := strings.ReplaceAll(text, "\r\n", "\n")
	s = devCodexSkillRoot.ReplaceAllString(s, "- `r0` = `/tmp/cli/skills/.system`")
	s = devCodexSkillFile.ReplaceAllString(s, "(file: r0/$1/SKILL.md)")
	return s
}

func normalizeDevCodexPermissions(text string) string {
	return strings.ReplaceAll(text, "\r\n", "\n")
}

func normalizeDevCodexEnvironment(text string) (string, bool) {
	s := strings.ReplaceAll(text, "\r\n", "\n")
	cwdMatch := devCodexCwd.FindStringSubmatch(s)
	rootMatch := devCodexRoot.FindStringSubmatch(s)
	if len(cwdMatch) != 2 || len(rootMatch) != 2 || cwdMatch[1] != rootMatch[1] {
		return "", false
	}
	s = devCodexCwd.ReplaceAllString(s, "<cwd>/tmp/cli</cwd>")
	s = devCodexRoot.ReplaceAllString(s, "<root>/tmp/cli</root>")
	if devCodexShell.MatchString(s) {
		s = devCodexShell.ReplaceAllString(s, "<shell>bash</shell>")
	} else {
		s = strings.Replace(s, "<cwd>/tmp/cli</cwd>\n", "<cwd>/tmp/cli</cwd>\n  <shell>bash</shell>\n", 1)
	}
	s = devCodexTimezone.ReplaceAllString(s, "<timezone>Etc/UTC</timezone>")
	s = dateValue.ReplaceAllString(s, "DATE")
	return s, true
}

// defaultClaudeSDKIdentity is the Claude Agent SDK system identity block of
// the built-in Claude CLI fixture.
const defaultClaudeSDKIdentity = "You are a Claude agent, built on Anthropic's Claude Agent SDK."

// defaultClaudeReminder is the built-in Claude CLI model reminder, used by
// codecs constructed without a fixture.
const defaultClaudeReminder = "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"

func textBlockWithLimit(b fields, maxFrame int) bool {
	_, ok := decodeString(b["text"])
	return names(b, "type text cache_control") && eqWithLimit(b["type"], "text", maxFrame) && ok && (b["cache_control"] == nil || eqWithLimit(b["cache_control"], record{"type": "ephemeral"}, maxFrame))
}
func (c *wireCodec) claudeReminderMatch(model, wireModel, text string) bool {
	if mf, ok := c.fixture.Models[model]; ok {
		if mf.Reminder != "" {
			return text == mf.Reminder
		}
		if mf.ReminderPattern != "" {
			pat := strings.ReplaceAll(mf.ReminderPattern, "{{MODEL}}", regexp.QuoteMeta(wireModel))
			re, err := regexp.Compile(pat)
			return err == nil && re.MatchString(text)
		}
	}
	if c.fixture.DefaultReminderPattern != "" {
		pat := strings.ReplaceAll(c.fixture.DefaultReminderPattern, "{{MODEL}}", regexp.QuoteMeta(wireModel))
		re, err := regexp.Compile(pat)
		return err == nil && re.MatchString(text)
	}
	if c.fixture.Profile == "" {
		return text == defaultClaudeReminder
	}
	return false
}

func resolveCodexModelFlagValue(val, model string, overridePinned, exactWireModel bool) (newVal, resolved string) {
	switch {
	case exactWireModel:
		if model == "" {
			return val, ""
		}
		return model, model
	case strings.Contains(val, "{{MODEL}}"):
		if model == "" {
			return val, ""
		}
		expanded := strings.ReplaceAll(val, "{{MODEL}}", model)
		return expanded, expanded
	case overridePinned:
		if model == "" {
			return val, ""
		}
		return model, model
	default:
		return val, val
	}
}

type codexModelFlagMatch struct {
	prefix   string
	value    string
	hasValue bool
	valIdx   int
	next     int
}

func parseCodexModelFlag(args []string, i int) (codexModelFlagMatch, bool) {
	if val, ok := strings.CutPrefix(args[i], "--model="); ok {
		return codexModelFlagMatch{prefix: "--model=", value: val, hasValue: true, valIdx: i, next: i + 1}, true
	}
	if val, ok := strings.CutPrefix(args[i], "-m="); ok {
		return codexModelFlagMatch{prefix: "-m=", value: val, hasValue: true, valIdx: i, next: i + 1}, true
	}
	if args[i] == "-m" || args[i] == "--model" {
		if i+1 < len(args) {
			return codexModelFlagMatch{value: args[i+1], hasValue: true, valIdx: i + 1, next: i + 2}, true
		}
		return codexModelFlagMatch{hasValue: false, valIdx: -1, next: i + 1}, true
	}
	return codexModelFlagMatch{}, false
}

func visitCodexModelFlags(args []string, onFlag func(codexModelFlagMatch), onOther func(i int)) {
	for i := 0; i < len(args); {
		if m, ok := parseCodexModelFlag(args, i); ok {
			onFlag(m)
			i = m.next
			continue
		}
		if onOther != nil {
			onOther(i)
		}
		i++
	}
}

// ResolveCodexModelArgs resolves Codex model flags (-m, --model, -m=, --model=)
// and {{MODEL}} placeholders in args, returning the resolved argument list and
// the effective wire model selected for launch, recording, verification and encoding.
//
// Placeholder substitution in unrelated arguments is distinct from model-flag
// detection: substituting {{MODEL}} in a non-model argument does not suppress
// appending -m <model> when no model flag is present.
func ResolveCodexModelArgs(args []string, model string, overridePinned, exactWireModel bool) ([]string, string) {
	out := slices.Clone(args)
	hasModelFlag := false
	resolvedModel := ""
	visitCodexModelFlags(out, func(m codexModelFlagMatch) {
		hasModelFlag = true
		if m.hasValue {
			newVal, resolved := resolveCodexModelFlagValue(m.value, model, overridePinned, exactWireModel)
			out[m.valIdx] = m.prefix + newVal
			resolvedModel = resolved
		}
	}, func(i int) {
		if strings.Contains(out[i], "{{MODEL}}") && model != "" {
			out[i] = strings.ReplaceAll(out[i], "{{MODEL}}", model)
		}
	})
	if !hasModelFlag && model != "" {
		out = append(out, "-m", model)
		resolvedModel = model
	}
	return out, resolvedModel
}

func policyCodexModelFlag(args []string) (val string, found bool) {
	visitCodexModelFlags(args, func(m codexModelFlagMatch) {
		if m.hasValue {
			val, found = m.value, true
		}
	}, nil)
	return val, found
}

func defaultPolicyLaunchModel(policy Policy, model string, modelNeutral bool) string {
	if policy.CodecName() == "codex" {
		_, resolved := ResolveCodexModelArgs(policy.Args, model, modelNeutral, false)
		return resolved
	}
	return model
}

func policyPinnedModel(args []string) string {
	if val, found := policyCodexModelFlag(args); found && val != "" && !strings.Contains(val, "{{MODEL}}") {
		return val
	}
	return ""
}

func resolveWireModel(policy Policy, fixture Fixture, model string, modelNeutral bool) (wireModel string, pinned bool) {
	switch policy.CodecName() {
	case "claude":
		if mf, ok := fixture.Models[model]; ok && mf.WireModel != "" {
			return mf.WireModel, false
		}
		return model, false
	case "codex":
		if !modelNeutral {
			if fixture.Pinned != nil && fixture.Pinned.WireModel != "" {
				return fixture.Pinned.WireModel, true
			}
			if fixture.WireModel != "" {
				return fixture.WireModel, true
			}
			if p := policyPinnedModel(policy.Args); p != "" {
				return p, true
			}
		}
		if mf, ok := fixture.Models[model]; ok && mf.WireModel != "" {
			return mf.WireModel, false
		}
		return defaultPolicyLaunchModel(policy, model, modelNeutral), false
	default:
		return model, false
	}
}

func (c *wireCodec) resolveWireModel(model string) (wireModel string, pinned bool) {
	return resolveWireModel(c.policy, c.fixture, c.effectiveModel(model), c.modelNeutral)
}

func (c *wireCodec) launchWireModel(model string) string {
	effective := c.effectiveModel(model)
	resolved, _ := resolveWireModel(c.policy, c.fixture, effective, c.modelNeutral)
	policyDefault := defaultPolicyLaunchModel(c.policy, effective, c.modelNeutral)
	if resolved != "" && resolved != policyDefault {
		return resolved
	}
	return ""
}

func (c *wireCodec) codexModelFixture(model string) (ModelFixture, bool) {
	effective := c.effectiveModel(model)
	if _, pinned := resolveWireModel(c.policy, c.fixture, effective, c.modelNeutral); pinned {
		if c.fixture.Pinned != nil {
			return *c.fixture.Pinned, true
		}
		return ModelFixture{}, false
	}
	mf, ok := c.fixture.Models[effective]
	return mf, ok
}

func (c *wireCodec) verifyClaudeThinkingSetting(setting raw, in Input, requestMaxTokens, maxFrame int) bool {
	if !in.thinkingEnabled() {
		return eqWithLimit(setting, record{"type": "disabled"}, maxFrame)
	}
	if !c.thinking {
		return false
	}
	maxBudget := min(in.EffectiveThinkingBudget(), requestMaxTokens)
	if maxBudget < 1 {
		return false
	}
	var obj fields
	if StrictDecodeWithLimit(setting, &obj, maxFrame) != nil || obj == nil {
		return false
	}
	if str(obj["type"]) != "enabled" || !names(obj, "type budget_tokens display") {
		return false
	}
	// "display" only selects how the provider reports the thinking text. This is
	// the one value the CLI sends.
	if obj["display"] != nil && !eqWithLimit(obj["display"], "updates", maxFrame) {
		return false
	}
	var budget int
	if json.Unmarshal(obj["budget_tokens"], &budget) != nil || budget < 1 {
		return false
	}
	return budget <= maxBudget
}

func isClaudeThinkingBlock(b fields) bool {
	t := str(b["type"])
	return t == "thinking" || t == "redacted_thinking"
}

func containsClaudeThinkingBlock(blocks []fields) bool {
	for _, b := range blocks {
		if isClaudeThinkingBlock(b) {
			return true
		}
	}
	return false
}

func verifyClaudeThinkingBlock(b fields, want ThinkingBlock, maxFrame int) bool {
	if want.Redacted {
		return names(b, "type data") && eqWithLimit(b["type"], "redacted_thinking", maxFrame) && eqWithLimit(b["data"], want.Data, maxFrame)
	}
	if !names(b, "type thinking signature") || !eqWithLimit(b["type"], "thinking", maxFrame) || !eqWithLimit(b["thinking"], want.Text, maxFrame) {
		return false
	}
	if want.Signature != "" {
		return eqWithLimit(b["signature"], want.Signature, maxFrame)
	}
	return b["signature"] == nil || eqWithLimit(b["signature"], "", maxFrame)
}

func (c *wireCodec) verifyCodexReasoningSetting(setting raw, in Input, maxFrame int) bool {
	enabled := in.thinkingEnabled()
	if enabled && !c.thinking {
		return false
	}
	if setting == nil || eqWithLimit(setting, nil, maxFrame) {
		return !(enabled && c.requireActiveThinking)
	}
	var obj fields
	if StrictDecodeWithLimit(setting, &obj, maxFrame) != nil || obj == nil {
		return false
	}
	if !names(obj, "effort summary") {
		return false
	}
	var effort string
	if obj["effort"] == nil || json.Unmarshal(obj["effort"], &effort) != nil {
		return false
	}
	rank, ok := codexReasoningEffortRank(effort)
	if !ok {
		return false
	}
	if enabled && c.requireActiveThinking && rank < 1 {
		return false
	}
	maxRank, ok := codexReasoningEffortRank(in.CodexReasoningEffort())
	if !ok || rank > maxRank {
		return false
	}
	if summaryRaw, present := obj["summary"]; present && !eqWithLimit(summaryRaw, nil, maxFrame) {
		var summary string
		if json.Unmarshal(summaryRaw, &summary) != nil {
			return false
		}
		switch summary {
		case "none":
			if enabled && c.requireActiveThinking {
				return false
			}
		case "auto", "concise", "detailed":
			if !enabled || effort == "none" {
				return false
			}
		default:
			return false
		}
	} else if enabled && c.requireActiveThinking {
		return false
	}
	return true
}

func isCodexReasoningItem(item fields) bool {
	return str(item["type"]) == "reasoning"
}

func containsCodexReasoningItem(items []fields) bool {
	for _, item := range items {
		if isCodexReasoningItem(item) {
			return true
		}
	}
	return false
}

func verifyCodexReasoningItem(item fields, want ThinkingBlock, wantID string, maxFrame int) bool {
	if !names(item, "type id summary encrypted_content content") || !eqWithLimit(item["type"], "reasoning", maxFrame) {
		return false
	}
	// The pinned CLI replays a reasoning item with an explicit null content.
	// Only that null is accepted: content with a value is not authorized.
	if content, present := item["content"]; present && !eqWithLimit(content, nil, maxFrame) {
		return false
	}
	if wantID == "" || !eqWithLimit(item["id"], wantID, maxFrame) {
		return false
	}
	if want.Redacted {
		if item["summary"] != nil && !eqWithLimit(item["summary"], []any{}, maxFrame) {
			return false
		}
		return eqWithLimit(item["encrypted_content"], want.Data, maxFrame)
	}
	if want.Text != "" {
		if !eqWithLimit(item["summary"], []record{{"type": "summary_text", "text": want.Text}}, maxFrame) {
			return false
		}
	} else if item["summary"] != nil && !eqWithLimit(item["summary"], []any{}, maxFrame) {
		return false
	}
	if want.Signature != "" {
		return eqWithLimit(item["encrypted_content"], want.Signature, maxFrame)
	}
	return item["encrypted_content"] == nil
}

func (c *wireCodec) messages(x fields, v Conversation, maxFrame int) error {
	wireModel, _ := c.resolveWireModel(v.Input.Model)
	allowed := "model messages system tools metadata max_tokens thinking temperature output_config stream"
	if v.Input.thinkingEnabled() {
		// With thinking on, the CLI also asks the provider to keep every
		// earlier thinking block. No other context edit is accepted.
		allowed += " context_management"
	}
	if !names(x, allowed) || !eqWithLimit(x["model"], wireModel, maxFrame) {
		return &RequestFault{"settings"}
	}
	if x["context_management"] != nil && !isAllowedClaudeContextManagement(x["context_management"], maxFrame) {
		return &RequestFault{"settings"}
	}
	var n int
	if json.Unmarshal(x["max_tokens"], &n) != nil || n < 1 || n > v.Input.MaxTokens {
		return &RequestFault{"tokens"}
	}
	if !c.verifyClaudeThinkingSetting(x["thinking"], v.Input, n, maxFrame) {
		return &RequestFault{"settings"}
	}
	sys := rows(x["system"])
	if containsClaudeThinkingBlock(sys) {
		return &RequestFault{"thinking"}
	}
	if len(sys) != 3 || !textBlockWithLimit(sys[0], maxFrame) || !textBlockWithLimit(sys[1], maxFrame) || !textBlockWithLimit(sys[2], maxFrame) {
		return &RequestFault{"instructions"}
	}
	sys0, ok := decodeString(sys[0]["text"])
	if !ok || !c.billingPattern().MatchString(sys0) || !eqWithLimit(sys[1]["text"], c.sdkIdentity(), maxFrame) || !eqWithLimit(sys[2]["text"], v.Input.Instructions, maxFrame) {
		return &RequestFault{"instructions"}
	}
	if !c.tools(rows(x["tools"]), v.Input.Tools) {
		return &RequestFault{"tools"}
	}
	messages := rows(x["messages"])
	if len(messages) < 1+2*len(v.History) {
		return ErrCompaction
	}
	if len(messages) != 1+2*len(v.History) {
		for _, m := range messages[1+2*len(v.History):] {
			if containsClaudeThinkingBlock(rows(m["content"])) {
				return &RequestFault{"thinking"}
			}
		}
		return &RequestFault{"history"}
	}
	for i, m := range messages {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		if !names(m, "role content") || !eqWithLimit(m["role"], role, maxFrame) {
			return &RequestFault{"role"}
		}
	}
	expectedParts := AttemptEffectiveParts(v.Input)
	parts := rows(messages[0]["content"])
	if containsClaudeThinkingBlock(parts) {
		return &RequestFault{"thinking"}
	}
	if len(parts) != 4+len(expectedParts)+len(v.Input.Attachments) {
		return &RequestFault{"content"}
	}
	for _, part := range parts[:4+len(expectedParts)] {
		if !textBlockWithLimit(part, maxFrame) {
			return &RequestFault{"text"}
		}
	}
	part0, ok0 := decodeString(parts[0]["text"])
	part1, ok1 := decodeString(parts[1]["text"])
	part2, ok2 := decodeString(parts[2]["text"])
	part3, ok3 := decodeString(parts[3]["text"])
	envReminder := c.normalizeClaudeKernel(part0)
	if c.devMode {
		envReminder = normalizeDevClaudeReminder(part0)
	}
	if !ok0 || !ok1 || !ok2 || !ok3 || fingerprint(envReminder) != c.fingerprints(v.Input.Model).claudeEnv || !c.claudeReminderMatch(c.effectiveModel(v.Input.Model), wireModel, part1) || !c.counterPattern().MatchString(part2) || !c.claudeDatePattern().MatchString(part3) {
		return &RequestFault{"reminders"}
	}
	for i, text := range expectedParts {
		if !eqWithLimit(parts[i+4]["text"], text, maxFrame) {
			return &RequestFault{"content"}
		}
	}
	for i, att := range v.Input.Attachments {
		if !verifyClaudeAttachmentBlock(parts[4+len(expectedParts)+i], att, c.frameLimit()) {
			return &RequestFault{"attachment"}
		}
	}
	return c.verifyClaudeHistory(messages, v.History, maxFrame)
}

// Claude Code sends a tool error of up to maxClaudeErrorText UTF-16 code units in
// full. Of a longer one it keeps cutClaudeErrorText units, half from each end.
const (
	maxClaudeErrorText = 11_024
	cutClaudeErrorText = 10_000
)

// claudeResultString returns the text Claude Code puts in a tool result that it
// sends as one string and not as a list of text blocks: a failed or blank one.
// The CLI writes these words, and the provider still gets the host's own result.
func claudeResultString(r ToolResult, tool string) (string, bool) {
	text := strings.TrimFunc(r.Text, func(c rune) bool {
		// JavaScript's trim, which differs from unicode.IsSpace in two runes.
		return c == '\ufeff' || c != '\u0085' && unicode.IsSpace(c)
	})
	switch {
	case !r.IsError && text != "":
		return "", false
	case !r.IsError:
		return "(" + tool + " completed with no output)", true
	case text == "":
		return "Command failed with no output", true
	}
	if units := utf16.Encode([]rune(text)); len(units) > maxClaudeErrorText {
		const end = cutClaudeErrorText / 2
		text = fmt.Sprintf("%s\n\n... [%d characters truncated] ...\n\n%s", string(utf16.Decode(units[:end])), len(units)-cutClaudeErrorText, string(utf16.Decode(units[len(units)-end:])))
	}
	return text, true
}

func (c *wireCodec) verifyClaudeHistory(messages []fields, history []Exchange, maxFrame int) error {
	for i, h := range history {
		call := h.Answer.Call
		if call == nil || call.ID == "" || call.Name == "" || objectWithLimit(call.Arguments, maxFrame) != nil {
			return ErrInput
		}
		blocks := rows(messages[1+2*i]["content"])
		for _, tb := range h.Answer.Thinking {
			if len(blocks) == 0 || !verifyClaudeThinkingBlock(blocks[0], tb, maxFrame) {
				return &RequestFault{"thinking"}
			}
			blocks = blocks[1:]
		}
		if containsClaudeThinkingBlock(blocks) {
			return &RequestFault{"thinking"}
		}
		if h.Answer.Text != "" {
			if len(blocks) == 0 || !textBlockWithLimit(blocks[0], maxFrame) || !eqWithLimit(blocks[0]["text"], h.Answer.Text, maxFrame) {
				return &RequestFault{"assistant"}
			}
			blocks = blocks[1:]
		}
		if len(blocks) != 1 || !eqWithLimit(blocks[0]["id"], call.ID, maxFrame) || !eqWithLimit(blocks[0]["name"], c.ToolName(call.Name), maxFrame) || !eqWithLimit(blocks[0]["type"], "tool_use", maxFrame) || !EquivalentWithLimit(blocks[0]["input"], call.Arguments, maxFrame) || !names(blocks[0], "type id name input cache_control") {
			return &RequestFault{"call"}
		}
		result := rows(messages[2+2*i]["content"])
		if containsClaudeThinkingBlock(result) {
			return &RequestFault{"thinking"}
		}
		resultKeys := "type tool_use_id content cache_control"
		if h.Result.IsError {
			resultKeys = "type tool_use_id content is_error cache_control"
		}
		if len(result) != 1 || !eqWithLimit(result[0]["type"], "tool_result", maxFrame) || !eqWithLimit(result[0]["tool_use_id"], call.ID, maxFrame) || !names(result[0], resultKeys) || (h.Result.IsError && !eqWithLimit(result[0]["is_error"], true, maxFrame)) {
			return &RequestFault{"result"}
		}
		content := rows(result[0]["content"])
		if containsClaudeThinkingBlock(content) {
			return &RequestFault{"thinking"}
		}
		if want, single := claudeResultString(h.Result, c.ToolName(call.Name)); single {
			got, ok := decodeString(result[0]["content"])
			counterText, found := strings.CutPrefix(got, want+"\n\n")
			if !ok || !found || !c.counterPattern().MatchString(counterText) {
				return &RequestFault{"result text"}
			}
			continue
		}
		if len(content) != 2 || !textBlockWithLimit(content[0], maxFrame) || !textBlockWithLimit(content[1], maxFrame) || !eqWithLimit(content[0]["text"], h.Result.Text+"\n", maxFrame) {
			return &RequestFault{"result text"}
		}
		counterText, ok := decodeString(content[1]["text"])
		if !ok || !c.counterPattern().MatchString(counterText) {
			return &RequestFault{"result text"}
		}
	}
	return nil
}

func (c *wireCodec) responses(x fields, v Conversation, maxFrame int) error {
	wireModel, _ := c.resolveWireModel(v.Input.Model)
	if !names(x, "model instructions input tools tool_choice parallel_tool_calls reasoning store stream include prompt_cache_key client_metadata") || !eqWithLimit(x["model"], wireModel, maxFrame) || !eqWithLimit(x["store"], false, maxFrame) || !c.verifyCodexReasoningSetting(x["reasoning"], v.Input, maxFrame) {
		return &RequestFault{"settings"}
	}
	if !eqWithLimit(x["instructions"], v.Input.Instructions, maxFrame) {
		return &RequestFault{"instructions"}
	}
	if !c.tools(rows(x["tools"]), v.Input.Tools) {
		return &RequestFault{"tools"}
	}
	items := rows(x["input"])
	if len(items) < 3 {
		if containsCodexReasoningItem(items) {
			return &RequestFault{"thinking"}
		}
		return ErrCompaction
	}
	if !CodexPartsValid(len(v.Input.Seed), len(v.Input.Parts)) {
		return ErrInput
	}
	fp := c.fingerprints(v.Input.Model)
	for i, m := range items[:3] {
		if isCodexReasoningItem(m) {
			return &RequestFault{"thinking"}
		}
		role := "user"
		if i == 0 {
			role = "developer"
		}
		blocks := rows(m["content"])
		if i == 0 {
			if len(blocks) != 2 || !eqWithLimit(blocks[1]["type"], "input_text", maxFrame) || !names(blocks[1], "type text") {
				return &RequestFault{"permissions"}
			}
			permText, ok := decodeString(blocks[1]["text"])
			if ok && c.devMode {
				permText = normalizeDevCodexPermissions(permText)
			}
			if !ok || fingerprint(permText) != fp.codexPerm {
				return &RequestFault{"permissions"}
			}
			blocks = blocks[:1]
		}
		if i == 2 {
			if !names(m, "type role id content") || !eqWithLimit(m["type"], "message", maxFrame) || !eqWithLimit(m["role"], role, maxFrame) {
				return &RequestFault{"role"}
			}
			if !verifyCodexUserContent(blocks, codexPromptInput(v.Input), c.frameLimit()) {
				return &RequestFault{"content"}
			}
			continue
		}
		if !names(m, "type role id content") || !eqWithLimit(m["type"], "message", maxFrame) || !eqWithLimit(m["role"], role, maxFrame) || len(blocks) != 1 || !names(blocks[0], "type text") || !eqWithLimit(blocks[0]["type"], "input_text", maxFrame) {
			return &RequestFault{"role"}
		}
		text, ok := decodeString(blocks[0]["text"])
		if !ok {
			return &RequestFault{"role"}
		}
		switch i {
		case 0:
			skillsText := text
			if c.devMode {
				skillsText = normalizeDevCodexSkills(skillsText)
			}
			if fingerprint(skillsText) != fp.codexSkills {
				return &RequestFault{"skills"}
			}
		case 1:
			envText := c.normalizeCodexDate(text)
			if c.devMode {
				var ok bool
				envText, ok = normalizeDevCodexEnvironment(text)
				if !ok {
					return &RequestFault{"environment"}
				}
			}
			if fingerprint(envText) != fp.codexEnv {
				return &RequestFault{"environment"}
			}
		}
	}
	ns := c.namespace()
	items = items[3:]
	for _, h := range v.History {
		call := h.Answer.Call
		if call == nil || call.ID == "" || call.Name == "" || objectWithLimit(call.Arguments, maxFrame) != nil {
			return ErrInput
		}
		for j, tb := range h.Answer.Thinking {
			if len(items) == 0 {
				return &RequestFault{"thinking"}
			}
			if !verifyCodexReasoningItem(items[0], tb, c.expectedReasoningID(call.ID, j, tb), maxFrame) {
				return &RequestFault{"thinking"}
			}
			items = items[1:]
		}
		if h.Answer.Text != "" {
			if len(items) == 0 {
				return ErrCompaction
			}
			if isCodexReasoningItem(items[0]) {
				return &RequestFault{"thinking"}
			}
			if !names(items[0], "type id role content phase") || !eqWithLimit(items[0]["type"], "message", maxFrame) || !eqWithLimit(items[0]["role"], "assistant", maxFrame) || !eqWithLimit(items[0]["content"], []record{{"type": "output_text", "text": h.Answer.Text}}, maxFrame) {
				return &RequestFault{"assistant"}
			}
			items = items[1:]
		}
		if len(items) > 0 && isCodexReasoningItem(items[0]) {
			return &RequestFault{"thinking"}
		}
		if len(items) < 2 {
			return ErrCompaction
		}
		a, b := items[0], items[1]
		argsText, ok := decodeString(a["arguments"])
		if !names(a, "type id name namespace call_id arguments") || !eqWithLimit(a["type"], "function_call", maxFrame) || !eqWithLimit(a["namespace"], ns, maxFrame) || !eqWithLimit(a["name"], call.Name, maxFrame) || !eqWithLimit(a["call_id"], call.ID, maxFrame) || !ok || !EquivalentWithLimit([]byte(argsText), call.Arguments, maxFrame) {
			return &RequestFault{"call"}
		}
		if isCodexReasoningItem(b) {
			return &RequestFault{"thinking"}
		}
		if !names(b, "type id call_id output") || !eqWithLimit(b["type"], "function_call_output", maxFrame) || !eqWithLimit(b["call_id"], call.ID, maxFrame) {
			return &RequestFault{"result"}
		}
		// Codex leaves out the second part when the result is empty.
		output := rows(b["output"])
		if h.Result.Text == "" && len(output) == 1 {
			output = append(output, fields{"type": raw(`"input_text"`), "text": raw(`""`)})
		}
		if len(output) != 2 || !names(output[0], "type text") || !names(output[1], "type text") || !eqWithLimit(output[0]["type"], "input_text", maxFrame) || !eqWithLimit(output[1]["type"], "input_text", maxFrame) || !eqWithLimit(output[1]["text"], h.Result.Text, maxFrame) {
			return &RequestFault{"result text"}
		}
		wallText, ok := decodeString(output[0]["text"])
		if !ok || !c.wallPattern().MatchString(wallText) {
			return &RequestFault{"result text"}
		}
		items = items[2:]
	}
	if len(items) != 0 {
		if containsCodexReasoningItem(items) {
			return &RequestFault{"thinking"}
		}
		return &RequestFault{"history"}
	}
	return nil
}

// codexPromptInput folds any seed into the single Codex prompt part, so the
// attachment-aware Codex user-content check verifies seed rendering and
// attachment references together.
func codexPromptInput(in Input) Input {
	if len(in.Seed) == 0 {
		return in
	}
	in.Parts = []string{CodexAttemptPrompt(in)}
	in.Seed = nil
	return in
}

var dateValue = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)

const environmentHash = "cbadf5a00996e159504ccb7099caf7da79b14ac957c28dd17dcdc474dfc7d943"

// The CLI drops specific schema constraints while converting MCP tools.
// Only its declaration is compared here. The provider always gets the original.
func (c *wireCodec) matchesSchema(wire, canonical raw) bool {
	maxFrame := c.frameLimit()
	if len(c.policy.OmittedSchemaKeywords) == 0 {
		return EquivalentWithLimit(wire, canonical, maxFrame)
	}
	var schema map[string]any
	if StrictDecodeWithLimit(canonical, &schema, maxFrame) != nil || schema == nil {
		return false
	}
	c.projectSchema(schema, false)
	if eqWithLimit(wire, schema, maxFrame) {
		return true
	}
	c.projectSchema(schema, true)
	return eqWithLimit(wire, schema, maxFrame)
}

// projectSchema rewrites a schema and every schema inside it the way Codex does
// for the model. It always removes the constraints the policy lists. With
// normalize it also makes two changes that keep the meaning: an object schema
// without "properties" gets an empty one, and "const" becomes an "enum" of one.
func (c *wireCodec) projectSchema(node map[string]any, normalize bool) {
	if normalize {
		if _, has := node["properties"]; !has && allowsObject(node["type"]) {
			node["properties"] = map[string]any{}
		}
		if value, has := node["const"]; has {
			node["enum"] = []any{value}
			delete(node, "const")
		}
	}
	for _, key := range c.policy.OmittedSchemaKeywords {
		delete(node, key)
	}
	project := func(child any) {
		if child, ok := child.(map[string]any); ok {
			c.projectSchema(child, normalize)
		}
	}
	project(node["items"])
	project(node["additionalProperties"])
	for _, key := range []string{"properties", "$defs", "definitions"} {
		if table, ok := node[key].(map[string]any); ok {
			for _, child := range table {
				project(child)
			}
		}
	}
	for _, key := range []string{"anyOf", "oneOf", "allOf"} {
		if branches, ok := node[key].([]any); ok {
			for _, child := range branches {
				project(child)
			}
		}
	}
}

// allowsObject reports whether a schema's "type" is or includes "object".
func allowsObject(schemaType any) bool {
	if types, ok := schemaType.([]any); ok {
		return slices.Contains(types, any("object"))
	}
	return schemaType == "object"
}
