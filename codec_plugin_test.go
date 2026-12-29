package agenttether_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type externalPluginCodec struct {
	prefix string
	path   string
}

func (c externalPluginCodec) ToolName(name string) string { return c.prefix + name }
func (c externalPluginCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	if route != c.path || query != "none" {
		return tether.ErrAuxiliary
	}
	var payload struct {
		Prompt string `json:"prompt"`
	}
	if err := tether.StrictDecode(body, &payload); err != nil {
		return tether.ErrRequest
	}
	if len(expected.Input.Parts) == 0 || payload.Prompt != expected.Input.Parts[0] {
		return tether.ErrRequest
	}
	return nil
}
func (c externalPluginCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	return json.Marshal(a.Text)
}

func TestExternalCodecRegistration(t *testing.T) {
	reg := tether.NewRegistry()
	require.Equal(t, []string{"claude", "codex"}, reg.CodecNames())

	err := reg.RegisterCodec("custom-wire", func(spec tether.CodecSpec) (tether.Codec, error) {
		return externalPluginCodec{prefix: spec.Policy.Prefix, path: spec.Policy.Path}, nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"claude", "codex", "custom-wire"}, reg.CodecNames())

	// Duplicate codec name is rejected.
	require.ErrorIs(t, reg.RegisterCodec("custom-wire", func(tether.CodecSpec) (tether.Codec, error) {
		return externalPluginCodec{}, nil
	}), tether.ErrConfig)

	p := tether.Policy{
		ID:           "third-party-agent",
		Version:      "1.0.0",
		Codec:        "custom-wire",
		SHA256:       strings.Repeat("e", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("e", 64)},
		Executable:   "/opt/third-party",
		Path:         "/v1/custom",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "ext__",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	cfg := tether.Config{
		Image:     "sha256:" + strings.Repeat("f", 64),
		Heartbeat: time.Second,
		Lease:     15 * time.Second,
		Grace:     2 * time.Second,
	}
	prof, err := reg.Profile("third-party-agent", tether.RuncForTest, "any-model", cfg)
	require.NoError(t, err)
	require.Equal(t, "third-party-agent", prof.ID)
	require.Equal(t, "ext__lookup", prof.Codec.ToolName("lookup"))

	conv := tether.Conversation{
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"hello"},
			Model:        "any-model",
			MaxTokens:    128,
			MaxTurns:     1,
		},
	}
	require.NoError(t, prof.Codec.Verify("/v1/custom", "none", json.RawMessage(`{"prompt":"hello"}`), conv))
	require.ErrorIs(t, prof.Codec.Verify("/v1/custom", "none", json.RawMessage(`{"prompt":"tampered"}`), conv), tether.ErrRequest)
	wire, err := prof.Codec.Encode(tether.Answer{Text: "world"})
	require.NoError(t, err)
	require.Equal(t, `"world"`, string(wire))

	// Profile referencing an unregistered codec fails with ErrConfig.
	require.NoError(t, reg.RegisterPolicy(tether.Policy{
		ID:           "missing-codec-profile",
		Codec:        "does-not-exist",
		SHA256:       strings.Repeat("9", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("9", 64)},
		Credential:   "X-Api-Key",
		Value:        "placeholder",
	}))
	_, err = reg.Profile("missing-codec-profile", tether.RuncForTest, "m", cfg)
	require.ErrorIs(t, err, tether.ErrConfig)
}

type pluginAuthority struct{}

func (pluginAuthority) Check(ctx context.Context) error      { return ctx.Err() }
func (pluginAuthority) CheckLease(ctx context.Context) error { return ctx.Err() }

type pluginInstance struct{ net.Conn }

func (pluginInstance) Name() string                                 { return "plugin-test" }
func (pluginInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type recordingStarter struct {
	called bool
}

func (s *recordingStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	s.called = true
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		dec := json.NewDecoder(b)
		var start tether.Start
		if err := dec.Decode(&start); err != nil {
			return
		}
		f1, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/custom", Query: "none", Body: json.RawMessage(`{"prompt":"hello"}`)})
		_, _ = fmt.Fprintln(b, string(f1))
		var resp tether.Response
		if err := dec.Decode(&resp); err != nil {
			return
		}
		code := 0
		sent := false
		exitF, _ := json.Marshal(tether.Event{Kind: "exited", Reason: "cli_exit", Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
		_, _ = fmt.Fprintln(b, string(exitF))
	}()
	return pluginInstance{a}, nil
}

func TestHostBoundaryEnforcesThinkingAndModelPinForThirdPartyCodecs(t *testing.T) {
	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterCodec("custom-wire", func(spec tether.CodecSpec) (tether.Codec, error) {
		return externalPluginCodec{prefix: spec.Policy.Prefix, path: spec.Policy.Path}, nil
	}))
	basePolicy := tether.Policy{
		ID:           "third-party-default",
		Version:      "1.0.0",
		Codec:        "custom-wire",
		SHA256:       strings.Repeat("e", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("e", 64)},
		Executable:   "/opt/third-party",
		Path:         "/v1/custom",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "ext__",
	}
	require.NoError(t, reg.RegisterPolicy(basePolicy))

	allowPolicy := basePolicy
	allowPolicy.ID = "third-party-policy-thinking"
	allowPolicy.AllowThinking = true
	require.NoError(t, reg.RegisterPolicy(allowPolicy))

	cfg := tether.Config{
		Image:     "sha256:" + strings.Repeat("f", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}
	thinkInput := tether.Input{
		Instructions: "Help.",
		Parts:        []string{"hello"},
		Model:        "pinned-model",
		MaxTokens:    2048,
		MaxTurns:     1,
		Thinking:     &tether.ThinkingConfig{Enabled: true, BudgetTokens: 512},
	}

	// 1. Third-party codec without opt-in must be refused at Host.Run before launching the sandbox.
	profOff, err := reg.Profile("third-party-default", tether.RuncForTest, "pinned-model", cfg)
	require.NoError(t, err)
	require.False(t, profOff.AllowThinking)
	starterOff := &recordingStarter{}
	profOff.Starter = starterOff
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = (tether.Host{
		Profile:   profOff,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		},
	}).Run(ctx, thinkInput)
	require.ErrorIs(t, err, tether.ErrInput)
	require.False(t, starterOff.called, "sandbox must not launch when thinking is unauthorized")

	// 2. Directly constructed Profile with third-party codec defaults AllowThinking to false and refuses thinking.
	starterDirect := &recordingStarter{}
	directProf := tether.Profile{
		ID:      "direct-third-party",
		Policy:  "sha256:" + strings.Repeat("a", 64),
		Runtime: tether.RuncForTest,
		Config:  cfg,
		Codec:   externalPluginCodec{path: "/v1/custom"},
		Starter: starterDirect,
	}
	_, err = (tether.Host{
		Profile:   directProf,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		},
	}).Run(ctx, thinkInput)
	require.ErrorIs(t, err, tether.ErrInput)
	require.False(t, starterDirect.called)

	// 3. Third-party codec with pinned model label refuses mismatched Input.Model at Host.Run.
	starterModel := &recordingStarter{}
	profOff.Starter = starterModel
	mismatchInput := thinkInput
	mismatchInput.Thinking = nil
	mismatchInput.Model = "different-model"
	_, err = (tether.Host{
		Profile:   profOff,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		},
	}).Run(ctx, mismatchInput)
	require.ErrorIs(t, err, tether.ErrInput)
	require.False(t, starterModel.called)

	// 4. Opting in via WithThinking() authorizes thinking on the third-party profile.
	profOptIn, err := reg.ProfileWithOptions("third-party-default", tether.RuncForTest, "pinned-model", cfg, tether.WithThinking())
	require.NoError(t, err)
	require.True(t, profOptIn.AllowThinking)
	starterOptIn := &recordingStarter{}
	profOptIn.Starter = starterOptIn
	res, err := (tether.Host{
		Profile:   profOptIn,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{
				Thinking: []tether.ThinkingBlock{{Text: "plan", Signature: "sig"}},
				Text:     "ok",
			}, tether.CallbackError{}
		},
	}).Run(ctx, thinkInput)
	require.NoError(t, err)
	require.True(t, starterOptIn.called)
	require.Equal(t, "ok", res.Text)

	// 5. Opting in via Policy.AllowThinking authorizes thinking on the third-party profile.
	profPolicyOn, err := reg.Profile("third-party-policy-thinking", tether.RuncForTest, "pinned-model", cfg)
	require.NoError(t, err)
	require.True(t, profPolicyOn.AllowThinking)
	starterPolicyOn := &recordingStarter{}
	profPolicyOn.Starter = starterPolicyOn
	res2, err := (tether.Host{
		Profile:   profPolicyOn,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		},
	}).Run(ctx, thinkInput)
	require.NoError(t, err)
	require.True(t, starterPolicyOn.called)
	require.Equal(t, "ok", res2.Text)

	// 6. Defense in depth: flipping AllowThinking on a built-in profile whose codec did not opt in still fails.
	builtinOff, err := tether.Builtin("claude", tether.RuncForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	require.False(t, builtinOff.AllowThinking)
	builtinOff.AllowThinking = true
	starterBuiltin := &recordingStarter{}
	builtinOff.Starter = starterBuiltin
	builtinInput := thinkInput
	builtinInput.Model = "claude-sonnet-4-6"
	_, err = (tether.Host{
		Profile:   builtinOff,
		Authority: pluginAuthority{},
		Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		},
	}).Run(ctx, builtinInput)
	require.ErrorIs(t, err, tether.ErrInput)
	require.False(t, starterBuiltin.called)
}

type malformedEncodePluginCodec struct {
	externalPluginCodec
	wire json.RawMessage
}

func (c malformedEncodePluginCodec) Encode(tether.Answer) (json.RawMessage, error) {
	return c.wire, nil
}

type responseCaptureStarter struct {
	gotResponse tether.Response
}

func (s *responseCaptureStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		dec := json.NewDecoder(b)
		var start tether.Start
		if err := dec.Decode(&start); err != nil {
			return
		}
		f1, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/custom", Query: "none", Body: json.RawMessage(`{"prompt":"hello"}`)})
		_, _ = fmt.Fprintln(b, string(f1))
		var resp tether.Response
		if err := dec.Decode(&resp); err != nil {
			return
		}
		s.gotResponse = resp
		reason := "protocol"
		if resp.Kind == "refuse" {
			reason = "refused"
		}
		failF, _ := json.Marshal(tether.Event{Kind: "failure", Reason: reason})
		_, _ = fmt.Fprintln(b, string(failF))
	}()
	return pluginInstance{a}, nil
}

func TestPluginCodecMalformedOutputRefusesWithoutCommit(t *testing.T) {
	cfg := tether.Config{
		Image:     "sha256:" + strings.Repeat("f", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}
	in := tether.Input{
		Instructions: "Help.",
		Parts:        []string{"hello"},
		Model:        "custom-model",
		MaxTokens:    128,
		MaxTurns:     1,
	}
	for _, tc := range []struct {
		name string
		wire json.RawMessage
	}{
		{"object_body", json.RawMessage(`{"text":"world"}`)},
		{"null_body", json.RawMessage(`null`)},
		{"number_body", json.RawMessage(`123`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			starter := &responseCaptureStarter{}
			prof := tether.Profile{
				ID:      "malformed-plugin",
				Policy:  "sha256:" + strings.Repeat("a", 64),
				Runtime: tether.RuncForTest,
				Config:  cfg,
				Codec: malformedEncodePluginCodec{
					externalPluginCodec: externalPluginCodec{path: "/v1/custom"},
					wire:                tc.wire,
				},
				Starter: starter,
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			res, err := (tether.Host{
				Profile:   prof,
				Authority: pluginAuthority{},
				Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "world"}, tether.CallbackError{}
				},
			}).Run(ctx, in)
			require.ErrorIs(t, err, tether.ErrResponse)
			require.NotErrorIs(t, err, tether.ErrFrame)
			require.Empty(t, res.Text)
			require.Equal(t, "refuse", starter.gotResponse.Kind)
			require.Equal(t, "response", starter.gotResponse.Category)
		})
	}
}
