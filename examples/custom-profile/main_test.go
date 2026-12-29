package main

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

var testConfig = tether.Config{
	Image:     "sha256:" + strings.Repeat("a", 64),
	Heartbeat: time.Second,
	Lease:     15 * time.Second,
	Grace:     2 * time.Second,
}

// The example's registry resolves the host-supplied profile with the
// adopter's codec, next to the built-in profiles, and with the same
// pinned-image and gVisor checks as a built-in profile.
func TestCustomProfileResolvesWithRegisteredCodec(t *testing.T) {
	reg, err := newRegistry("profiles")
	require.NoError(t, err)
	require.Contains(t, reg.IDs(), "prompt-agent")
	require.Contains(t, reg.IDs(), "claude")
	require.Contains(t, reg.CodecNames(), promptWire)

	p, err := reg.Profile("prompt-agent", runscForTest, "example-model", testConfig)
	require.NoError(t, err)
	require.Equal(t, tether.RuntimeRunsc, p.Runtime.Name())
	require.Equal(t, tether.Docker{RequireRuntime: tether.RuntimeRunsc}, p.Starter)
	require.Regexp(t, `^sha256:[a-f0-9]{64}$`, p.Policy)

	unpinned := testConfig
	unpinned.Image = "prompt-agent:latest"
	_, err = reg.Profile("prompt-agent", runscForTest, "example-model", unpinned)
	require.ErrorIs(t, err, tether.ErrConfig)

	conv := tether.Conversation{Input: tether.Input{Instructions: "Answer briefly.", Parts: []string{"hello"}, Model: "example-model", MaxTokens: 256, MaxTurns: 1}}
	require.NoError(t, p.Codec.Verify("/v1/prompt", "", json.RawMessage(`{"prompt":"hello"}`), conv))
	require.ErrorIs(t, p.Codec.Verify("/v1/prompt", "", json.RawMessage(`{"prompt":"something else"}`), conv), tether.ErrRequest)
	require.ErrorIs(t, p.Codec.Verify("/v1/prompt", "", json.RawMessage(`{"prompt":"hello","extra":1}`), conv), tether.ErrRequest)
	require.ErrorIs(t, p.Codec.Verify("/v1/other", "", json.RawMessage(`{"prompt":"hello"}`), conv), tether.ErrAuxiliary)
	wire, err := p.Codec.Encode(tether.Answer{Text: "hi"})
	require.NoError(t, err)
	// The host accepts a response body only as a JSON string of the CLI's bytes.
	var body string
	require.NoError(t, json.Unmarshal(wire, &body))
	require.JSONEq(t, `{"text":"hi"}`, body)
}

// Without the adopter's codec the same policy file does not resolve: a new
// wire format always needs its Go codec registered.
func TestCustomProfileNeedsItsCodec(t *testing.T) {
	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterDir("profiles"))
	_, err := reg.Profile("prompt-agent", runscForTest, "example-model", testConfig)
	require.ErrorIs(t, err, tether.ErrConfig)
}

type refusingStarter struct{ runtimes []string }

func (s *refusingStarter) Start(_ context.Context, iso tether.Isolation) (tether.Instance, error) {
	s.runtimes = append(s.runtimes, iso.Runtime.Name())
	return nil, net.ErrClosed
}

// The custom profile runs through ordinary runtime admission and the ordinary
// Host: runc is refused without the explicit opt-out, an admitted runc
// profile is pinned to a runc starter, and the default launch asks the
// starter for gVisor.
func TestCustomProfileKeepsHostRuntimeChecks(t *testing.T) {
	reg, err := newRegistry("profiles")
	require.NoError(t, err)
	input := tether.Input{Instructions: "Answer briefly.", Parts: []string{"hello"}, Model: "example-model", MaxTokens: 256, MaxTurns: 1}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	_, err = tether.RuntimePolicy{}.Admit(tether.RuntimeRunc)
	require.ErrorIs(t, err, tether.ErrRuntimePinned)
	runc, err := reg.Profile("prompt-agent", runcForTest, "example-model", testConfig)
	require.NoError(t, err)
	require.Equal(t, tether.Docker{RequireRuntime: tether.RuntimeRunc}, runc.Starter)
	starter := &refusingStarter{}

	p, err := reg.Profile("prompt-agent", runscForTest, "example-model", testConfig)
	require.NoError(t, err)
	p.Starter = starter
	_, err = tether.Host{Profile: p, Authority: liveAuthority{}, Model: echoModel}.Run(ctx, input)
	require.ErrorIs(t, err, tether.ErrSandbox)
	require.Equal(t, []string{tether.RuntimeRunsc}, starter.runtimes)
}
