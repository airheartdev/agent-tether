package agenttether

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The built-in codec carries the run's resolved frame limit. A profile whose
// limits were raised after Builtin created it is rebound once per run, and
// every verifier uses that one limit.
func TestBoundCodecCarriesResolvedFrameLimit(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: digest, Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	base := p.Codec.(*wireCodec)
	require.Equal(t, DefaultMaxFrame, base.frameLimit())

	const bigLimit = 1 << 20
	bound := boundCodec(p.Codec, bigLimit).(*wireCodec)
	require.Equal(t, bigLimit, bound.frameLimit())
	require.Equal(t, DefaultMaxFrame, base.frameLimit(), "binding never changes the shared profile codec")
	require.Same(t, base, boundCodec(p.Codec, DefaultMaxFrame).(*wireCodec), "an already matching codec is reused")

	bigVal := strings.Repeat("d", DefaultMaxFrame+1024)
	schema := mustJSON(t, map[string]any{"type": "object", "description": bigVal})
	require.True(t, bound.matchesSchema(schema, schema), "a schema above the default limit verifies under the bound limit")
	require.False(t, base.matchesSchema(schema, schema), "and is refused under the default limit")

	other := syntheticCodec{}
	require.Equal(t, Codec(other), boundCodec(other, bigLimit), "a custom codec owns its own bounds")
}
