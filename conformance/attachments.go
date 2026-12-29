package conformance

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/testpng"
	"github.com/stretchr/testify/require"
)

// ProfileWithAttachment verifies that a valid large PNG image attachment
// (exceeding MaxFrame) round-trips through an isolated profile by hash
// reference while the host Model callback receives intact, decodable PNG bytes.
func ProfileWithAttachment(t *testing.T, p tether.Profile, model string) []tether.Conversation {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Exceed MaxFrame so any accidental inline serialization fails fast.
	imgBytes, wantImg := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(imgBytes), tether.MaxFrame)
	att, err := tether.NewAttachment("img-1", tether.AttachmentImage, "image/png", "sample.png", imgBytes)
	require.NoError(t, err)

	in := tether.Input{
		Instructions: "Describe the attached image.",
		Parts:        []string{"Inspect the attachment."},
		Attachments:  []tether.Attachment{att},
		Model:        model,
		MaxTokens:    8192,
		MaxTurns:     1,
	}
	var turns []tether.Conversation
	h := tether.Host{
		Profile:   p,
		Authority: grant{},
		Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
			turns = append(turns, c)
			return tether.Answer{Text: "image-inspected"}, tether.CallbackError{}
		},
	}
	result, err := h.Run(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "image-inspected", result.Text)
	require.Equal(t, 1, result.ModelCalls)
	require.Len(t, turns, 1)
	require.Len(t, turns[0].Input.Attachments, 1)
	gotAtt := turns[0].Input.Attachments[0]
	require.Equal(t, att.SHA256, gotAtt.SHA256)
	require.Equal(t, imgBytes, gotAtt.Data)

	decoded, err := png.Decode(bytes.NewReader(gotAtt.Data))
	require.NoError(t, err, "round-tripped attachment must decode as a valid PNG")
	require.Equal(t, wantImg.Bounds(), decoded.Bounds())
	for _, pt := range []image.Point{{0, 0}, {159, 159}, {319, 319}} {
		wr, wg, wb, wa := wantImg.At(pt.X, pt.Y).RGBA()
		gr, gg, gb, ga := decoded.At(pt.X, pt.Y).RGBA()
		require.Equal(t, [4]uint32{wr, wg, wb, wa}, [4]uint32{gr, gg, gb, ga})
	}
	return turns
}
