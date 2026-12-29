package testpng

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/stretchr/testify/require"
)

// Generate constructs a deterministic width x height NRGBA image and encodes it
// as a PNG. When uncompressed is true, png.NoCompression is used so callers can
// produce fast, valid PNG fixtures that exceed MaxFrame.
func Generate(t testing.TB, width, height int, uncompressed bool) ([]byte, *image.NRGBA) {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8((x * 7) ^ y),
				G: uint8((y * 11) ^ (x >> 1)),
				B: uint8((x + y*3) & 0xff),
				A: 0xff,
			})
		}
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.DefaultCompression}
	if uncompressed {
		enc.CompressionLevel = png.NoCompression
	}
	require.NoError(t, enc.Encode(&buf, img))
	return buf.Bytes(), img
}
