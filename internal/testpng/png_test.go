package testpng

import (
	"bytes"
	"image"
	"image/png"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenerate(t *testing.T) {
	small, smallImg := Generate(t, 4, 6, false)
	decoded, err := png.Decode(bytes.NewReader(small))
	require.NoError(t, err)
	require.Equal(t, image.Rect(0, 0, 4, 6), decoded.Bounds())
	require.Equal(t, smallImg.Bounds(), decoded.Bounds())

	large, largeImg := Generate(t, 320, 320, true)
	require.Greater(t, len(large), 256<<10)
	decodedLarge, err := png.Decode(bytes.NewReader(large))
	require.NoError(t, err)
	require.Equal(t, largeImg.Bounds(), decodedLarge.Bounds())
}
