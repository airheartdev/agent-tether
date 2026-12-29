package agenttether

import (
	"fmt"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, JSON-2: numbers are compared by exact decimal value. Exponent
// arithmetic on digit strings agrees with arbitrary-precision integers,
// including across carries and borrows.
func TestExactIntAgreesWithBigInt(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	bigOf := func(x exactInt) *big.Int {
		n, ok := new(big.Int).SetString(x.String(), 10)
		require.True(t, ok)
		return n
	}
	samples := []exactInt{{}}
	for _, digits := range []string{"1", "9", strings.Repeat("9", 18), "1" + strings.Repeat("0", 18), "9223372036854775807", "9223372036854775808", strings.Repeat("9", 19), strings.Repeat("9", 40), "1" + strings.Repeat("0", 40)} {
		samples = append(samples, exactInt{digits: digits}, exactInt{neg: true, digits: digits})
	}
	for range 200 {
		b := make([]byte, 1+rng.IntN(30))
		for i := range b {
			b[i] = byte('0' + rng.IntN(10))
		}
		b[0] = byte('1' + rng.IntN(9))
		samples = append(samples, exactInt{neg: rng.IntN(2) == 0, digits: string(b)})
	}
	for _, x := range samples {
		for _, n := range []int64{0, 1, -1, 7, -7, 1 << 24, -(1 << 24), rng.Int64N(1 << 30)} {
			got := x.plus(n)
			require.Equal(t, new(big.Int).Add(bigOf(x), big.NewInt(n)).String(), got.String(), "%v + %d", x, n)
			require.NotEqual(t, exactInt{neg: true}, got, "zero has no sign")
		}
		v, ok := x.int64()
		require.Equal(t, bigOf(x).IsInt64(), ok)
		if ok {
			require.Equal(t, bigOf(x).Int64(), v)
		}
		for _, y := range samples[:40] {
			require.Equal(t, bigOf(x).Cmp(bigOf(y)), x.cmp(y), "%v cmp %v", x, y)
		}
	}
}

// SECURITY.md, "bounded exact-decimal checks": the peer chooses how long an exponent
// is, and normalizing and comparing it takes time in proportion to its length.
func TestLongExponentsAreHandledInLinearTime(t *testing.T) {
	const digits = 8 << 20
	long := "1e" + strings.Repeat("9", digits)
	started := time.Now()
	canonical, ok := canonicalNumber(long)
	require.True(t, ok)
	require.Equal(t, len(long), len(canonical))
	shifted, ok := canonicalNumber("10e" + strings.Repeat("9", digits-1) + "8")
	require.True(t, ok)
	require.True(t, canonical == shifted, "equal values written with different exponents")
	require.True(t, EquivalentWithLimit([]byte(fmt.Sprintf(`{"x":%s}`, long)), []byte(fmt.Sprintf(`{"x":%s}`, long)), 2*digits))
	d, ok := parseExactDecimal(long)
	require.True(t, ok)
	require.Zero(t, d.cmp(d))
	// Converting an exponent this long to binary took over 30 seconds.
	require.Less(t, time.Since(started), 10*time.Second)
}
