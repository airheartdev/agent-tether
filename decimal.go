package agenttether

import (
	"encoding/json"
	"math/big"
	"strings"
)

type parsedJSONNumber struct {
	neg       bool
	isZero    bool
	sig       string
	baseExp   int64
	expNeg    bool
	expDigits string
}

// parseJSONDecimalToken parses an RFC 8259 JSON number token into its exact
// trimmed decimal significand and exponent in O(len(s)) time without
// expanding exponents or routing through binary64.
func parseJSONDecimalToken(s string) (parsedJSONNumber, bool) {
	if len(s) == 0 {
		return parsedJSONNumber{}, false
	}
	i := 0
	neg := false
	if s[i] == '-' {
		neg = true
		i++
		if i >= len(s) {
			return parsedJSONNumber{}, false
		}
	}
	intStart := i
	if s[i] == '0' {
		i++
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			return parsedJSONNumber{}, false
		}
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return parsedJSONNumber{}, false
	}
	intEnd := i

	fracStart, fracEnd := i, i
	if i < len(s) && s[i] == '.' {
		i++
		fracStart = i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return parsedJSONNumber{}, false
		}
		fracEnd = i
	}

	expNeg := false
	expDigits := ""
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			expNeg = s[i] == '-'
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return parsedJSONNumber{}, false
		}
		expDigits = s[expStart:i]
	}
	if i != len(s) {
		return parsedJSONNumber{}, false
	}

	intPart := s[intStart:intEnd]
	fracPart := s[fracStart:fracEnd]
	intLen := len(intPart)
	totalDigits := intLen + len(fracPart)
	digitAt := func(pos int) byte {
		if pos < intLen {
			return intPart[pos]
		}
		return fracPart[pos-intLen]
	}
	firstNZ := -1
	lastNZ := -1
	for pos := 0; pos < totalDigits; pos++ {
		if digitAt(pos) != '0' {
			if firstNZ < 0 {
				firstNZ = pos
			}
			lastNZ = pos
		}
	}
	if firstNZ < 0 {
		return parsedJSONNumber{isZero: true}, true
	}

	var sig string
	switch {
	case lastNZ < intLen:
		sig = intPart[firstNZ : lastNZ+1]
	case firstNZ >= intLen:
		sig = fracPart[firstNZ-intLen : lastNZ-intLen+1]
	default:
		sig = intPart[firstNZ:] + fracPart[:lastNZ-intLen+1]
	}
	return parsedJSONNumber{
		neg:       neg,
		sig:       sig,
		baseExp:   int64(intLen) - 1 - int64(lastNZ),
		expNeg:    expNeg,
		expDigits: expDigits,
	}, true
}

// canonicalNumber normalizes any RFC 8259 JSON number token to a unique
// exact decimal JSON number string without binary64 rounding or expanding large
// exponents (O(len(token)) work even for extreme exponents).
func canonicalNumber(token string) (string, bool) {
	p, ok := parseJSONDecimalToken(token)
	if !ok {
		return "", false
	}
	if p.isZero {
		return "0", true
	}
	expBig := new(big.Int)
	if p.expDigits != "" {
		if _, ok := expBig.SetString(p.expDigits, 10); !ok {
			return "", false
		}
		if p.expNeg {
			expBig.Neg(expBig)
		}
	}
	totalExp := new(big.Int).Add(expBig, big.NewInt(p.baseExp))
	sign := ""
	if p.neg {
		sign = "-"
	}
	if totalExp.IsInt64() {
		te := totalExp.Int64()
		sigLen := int64(len(p.sig))
		if te >= 0 && te <= 20 && sigLen <= 20-te {
			return sign + p.sig + strings.Repeat("0", int(te)), true
		}
		if te < 0 {
			// te < 0 and sigLen >= 1, so dot = te + sigLen cannot overflow int64
			// (including at te == math.MinInt64).
			dot := te + sigLen
			if dot > 0 {
				return sign + p.sig[:int(dot)] + "." + p.sig[int(dot):], true
			}
			if dot >= -6 {
				return sign + "0." + strings.Repeat("0", int(-dot)) + p.sig, true
			}
		}
	}
	sciExp := new(big.Int).Add(totalExp, big.NewInt(int64(len(p.sig))-1))
	mantissa := p.sig
	if len(p.sig) > 1 {
		mantissa = p.sig[:1] + "." + p.sig[1:]
	}
	return sign + mantissa + "e" + sciExp.String(), true
}

func normalizeExactJSONValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if canonical, ok := canonicalNumber(x.String()); ok {
			return json.Number(canonical)
		}
		return x
	case map[string]any:
		for key, value := range x {
			x[key] = normalizeExactJSONValue(value)
		}
		return x
	case []any:
		for i, value := range x {
			x[i] = normalizeExactJSONValue(value)
		}
		return x
	default:
		return v
	}
}
