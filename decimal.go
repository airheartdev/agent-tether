package agenttether

import (
	"encoding/json"
	"strconv"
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

// exponent returns the number's written exponent.
func (p parsedJSONNumber) exponent() exactInt {
	digits := strings.TrimLeft(p.expDigits, "0")
	return exactInt{neg: p.expNeg && digits != "", digits: digits}
}

// exactInt is an integer of any size as its decimal digits, without leading
// zeros and empty for zero. An exponent is as long as the peer cares to write
// it, and converting it to binary costs more than linear time, so it stays in
// decimal: every operation here takes time linear in its length.
type exactInt struct {
	neg    bool
	digits string
}

func (x exactInt) String() string {
	switch {
	case x.digits == "":
		return "0"
	case x.neg:
		return "-" + x.digits
	}
	return x.digits
}

// int64 returns x if it fits.
func (x exactInt) int64() (int64, bool) {
	if len(x.digits) > 19 {
		return 0, false
	}
	n, err := strconv.ParseInt(x.String(), 10, 64)
	return n, err == nil
}

// plus returns x+n. n is a position within a token, so its magnitude is far
// below 10^18.
func (x exactInt) plus(n int64) exactInt {
	if v, ok := x.int64(); ok && len(x.digits) <= 18 {
		return exactIntOf(v + n)
	}
	// x has more digits than n can have, so x keeps its sign.
	carry := n
	if x.neg {
		carry = -n
	}
	out := []byte(x.digits)
	for i := len(out) - 1; i >= 0 && carry != 0; i-- {
		sum := int64(out[i]-'0') + carry
		digit := sum % 10
		carry = sum / 10
		if digit < 0 {
			digit += 10
			carry--
		}
		out[i] = byte('0' + digit)
	}
	digits := string(out)
	if carry > 0 {
		digits = strconv.FormatInt(carry, 10) + digits
	}
	return exactInt{neg: x.neg, digits: strings.TrimLeft(digits, "0")}
}

func exactIntOf(n int64) exactInt {
	digits := strings.TrimLeft(strings.TrimPrefix(strconv.FormatInt(n, 10), "-"), "0")
	return exactInt{neg: n < 0, digits: digits}
}

func (x exactInt) cmp(y exactInt) int {
	if x.neg != y.neg {
		if x.neg {
			return -1
		}
		return 1
	}
	mag := len(x.digits) - len(y.digits)
	if mag == 0 {
		mag = strings.Compare(x.digits, y.digits)
	}
	if x.neg {
		mag = -mag
	}
	switch {
	case mag < 0:
		return -1
	case mag > 0:
		return 1
	}
	return 0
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
	exp := p.exponent()
	sign := ""
	if p.neg {
		sign = "-"
	}
	if te, ok := exp.plus(p.baseExp).int64(); ok {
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
	sciExp := exp.plus(p.baseExp + int64(len(p.sig)) - 1)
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

// exactDecimal represents an immutable RFC 8259 JSON number in trimmed decimal
// scientific form so exact integer checks and ordering comparisons run in
// O(len(token)) time and memory without expanding large exponents.
type exactDecimal struct {
	neg      bool
	isZero   bool
	sig      string
	totalExp exactInt // value = (-1)^neg * int(sig) * 10^totalExp
	sciExp   exactInt // totalExp + len(sig) - 1
}

func parseExactDecimal(token string) (*exactDecimal, bool) {
	p, ok := parseJSONDecimalToken(token)
	if !ok {
		return nil, false
	}
	if p.isZero {
		return &exactDecimal{isZero: true}, true
	}
	exp := p.exponent()
	return &exactDecimal{
		neg:      p.neg,
		sig:      p.sig,
		totalExp: exp.plus(p.baseExp),
		sciExp:   exp.plus(p.baseExp + int64(len(p.sig)) - 1),
	}, true
}

func (d *exactDecimal) isInt() bool {
	if d == nil {
		return false
	}
	return d.isZero || !d.totalExp.neg
}

func (d *exactDecimal) toInt() (int, bool) {
	if !d.isInt() {
		return 0, false
	}
	if d.isZero {
		return 0, true
	}
	if sci, ok := d.sciExp.int64(); !ok || sci > 18 {
		return 0, false
	}
	total, ok := d.totalExp.int64()
	if !ok {
		return 0, false
	}
	zeros := int(total)
	var b strings.Builder
	b.Grow(len(d.sig) + zeros + 1)
	if d.neg {
		b.WriteByte('-')
	}
	b.WriteString(d.sig)
	for i := 0; i < zeros; i++ {
		b.WriteByte('0')
	}
	n, err := strconv.ParseInt(b.String(), 10, 0)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

func (d *exactDecimal) cmp(other *exactDecimal) int {
	if d.isZero && other.isZero {
		return 0
	}
	if d.isZero {
		if other.neg {
			return 1
		}
		return -1
	}
	if other.isZero {
		if d.neg {
			return -1
		}
		return 1
	}
	if d.neg != other.neg {
		if d.neg {
			return -1
		}
		return 1
	}
	mag := d.sciExp.cmp(other.sciExp)
	if mag == 0 {
		switch {
		case d.sig < other.sig:
			mag = -1
		case d.sig > other.sig:
			mag = 1
		}
	}
	if d.neg {
		return -mag
	}
	return mag
}
