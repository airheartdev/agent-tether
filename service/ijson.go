package service

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"

	tether "github.com/airheartdev/agent-tether"
)

// sameNumber compares two JSON numbers exactly, in time linear in their length:
// a model can send a number with as many digits as a frame holds.
func sameNumber(a json.Number, b string) bool {
	return tether.EquivalentWithLimit(json.RawMessage(a), json.RawMessage(b), tether.HardMaxFrame)
}

// lossyArgumentsRefusal is the tool result the model receives when a run that
// requires I-JSON tool arguments authorizes a call whose numbers the host
// client cannot represent exactly. The host tool callback never runs.
const lossyArgumentsRefusal = "tool call refused: an argument number cannot be represented exactly by the host; send it as a string"

// hasLossyJSONNumber reports whether raw holds a number a float64-only JSON
// parser (RFC 7493 I-JSON) would hand its caller changed. Every number must
// survive parsing as a double and printing in shortest form, and a whole
// number must also be exactly the double it parses to, because the caller may
// treat it as an integer (1000000000000000100 reprints unchanged but parses to
// 1000000000000000128). Malformed JSON is reported as lossy.
func hasLossyJSONNumber(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	if !json.Valid(raw) {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		n, ok := tok.(json.Number)
		if !ok {
			continue
		}
		f, err := strconv.ParseFloat(n.String(), 64)
		if err != nil {
			return true
		}
		if !sameNumber(n, strconv.FormatFloat(f, 'g', -1, 64)) {
			return true
		}
		// With precision 0 a whole double prints every digit it holds.
		if f == math.Trunc(f) && !sameNumber(n, strconv.FormatFloat(f, 'f', 0, 64)) {
			return true
		}
	}
}
