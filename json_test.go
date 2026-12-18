package agenttether

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// JSON-2 requires exact decimal equality before tool dispatch.
func TestEquivalent(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		equal       bool
	}{
		{`9007199254740992`, `9007199254740993`, false},
		{`1.00000000000000000000001`, `1`, false},
		{`1e99999`, `10e99998`, true},
		{`-0.0`, `0`, true},
		{`{"x":[1.20,3],"y":true}`, `{"y":true,"x":[12e-1,3]}`, true},
		{`[1,2]`, `[2,1]`, false},
		{`{"x":null}`, `{}`, false},
		{`"1"`, `1`, false},
		{`"\ud83d\ude00"`, `"😀"`, true},
		{`"\ud800"`, `"�"`, false},
		{`{"x":1,"x":1}`, `{"x":1}`, false},
	} {
		if got := Equivalent(json.RawMessage(tc.left), json.RawMessage(tc.right)); got != tc.equal {
			t.Errorf("Equivalent(%s,%s) = %v", tc.left, tc.right, got)
		}
	}
}

// JSON-1 rejects ambiguous, malformed and oversized frames.
func TestStrictDecode(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  error
	}{
		{`{"id":1,"\\u0069d":2}`, ErrUnknown},
		{`{"id":1,"\u0069d":2}`, ErrDuplicate},
		{`{"ID":1}`, ErrUnknown},
		{`{"id":1}{}`, ErrTrailing},
		{`{"id":"\udfff"}`, ErrUnicode},
		{"\"\xff\"", ErrUnicode},
		{strings.Repeat(`{"id":`, 129) + "0" + strings.Repeat("}", 129), ErrDepth},
		{strings.Repeat("[", 129) + strings.Repeat("]", 129), ErrDepth},
		{strings.Repeat("[", 129) + "1" + strings.Repeat("]", 129), ErrDepth},
		{strings.Repeat(" ", MaxFrame+1), ErrSize},
	} {
		var dest struct {
			ID any `json:"id"`
		}
		if err := StrictDecode([]byte(tc.input), &dest); !errors.Is(err, tc.want) {
			t.Errorf("expected %v, received %v", tc.want, err)
		}
	}
}

// JSON-1 applies to typed map values and embedded records as well as direct fields.
func TestExactNestedFields(t *testing.T) {
	type Embedded struct{ ID int }
	type Record struct {
		Embedded
		Raw   *json.RawMessage
		Bytes []byte
		Dash  string `json:"-,"`
	}
	var fields map[string]Record
	if err := StrictDecode([]byte(`{"row":{"id":1}}`), &fields); !errors.Is(err, ErrUnknown) {
		t.Fatalf("Expected unknown field, got %v", err)
	}
	if err := StrictDecode([]byte(`{"row":{"ID":1,"Raw":{"n":1},"Bytes":"YQ==","-":"value"}}`), &fields); err != nil {
		t.Fatal(err)
	}
	if err := StrictDecode([]byte("{}"), (*Record)(nil)); !errors.Is(err, ErrDestination) {
		t.Fatal(err)
	}
	if Equivalent(json.RawMessage("1e-99999"), json.RawMessage("0")) {
		t.Fatal("A nonzero decimal became zero.")
	}
}
