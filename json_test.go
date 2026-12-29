package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// JSON-1: strictUnmarshalJSON must reject case variants of recognized struct
// fields recursively while permitting unrelated vendor fields.
func TestStrictUnmarshalJSONExactRecognizedFields(t *testing.T) {
	type inner struct {
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}
	type envelope struct {
		Type     string           `json:"type"`
		Response *inner           `json:"response"`
		Items    []inner          `json:"items"`
		ByKey    map[string]inner `json:"by_key"`
	}

	// Unrelated vendor fields and arbitrary keys inside json.RawMessage are allowed.
	valid := `{
		"type":"ok",
		"vendor_extra":{"ID":99,"NAME":"ignored"},
		"response":{"id":"r1","name":"lookup","input":{"Key":1,"key":2},"vendor_nested":true},
		"items":[{"id":"i1","name":"lookup","input":{},"extra":1}],
		"by_key":{"a":{"id":"m1","name":"lookup","input":{},"other":"v"}}
	}`
	var got envelope
	if err := strictUnmarshalJSON([]byte(valid), &got, MaxFrame); err != nil {
		t.Fatalf("expected valid payload with vendor fields to succeed, got %v", err)
	}
	if got.Type != "ok" || got.Response == nil || got.Response.Name != "lookup" || len(got.Items) != 1 || got.ByKey["a"].ID != "m1" {
		t.Fatalf("unexpected decoded envelope: %+v", got)
	}

	for _, tc := range []struct {
		name  string
		input string
	}{
		{"top_level_case_variant_only", `{"TYPE":"ok"}`},
		{"top_level_conflicting_case_variant", `{"type":"ok","TYPE":"bad"}`},
		{"nested_pointer_conflicting_case", `{"type":"ok","response":{"id":"r1","name":"Bash","NAME":"lookup"}}`},
		{"nested_slice_case_variant", `{"type":"ok","items":[{"id":"i1","Name":"lookup"}]}`},
		{"nested_map_value_case_variant", `{"type":"ok","by_key":{"a":{"id":"m1","ID":"m2","name":"lookup"}}}`},
		{"unicode_fold_long_s", `{"type":"ok","re\u017fponse":{"id":"r1","name":"lookup"}}`},
		{"escaped_case_variant", `{"type":"ok","response":{"id":"r1","name":"Bash","N\u0041ME":"lookup"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst envelope
			if err := strictUnmarshalJSON([]byte(tc.input), &dst, MaxFrame); !errors.Is(err, ErrUnknown) {
				t.Fatalf("expected ErrUnknown for %s, got %v (dst=%+v)", tc.name, err, dst)
			}
		})
	}
}

// StrictDecodeLimitContext must bound collection size for expanded
// ingestion (> MaxFrame) with a distinct error (ErrValues, not ErrSize), honor
// context cancellation, and preserve existing wire/attempt-mode JSON below MaxFrame.
func TestStrictDecodeLimitContextEnforcesCollectionLimitAndCancellation(t *testing.T) {
	t.Run("attempt_mode_json_below_MaxFrame_allows_more_than_16384_values", func(t *testing.T) {
		const count = 20000
		var itemsBuf bytes.Buffer
		itemsBuf.WriteString(`{"items":[`)
		for i := range count {
			if i > 0 {
				itemsBuf.WriteByte(',')
			}
			itemsBuf.WriteByte('1')
		}
		itemsBuf.WriteString(`]}`)
		payload := itemsBuf.Bytes()
		if len(payload) >= MaxFrame {
			t.Fatalf("test payload %d bytes must stay below MaxFrame (%d)", len(payload), MaxFrame)
		}

		var dest struct {
			Items []int `json:"items"`
		}
		if err := StrictDecode(payload, &dest); err != nil {
			t.Fatalf("StrictDecode rejected valid wire JSON below MaxFrame: %v", err)
		}
		if len(dest.Items) != count {
			t.Fatalf("decoded %d items, want %d", len(dest.Items), count)
		}

		var ctxDest struct {
			Items []int `json:"items"`
		}
		if err := StrictDecodeContext(t.Context(), payload, &ctxDest); err != nil {
			t.Fatalf("StrictDecodeContext rejected valid wire JSON below MaxFrame: %v", err)
		}

		var limitDest struct {
			Items []int `json:"items"`
		}
		if err := StrictDecodeLimitContext(t.Context(), payload, MaxFrame, &limitDest); err != nil {
			t.Fatalf("StrictDecodeLimitContext at MaxFrame rejected valid JSON: %v", err)
		}

		if !Equivalent(json.RawMessage(payload), json.RawMessage(payload)) {
			t.Fatal("Equivalent rejected valid wire JSON below MaxFrame with > 16384 values")
		}

		frame := append([]byte(`{"kind":"tool","id":1,"name":"lookup","body":`), payload...)
		frame = append(frame, '}')
		if len(frame) >= MaxFrame {
			t.Fatalf("test frame %d bytes must stay below MaxFrame (%d)", len(frame), MaxFrame)
		}
		var ev Event
		if err := StrictDecode(frame, &ev); err != nil {
			t.Fatalf("StrictDecode rejected valid wire Event below MaxFrame: %v", err)
		}
		if !ev.validEnvelope(frame) {
			t.Fatal("validEnvelope rejected valid wire Event below MaxFrame")
		}

		// Only a local (code-mode) reply carries an object body; every other
		// reply body is a JSON string, so the large collection rides a local reply.
		respFrame := append([]byte(`{"kind":"reply","id":1,"local":true,"body":`), payload...)
		respFrame = append(respFrame, '}')
		if _, err := DecodeResponse(respFrame); err != nil {
			t.Fatalf("DecodeResponse rejected valid wire Response below MaxFrame: %v", err)
		}
	})

	t.Run("oversized_array_rejected_by_collection_limit_on_expanded_ingestion", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"parts":[`)
		for i := range 50000 {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(`"a"`)
		}
		buf.WriteString(`]}`)

		var dest struct {
			Parts []string `json:"parts"`
		}
		err := StrictDecodeLimitContext(t.Context(), buf.Bytes(), 45<<20, &dest)
		if !errors.Is(err, ErrValues) {
			t.Fatalf("expected ErrValues for oversized array in expanded ingestion, got %v", err)
		}
		if errors.Is(err, ErrSize) {
			t.Fatalf("collection overflow must not be reported as ErrSize, got %v", err)
		}
	})

	t.Run("oversized_object_members_rejected_by_collection_limit_on_expanded_ingestion", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteByte('{')
		for i := range 50000 {
			if i > 0 {
				buf.WriteByte(',')
			}
			fmt.Fprintf(&buf, `"k%d":1`, i)
		}
		buf.WriteByte('}')

		var dest map[string]int
		err := StrictDecodeLimitContext(t.Context(), buf.Bytes(), 45<<20, &dest)
		if !errors.Is(err, ErrValues) {
			t.Fatalf("expected ErrValues for oversized object in expanded ingestion, got %v", err)
		}
		if errors.Is(err, ErrSize) {
			t.Fatalf("collection overflow must not be reported as ErrSize, got %v", err)
		}
	})

	t.Run("expanded_byte_limit_overflow_still_returns_ErrSize", func(t *testing.T) {
		var dest struct {
			Data string `json:"data"`
		}
		payload := []byte(`{"data":"` + strings.Repeat("A", MaxFrame+1024) + `"}`)
		err := StrictDecodeLimitContext(t.Context(), payload, MaxFrame+512, &dest)
		if !errors.Is(err, ErrSize) {
			t.Fatalf("expected ErrSize for expanded byte limit overflow, got %v", err)
		}
		if errors.Is(err, ErrValues) {
			t.Fatalf("byte overflow must not be reported as ErrValues, got %v", err)
		}
	})

	t.Run("canceled_context_aborts_strict_decode", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrLease)

		var dest struct {
			Data string `json:"data"`
		}
		payload := []byte(`{"data":"` + strings.Repeat("A", 1<<20) + `"}`)
		err := StrictDecodeLimitContext(ctx, payload, 4<<20, &dest)
		if !errors.Is(err, ErrLease) {
			t.Fatalf("expected ErrLease on canceled context, got %v", err)
		}
	})

	t.Run("large_single_string_within_limit_succeeds", func(t *testing.T) {
		var dest struct {
			Data string `json:"data"`
		}
		want := strings.Repeat("A", 1<<20)
		payload := []byte(`{"data":"` + want + `"}`)
		if err := StrictDecodeLimitContext(t.Context(), payload, 4<<20, &dest); err != nil {
			t.Fatalf("unexpected error for large single string: %v", err)
		}
		if dest.Data != want {
			t.Fatalf("decoded string length = %d, want %d", len(dest.Data), len(want))
		}
	})
}
