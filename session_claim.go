package agenttether

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
)

const (
	// UnapprovedToolName is the fixed sentinel placed in ToolClaimError.Tool
	// when a runner tool request names a tool that was not declared in
	// SessionInput.Tools, so arbitrary runner-supplied names never leak.
	UnapprovedToolName = "unapproved"

	// defaultMaxToolClaimRefusals caps how many declared-tool argument
	// mismatches a session answers with request_error before escalating to
	// a session-fatal refusal.
	defaultMaxToolClaimRefusals = 3

	// toolClaimMismatchPublicMessage is the fixed, bounded, single-line
	// public message sent in request_error frames for recoverable session
	// tool-claim mismatches.
	toolClaimMismatchPublicMessage = "tool call refused: arguments did not match model output; pass arrays, objects, true/false, and numbers as JSON values and not as text"
)

// ToolClaimMismatch names the closed set of content-free reasons a session
// tool request failed to claim an approved model tool call.
type ToolClaimMismatch string

const (
	ToolMismatchInvalidBody         ToolClaimMismatch = "invalid_body"
	ToolMismatchUndeclaredTool      ToolClaimMismatch = "undeclared_tool"
	ToolMismatchReplayConsumedCall  ToolClaimMismatch = "replay_consumed_call"
	ToolMismatchNoPendingCall       ToolClaimMismatch = "no_pending_call"
	ToolMismatchArgsTypeCoerced     ToolClaimMismatch = "args_type_coerced"
	ToolMismatchArgsNumberPrecision ToolClaimMismatch = "args_number_precision_loss"
	ToolMismatchArgsChanged         ToolClaimMismatch = "args_changed"
)

// ToolClaimError reports a session tool request that failed to claim an
// approved model tool call. It carries only closed-set, content-free metadata
// (the declared tool name or UnapprovedToolName when undeclared, the closed
// mismatch kind, the request id, and the 1-based session claim-refusal count)
// and unwraps to ErrTool. It never carries tool arguments, key names, or
// model-generated call IDs.
type ToolClaimError struct {
	Tool      string
	Mismatch  ToolClaimMismatch
	RequestID int
	Count     int
}

func (e *ToolClaimError) Error() string {
	return fmt.Sprintf("%s: tool=%s mismatch=%s req=%d count=%d", ErrTool.Error(), e.Tool, e.Mismatch, e.RequestID, e.Count)
}

func (e *ToolClaimError) Unwrap() error {
	return ErrTool
}

// retireOnMiss classifies a failed claim for a declared tool with a valid JSON
// object body and retires the unmatched pending call(s) when recoverable so an
// approved call that did not match can never stay claimable later.
//
// Retirement rule (no JSON Schema interpretation; never executes changed args):
//  1. Unique match: if only one pending call exists for the tool, or if a
//     deterministic CLI-mutation transform (top-level JSON string coercion or
//     IEEE-754 float64 number loss / overflow to null) matches one canonical
//     argument set (a single entry or identical duplicate copies), retire the
//     oldest matching entry (FIFO) so valid sibling calls survive.
//  2. Anything else (ambiguous transform matches or no transform match): retire
//     every pending call for that tool.
//
// Pending calls for other tools are never touched.
func (l *callLedger) retireOnMiss(key ledgerKey, reqObj map[string]any, maxFrame int) (ToolClaimMismatch, bool) {
	if _, ok := l.claimed[key]; ok {
		return ToolMismatchReplayConsumedCall, false
	}
	var toolKeys []ledgerKey
	var matchedKey ledgerKey
	var matchedKind ToolClaimMismatch
	matchedCount := 0
	for k, list := range l.pending {
		if k.name != key.name {
			continue
		}
		toolKeys = append(toolKeys, k)
		var candObj map[string]any
		if err := StrictDecodeWithLimit(list[0].call.Arguments, &candObj, maxFrame); err != nil || candObj == nil {
			continue
		}
		var mk ToolClaimMismatch
		switch {
		case matchStringCoerced(candObj, reqObj, maxFrame):
			mk = ToolMismatchArgsTypeCoerced
		case matchFloat64Loss(candObj, reqObj):
			mk = ToolMismatchArgsNumberPrecision
		}
		if mk != "" {
			matchedCount++
			matchedKey = k
			if mk == ToolMismatchArgsTypeCoerced || matchedKind == "" {
				matchedKind = mk
			}
		}
	}
	if len(toolKeys) == 0 {
		return ToolMismatchNoPendingCall, false
	}
	if matchedCount == 1 {
		l.removePendingAt(matchedKey, 0)
		return matchedKind, true
	}
	for _, k := range toolKeys {
		for len(l.pending[k]) > 0 {
			l.removePendingAt(k, len(l.pending[k])-1)
		}
	}
	if matchedKind != "" {
		return matchedKind, true
	}
	return ToolMismatchArgsChanged, true
}

// matchStringCoerced reports whether reqObj equals candObj after parsing one or
// more top-level string fields of candObj as non-string JSON values (allowing
// IEEE-754 float64 number loss inside values). Used only for post-miss
// diagnosis and retirement, never for execution matching.
func matchStringCoerced(candObj, reqObj map[string]any, maxFrame int) bool {
	if len(candObj) != len(reqObj) {
		return false
	}
	coerced := false
	for k, cv := range candObj {
		rv, ok := reqObj[k]
		if !ok {
			return false
		}
		if m, _ := valuesMatchFloat64(cv, rv); m {
			continue
		}
		cs, ok := cv.(string)
		if !ok {
			return false
		}
		if _, reqIsStr := rv.(string); reqIsStr {
			return false
		}
		trimmed := bytes.TrimSpace([]byte(cs))
		if len(trimmed) == 0 {
			return false
		}
		var parsed any
		if err := StrictDecodeWithLimit(trimmed, &parsed, maxFrame); err != nil {
			return false
		}
		if _, parsedIsStr := parsed.(string); parsedIsStr {
			return false
		}
		if m, _ := valuesMatchFloat64(parsed, rv); m {
			coerced = true
			continue
		}
		return false
	}
	return coerced
}

// matchFloat64Loss reports whether reqObj equals candObj with at least one JSON
// number changed by IEEE-754 float64 rounding/underflow or overflow to null.
func matchFloat64Loss(candObj, reqObj map[string]any) bool {
	matched, lossy := valuesMatchFloat64(candObj, reqObj)
	return matched && lossy
}

func valuesMatchFloat64(a, b any) (matched bool, lossy bool) {
	if a == nil && b == nil {
		return true, false
	}
	switch av := a.(type) {
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv, false
	case string:
		bv, ok := b.(string)
		return ok && av == bv, false
	case json.Number:
		if bv, ok := b.(json.Number); ok {
			ca, okA := canonicalNumber(av.String())
			cb, okB := canonicalNumber(bv.String())
			if okA && okB && ca == cb {
				return true, false
			}
			fa, errA := strconv.ParseFloat(av.String(), 64)
			fb, errB := strconv.ParseFloat(bv.String(), 64)
			if errA == nil && errB == nil && !math.IsInf(fa, 0) && !math.IsNaN(fa) && fa == fb {
				return true, true
			}
			if errors.Is(errA, strconv.ErrRange) && fa == 0 && errB == nil && fb == 0 {
				return true, true
			}
			return false, false
		}
		if b == nil {
			fa, errA := strconv.ParseFloat(av.String(), 64)
			if errors.Is(errA, strconv.ErrRange) && math.IsInf(fa, 0) {
				return true, true
			}
		}
		return false, false
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false, false
		}
		anyLossy := false
		for i := range av {
			m, l := valuesMatchFloat64(av[i], bv[i])
			if !m {
				return false, false
			}
			anyLossy = anyLossy || l
		}
		return true, anyLossy
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false, false
		}
		anyLossy := false
		for k, aval := range av {
			bval, exists := bv[k]
			if !exists {
				return false, false
			}
			m, l := valuesMatchFloat64(aval, bval)
			if !m {
				return false, false
			}
			anyLossy = anyLossy || l
		}
		return true, anyLossy
	default:
		return false, false
	}
}
