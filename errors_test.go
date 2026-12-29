package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestErrorCodeMappingExhaustive(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want ErrorCode
	}{
		{"config", ErrConfig, ErrorCodeConfig},
		{"input", ErrInput, ErrorCodeConfig},
		{"seed", ErrSeed, ErrorCodeConfig},
		{"duplicate_tool", ErrDuplicateTool, ErrorCodeConfig},
		{"tool_name", ErrToolName, ErrorCodeConfig},
		{"tool_schema", ErrToolSchema, ErrorCodeConfig},
		{"destination", ErrDestination, ErrorCodeConfig},
		{"unicode_input", ErrUnicode, ErrorCodeConfig},
		{"revoked", ErrRevoked, ErrorCodeRevoked},
		{"context_canceled", context.Canceled, ErrorCodeRevoked},
		{"lease_expired", ErrLease, ErrorCodeLeaseExpired},
		{"lease_ceiling", ErrLeaseCeiling, ErrorCodeLeaseExpired},
		{"oom", ErrOOM, ErrorCodeOOM},
		{"oom_joined_with_transport", errors.Join(ErrOOM, ErrTransport), ErrorCodeOOM},
		{"timeout", context.DeadlineExceeded, ErrorCodeTimeout},
		{"tool_refused", ErrTool, ErrorCodeToolRefused},
		{"tool_output", ErrOutput, ErrorCodeToolRefused},
		{"provider_error", ErrProvider, ErrorCodeModelError},
		{"response_error", ErrResponse, ErrorCodeModelError},
		{"callback_error", ErrCallback, ErrorCodeModelError},
		{"request_check", ErrRequest, ErrorCodeCheckFailed},
		{"request_fault", &RequestFault{Category: "model"}, ErrorCodeCheckFailed},
		{"request_wrapped_json_dup", fmt.Errorf("envelope: %w: %w", ErrRequest, ErrDuplicate), ErrorCodeCheckFailed},
		{"compaction", ErrCompaction, ErrorCodeCheckFailed},
		{"auxiliary", ErrAuxiliary, ErrorCodeCheckFailed},
		{"listener", ErrListener, ErrorCodeCheckFailed},
		{"frame", ErrFrame, ErrorCodeCheckFailed},
		{"concurrent", ErrConcurrent, ErrorCodeCheckFailed},
		{"start_mismatch", ErrStart, ErrorCodeCheckFailed},
		{"turn_limit", ErrLimit, ErrorCodeLimitExceeded},
		{"size_limit", ErrSize, ErrorCodeLimitExceeded},
		{"sandbox", ErrSandbox, ErrorCodeSandbox},
		{"cli_exit", ErrCLIExit, ErrorCodeSandbox},
		{"transport", ErrTransport, ErrorCodeSandbox},
		{"worker", ErrWorker, ErrorCodeSandbox},
		{"value_limit", ErrValues, ErrorCodeConfig},
		{"attachment_count", ErrAttachmentCount, ErrorCodeLimitExceeded},
		{"attachment_size", ErrAttachmentSize, ErrorCodeLimitExceeded},
		{"attachment_total_size", ErrAttachmentTotalSize, ErrorCodeLimitExceeded},
		{"start_cancelled", fmt.Errorf("launch: %w: %w", ErrSandbox, context.Canceled), ErrorCodeRevoked},
		{"provider_timeout", &AttemptError{Cause: ErrProvider, Callback: context.DeadlineExceeded}, ErrorCodeTimeout},
		{"late_callback_evidence", &AttemptError{Cause: ErrCLIExit, Callback: context.DeadlineExceeded}, ErrorCodeSandbox},
		{"late_callback_evidence_joined", errors.Join(&AttemptError{Cause: ErrConcurrent, Callback: ErrOOM}, errors.New("cleanup")), ErrorCodeCheckFailed},
		{"nested_run_with_cleanup_failure", &AttemptError{Cause: ErrTool, Callback: joinSecondary(ErrTransport, ErrOOM)}, ErrorCodeSandbox},
		{"cleanup_failure_beside_the_callback", &AttemptError{Cause: joinSecondary(ErrProvider, errors.New("cleanup")), Callback: context.DeadlineExceeded}, ErrorCodeTimeout},
		{"nested_run_with_late_evidence", &AttemptError{Cause: ErrTool, Callback: &AttemptError{Cause: ErrCLIExit, Callback: ErrOOM, joined: true}}, ErrorCodeSandbox},
		{"session_closed", ErrSessionClosed, ErrorCodeSessionClosed},
		{"queue_full", ErrQueueFull, ErrorCodeQueueFull},
		{"teardown", ErrTeardown, ErrorCodeInternal},
		{"unknown", errors.New("unexpected internal failure"), ErrorCodeInternal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ErrorCodeOf(tc.err)
			require.Equal(t, tc.want, got)
			require.True(t, ValidErrorCode(got))
		})
	}

	require.Empty(t, ErrorCodeOf(nil))
	require.False(t, ValidErrorCode("not_a_real_code"))
	for _, code := range AllErrorCodes() {
		require.True(t, ValidErrorCode(code))
	}
}

func TestErrorCodeNotSentSemantics(t *testing.T) {
	// Zero model calls always means NotSent=true.
	c := ClassifyError(ErrSeed, 0)
	require.Equal(t, ErrorCodeConfig, c.Code)
	require.True(t, c.NotSent)

	// First model call prevented before sending -> NotSent=true.
	aePrevented := &AttemptError{Cause: ErrProvider, Callback: errors.New("pre-send fail"), NotSent: true}
	c = ClassifyError(aePrevented, 1)
	require.Equal(t, ErrorCodeModelError, c.Code)
	require.True(t, c.NotSent)

	// First model call actually sent -> NotSent=false.
	aeSent := &AttemptError{Cause: ErrProvider, Callback: errors.New("http 500"), NotSent: false}
	c = ClassifyError(aeSent, 1)
	require.Equal(t, ErrorCodeModelError, c.Code)
	require.False(t, c.NotSent)

	// Second model call prevented after first call already succeeded -> NotSent=false.
	c = ClassifyError(aePrevented, 2)
	require.Equal(t, ErrorCodeModelError, c.Code)
	require.False(t, c.NotSent)

	// JSON representation uses stable snake_case fields.
	raw, err := json.Marshal(ClassifyError(ErrRevoked, 0))
	require.NoError(t, err)
	require.JSONEq(t, `{"code":"revoked","not_sent":true}`, string(raw))
}

func TestErrorCodeEndToEndAttemptPaths(t *testing.T) {
	// 1. Truncated B1 seed refused before launch with stable code "config" and NotSent=true.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runcForTest,
			Config:  Config{Image: digest, Heartbeat: 50 * time.Millisecond, Lease: time.Second, Grace: 100 * time.Millisecond},
			Codec:   syntheticCodec{},
			Starter: fakeStarter(func(context.Context, Isolation) (Instance, error) { return nil, ErrSandbox }),
		},
		Authority: &grant{},
		Model:     finalModel,
		Tool:      noTool,
	}
	res, err := h.Run(ctx, Input{
		Instructions: "test",
		Parts:        []string{"go"},
		Seed:         sampleFullSeed()[:2],
		Model:        "host-selected",
		MaxTokens:    128,
		MaxTurns:     2,
	})
	require.Error(t, err)
	coded := ClassifyError(err, res.ModelCalls)
	require.Equal(t, ErrorCodeConfig, coded.Code)
	require.True(t, coded.NotSent)

	// 2. First model callback fails before send -> model_error + NotSent=true.
	conn, _, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: errors.New("pre-send auth"), NotSent: true}
	}, noTool, &grant{})
	send(t, conn, inferFrame)
	got := <-done
	coded = ClassifyError(got.err, got.result.ModelCalls)
	require.Equal(t, ErrorCodeModelError, coded.Code)
	require.True(t, coded.NotSent)

	// 3. First model callback fails after send -> model_error + NotSent=false.
	conn2, _, done2 := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: errors.New("provider 500"), NotSent: false}
	}, noTool, &grant{})
	send(t, conn2, inferFrame)
	got2 := <-done2
	coded = ClassifyError(got2.err, got2.result.ModelCalls)
	require.Equal(t, ErrorCodeModelError, coded.Code)
	require.False(t, coded.NotSent)
}

// PROTOCOL.md, "Stable error codes (C7)": NotSent speaks of the attempt's own
// model call, so what a failed cleanup returned cannot set it.
func TestSecondaryFailureCannotClaimTheCallWasNotSent(t *testing.T) {
	cleanup := &AttemptError{Cause: ErrSandbox, NotSent: true}
	require.False(t, ClassifyError(joinSecondary(ErrTransport, cleanup), 1).NotSent)

	own := &AttemptError{Cause: ErrProvider, NotSent: true}
	require.True(t, ClassifyError(joinSecondary(own, errors.New("close failed")), 1).NotSent)
}
