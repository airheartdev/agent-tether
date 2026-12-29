package agenttether

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, "Usage accounting with cache tokens (C5)": valid
// provider-reported usage is captured independently of reply acceptance, and
// SessionResult preserves partial usage when a session fails partway. A
// provider that has billed a request is accounted even when its callback
// returns after the session owner exited: Shutdown waits for the callback and
// returns the usage and its per-call record exactly once, without committing
// the abandoned reply.
func TestUsageOfACallbackThatFinishesAfterOwnerExitIsCounted(t *testing.T) {
	in, out := 11, 7
	billed := Usage{Input: &in, Output: &out, Model: "host-selected"}

	for _, clean := range []bool{true, false} {
		name := "after_a_runner_failure"
		if clean {
			name = "after_a_clean_shutdown"
		}
		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			sess, conn, dec := startTestSession(t,
				func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					close(entered)
					<-release
					return SessionModelResponse{Answer: &Answer{Text: "late", Usage: billed}}, SessionCallbackError{}
				},
				nil, nil, &grant{}, nil,
			)
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
			<-entered

			if clean {
				accepted := make(chan struct{})
				go func() {
					defer close(accepted)
					for {
						var f Response
						if dec.Decode(&f) != nil {
							return
						}
						if f.Kind == "shutdown" {
							return
						}
					}
				}()
				go func() { _, _ = sess.Shutdown(t.Context(), ShutdownNoLongerNeeded) }()
				<-accepted
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			} else {
				send(t, conn, `{"kind":"failure","reason":"concurrency"}`)
			}

			published, _ := sess.Wait()
			require.Nil(t, published.Usage.Input, "the callback has not returned yet")
			require.Empty(t, published.CallUsage)
			close(release)

			for range 2 {
				res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
				if clean {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrConcurrent)
				}
				require.Equal(t, 1, res.ModelCalls)
				require.NotNil(t, res.Usage.Input)
				require.Equal(t, 11, *res.Usage.Input, "the billed usage is counted exactly once")
				require.Equal(t, 7, *res.Usage.Output)
				require.Len(t, res.CallUsage, 1)
				require.Equal(t, 1, res.CallUsage[0].RequestID)
				require.Equal(t, 11, *res.CallUsage[0].Usage.Input)
				require.Empty(t, res.LateFaults, "a callback without a fault leaves no late fault")
			}

			res, _ := sess.Wait()
			require.Equal(t, 11, *res.Usage.Input, "Wait reports the usage once the callback has returned")
			require.Len(t, res.CallUsage, 1)
		})
	}
}

// A callback whose result the owner took leaves nothing for the fence, so its
// usage is counted by the owner alone.
func TestLateCallbackOutcomeCarriesUsageAndEvidenceOnly(t *testing.T) {
	in := 5
	res := sessionDispatchResult{id: 4, kind: "infer", body: []byte(`"reply"`), authCalls: []Call{{ID: "c1", Name: "lookup"}}, usage: &Usage{Input: &in}}
	late := lateCallbackOutcome(res)
	require.False(t, late.empty())
	require.Equal(t, 4, late.reqID)
	require.Equal(t, 5, *late.usage.Input)
	require.NoError(t, late.fault)
	require.True(t, callbackOutcome{}.empty())
	require.True(t, lateCallbackOutcome(sessionDispatchResult{id: 2, kind: "tool", fault: ErrTeardown}).empty())
}
