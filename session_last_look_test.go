package agenttether

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// SECURITY.md, session authority: nothing is dispatched or emitted after the
// grant is lost. The grant is tested again at the point of effect, because an
// authorized item is validated and prepared after its authority answer is
// consumed and the lease can end during that work.
func TestSessionTestsTheGrantAgainAtThePointOfEffect(t *testing.T) {
	lose := func(o *sessionOwner) {
		o.lc.mu.Lock()
		o.lc.refusal = ErrLease
		o.lc.mu.Unlock()
	}
	t.Run("model_callback_is_not_dispatched", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		called := false
		o.h = SessionHost{Model: func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			called = true
			return SessionModelResponse{}, SessionCallbackError{}
		}}
		o.admitRequest(1)
		it := &outItem{kind: outRequest, event: Event{Kind: "infer", ID: 1}}
		o.push(it)
		lose(o)
		require.ErrorIs(t, o.commitRequest(it), ErrLease)
		require.Empty(t, o.inFlight)
		require.Zero(t, o.result.ModelCalls)
		require.False(t, called)
	})
	t.Run("reply_is_not_queued", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.admitRequest(1)
		lose(o)
		err := o.commitReply(sessionDispatchResult{id: 1, kind: "infer", body: []byte(`"x"`)})
		require.ErrorIs(t, err, ErrLease)
		require.True(t, o.isRequestActive(1), "the reply was not committed")
	})
}
