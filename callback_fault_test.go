package agenttether

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, stable error codes: not_sent is true only when no model call
// reached the provider. A tool callback cannot assert that for a model request
// that was already sent, in attempt, code or session mode.
func TestToolCallbackCannotClaimTheModelRequestWasNotSent(t *testing.T) {
	cause := errors.New("tool backend down")
	for name, fault := range map[string]CallbackError{
		"independent": {Independent: cause, NotSent: true},
		"interrupted": {Interrupted: true, NotSent: true},
		"bare":        {NotSent: true},
	} {
		t.Run(name, func(t *testing.T) {
			toolErr := callbackFault(ErrTool, fault)
			require.Error(t, toolErr, "the tool fault still fails the attempt")
			require.False(t, ClassifyError(toolErr, 1).NotSent)

			sessionErr := sessionCallbackFault(ErrTool, SessionCallbackError{Independent: fault.Independent, Interrupted: fault.Interrupted, NotSent: fault.NotSent})
			require.False(t, ClassifyError(sessionErr, 1).NotSent)

			modelErr := callbackFault(ErrProvider, fault)
			require.True(t, ClassifyError(modelErr, 1).NotSent, "a model callback keeps the guarantee")
		})
	}
}
