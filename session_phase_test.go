package agenttether

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newPhaseOwner(t *testing.T, state sessionPhase) *sessionOwner {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	t.Cleanup(lc.stop)
	o := &sessionOwner{
		ctx:         ctx,
		cancel:      cancel,
		cfg:         Config{Grace: time.Second, Lease: 2 * time.Second},
		limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
		lc:          lc,
		ops:         make(chan sessionOp, 8),
		ownerExited: make(chan struct{}),
		fence:       newCallbackFence(),
		state:       state,
		nextReqID:   1,
		reqStates:   map[int]reqState{},
		ledger:      newCallLedger(),
		inFlight:    map[int]*inFlightCall{},
	}
	o.writer = newFrameWriter(discardCloser{io.Discard}, DefaultMaxFrame, 4, nil)
	t.Cleanup(o.stopGrace)
	t.Cleanup(o.writer.close)
	return o
}

// The session phase mirrors hs in model/SessionStateMachine.tla: before the
// start frame is written (Start) the runner cannot have opened, so any session
// frame is a frame error instead of opening the session. SECURITY.md, "Runner
// frames before start fail closed": this holds for every frame kind, so an
// egress count is not accepted and a failure frame is not read as a startup
// failure the runner reported.
func TestSessionFrameBeforeStartFrameIsRejected(t *testing.T) {
	zero := 0
	late := uint64(0)
	for name, ev := range map[string]Event{
		"turn_idle":       {Kind: "turn_idle", LastMessageID: &zero, Active: &zero, Status: string(TurnReady)},
		"infer":           {Kind: "infer", ID: 1},
		"tool":            {Kind: "tool", ID: 1, Name: "lookup"},
		"egress":          {Kind: "egress", Count: 3},
		"ack":             {Kind: "ack", ID: 1},
		"failure_start":   {Kind: "failure", Reason: "start"},
		"failure_sandbox": {Kind: "failure", Reason: "sandbox"},
		"failure_oom":     {Kind: "failure", Reason: "oom"},
		"exited":          {Kind: "exited", Reason: "cli_exit", Late: &late},
		"stopped":         {Kind: "stopped"},
		"undefined_kind":  {Kind: "telemetry"},
	} {
		t.Run(name, func(t *testing.T) {
			o := newPhaseOwner(t, sessionStart)
			done, err := o.onFrame(sessionFrame{event: ev, size: 48})
			require.True(t, done)
			require.ErrorIs(t, err, ErrFrame)
			require.ErrorIs(t, err, errFrameBeforeStart)
			require.NotErrorIs(t, err, ErrStart)
			require.NotErrorIs(t, err, ErrSandbox)
			require.NotErrorIs(t, err, ErrOOM)
			require.Equal(t, sessionStart, o.state)
			require.Zero(t, o.result.Egress, "an egress count before start is not accepted")
			require.Zero(t, o.egressFrames)
			require.Nil(t, o.result.Evidence)
			require.Equal(t, 1, o.nextReqID, "no request id is consumed before start")
		})
	}
}

// The phase moves forward only: Start -> Starting when the start frame is
// queued, Closing -> ShutdownSent when the shutdown frame is queued, and
// ShutdownSent -> Committing when exited arrives. exited is a frame error in
// every other phase.
func TestSessionPhaseAdvancesWithEachWrittenFrame(t *testing.T) {
	o := newPhaseOwner(t, sessionStart)
	o.startAuth.busy = true
	require.NoError(t, o.onStartAuthDone(startAuthDoneOp{}))
	require.Equal(t, sessionStarting, o.state)

	zero := 0
	done, err := o.onFrame(sessionFrame{event: Event{Kind: "turn_idle", LastMessageID: &zero, Active: &zero, Status: string(TurnReady)}, size: 48})
	require.False(t, done)
	require.NoError(t, err)
	require.Equal(t, sessionOpen, o.state)

	o.onShutdown(shutdownOp{reason: ShutdownCompleted})
	require.Equal(t, sessionClosing, o.state)
	require.True(t, o.shutdownAccepted())

	late := uint64(0)
	exited := sessionFrame{event: Event{Kind: "exited", Reason: "cli_exit", Late: &late}, size: 48}
	done, err = o.onFrame(exited)
	require.True(t, done, "exited before the shutdown frame is written is a frame error")
	require.ErrorIs(t, err, ErrFrame)

	require.NoError(t, o.onShutdownAuthDone((<-o.ops).(shutdownAuthDoneOp)))
	require.Equal(t, sessionShutdownSent, o.state)

	done, err = o.onFrame(exited)
	require.False(t, done)
	require.NoError(t, err)
	require.Equal(t, sessionCommitting, o.state)

	done, err = o.onFrame(exited)
	require.True(t, done, "a second exited is a frame error")
	require.ErrorIs(t, err, ErrFrame)
}

// Committing already holds the runner's exited frame, so a writer failure
// cannot turn the clean end into a drain.
func TestSessionWriterFailureWhileCommittingKeepsCleanEnd(t *testing.T) {
	o := newPhaseOwner(t, sessionShutdownSent)
	o.shutdownReason = ShutdownCompleted
	late := uint64(0)
	_, err := o.onFrame(sessionFrame{event: Event{Kind: "exited", Reason: "cli_exit", Late: &late}, size: 48})
	require.NoError(t, err)
	require.Equal(t, sessionCommitting, o.state)

	done, err := o.handleOp(writeFailedOp{err: errWorkerWrite})
	require.False(t, done)
	require.NoError(t, err)
	require.Equal(t, sessionCommitting, o.state)

	done, err = o.onReadDone(nil)
	require.False(t, done, "reader EOF after exited waits for the final authority check")
	require.NoError(t, err)

	done, err = o.handleOp((<-o.ops).(exitedAuthDoneOp))
	require.True(t, done)
	require.NoError(t, err)
	require.Equal(t, ShutdownCompleted, o.result.ShutdownReason)
}

// PROTOCOL.md, "One outbox, one gate (S5 kind priority)": with the gate open
// the owner authorizes replies first, then requests, then messages. A message
// queued during startup must not take the authorization slot ahead of the
// request whose arrival opened the session.
func TestSessionOpeningRequestIsStampedBeforeAQueuedMessageIsPumped(t *testing.T) {
	o := newPhaseOwner(t, sessionStarting)
	o.sc = syntheticSessionCodec{}
	o.in = sampleSessionInput()
	o.maxPendingMsgBytes = 1 << 20

	entry := &pendingMessage{msg: Message{Parts: []string{"queued during startup"}}, reply: make(chan msgReply, 1)}
	o.onSendMsg(sendMsgOp{entry: entry})
	require.Len(t, o.outbox, 1)
	require.Nil(t, o.authorizing, "nothing is authorized before the session opens")

	done, err := o.onFrame(sessionFrame{event: Event{Kind: "infer", ID: 1, Route: "inference", Query: "none", Body: []byte(`{}`)}, size: 64})
	require.False(t, done)
	require.NoError(t, err)
	require.Equal(t, sessionOpen, o.state)
	require.Len(t, o.outbox, 2)
	require.NotNil(t, o.authorizing)
	require.Equal(t, outRequest, o.authorizing.kind, "the opening request is authorized ahead of the queued message")
	require.Equal(t, 1, o.authorizing.event.ID)
	require.Zero(t, o.result.MessagesSent)
	select {
	case r := <-entry.reply:
		t.Fatalf("the queued message was settled ahead of the opening request: %+v", r)
	default:
	}
}
