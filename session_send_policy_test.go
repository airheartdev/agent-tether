package agenttether

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type discardCloser struct{ io.Writer }

func (discardCloser) Close() error { return nil }

// Every frame the session owner writes shares one failure policy: a writer that
// is closed, failed or full drains the session without an error, and a frame
// that cannot be encoded ends the session with that error. See PROTOCOL.md
// "One write-failure policy".
func TestSessionOwnerFrameSitesShareOneWriteFailurePolicy(t *testing.T) {
	sites := map[string]func(o *sessionOwner) error{
		"start": func(o *sessionOwner) error {
			o.state = sessionStart
			o.startAuth.busy = true
			return o.onStartAuthDone(startAuthDoneOp{})
		},
		"heartbeat": func(o *sessionOwner) error {
			o.beat.busy = true
			return o.onBeatDone(beatDoneOp{})
		},
		"shutdown": func(o *sessionOwner) error {
			o.state = sessionClosing
			o.shutdownAuth.busy = true
			return o.onShutdownAuthDone(shutdownAuthDoneOp{})
		},
		"message": func(o *sessionOwner) error {
			return o.commitMessage(&pendingMessage{msg: Message{Parts: []string{"m"}}, reply: make(chan msgReply, 1)})
		},
		"reply": func(o *sessionOwner) error {
			o.admitRequest(1)
			return o.commitReply(sessionDispatchResult{id: 1, kind: "infer", body: []byte(`{}`)})
		},
		"request_error": func(o *sessionOwner) error {
			o.admitRequest(1)
			return o.commitReply(sessionDispatchResult{id: 1, kind: "infer", requestScoped: true, status: 400, category: "request"})
		},
		"refuse": func(o *sessionOwner) error {
			o.admitRequest(1)
			return o.commitReply(sessionDispatchResult{id: 1, kind: "infer", fault: ErrResponse})
		},
	}
	newOwner := func(t *testing.T, maxFrame int) *sessionOwner {
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(nil) })
		o := &sessionOwner{
			lc:          leaseControllerForTest(t, contextAuthority{}),
			ctx:         ctx,
			cancel:      cancel,
			cfg:         Config{Grace: time.Second, Lease: time.Second},
			limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			ops:         make(chan sessionOp, 8),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
			reqStates:   map[int]reqState{},
			ledger:      newCallLedger(),
			inFlight:    map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(discardCloser{io.Discard}, maxFrame, 1, nil)
		t.Cleanup(o.stopGrace)
		t.Cleanup(o.writer.close)
		return o
	}
	for name, site := range sites {
		t.Run(name+"/closed_writer_drains", func(t *testing.T) {
			o := newOwner(t, DefaultMaxFrame)
			o.writer.close()
			require.NoError(t, site(o))
			require.Equal(t, sessionDraining, o.state)
		})
		t.Run(name+"/unencodable_frame_ends_session", func(t *testing.T) {
			// A frame bound below HardMinFrame makes every encode fail.
			o := newOwner(t, 1)
			require.ErrorIs(t, site(o), ErrConfig)
			require.NotEqual(t, sessionDraining, o.state)
		})
	}
}

type gatedVerifySessionCodec struct {
	syntheticSessionCodec
	entered chan struct{}
	release chan struct{}
}

func (c gatedVerifySessionCodec) VerifySession(route, query string, body json.RawMessage, in SessionInput) (VerifiedRequest, error) {
	close(c.entered)
	<-c.release
	return c.syntheticSessionCodec.VerifySession(route, query, body, in)
}

type switchAuthority struct{ denied atomic.Bool }

func (a *switchAuthority) Check(context.Context) error {
	if a.denied.Load() {
		return ErrRevoked
	}
	return nil
}
func (a *switchAuthority) CheckLease(ctx context.Context) error { return a.Check(ctx) }

// G5: authority revoked while a slow codec verifies a request must stop the
// dispatch, so the authority check is the last thing before the commit.
// See ROADMAP.md, Guarantees in session mode.
func TestSessionRevokeDuringVerificationNeverDispatchesModel(t *testing.T) {
	peer := make(chan net.Conn, 1)
	digest := "sha256:" + strings.Repeat("a", 64)
	codec := gatedVerifySessionCodec{entered: make(chan struct{}), release: make(chan struct{})}
	auth := &switchAuthority{}
	var modelCalls atomic.Int32
	h := SessionHost{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image: digest, Heartbeat: 2 * time.Second, Lease: 5 * time.Second,
				Grace: 500 * time.Millisecond, LeaseCeiling: 30 * time.Second,
			},
			Starter: syntheticStarter{peer},
			Codec:   codec,
		},
		Model: func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			modelCalls.Add(1)
			return SessionModelResponse{Answer: &Answer{Text: "unexpected"}}, SessionCallbackError{}
		},
		Tool:      noSessionTool,
		Authority: auth,
	}
	sess, err := h.Start(t.Context(), sampleSessionInput())
	require.NoError(t, err)
	conn := <-peer
	t.Cleanup(func() { _ = conn.Close() })
	// A runner cannot speak before it has the start frame; a request that
	// arrives earlier is a frame error.
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	go func() { _, _ = io.Copy(io.Discard, io.MultiReader(dec.Buffered(), conn)) }()

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	<-codec.entered
	auth.denied.Store(true)
	close(codec.release)

	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrRevoked)
	require.Equal(t, int32(0), modelCalls.Load())
}
