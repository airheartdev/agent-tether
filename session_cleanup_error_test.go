package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// startSessionOnInstance starts a session whose sandbox is inst and returns it
// with a decoder positioned after the start frame read from peer.
func startSessionOnInstance(t *testing.T, ctx context.Context, inst Instance, peer net.Conn, cfgMod func(*Config)) (*Session, *json.Decoder) {
	t.Helper()
	return startSessionOnInstanceWith(t, ctx, inst, peer, cfgMod, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	})
}

// startSessionOnInstanceWithModel is startSessionOnInstance with the host's
// model callback supplied by the test.
func startSessionOnInstanceWithModel(t *testing.T, ctx context.Context, inst Instance, peer net.Conn, model SessionModel) (*Session, *json.Decoder) {
	t.Helper()
	return startSessionOnInstanceWith(t, ctx, inst, peer, nil, model)
}

func startSessionOnInstanceWith(t *testing.T, ctx context.Context, inst Instance, peer net.Conn, cfgMod func(*Config), model SessionModel, hostMods ...func(*SessionHost)) (*Session, *json.Decoder) {
	t.Helper()
	digest := "sha256:" + strings.Repeat("c", 64)
	cfg := Config{
		Image:        digest,
		Heartbeat:    50 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        200 * time.Millisecond,
		LeaseCeiling: 5 * time.Second,
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}
	h := SessionHost{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runcForTest,
			Config:  cfg,
			Starter: staticStarter{inst},
			Codec:   syntheticSessionCodec{},
		},
		Model:     model,
		Tool:      noSessionTool,
		Authority: &grant{},
	}
	for _, mod := range hostMods {
		mod(&h)
	}
	sess, err := h.Start(ctx, sampleSessionInput())
	require.NoError(t, err)
	dec := json.NewDecoder(peer)
	var start Start
	require.NoError(t, dec.Decode(&start))
	return sess, dec
}

// PROTOCOL.md, "Off-owner container cleanup and immediate owner-exit
// publication": Wait and Shutdown await Instance.Close. What Close reports is
// part of the session's outcome: a sandbox that could not be removed is
// returned to the caller, joined with whatever ended the session, and is not
// discarded.
func TestSessionReturnsInstanceCloseError(t *testing.T) {
	removeErr := errors.New("forced removal of the container failed")
	newInstance := func(t *testing.T) (*delayedSettleWriteInstance, net.Conn) {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		return &delayedSettleWriteInstance{
			Conn:    client,
			writeFn: client.Write,
			closeFn: func() error {
				_ = client.Close()
				return removeErr
			},
		}, server
	}

	t.Run("after_a_clean_shutdown", func(t *testing.T) {
		inst, server := newInstance(t)
		sess, dec := startSessionOnInstance(t, t.Context(), inst, server, nil)
		send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		require.NoError(t, sess.Resume())

		type outcome struct {
			res SessionResult
			err error
		}
		shut := make(chan outcome, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shut <- outcome{res, err}
		}()
		for {
			var f Response
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "heartbeat" {
				continue
			}
			require.Equal(t, "shutdown", f.Kind)
			break
		}
		send(t, server, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shut
		require.ErrorIs(t, out.err, removeErr)
		require.ErrorIs(t, out.err, errInstanceClose)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason, "the result of the clean shutdown is kept beside the cleanup error")

		_, waitErr := sess.Wait()
		require.ErrorIs(t, waitErr, removeErr)
	})

	t.Run("joined_with_the_error_that_ended_the_session", func(t *testing.T) {
		inst, server := newInstance(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sess, _ := startSessionOnInstance(t, ctx, inst, server, nil)
		cancel()
		_, err := sess.Wait()
		require.ErrorIs(t, err, context.Canceled, "the initiating outcome is kept")
		require.ErrorIs(t, err, removeErr)
		require.ErrorIs(t, err, errInstanceClose)
	})
}

// PROTOCOL.md, "Single-writer FIFO": any write error runs one Draining
// transition. The writer reports what the write failed with, and a session
// that then ends on the transport returns that cause beside the transport
// error.
func TestSessionDrainReturnsTheWritersOwnFailure(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	inst := &delayedSettleWriteInstance{
		Conn: client,
		writeFn: func(p []byte) (int, error) {
			if strings.Contains(string(p), `"kind":"heartbeat"`) {
				return 0, writeCause
			}
			return client.Write(p)
		},
		closeFn: client.Close,
	}
	sess, _ := startSessionOnInstance(t, t.Context(), inst, server, nil)
	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrTransport)
	require.ErrorIs(t, err, writeCause, "the writer's own failure is part of the returned error")
	require.ErrorIs(t, err, errWorkerWrite)
	require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
}

// PROTOCOL.md, "Single-writer FIFO": the session owner can see the end of the
// runner's output before the writer's report of the write that failed first.
// The report is part of the session's error in that order too, and does not
// change how the session is classified.
func TestSessionReportsAWriteFailureThatTheEndOfOutputOvertakes(t *testing.T) {
	for name, writeCause := range map[string]error{
		"opaque":   errors.New("broken pipe to the sandbox"),
		"deadline": fmt.Errorf("write: %w", context.DeadlineExceeded),
		"sentinel": fmt.Errorf("write: %w", ErrOOM),
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() {
				_ = client.Close()
				_ = server.Close()
			})
			ownerHeld := make(chan struct{})
			inst := &delayedSettleWriteInstance{
				Conn: client,
				writeFn: func(p []byte) (int, error) {
					if !strings.Contains(string(p), `"kind":"reply"`) {
						return client.Write(p)
					}
					<-ownerHeld
					_ = server.Close()
					return 0, writeCause
				},
				closeFn: client.Close,
			}
			model := func(ctx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 2 {
					<-ctx.Done()
				}
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			}
			hold := func(h *SessionHost) {
				h.ownerHooks = &sessionOwnerHooks{onCallbackDispatch: func(_ string, id int) {
					if id == 2 {
						close(ownerHeld)
						time.Sleep(30 * time.Millisecond)
					}
				}}
			}
			sess, dec := startSessionOnInstanceWith(t, t.Context(), inst, server, nil, model, hold)
			go func() {
				for {
					var f Response
					if dec.Decode(&f) != nil {
						return
					}
				}
			}()
			send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
			send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
			send(t, server, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrTransport)
			require.ErrorIs(t, err, writeCause)
			require.Equal(t, ErrorCodeOf(ErrTransport), ErrorCodeOf(err))
			require.Equal(t, errorCategory(ErrTransport), errorCategory(err))
		})
	}
}

// The box can go away while the host is still inside the write that this makes
// fail, so when the end of the output is seen there is no failure to report
// yet. The write is given a moment to end before the host closes the box, and
// a write that does not end does not hold up the result.
func TestAWriteStillRunningAtTheEndOfOutputIsReported(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	for _, mode := range []string{"attempt", "session"} {
		for _, ends := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/write_ends_%t", mode, ends), func(t *testing.T) {
				client, server := net.Pipe()
				released := make(chan struct{})
				t.Cleanup(func() { _ = server.Close() })
				var once sync.Once
				inst := &delayedSettleWriteInstance{
					Conn: client,
					writeFn: func(p []byte) (int, error) {
						if !strings.Contains(string(p), `"kind":"reply"`) {
							return client.Write(p)
						}
						_ = server.Close()
						if ends {
							time.Sleep(100 * time.Millisecond)
							return 0, writeCause
						}
						<-released
						return 0, writeCause
					},
					closeFn: func() error { once.Do(func() { close(released) }); return client.Close() },
				}
				began := time.Now()
				var err error
				if mode == "attempt" {
					h := teardownHost(inst, finalModel, Config{Heartbeat: time.Second, Lease: 4 * time.Second, Grace: 2 * time.Second})
					ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
					defer cancel()
					done := make(chan completion, 1)
					go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
					var start Start
					require.NoError(t, json.NewDecoder(server).Decode(&start))
					send(t, server, inferFrame)
					err = (<-done).err
				} else {
					model := func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
						return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
					}
					sess, _ := startSessionOnInstanceWith(t, t.Context(), inst, server, nil, model)
					go func() { _, _ = io.Copy(io.Discard, server) }()
					send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
					send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
					_, err = sess.Wait()
				}
				require.ErrorIs(t, err, ErrTransport)
				require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
				if ends {
					require.ErrorIs(t, err, writeCause)
				} else {
					require.NotErrorIs(t, err, writeCause, "a write the host's own close ended says nothing")
				}
				require.Less(t, time.Since(began), 3*time.Second)
			})
		}
	}
}

type oomReportingInstance struct {
	*delayedSettleWriteInstance
}

func (oomReportingInstance) OOMKilled(context.Context) (bool, int, error) { return true, 137, nil }

// The writer's cause is kept without changing which outcome wins: a terminal
// frame from the runner and an out-of-memory kill keep their precedence.
func TestSessionWriterFailureKeepsTerminalFrameAndOOMPrecedence(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	reported := fmt.Errorf("%w: %w", errWorkerWrite, writeCause)

	t.Run("the_writers_report_replaces_a_refused_enqueue", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.enterDraining(errWorkerWrite)
		require.Equal(t, sessionDraining, o.state)
		done, err := o.handleOp(writeFailedOp{err: reported})
		require.False(t, done)
		require.NoError(t, err)
		require.ErrorIs(t, o.withWriteFailure(ErrTransport), writeCause)
	})

	t.Run("reader_end_and_drain_grace_carry_the_cause", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.drainGraceErr = fmt.Errorf("drain grace expired: %w", ErrTransport)
		_, _ = o.handleOp(writeFailedOp{err: reported})
		require.Equal(t, sessionDraining, o.state)

		done, readErr := o.onReadDone(nil)
		require.True(t, done)
		final := o.withWriteFailure(readErr)
		require.ErrorIs(t, final, ErrTransport)
		require.ErrorIs(t, final, writeCause)

		grace := o.withWriteFailure(o.drainGraceErr)
		require.ErrorIs(t, grace, o.drainGraceErr)
		require.ErrorIs(t, grace, writeCause)
	})

	t.Run("terminal_frame_keeps_its_own_error", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		_, _ = o.handleOp(writeFailedOp{err: reported})
		done, frameErr := o.onFrame(sessionFrame{event: Event{Kind: "failure", Reason: "cli_exit", Evidence: &ExitEvidence{}}, size: 64})
		require.True(t, done)
		require.ErrorIs(t, frameErr, ErrCLIExit)
		require.Equal(t, frameErr, o.withWriteFailure(frameErr), "a terminal frame's error is returned unchanged")
		require.Equal(t, ErrLease, o.withWriteFailure(ErrLease), "a lost lease is returned unchanged")
		require.NoError(t, o.withWriteFailure(nil))
	})

	t.Run("out_of_memory_still_classifies_first", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		_, _ = o.handleOp(writeFailedOp{err: reported})
		final := o.withWriteFailure(ErrTransport)
		attributed := attributeOOM(t.Context(), t.Context(), oomReportingInstance{}, time.Second, final)
		require.ErrorIs(t, attributed, ErrOOM)
		require.ErrorIs(t, attributed, writeCause)
		require.Equal(t, ErrorCodeOOM, ErrorCodeOf(attributed))
	})

	t.Run("a_failure_while_committing_is_not_kept", func(t *testing.T) {
		o := newPhaseOwner(t, sessionCommitting)
		_, _ = o.handleOp(writeFailedOp{err: reported})
		require.Equal(t, sessionCommitting, o.state)
		require.NoError(t, o.writeFailure)
	})
}
