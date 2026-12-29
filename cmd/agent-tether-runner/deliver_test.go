package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	"github.com/stretchr/testify/require"
)

func TestDeliverCancelsWhenBridgeContextCancelsBeforeAck(t *testing.T) {
	bctx, bcancel := context.WithCancel(context.Background())
	bcancel()

	req := request{
		Event:    tether.Event{Kind: "tool", Name: "lookup", Provenance: &tether.ToolProvenance{ModelCallID: "c1", ProgramID: "p1"}},
		Reply:    make(chan response, 1),
		Canceled: bctx.Done(),
	}
	start := time.Now()
	err := tether.DeliverBoxReply(req, response{Body: `"ok"`, Denied: false, IsError: false}, time.Second)
	require.ErrorIs(t, err, tether.ErrBoxRequestCanceled)
	require.Less(t, time.Since(start), 200*time.Millisecond)
	require.True(t, errors.Is(err, tether.ErrBoxRequestCanceled))
}

func TestDeliverCancelsWhenBridgeContextCancelsWhileWaitingForAck(t *testing.T) {
	bctx, bcancel := context.WithCancel(context.Background())
	req := request{
		Event:    tether.Event{Kind: "tool", Name: "lookup", Provenance: &tether.ToolProvenance{ModelCallID: "c1", ProgramID: "p1"}},
		Reply:    make(chan response, 1),
		Canceled: bctx.Done(),
	}

	go func() {
		time.Sleep(25 * time.Millisecond)
		bcancel()
	}()

	start := time.Now()
	err := tether.DeliverBoxReply(req, response{Body: `"ok"`, Denied: false, IsError: false}, time.Second)
	require.ErrorIs(t, err, tether.ErrBoxRequestCanceled)
	require.Less(t, time.Since(start), 250*time.Millisecond)
}

func TestDeliverCompletesNormallyWhenAcknowledged(t *testing.T) {
	bctx, bcancel := context.WithCancel(context.Background())
	defer bcancel()
	req := request{
		Reply:    make(chan response, 1),
		Canceled: bctx.Done(),
	}
	go func() {
		ans := <-req.Reply
		if ans.Delivered != nil {
			ans.Delivered <- nil
		}
	}()
	require.NoError(t, tether.DeliverBoxReply(req, response{Body: `"ok"`, Denied: false, IsError: false}, time.Second))
}

func TestDeliverTimesOutWithoutCancellation(t *testing.T) {
	req := request{
		Reply: make(chan response, 1),
	}
	err := tether.DeliverBoxReply(req, response{Body: `"ok"`, Denied: false, IsError: false}, 30*time.Millisecond)
	require.ErrorIs(t, err, tether.ErrTransport)
	require.False(t, errors.Is(err, tether.ErrBoxRequestCanceled))
}

func TestPrepareProgramToolEventRejectsOversizedWithoutAdvancingID(t *testing.T) {
	id := 2
	prov := &tether.ToolProvenance{
		ModelCallID: "model_call_0123456789abcdef",
		ProgramID:   "prog_0123456789abcdef",
	}

	// Craft arguments that fit MaxFrame WITHOUT provenance, but exceed MaxFrame
	// once provenance and event ID are encoded.
	baseEvent := tether.Event{
		Kind: "tool",
		ID:   1,
		Name: "lookup",
		Body: json.RawMessage(`{"s":""}`),
	}
	baseRaw, err := json.Marshal(baseEvent)
	require.NoError(t, err)
	// Leave 20 bytes of margin without provenance; provenance adds > 70 bytes.
	fillLen := tether.MaxFrame - len(baseRaw) - 20
	borderlineArgs := json.RawMessage(fmt.Sprintf(`{"s":"%s"}`, strings.Repeat("x", fillLen)))

	withoutProvRaw, err := json.Marshal(tether.Event{
		Kind: "tool",
		ID:   1,
		Name: "lookup",
		Body: borderlineArgs,
	})
	require.NoError(t, err)
	require.LessOrEqual(t, len(withoutProvRaw), tether.MaxFrame, "precondition: must fit without provenance")

	oversizedReq := tether.Event{
		Kind:       "tool",
		Name:       "lookup",
		Body:       borderlineArgs,
		Provenance: prov,
	}
	raw, nextID, err := tether.PrepareProgramToolEvent(oversizedReq, id, tether.DefaultMaxFrame)
	require.ErrorIs(t, err, tether.ErrSize)
	require.Nil(t, raw)
	require.Equal(t, id, nextID, "rejected bridge event must not advance runner sequence ID")

	// Also verify JSON-escaped expansion ('<' -> '\u003c') is rejected without advancing ID.
	escapedReq := tether.Event{
		Kind:       "tool",
		Name:       "lookup",
		Body:       json.RawMessage(fmt.Sprintf(`{"s":"%s"}`, strings.Repeat("<", 60<<10))),
		Provenance: prov,
	}
	raw, nextID, err = tether.PrepareProgramToolEvent(escapedReq, id, tether.DefaultMaxFrame)
	require.ErrorIs(t, err, tether.ErrSize)
	require.Nil(t, raw)
	require.Equal(t, id, nextID)

	// Next valid event receives id+1 with no gap.
	validReq := tether.Event{
		Kind:       "tool",
		Name:       "lookup",
		Body:       json.RawMessage(`{"topic":"France"}`),
		Provenance: prov,
	}
	raw, nextID, err = tether.PrepareProgramToolEvent(validReq, id, tether.DefaultMaxFrame)
	require.NoError(t, err)
	require.Equal(t, id+1, nextID)
	require.LessOrEqual(t, len(raw), tether.MaxFrame)

	var decoded tether.Event
	require.NoError(t, tether.StrictDecode(raw, &decoded))
	require.Equal(t, id+1, decoded.ID)
	require.Equal(t, "lookup", decoded.Name)
	require.Equal(t, prov, decoded.Provenance)
}

func TestDeliverErrorReportsRecoverableMessageAndRespectsCancel(t *testing.T) {
	bctx, bcancel := context.WithCancel(context.Background())
	defer bcancel()
	req := request{
		Reply:    make(chan response, 1),
		Canceled: bctx.Done(),
	}
	var got response
	done := make(chan struct{})
	go func() {
		defer close(done)
		got = <-req.Reply
		if got.Delivered != nil {
			got.Delivered <- nil
		}
	}()
	require.NoError(t, tether.DeliverBoxReply(req, response{Denied: true, ErrMsg: "tool request exceeds frame limit"}, time.Second))
	<-done
	require.True(t, got.Denied)
	require.Equal(t, "tool request exceeds frame limit", got.ErrMsg)
}

func TestResolveBridgeResponsePropagatesIsError(t *testing.T) {
	t.Run("ok_result", func(t *testing.T) {
		body, err := resolveBridgeResponse(response{Body: "Paris"})
		require.NoError(t, err)
		require.Equal(t, "Paris", body)
	})

	t.Run("is_error_with_message", func(t *testing.T) {
		body, err := resolveBridgeResponse(response{Body: "record missing", IsError: true})
		require.EqualError(t, err, "record missing")
		require.Empty(t, body)
	})

	t.Run("is_error_with_empty_body", func(t *testing.T) {
		body, err := resolveBridgeResponse(response{Body: "", IsError: true})
		require.EqualError(t, err, "host tool returned error")
		require.Empty(t, body)
	})

	t.Run("denied_with_message", func(t *testing.T) {
		body, err := resolveBridgeResponse(response{Denied: true, ErrMsg: "tool request exceeds frame limit"})
		require.EqualError(t, err, "tool request exceeds frame limit")
		require.Empty(t, body)
	})

	t.Run("denied_without_message", func(t *testing.T) {
		body, err := resolveBridgeResponse(response{Denied: true})
		require.EqualError(t, err, "host tool call refused")
		require.Empty(t, body)
	})

	t.Run("deliver_round_trip_with_is_error", func(t *testing.T) {
		bctx, bcancel := context.WithCancel(context.Background())
		defer bcancel()
		req := request{
			Reply:    make(chan response, 1),
			Canceled: bctx.Done(),
		}
		var resolvedBody string
		var resolvedErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			ans := <-req.Reply
			if ans.Delivered != nil {
				ans.Delivered <- nil
			}
			resolvedBody, resolvedErr = resolveBridgeResponse(ans)
		}()
		require.NoError(t, tether.DeliverBoxReply(req, response{Body: "upstream failure", Denied: false, IsError: true}, time.Second))
		<-done
		require.Empty(t, resolvedBody)
		require.EqualError(t, resolvedErr, "upstream failure")
	})
}

func TestNotifyProgramExitCancelsAndSignalsWithoutRemovingBridgeDir(t *testing.T) {
	entered := make(chan struct{})
	deliveredErr := make(chan error, 1)
	bridge, err := tether.NewProgramToolBridgeWithContext("/tmp", func(bctx context.Context, name string, args json.RawMessage) (string, error) {
		close(entered)
		req := request{
			Event:    tether.Event{Kind: "tool", Name: name, Body: args},
			Reply:    make(chan response, 1),
			Canceled: bctx.Done(),
		}
		// Simulate an in-flight delivery waiting for ack when the interpreter exits.
		go func() {
			deliveredErr <- tether.DeliverBoxReply(req, response{Body: "late", Denied: false, IsError: false}, 2*time.Second)
		}()
		<-bctx.Done()
		return "", bctx.Err()
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	// Create a nested file inside the bridge directory to verify notifyProgramExit
	// does not perform recursive directory removal.
	nestedDir := bridge.LibDir()
	_, statErr := os.Stat(nestedDir)
	require.NoError(t, statErr)

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c, err := net.Dial("unix", bridge.SocketPath())
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
		_, _ = io.ReadAll(c)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge handler did not start")
	}

	localExited := make(chan int, 1)
	notifyProgramExit(bridge, localExited, 7)

	select {
	case id := <-localExited:
		require.Equal(t, 7, id)
	case <-time.After(200 * time.Millisecond):
		t.Fatal("notifyProgramExit did not signal localExited immediately")
	}
	select {
	case err := <-deliveredErr:
		require.True(t, errors.Is(err, tether.ErrBoxRequestCanceled), "expected canceled delivery, got %v", err)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("in-flight deliver did not cancel promptly after notifyProgramExit")
	}
	<-clientDone

	// Bridge directory must still exist until Close performs filesystem cleanup.
	_, statErr = os.Stat(nestedDir)
	require.NoError(t, statErr, "notifyProgramExit must defer recursive directory removal to Close")

	require.NoError(t, bridge.Close())
	_, statErr = os.Stat(nestedDir)
	require.True(t, os.IsNotExist(statErr), "bridge.Close() must remove bridge directory")
}
