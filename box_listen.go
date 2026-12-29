package agenttether

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// The box's two listeners, shared by the container runner and insecure-dev:
// the loopback inference endpoint the CLI calls its model through, and the
// tool relay its MCP server connects to. Both turn what the CLI sent into a
// BoxRequest for the box loop and write the loop's reply back.

// DefaultBoxInferenceInFlight is the number of inference requests the
// listener holds at once when BoxInferenceLimit.MaxInFlight is not set.
const DefaultBoxInferenceInFlight = 8

// ErrBoxInferenceOverload reports that the inference listener turned a
// request away, without reading its body, because as many requests as it may
// hold were already being read or waiting for their reply.
var ErrBoxInferenceOverload = errors.New("agent-tether: box inference listener overloaded")

// BoxInferenceLimit bounds what the inference listener holds at once.
type BoxInferenceLimit struct {
	// MaxInFlight bounds the requests whose bodies are read or kept at the
	// same time, from inspection until the reply is written. A value below
	// one means DefaultBoxInferenceInFlight.
	MaxInFlight int
	// Rejected, when set, is called with ErrBoxInferenceOverload for each
	// request turned away at the bound. It must not block.
	Rejected func(error)
}

// BoxInferenceHandler serves the loopback inference endpoint. inspect is the
// box's check of a request (InspectInferenceRequest under its policy); the
// handler forwards the resulting event, or the fault, to the loop and writes
// the reply. A request whose client has gone still reaches the loop and waits
// for its reply, because the host has no cancel frame; only ctx ending stops
// the wait. writeTimeout, when positive, bounds the write of the reply. The
// handler holds at most DefaultBoxInferenceInFlight requests at once; see
// BoxInferenceHandlerWithLimit.
func BoxInferenceHandler(ctx context.Context, inspect func(*http.Request) (Event, string), writeTimeout time.Duration, requests chan<- BoxRequest) http.HandlerFunc {
	return BoxInferenceHandlerWithLimit(ctx, inspect, writeTimeout, BoxInferenceLimit{}, requests)
}

// BoxInferenceHandlerWithLimit is BoxInferenceHandler with a chosen bound. A
// request that arrives while limit.MaxInFlight requests are held is answered
// 503 with the connection closed before inspect runs, so its body is never
// read or kept, and limit.Rejected is told ErrBoxInferenceOverload.
func BoxInferenceHandlerWithLimit(ctx context.Context, inspect func(*http.Request) (Event, string), writeTimeout time.Duration, limit BoxInferenceLimit, requests chan<- BoxRequest) http.HandlerFunc {
	if limit.MaxInFlight < 1 {
		limit.MaxInFlight = DefaultBoxInferenceInFlight
	}
	slots := make(chan struct{}, limit.MaxInFlight)
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusServiceUnavailable)
			if limit.Rejected != nil {
				limit.Rejected(ErrBoxInferenceOverload)
			}
			return
		}
		event, fault := inspect(r)
		req := BoxRequest{Event: event, Fault: fault, Reply: make(chan BoxReply, 1)}
		select {
		case requests <- req:
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var result BoxReply
		select {
		case result = <-req.Reply:
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if result.Status >= 400 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(result.Status)
		} else if result.Denied {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
		} else if result.ContentType != "" {
			w.Header().Set("Content-Type", result.ContentType)
		} else {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		rc := http.NewResponseController(w)
		if writeTimeout > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		_, err := io.WriteString(w, result.Body)
		if err == nil {
			err = rc.Flush()
		}
		if result.Delivered != nil {
			result.Delivered <- err
		}
	}
}

// BoxToolRelay is the tool relay listener's configuration.
type BoxToolRelay struct {
	// Token is the per-attempt secret every connection must send as its
	// first line; connections are then accepted from loopback TCP peers only.
	Token string
	// Unauthenticated states that the relay takes no token, as insecure-dev's
	// does. A relay with neither a token nor this serves nothing, so a
	// missing token cannot open the relay by accident.
	Unauthenticated bool
	// Tools are the host tools the relay lists and accepts calls for.
	Tools []Definition
	// MaxFrame bounds one JSON-RPC request.
	MaxFrame int
	// MaxSlots bounds concurrent connections; the minimum is 8.
	MaxSlots int
}

// ServeBoxTools accepts tool relay connections until ctx is cancelled or the
// listener closes, and waits for in-flight handlers before returning. Each
// connection carries one MCP JSON-RPC request; a tools/call is forwarded to
// the box loop on requests. Connections beyond MaxSlots are closed.
func ServeBoxTools(ctx context.Context, listener net.Listener, relay BoxToolRelay, requests chan<- BoxRequest) {
	stopListen := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListen()
	if (relay.Token == "") != relay.Unauthenticated {
		return
	}
	if relay.MaxSlots < 8 {
		relay.MaxSlots = 8
	}
	if relay.MaxFrame == 0 {
		relay.MaxFrame = DefaultMaxFrame
	}
	slots := make(chan struct{}, relay.MaxSlots)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		if relay.Token != "" && !isLoopbackTCPPeer(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				serveBoxTool(ctx, conn, relay, requests)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func isLoopbackTCPPeer(addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP == nil {
		return false
	}
	ip4 := tcpAddr.IP.To4()
	return ip4 != nil && ip4.IsLoopback()
}

// serveBoxTool authenticates one relay connection with the token line when
// the relay has a token, then serves a single MCP JSON-RPC request on it.
func serveBoxTool(ctx context.Context, conn net.Conn, relay BoxToolRelay, requests chan<- BoxRequest) {
	defer conn.Close()
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, relay.MaxFrame+1)
	if (relay.Token == "") != relay.Unauthenticated {
		return
	}
	if relay.Token != "" {
		authLine, err := reader.ReadSlice('\n')
		if err != nil || len(authLine) != len(relay.Token)+1 || authLine[len(authLine)-1] != '\n' {
			return
		}
		if subtle.ConstantTimeCompare(authLine[:len(relay.Token)], []byte(relay.Token)) != 1 {
			return
		}
	}
	ServeBoxToolRPC(ctx, conn, reader, relay.Tools, relay.MaxFrame, requests)
}

// ServeBoxToolRPC serves one MCP JSON-RPC request from an already
// authenticated relay connection, forwarding a tools/call to the box loop.
func ServeBoxToolRPC(ctx context.Context, conn net.Conn, reader *bufio.Reader, tools []Definition, maxFrame int, requests chan<- BoxRequest) {
	ServeToolRPC(conn, reader, tools, maxFrame, func(event Event, fault string) (ToolRPCAnswer, bool) {
		r := BoxRequest{Event: event, Fault: fault, Reply: make(chan BoxReply, 1)}
		select {
		case requests <- r:
		case <-ctx.Done():
			return ToolRPCAnswer{}, false
		}
		var answer BoxReply
		select {
		case answer = <-r.Reply:
		case <-ctx.Done():
			return ToolRPCAnswer{}, false
		}
		out := ToolRPCAnswer{Body: answer.Body, IsError: answer.IsError, Delivered: answer.Delivered}
		if answer.Denied || answer.Status >= 400 {
			out.Refused = true
			if !answer.Denied {
				out.RefusalMessage = answer.Body
			}
		}
		return out, true
	})
}
