package main

import (
	"net"
	"sync"

	tether "github.com/airheartdev/agent-tether"
)

// sessionDeliverSlots is the number of reply deliveries a session loop runs
// at once for the given request concurrency.
func sessionDeliverSlots(maxConcurrency int) int {
	slots := maxConcurrency * 2
	if slots < 8 {
		slots = 8
	}
	if slots > tether.HardMaxConcurrency*2 {
		slots = tether.HardMaxConcurrency * 2
	}
	return slots
}

// requestsInFlight is the number of requests one listener may hold at once: the
// inference listener, and in a session the tool relay as well. An attempt
// (sessionConcurrency zero) has one request pending at a time and keeps the
// shared default. A session holds a request from the read of its body until its
// reply is written, so the bound is the requests the session may have pending
// plus the replies it may be delivering; only a CLI that exceeds the session's
// concurrency can reach it, and the session reports that by itself.
func requestsInFlight(sessionConcurrency int) int {
	if sessionConcurrency < 1 {
		return tether.DefaultBoxInferenceInFlight
	}
	return sessionConcurrency + sessionDeliverSlots(sessionConcurrency)
}

// inferenceConnections is the number of connections the inference listener
// keeps open for the given in-flight bound. It leaves room for idle
// keep-alive connections next to the ones carrying a request.
func inferenceConnections(inFlight int) int { return 2 * inFlight }

// limitListener bounds the connections open on a listener. A connection
// accepted beyond the bound is closed at once, before anything is read from
// it, as the tool relay closes connections beyond its slots.
type limitListener struct {
	net.Listener
	slots chan struct{}
}

func newLimitListener(inner net.Listener, maxConns int) *limitListener {
	if maxConns < 1 {
		maxConns = 1
	}
	return &limitListener{Listener: inner, slots: make(chan struct{}, maxConns)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: conn, release: func() { <-l.slots }}, nil
		default:
			_ = conn.Close()
		}
	}
}

// limitedConn gives its listener slot back when it is first closed.
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// overloadSignal carries the inference listener's overload to the session
// loop. The first rejection is kept until the loop reads it; later ones add
// nothing, because one already ends the session.
type overloadSignal chan struct{}

func newOverloadSignal() overloadSignal { return make(overloadSignal, 1) }

// rejected is the listener's BoxInferenceLimit.Rejected hook.
func (s overloadSignal) rejected(error) {
	select {
	case s <- struct{}{}:
	default:
	}
}
