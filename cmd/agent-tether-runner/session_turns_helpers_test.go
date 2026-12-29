package main

import tether "github.com/airheartdev/agent-tether"

// turnStateProbe names the pieces of a boundary for tests of the turn state.
type turnStateProbe struct {
	*sessionTurnState
	// overtaken is what the last host message caused to be reported.
	overtaken []turnReport
}

func newTurnStateProbe(initialTurnActive bool, maxItems, maxBytes int) *turnStateProbe {
	return &turnStateProbe{sessionTurnState: newSessionTurnStateWithLimits(initialTurnActive, maxItems, maxBytes)}
}

func newSessionTurnState(initialTurnActive bool) *turnStateProbe {
	return newTurnStateProbe(initialTurnActive, defaultTurnQueueItems, 4*tether.DefaultMaxFrame)
}

// last returns the message a boundary releases and its report. Tests that
// expect several reports call the turn state itself.
func (s *turnStateProbe) last(b boundary) (next *tether.Response, idle bool, lastID int, status tether.TurnStatus) {
	if b.next != nil {
		s.Delivered(b.next.ID)
	}
	n := len(b.reports)
	if n > 1 {
		panic("a boundary with several reports")
	}
	if n > 0 {
		return b.next, true, b.reports[n-1].lastID, b.reports[n-1].status
	}
	return b.next, false, s.lastMsgID, ""
}

func (s *turnStateProbe) OnHostMessage(msg tether.Response, pendingCount int) ([]tether.Response, error) {
	b, err := s.sessionTurnState.OnHostMessage(msg, pendingCount)
	s.overtaken = b.reports
	if b.next == nil {
		return nil, err
	}
	s.Delivered(b.next.ID)
	return []tether.Response{*b.next}, err
}

func (s *turnStateProbe) OnCLITurnCompletedWithStatus(pendingCount int, status tether.TurnStatus) (*tether.Response, bool, int, tether.TurnStatus) {
	b, err := s.OnTurnStep(turnEnded(status), pendingCount)
	if err != nil {
		panic(err)
	}
	return s.last(b)
}

func (s *turnStateProbe) OnRequestFinishedWithStatus(pendingCount int) (*tether.Response, bool, int, tether.TurnStatus) {
	return s.last(s.sessionTurnState.OnRequestFinished(pendingCount))
}

func (s *turnStateProbe) OnCLITurnCompleted(pendingCount int) (*tether.Response, bool, int) {
	next, idle, lastID, _ := s.OnCLITurnCompletedWithStatus(pendingCount, tether.TurnCompleted)
	return next, idle, lastID
}

func (s *turnStateProbe) OnRequestFinished(pendingCount int) (*tether.Response, bool, int) {
	next, idle, lastID, _ := s.OnRequestFinishedWithStatus(pendingCount)
	return next, idle, lastID
}
