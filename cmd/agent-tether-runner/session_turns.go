package main

import (
	"errors"
	"slices"

	tether "github.com/airheartdev/agent-tether"
)

var (
	errMessageQueueFull = errors.New("buffered turn-boundary message queue full")
	// errTurnOutcomeQueueFull reports that more turns ended while a request
	// was open than the runner holds outcomes for. It ends the session.
	errTurnOutcomeQueueFull = errors.New("unreported turn outcome queue full")
)

const defaultTurnQueueItems = 64

// turnQueueLimits bounds each queue of host messages that wait for the CLI.
type turnQueueLimits struct{ items, bytes int }

func partsByteSize(parts []string) int {
	total := 64
	for _, p := range parts {
		total += len(p) + 16
	}
	return total
}

// sessionTurnState gates CleanTurnBoundary host messages on confirmed CLI turn
// completion rather than transient zero-pending-request windows, with bounded
// buffered item and byte capacities, and holds the outcome of every turn the
// CLI confirmed as ended until the host has been told of it.
type sessionTurnState struct {
	turnActive    bool
	maxItems      int
	maxBytes      int
	bufferedBytes int
	buffered      []tether.Response
	// lastMsgID is the highest message id sent to the CLI (see Delivered), and
	// delivered holds the ones above reportedID as ascending ranges. A steer
	// overtakes buffered messages, so an id between two ranges may not have
	// been sent. A range ends only at a buffered message, so there are no more
	// ranges than messages the runner holds.
	lastMsgID int
	delivered []idRange
	// firstUnwritten returns the lowest id that was handed to the CLI's stdin and
	// not written, or zero. No report names it or a later one.
	firstUnwritten func() int
	// ended holds the outcomes of ended turns, oldest first. It is the only
	// place an outcome waits, for either CLI. confirm puts one in when the CLI
	// confirms it, and takeReports is the only way out.
	ended []turnReport
	// openEnded reports that the driver is still finding out which messages
	// the newest ended turn had, and what follows it.
	openEnded bool
	// reportedID is the highest message id any turn report has carried. A
	// report never goes below it: the host refuses an id that moves back.
	reportedID int
}

// idRange is every host message id from first to last.
type idRange struct{ first, last int }

// turnReport is a turn outcome and the last message id the turn had seen.
type turnReport struct {
	lastID int
	status tether.TurnStatus
}

// boundary is what the loop does after a turn event: it writes the reports in
// order and then hands next, if set, to the CLI.
type boundary struct {
	reports []turnReport
	next    *tether.Response
}

func newSessionTurnStateWithLimits(initialTurnActive bool, maxItems, maxBytes int) *sessionTurnState {
	if maxItems < 1 {
		maxItems = 1
	}
	return &sessionTurnState{
		turnActive: initialTurnActive,
		maxItems:   maxItems,
		maxBytes:   maxBytes,
	}
}

// OnTurnStep applies what one line of CLI output said about turns.
func (s *sessionTurnState) OnTurnStep(step turnStep, pendingCount int) (boundary, error) {
	if err := s.confirm(step); err != nil {
		return boundary{}, err
	}
	switch step.follows {
	case followedByTurn:
		// The CLI stays in a turn, so no buffered message is released.
		return boundary{reports: s.reportsBeforeNextTurn()}, nil
	case followedByBoundary:
		s.turnActive = false
		return s.atRest(pendingCount), nil
	}
	return boundary{}, nil
}

// OnRequestFinished is called when a request the CLI made has settled.
func (s *sessionTurnState) OnRequestFinished(pendingCount int) boundary {
	return s.atRest(pendingCount)
}

// OnHostMessage buffers a message that has to wait for a turn boundary. Any
// other message goes to the CLI at once; if it starts the next turn, the
// unsuccessful turns before it are reported first.
func (s *sessionTurnState) OnHostMessage(msg tether.Response, pendingCount int) (boundary, error) {
	if msg.CleanTurnBoundary && (s.turnActive || pendingCount > 0 || len(s.buffered) > 0) {
		sz := partsByteSize(msg.Parts)
		if len(s.buffered) >= s.maxItems || (s.maxBytes > 0 && s.bufferedBytes+sz > s.maxBytes) {
			return boundary{}, errMessageQueueFull
		}
		s.buffered = append(s.buffered, msg)
		s.bufferedBytes += sz
		return boundary{}, nil
	}
	b := boundary{next: &msg}
	if !s.turnActive {
		b.reports = s.reportsBeforeNextTurn()
	}
	s.turnActive = true
	return b, nil
}

// OnTurnStepAtEnd applies a line of CLI output read after the session ended.
// Nothing is released, because the session no longer writes to the CLI, and
// every outcome whose messages are known is reported.
func (s *sessionTurnState) OnTurnStepAtEnd(step turnStep) []turnReport {
	// Beyond the bound the outcome is held all the same, and it is reported
	// here.
	_ = s.confirm(step)
	if step.follows == followedByBoundary {
		s.turnActive = false
	}
	if s.openEnded {
		return nil
	}
	return s.takeReports(len(s.ended), true)
}

// TakeAll returns every outcome that is still held. The loop empties the
// state with it when the session ends, since nothing that would have released
// them can follow.
func (s *sessionTurnState) TakeAll() []turnReport { return s.takeReports(len(s.ended), true) }

// confirm records a turn the CLI confirmed as ended, and which messages the
// newest ended turn had, as far as the driver knows by now.
//
// A completed turn after another completed one extends it, because one report
// covers both. An unsuccessful one always has an entry of its own. Reaching
// the bound is an error, and the outcome is held even then, so the session
// that ends for it still reports it.
func (s *sessionTurnState) confirm(step turnStep) error {
	if step.outcome != "" {
		if n := len(s.ended); n > 0 && s.ended[n-1].status == tether.TurnCompleted && step.outcome == tether.TurnCompleted {
			s.ended = s.ended[:n-1]
		}
		s.ended = append(s.ended, turnReport{status: step.outcome})
	}
	if step.follows != nothingYet && len(s.ended) > 0 {
		s.openEnded = step.follows == notKnownYet
		// The turn never had the message that starts the next one, so its
		// report stays below that message.
		s.ended[len(s.ended)-1].lastID = s.deliveredBelow(step.nextMsgID)
	}
	if len(s.ended) > s.maxItems {
		return errTurnOutcomeQueueFull
	}
	return nil
}

// atRest decides what follows once the CLI is in no turn and has no request
// open: the next buffered message, or a report that the session is idle.
func (s *sessionTurnState) atRest(pendingCount int) boundary {
	if s.turnActive || pendingCount > 0 {
		return boundary{}
	}
	if len(s.buffered) == 0 {
		return boundary{reports: s.takeReports(len(s.ended), false)}
	}
	next := s.buffered[0]
	// A steer may have overtaken the buffered message and raised the
	// delivered high-water mark past it. The reports cover only messages the
	// CLI had before this boundary, so they stay below next.ID.
	for i := range s.ended {
		s.ended[i].lastID = min(s.ended[i].lastID, s.deliveredBelow(next.ID))
	}
	s.buffered[0] = tether.Response{}
	s.buffered = s.buffered[1:]
	s.bufferedBytes -= partsByteSize(next.Parts)
	if len(s.buffered) == 0 {
		s.buffered = nil
		s.bufferedBytes = 0
	}
	b := boundary{reports: s.reportsBeforeNextTurn(), next: &next}
	s.turnActive = true
	return b
}

// reportsBeforeNextTurn takes the outcomes due before another turn starts,
// which is up to the last unsuccessful one. A completed turn after it stays:
// the report of the next turn covers it, and if the session ends before that
// report, TakeAll reports it.
func (s *sessionTurnState) reportsBeforeNextTurn() []turnReport {
	due := 0
	for i, r := range s.ended {
		if r.status != tether.TurnCompleted {
			due = i + 1
		}
	}
	return s.takeReports(due, false)
}

// takeReports removes the n oldest outcomes and returns the reports for them.
// A completed turn followed by another of the n is covered by that one's
// report, unless each is asked for.
func (s *sessionTurnState) takeReports(n int, each bool) []turnReport {
	var out []turnReport
	// A message can be lost after the turn that was thought to have it ended.
	sent := s.deliveredBelow(0)
	for i, r := range s.ended[:n] {
		if r.status == tether.TurnCompleted && i < n-1 && !each {
			continue
		}
		s.reportedID = max(s.reportedID, min(r.lastID, sent))
		out = append(out, turnReport{lastID: s.reportedID, status: r.status})
	}
	s.delivered = slices.DeleteFunc(s.delivered, func(r idRange) bool { return r.last <= s.reportedID })
	if s.ended = s.ended[n:]; len(s.ended) == 0 {
		s.ended, s.openEnded = nil, false
	}
	return out
}

// Delivered records that a frame carrying host message id went to the CLI.
// Zero is a frame that carries none.
func (s *sessionTurnState) Delivered(id int) {
	if id == 0 {
		return
	}
	s.lastMsgID = max(s.lastMsgID, id)
	if id <= s.reportedID {
		return
	}
	// at is the first range that id is in, extends or comes before.
	at := slices.IndexFunc(s.delivered, func(r idRange) bool { return id <= r.last+1 })
	switch {
	case at < 0:
		s.delivered = append(s.delivered, idRange{id, id})
		return
	case id < s.delivered[at].first-1:
		s.delivered = slices.Insert(s.delivered, at, idRange{id, id})
		return
	}
	r := &s.delivered[at]
	r.first, r.last = min(r.first, id), max(r.last, id)
	if at+1 < len(s.delivered) && s.delivered[at+1].first == r.last+1 {
		r.last = s.delivered[at+1].last
		s.delivered = slices.Delete(s.delivered, at+1, at+2)
	}
}

// deliveredBelow returns the highest message id below limit, or of all when
// limit is zero, up to which every message was sent to the CLI. So it is below
// one that was lost on the way, was never queued or still waits for a turn
// boundary. It is never below reportedID.
func (s *sessionTurnState) deliveredBelow(limit int) int {
	if s.firstUnwritten != nil {
		if lost := s.firstUnwritten(); lost > 0 && (limit == 0 || lost < limit) {
			limit = lost
		}
	}
	highest := s.reportedID
	if len(s.delivered) > 0 && s.delivered[0].first <= highest+1 {
		highest = s.delivered[0].last
	}
	if limit > 0 {
		highest = min(highest, limit-1)
	}
	return max(highest, s.reportedID)
}

// makeTurnIdleEvent constructs a runner turn_idle event with an explicit
// status (TurnReady for empty-session readiness, or TurnCompleted/TurnFailed/
// TurnInterrupted for a completed CLI turn).
func makeTurnIdleEvent(lastID int, status tether.TurnStatus) tether.Event {
	lm := lastID
	zero := 0
	return tether.Event{
		Kind:          "turn_idle",
		LastMessageID: &lm,
		Active:        &zero,
		Status:        string(status),
	}
}
