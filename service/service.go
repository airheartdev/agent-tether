// Package service implements C1 service mode: a versioned HTTP+JSON API over a
// local Unix domain socket. All protocol verification, codec checks, G3 tool
// matching, lease enforcement, B1 seed validation, C5 usage accounting, and C7
// error classification remain in Go; clients supply only model/tool callbacks
// and lifecycle controls (pause, resume, terminate, revoke) with no provider
// credentials stored in the service (G1).
package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	tether "github.com/airheartdev/agent-tether"
)

// Default G10 retention and concurrency bounds for C1 service mode.
const (
	DefaultMaxEventItems    = 256
	DefaultMaxEventBytes    = 256 << 10 // 256 KiB per run
	MinMaxEventBytes        = 1024      // minimum per-run evidence byte ceiling preserving all mandatory terminal evidence
	DefaultMaxCompletedRuns = 64
	DefaultCompletedRunTTL  = 5 * time.Minute
	DefaultMaxRetainedBytes = 16 << 20 // 16 MiB across completed runs
	DefaultMaxActiveRuns    = 64
)

// Options configures a C1 Unix-socket HTTP+JSON service.
type Options struct {
	SocketPath string
	// ProfileLoader replaces profile resolution. When nil, profiles come
	// from Registry (the built-in profiles when that is nil too), bound to
	// the architecture of the Docker daemon that runs them.
	// A loader must return: it is given no context, so the service can stop
	// waiting for it when the run's startup window ends (the run is refused
	// and its slot freed) but cannot stop the call itself.
	ProfileLoader    func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error)
	Registry         *tether.Registry
	MaxBodyBytes     int64
	MaxEventItems    int
	MaxEventBytes    int
	MaxCompletedRuns int
	CompletedRunTTL  time.Duration
	MaxRetainedBytes int64
	MaxActiveRuns    int
	// AllowRunc lets requests select host-kernel "runc" instead of the default
	// gVisor ("runsc") production runtime. It is the service's whole runtime
	// policy (tether.RuntimePolicy{AllowRunc: AllowRunc}): the service never
	// admits insecure-dev.
	AllowRunc bool
}

// CreateAttemptRequest starts an attempt-mode run over C1.
type CreateAttemptRequest struct {
	Profile        string        `json:"profile"`
	Runtime        string        `json:"runtime,omitempty"`
	Image          string        `json:"image"`
	TimeoutMS      int64         `json:"timeout_ms,omitempty"`
	HeartbeatMS    int64         `json:"heartbeat_ms,omitempty"`
	LeaseMS        int64         `json:"lease_ms,omitempty"`
	GraceMS        int64         `json:"grace_ms,omitempty"`
	LeaseCeilingMS int64         `json:"lease_ceiling_ms,omitempty"`
	Limits         tether.Limits `json:"limits,omitempty"`
	// IJSONToolArguments makes the service refuse, before dispatch, any tool
	// call whose arguments hold a number a float64-only JSON parser would alter.
	IJSONToolArguments bool         `json:"ijson_tool_arguments,omitempty"`
	Input              tether.Input `json:"input"`
}

// CreateSessionRequest starts an opt-in session-mode run over C1.
type CreateSessionRequest struct {
	Profile        string        `json:"profile"`
	Runtime        string        `json:"runtime,omitempty"`
	Image          string        `json:"image"`
	TimeoutMS      int64         `json:"timeout_ms,omitempty"`
	HeartbeatMS    int64         `json:"heartbeat_ms,omitempty"`
	LeaseMS        int64         `json:"lease_ms,omitempty"`
	GraceMS        int64         `json:"grace_ms,omitempty"`
	LeaseCeilingMS int64         `json:"lease_ceiling_ms,omitempty"`
	MaxPauseMS     int64         `json:"max_pause_ms,omitempty"`
	Limits         tether.Limits `json:"limits,omitempty"`
	// IJSONToolArguments: see CreateAttemptRequest.
	IJSONToolArguments bool                `json:"ijson_tool_arguments,omitempty"`
	Input              tether.SessionInput `json:"input"`
}

// CreateResponse is returned by POST /v1/attempts and POST /v1/sessions.
type CreateResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ErrorResponse carries a stable C7 CodedError over HTTP.
type ErrorResponse struct {
	Error   tether.CodedError `json:"error"`
	Message string            `json:"message,omitempty"`
}

// AttributionDTO serializes session request attribution in snake_case JSON.
type AttributionDTO struct {
	Role     tether.AgentRole `json:"role"`
	AgentID  string           `json:"agent_id,omitempty"`
	Positive bool             `json:"positive"`
}

// SessionModelRequestDTO serializes SessionModelRequest in snake_case JSON.
type SessionModelRequestDTO struct {
	RequestID    int             `json:"request_id"`
	Route        string          `json:"route"`
	Query        string          `json:"query"`
	IsTokenCount bool            `json:"is_token_count"`
	Model        string          `json:"model"`
	MaxTokens    int             `json:"max_tokens"`
	Body         json.RawMessage `json:"body"`
	Attribution  AttributionDTO  `json:"attribution"`
	Wrappers     []string        `json:"wrappers,omitempty"`
}

// IdleEventDTO serializes IdleEvent in snake_case JSON.
type IdleEventDTO struct {
	LastMessageID int               `json:"last_message_id"`
	Status        tether.TurnStatus `json:"status"`
}

// StreamEvent is one NDJSON line emitted by GET .../events.
type StreamEvent struct {
	Seq           int                     `json:"seq"`
	Type          string                  `json:"type"`
	Truncated     bool                    `json:"truncated,omitempty"`
	CallbackID    string                  `json:"callback_id,omitempty"`
	Conversation  *tether.Conversation    `json:"conversation,omitempty"`
	Request       *SessionModelRequestDTO `json:"request,omitempty"`
	Call          *tether.Call            `json:"call,omitempty"`
	Idle          *IdleEventDTO           `json:"idle,omitempty"`
	AttemptResult *tether.Result          `json:"attempt_result,omitempty"`
	SessionResult *tether.SessionResult   `json:"session_result,omitempty"`
	Error         *tether.CodedError      `json:"error,omitempty"`
}

// CallbackErrorPayload carries a sanitized host callback failure back into the
// service. Raw host exception messages stay host-side and never cross the
// client-service boundary; only closed C7 error codes and structured flags are
// accepted on the wire.
type CallbackErrorPayload struct {
	Code          tether.ErrorCode `json:"code,omitempty"`
	Interrupted   bool             `json:"interrupted,omitempty"`
	NotSent       bool             `json:"not_sent,omitempty"`
	RequestScoped bool             `json:"request_scoped,omitempty"`
	Status        int              `json:"status,omitempty"`
	Category      string           `json:"category,omitempty"`
	PublicMessage string           `json:"public_message,omitempty"`
}

var errCallbackFailed = errors.New("host callback failed")

// sessionResponseFromReply is the response a session model callback reply
// carries: its session_response, whole. Every part of a session reply has that
// one place on the wire, so nothing is reconciled here and the session's own
// checks see exactly what the host sent. It reports false when the reply
// carries no session_response.
func sessionResponseFromReply(reply CallbackReplyRequest) (tether.SessionModelResponse, bool) {
	if reply.SessionResponse == nil {
		return tether.SessionModelResponse{}, false
	}
	out := *reply.SessionResponse
	if t := bytes.TrimSpace(out.RawBody); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		out.RawBody = nil
	}
	return out, true
}

// attemptAnswerFromReply is the answer an attempt model callback reply
// carries: its answer, whole, with the usage stated inside it. It reports
// false when the reply carries no answer.
func attemptAnswerFromReply(reply CallbackReplyRequest) (tether.Answer, bool) {
	if reply.Answer == nil {
		return tether.Answer{}, false
	}
	return *reply.Answer, true
}

// validateCallbackReply refuses a reply that states a part outside its one
// place. A model reply is an answer (attempt) or a session_response (session),
// a tool reply is a tool_result, and usage and raw bodies live inside those; a
// reply with two of them, or with a top-level usage or raw_body, would need
// one copy dropped unseen.
func validateCallbackReply(req *CallbackReplyRequest) error {
	if req.Error != nil && req.Error.Code != "" && !tether.ValidErrorCode(req.Error.Code) {
		return tether.ErrInput
	}
	if len(req.RawBody) > 0 || len(req.Usage) > 0 {
		return fmt.Errorf("%w: usage and raw_body are stated inside answer or session_response", tether.ErrInput)
	}
	parts := 0
	for _, set := range []bool{req.Answer != nil, req.SessionResponse != nil, req.ToolResult != nil} {
		if set {
			parts++
		}
	}
	if parts > 1 {
		return fmt.Errorf("%w: a callback reply carries one of answer, session_response and tool_result", tether.ErrInput)
	}
	return nil
}

// replyFitsCallback refuses a reply that carries another callback's part: an
// attempt model callback takes answer, a session model callback takes
// session_response and a tool callback takes tool_result. (A reply that
// carries no part at all is a failed callback, judged by its consumer.)
func replyFitsCallback(runKind, callbackKind string, req *CallbackReplyRequest) error {
	want := "tool_result"
	if callbackKind == "model" {
		want = "answer"
		if runKind == "session" {
			want = "session_response"
		}
	}
	for part, set := range map[string]bool{"answer": req.Answer != nil, "session_response": req.SessionResponse != nil, "tool_result": req.ToolResult != nil} {
		if set && part != want {
			return fmt.Errorf("%w: a %s %s callback takes %s, not %s", tether.ErrInput, runKind, callbackKind, want, part)
		}
	}
	return nil
}

func callbackErrorSentinel(kind string, p *CallbackErrorPayload) error {
	if p == nil {
		return nil
	}
	switch p.Code {
	case "":
		if p.Interrupted && !p.RequestScoped {
			return nil
		}
		if p.NotSent && !p.RequestScoped {
			return nil
		}
		if kind == "tool" {
			return tether.ErrTool
		}
		return tether.ErrProvider
	case tether.ErrorCodeModelError:
		return tether.ErrProvider
	case tether.ErrorCodeToolRefused:
		return tether.ErrTool
	case tether.ErrorCodeTimeout:
		return context.DeadlineExceeded
	case tether.ErrorCodeRevoked:
		return tether.ErrRevoked
	case tether.ErrorCodeLeaseExpired:
		return tether.ErrLease
	case tether.ErrorCodeLimitExceeded:
		return tether.ErrLimit
	case tether.ErrorCodeConfig:
		return tether.ErrConfig
	case tether.ErrorCodeCheckFailed:
		return tether.ErrRequest
	case tether.ErrorCodeOOM:
		return tether.ErrOOM
	case tether.ErrorCodeSandbox:
		return tether.ErrSandbox
	case tether.ErrorCodeSessionClosed:
		return tether.ErrSessionClosed
	case tether.ErrorCodeQueueFull:
		return tether.ErrQueueFull
	case tether.ErrorCodeInternal:
		return errCallbackFailed
	default:
		if kind == "tool" {
			return tether.ErrTool
		}
		return tether.ErrProvider
	}
}

// CallbackReplyRequest answers a model_callback or tool_callback by callback_id.
type CallbackReplyRequest struct {
	Answer          *tether.Answer               `json:"answer,omitempty"`
	SessionResponse *tether.SessionModelResponse `json:"session_response,omitempty"`
	// RawBody and Usage are not accepted at the top level; they are decoded
	// only so validateCallbackReply can refuse them instead of dropping them.
	RawBody    json.RawMessage       `json:"raw_body,omitempty"`
	Usage      json.RawMessage       `json:"usage,omitempty"`
	ToolResult *tether.ToolResult    `json:"tool_result,omitempty"`
	Error      *CallbackErrorPayload `json:"error,omitempty"`
}

// SendMessageRequest delivers a host message into a running session.
type SendMessageRequest struct {
	Parts             []string `json:"parts"`
	CleanTurnBoundary bool     `json:"clean_turn_boundary,omitempty"`
}

// SendMessageResponse returns the monotonic message ID assigned by Go.
type SendMessageResponse struct {
	MessageID int `json:"message_id"`
}

// TerminateRequest requests clean session shutdown.
type TerminateRequest struct {
	Reason tether.ShutdownReason `json:"reason,omitempty"`
}

// StatusResponse is returned by GET /v1/attempts/{id}, GET /v1/sessions/{id},
// and POST /v1/sessions/{id}/terminate.
type StatusResponse struct {
	ID            string                `json:"id"`
	Status        string                `json:"status"`
	Truncated     bool                  `json:"truncated,omitempty"`
	AttemptResult *tether.Result        `json:"attempt_result,omitempty"`
	SessionResult *tether.SessionResult `json:"session_result,omitempty"`
	Error         *tether.CodedError    `json:"error,omitempty"`
}

type serviceAuthority struct {
	revoked atomic.Bool
}

func (a *serviceAuthority) revoke()         { a.revoked.Store(true) }
func (a *serviceAuthority) isRevoked() bool { return a.revoked.Load() }

func (a *serviceAuthority) Check(ctx context.Context) error {
	if a.revoked.Load() {
		return tether.ErrRevoked
	}
	return context.Cause(ctx)
}

func (a *serviceAuthority) CheckLease(ctx context.Context) error {
	if a.revoked.Load() {
		return tether.ErrRevoked
	}
	return context.Cause(ctx)
}

func (a *serviceAuthority) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	if a.revoked.Load() {
		return time.Time{}, tether.ErrRevoked
	}
	if cause := context.Cause(ctx); cause != nil {
		return time.Time{}, cause
	}
	return time.Now().Add(dur), nil
}

var errConsumerAttached = errors.New("live callback stream already has an active consumer")

type storedEvent struct {
	seq int
	raw []byte
}

type pendingCallback struct {
	id        string
	seq       int
	kind      string
	raw       []byte
	delivered bool
	claimed   bool
	reply     chan CallbackReplyRequest
	// live is the tether callback's own context. A claim is refused once it
	// ends, even before awaitCallback has removed the entry.
	live context.Context
}

// runStream separates replayable, non-executable evidence (idle, completed,
// failed) from single-consumer live callback delivery (model_callback,
// tool_callback). Completed, revoked, and already-delivered callbacks are never
// stored in the evidence log and never replayed to subsequent subscribers.
type runStream struct {
	mu               sync.Mutex
	nextSeq          int
	cbSeq            int64
	maxEvidenceItems int
	maxEvidenceBytes int
	evidenceBytes    int
	evidence         []storedEvent
	terminalEv       *storedEvent
	closed           bool
	callbacksClosed  bool
	consumerAttached bool
	pending          map[string]*pendingCallback
	pendingOrder     []string
	notify           chan struct{}
	// revoked reports whether the run's authority is revoked. A stream always
	// has one (newRunStreamWithLimits), so no callback is published, delivered
	// or claimed without asking it.
	revoked func() bool
}

// newRunStreamWithLimits builds the event stream of one run. revoked is the
// run's revocation test and is required: a stream with none would publish and
// hand out callbacks for a run that has lost its authority.
func newRunStreamWithLimits(maxItems, maxBytes int, revoked func() bool) *runStream {
	if revoked == nil {
		panic("service: run stream needs a revocation test")
	}
	if maxItems <= 0 {
		maxItems = DefaultMaxEventItems
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEventBytes
	} else if maxBytes < MinMaxEventBytes {
		maxBytes = MinMaxEventBytes
	}
	return &runStream{
		maxEvidenceItems: maxItems,
		maxEvidenceBytes: maxBytes,
		pending:          map[string]*pendingCallback{},
		notify:           make(chan struct{}),
		revoked:          revoked,
	}
}

func (s *runStream) retainedBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := int64(s.evidenceBytes)
	if s.terminalEv != nil {
		total += int64(len(s.terminalEv.raw))
	}
	return total
}

func (s *runStream) broadcastLocked() {
	ch := s.notify
	if !s.closed {
		s.notify = make(chan struct{})
	}
	close(ch)
}

func (s *runStream) removeOrderLocked(id string) {
	for i, existing := range s.pendingOrder {
		if existing == id {
			copy(s.pendingOrder[i:], s.pendingOrder[i+1:])
			s.pendingOrder[len(s.pendingOrder)-1] = ""
			s.pendingOrder = s.pendingOrder[:len(s.pendingOrder)-1]
			return
		}
	}
}

func (s *runStream) closeCallbacksLocked() {
	s.callbacksClosed = true
	for id, cb := range s.pending {
		delete(s.pending, id)
		close(cb.reply)
	}
	s.pendingOrder = nil
}

func (s *runStream) closeCallbacks() {
	s.mu.Lock()
	s.closeCallbacksLocked()
	if !s.closed {
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

func fitUTF8String(orig string, maxBytes int, tryMarshal func(string) ([]byte, error)) (string, []byte, bool) {
	if maxBytes < 0 {
		return "", nil, false
	}
	emptyRaw, err := tryMarshal("")
	if err != nil || len(emptyRaw) > maxBytes {
		return "", nil, false
	}
	hi := len(orig)
	if hi > maxBytes {
		hi = maxBytes
	}
	for hi > 0 && hi < len(orig) && !utf8.RuneStart(orig[hi]) {
		hi--
	}
	bestStr, bestRaw := "", emptyRaw
	lo := 0
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		cand := mid
		for cand > lo && cand < len(orig) && !utf8.RuneStart(orig[cand]) {
			cand--
		}
		if cand == lo {
			_, size := utf8.DecodeRuneInString(orig[lo:])
			if size <= 0 || lo+size > hi {
				break
			}
			cand = lo + size
		}
		raw, err := tryMarshal(orig[:cand])
		if err == nil && len(raw) <= maxBytes {
			bestStr = orig[:cand]
			bestRaw = raw
			lo = cand
		} else {
			hi = cand - 1
			for hi > lo && hi < len(orig) && !utf8.RuneStart(orig[hi]) {
				hi--
			}
		}
	}
	return bestStr, bestRaw, true
}

func truncateUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// compactTerminalEvent enforces maxBytes (at least MinMaxEventBytes) on
// serialized terminal StreamEvents without losing mandatory terminal evidence
// (status, C7 Error, G9 ExitEvidence, Reason, ShutdownReason, counters, and
// C5 Usage totals) by progressively stripping detail slices and truncating
// large text fields on UTF-8 rune boundaries.
func compactTerminalEvent(ev StreamEvent, maxBytes int) (StreamEvent, []byte, error) {
	if maxBytes < MinMaxEventBytes {
		maxBytes = MinMaxEventBytes
	}
	raw, err := json.Marshal(ev)
	if err == nil && len(raw) <= maxBytes {
		return ev, raw, nil
	}

	ev.Truncated = true
	if ev.AttemptResult != nil {
		cp := *ev.AttemptResult
		cp.CallUsage = nil
		ev.AttemptResult = &cp
	}
	if ev.SessionResult != nil {
		cp := *ev.SessionResult
		cp.CallUsage = nil
		cp.RequestErrors = nil
		cp.LateFaults = nil
		ev.SessionResult = &cp
	}
	if raw, err = json.Marshal(ev); err == nil && len(raw) <= maxBytes {
		return ev, raw, nil
	}

	// Level 2: UTF-8-safe prefix truncation of AttemptResult.Text while preserving
	// all G9 ExitEvidence, Reason, counters, Error, and C5 Usage totals.
	if ev.AttemptResult != nil && len(ev.AttemptResult.Text) > 0 {
		origText := ev.AttemptResult.Text
		if bestText, bestRaw, ok := fitUTF8String(origText, maxBytes, func(s string) ([]byte, error) {
			ev.AttemptResult.Text = s
			return json.Marshal(ev)
		}); ok {
			ev.AttemptResult.Text = bestText
			return ev, bestRaw, nil
		}
		ev.AttemptResult.Text = ""
	}

	// Level 3: Truncate unusually long non-standard Reason or ShutdownReason fields
	// while keeping C5 Usage totals, G9 ExitEvidence, counters, Error, and Truncated.
	if ev.AttemptResult != nil && len(ev.AttemptResult.Reason) > 32 {
		origReason := ev.AttemptResult.Reason
		if bestReason, bestRaw, ok := fitUTF8String(origReason, maxBytes, func(s string) ([]byte, error) {
			ev.AttemptResult.Reason = s
			return json.Marshal(ev)
		}); ok {
			ev.AttemptResult.Reason = bestReason
			return ev, bestRaw, nil
		}
		ev.AttemptResult.Reason = truncateUTF8Prefix(origReason, 32)
	}
	if ev.SessionResult != nil && len(ev.SessionResult.Reason) > 32 {
		origReason := ev.SessionResult.Reason
		if bestReason, bestRaw, ok := fitUTF8String(origReason, maxBytes, func(s string) ([]byte, error) {
			ev.SessionResult.Reason = s
			return json.Marshal(ev)
		}); ok {
			ev.SessionResult.Reason = bestReason
			return ev, bestRaw, nil
		}
		ev.SessionResult.Reason = truncateUTF8Prefix(origReason, 32)
	}
	if ev.SessionResult != nil && len(ev.SessionResult.ShutdownReason) > 32 {
		origShutdown := string(ev.SessionResult.ShutdownReason)
		if bestShutdown, bestRaw, ok := fitUTF8String(origShutdown, maxBytes, func(s string) ([]byte, error) {
			ev.SessionResult.ShutdownReason = tether.ShutdownReason(s)
			return json.Marshal(ev)
		}); ok {
			ev.SessionResult.ShutdownReason = tether.ShutdownReason(bestShutdown)
			return ev, bestRaw, nil
		}
		ev.SessionResult.ShutdownReason = tether.ShutdownReason(truncateUTF8Prefix(origShutdown, 32))
	}
	raw, err = json.Marshal(ev)
	return ev, raw, err
}

func (s *runStream) appendEvidence(ev StreamEvent, terminal bool) StreamEvent {
	return s.appendEvidenceWithHook(ev, terminal, nil)
}

func (s *runStream) appendEvidenceWithHook(ev StreamEvent, terminal bool, beforeBroadcast func(StreamEvent)) StreamEvent {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ev
	}
	s.nextSeq++
	ev.Seq = s.nextSeq
	var (
		raw []byte
		err error
	)
	if terminal {
		ev, raw, err = compactTerminalEvent(ev, s.maxEvidenceBytes)
		if err != nil {
			s.mu.Unlock()
			return ev
		}
		maxNonTerminalItems := s.maxEvidenceItems - 1
		if maxNonTerminalItems < 0 {
			maxNonTerminalItems = 0
		}
		if len(raw) > s.maxEvidenceBytes || maxNonTerminalItems == 0 {
			s.evidence = nil
			s.evidenceBytes = 0
		} else {
			for len(s.evidence) > 0 && (len(s.evidence) > maxNonTerminalItems || s.evidenceBytes+len(raw) > s.maxEvidenceBytes) {
				s.evidenceBytes -= len(s.evidence[0].raw)
				s.evidence = s.evidence[1:]
			}
		}
		se := storedEvent{seq: ev.Seq, raw: raw}
		s.terminalEv = &se
		s.closed = true
		s.closeCallbacksLocked()
	} else {
		raw, err = json.Marshal(ev)
		if err != nil {
			s.mu.Unlock()
			return ev
		}
		if s.maxEvidenceItems > 0 && len(raw) <= s.maxEvidenceBytes {
			for len(s.evidence) > 0 && (len(s.evidence) >= s.maxEvidenceItems || s.evidenceBytes+len(raw) > s.maxEvidenceBytes) {
				s.evidenceBytes -= len(s.evidence[0].raw)
				s.evidence = s.evidence[1:]
			}
			s.evidence = append(s.evidence, storedEvent{seq: ev.Seq, raw: raw})
			s.evidenceBytes += len(raw)
		}
	}
	if beforeBroadcast != nil {
		beforeBroadcast(ev)
	}
	s.broadcastLocked()
	s.mu.Unlock()
	return ev
}

// registerCallback publishes ev as a live callback. published, when set, runs
// before any consumer can see the callback, so accounting for it is in place
// by the time it can be claimed.
func (s *runStream) registerCallback(ctx context.Context, kind string, ev StreamEvent, published func()) (string, chan CallbackReplyRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.callbacksClosed || ctx.Err() != nil || s.revoked() {
		return "", nil, false
	}
	s.cbSeq++
	id := fmt.Sprintf("cb_%d", s.cbSeq)
	s.nextSeq++
	ev.Seq = s.nextSeq
	ev.CallbackID = id
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", nil, false
	}
	ch := make(chan CallbackReplyRequest, 1)
	s.pending[id] = &pendingCallback{
		id:    id,
		seq:   ev.Seq,
		kind:  kind,
		raw:   raw,
		reply: ch,
		live:  ctx,
	}
	s.pendingOrder = append(s.pendingOrder, id)
	if published != nil {
		published()
	}
	s.broadcastLocked()
	return id, ch, true
}

func (s *runStream) removeCallback(id string) {
	s.mu.Lock()
	delete(s.pending, id)
	s.removeOrderLocked(id)
	s.mu.Unlock()
}

// answerCallback hands a submission to the waiting tether call. Only a
// callback that the live consumer has received and whose tether call is still
// waiting can be answered; anything else is refused with ErrSessionClosed and
// left untouched, so a stray submission never takes a callback away from its
// consumer. (A claim is the permission to run a handler, not to answer: the
// consumer that received a callback may answer it without one.) fits checks the submission
// against the callback's kind; a submission that does not fit fails the
// callback, like any other body the service rejects, and returns that error.
func (s *runStream) answerCallback(id string, req CallbackReplyRequest, fits func(kind string) error) error {
	s.mu.Lock()
	cb, ok := s.pending[id]
	ok = ok && cb.delivered && cb.live.Err() == nil
	var misfit error
	if ok {
		misfit = fits(cb.kind)
		delete(s.pending, id)
		s.removeOrderLocked(id)
	}
	s.mu.Unlock()
	if !ok {
		return tether.ErrSessionClosed
	}
	if misfit != nil {
		req = CallbackReplyRequest{Error: &CallbackErrorPayload{}}
	}
	select {
	case cb.reply <- req:
	default:
	}
	return misfit
}

// failCallback fails a delivered callback on the service's own account (its
// answer could not be read, or the callback could not be written to the
// consumer). An error answer fits a callback of either kind.
func (s *runStream) failCallback(id string) error {
	return s.answerCallback(id, CallbackReplyRequest{Error: &CallbackErrorPayload{}}, func(string) error { return nil })
}

// claimCallback grants the single permission to run the host handler for a
// pending callback that the live consumer has received. The service refuses once the run is revoked or over, or
// the callback is already claimed or answered, so a client that claims before
// running a handler never starts one after revocation (G5).
func (s *runStream) claimCallback(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked() {
		return tether.ErrRevoked
	}
	cb, ok := s.pending[id]
	if !ok || !cb.delivered || cb.claimed || s.closed || s.callbacksClosed || cb.live.Err() != nil {
		return tether.ErrSessionClosed
	}
	cb.claimed = true
	return nil
}

func (s *runStream) nextEvidenceLocked(afterSeq int) (storedEvent, bool) {
	for _, ev := range s.evidence {
		if ev.seq > afterSeq {
			return ev, true
		}
	}
	if s.terminalEv != nil && s.terminalEv.seq > afterSeq {
		return *s.terminalEv, true
	}
	return storedEvent{}, false
}

func (s *runStream) peekUndeliveredCallbackLocked() (*pendingCallback, bool) {
	if s.callbacksClosed || s.closed || s.revoked() {
		return nil, false
	}
	for len(s.pendingOrder) > 0 {
		id := s.pendingOrder[0]
		cb, ok := s.pending[id]
		if !ok || cb.delivered || cb.live.Err() != nil {
			s.pendingOrder = s.pendingOrder[1:]
			continue
		}
		return cb, true
	}
	return nil, false
}

func writeStreamLine(w http.ResponseWriter, flusher http.Flusher, raw []byte) error {
	buf := make([]byte, len(raw)+1)
	copy(buf, raw)
	buf[len(raw)] = '\n'
	if _, err := w.Write(buf); err != nil {
		return err
	}
	// A small line fits the response buffer, so only the flush reports a
	// reader that has gone.
	if fe, ok := flusher.(interface{ FlushError() error }); ok {
		return fe.FlushError()
	}
	flusher.Flush()
	return nil
}

// stream writes a run's events as NDJSON until the run closes or the reader
// leaves. It always replays the bounded, non-executable evidence, which any
// number of observers may read. With live set it also attaches the single live
// callback consumer; completed, revoked and already-delivered callbacks are
// never replayed. It returns errConsumerAttached, before writing anything, if
// another live consumer is already attached to an active run.
func (s *runStream) stream(w http.ResponseWriter, r *http.Request, live bool) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: tether.CodedError{Code: tether.ErrorCodeInternal}, Message: "streaming unsupported"})
		return nil
	}

	attached := false
	s.mu.Lock()
	if live && !s.closed && !s.callbacksClosed {
		if s.consumerAttached {
			s.mu.Unlock()
			return errConsumerAttached
		}
		s.consumerAttached = true
		attached = true
	}
	s.mu.Unlock()

	if attached {
		defer func() {
			s.mu.Lock()
			s.consumerAttached = false
			s.mu.Unlock()
		}()
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	lastEvSeq := 0
	for {
		s.mu.Lock()
		var cb *pendingCallback
		hasCB := false
		if attached {
			cb, hasCB = s.peekUndeliveredCallbackLocked()
		}
		ev, hasEv := s.nextEvidenceLocked(lastEvSeq)

		if hasCB && (!hasEv || cb.seq < ev.seq) {
			// Delivered is set before the write: the consumer may claim the
			// instant it reads the line, and a claim that found the callback
			// undelivered would be refused and the handler skipped. Only a
			// caller that already knows the id can use the gap, and the socket
			// is the host's own.
			cb.delivered = true
			s.pendingOrder = s.pendingOrder[1:]
			raw, id := cb.raw, cb.id
			s.mu.Unlock()
			if err := writeStreamLine(w, flusher, raw); err != nil {
				// A callback is delivered at most once, so one whose write
				// failed can never reach a consumer. Fail it now instead of
				// leaving its tether call waiting for the lease to run out.
				_ = s.failCallback(id)
				return nil
			}
			continue
		}
		if hasEv {
			lastEvSeq = ev.seq
			raw := ev.raw
			s.mu.Unlock()
			if err := writeStreamLine(w, flusher, raw); err != nil {
				return nil
			}
			continue
		}
		if s.closed {
			s.mu.Unlock()
			return nil
		}
		waitCh := s.notify
		s.mu.Unlock()

		select {
		case <-waitCh:
		case <-r.Context().Done():
			return nil
		}
	}
}

// runEntry is one attempt or session served over C1.
type runEntry struct {
	kind            string // "attempt" or "session"
	id              string
	auth            *serviceAuthority
	cancel          context.CancelCauseFunc
	sess            *tether.Session // session runs only
	stream          *runStream
	ijsonToolArgs   bool
	modelDispatched atomic.Int64

	// slotHeld is the run's hold on one active-run slot. It is guarded by the
	// server's mutex and changed only by admit and releaseSlotLocked.
	slotHeld bool

	mu        sync.Mutex
	status    string
	truncated bool
	attempt   *tether.Result
	session   *tether.SessionResult
	coded     *tether.CodedError
	done      chan struct{}
}

func (s *Server) newRunEntry(kind, idPrefix string, cancel context.CancelCauseFunc, ijson bool) *runEntry {
	auth := &serviceAuthority{}
	return &runEntry{
		kind:          kind,
		id:            randomID(idPrefix),
		auth:          auth,
		cancel:        cancel,
		stream:        newRunStreamWithLimits(s.maxEventItems, s.maxEventBytes, auth.isRevoked),
		ijsonToolArgs: ijson,
		status:        "running",
		done:          make(chan struct{}),
	}
}

func (e *runEntry) observedModelCalls() int {
	n := int(e.modelDispatched.Load())
	e.mu.Lock()
	if e.attempt != nil && e.attempt.ModelCalls > n {
		n = e.attempt.ModelCalls
	}
	if e.session != nil && e.session.ModelCalls > n {
		n = e.session.ModelCalls
	}
	if e.coded != nil && !e.coded.NotSent && n == 0 {
		n = 1
	}
	e.mu.Unlock()
	return n
}

func (e *runEntry) statusResponse() StatusResponse {
	e.mu.Lock()
	defer e.mu.Unlock()
	return StatusResponse{
		ID:            e.id,
		Status:        e.status,
		Truncated:     e.truncated,
		AttemptResult: e.attempt,
		SessionResult: e.session,
		Error:         e.coded,
	}
}

func (e *runEntry) revoke() {
	e.auth.revoke()
	e.cancel(tether.ErrRevoked)
	e.stream.closeCallbacks()
}

// awaitCallback is the one bridge from a tether port call to a host callback,
// for both run kinds and both callback kinds. It publishes ev as a live
// callback and waits for the client's reply. answered is false when the
// client reported a failure or no reply will come; fault then says which.
func (e *runEntry) awaitCallback(ctx context.Context, kind string, ev StreamEvent) (reply CallbackReplyRequest, fault tether.SessionCallbackError, answered bool) {
	interrupted := tether.SessionCallbackError{Interrupted: true}
	// A model callback counts as dispatched from the moment a client can
	// claim it: a claimed call may already be with the provider.
	var dispatched func()
	if kind == "model" {
		dispatched = func() { e.modelDispatched.Add(1) }
	}
	cbID, ch, ok := e.stream.registerCallback(ctx, kind, ev, dispatched)
	if !ok {
		return reply, interrupted, false
	}
	defer e.stream.removeCallback(cbID)
	select {
	case reply, open := <-ch:
		if !open {
			return reply, interrupted, false
		}
		if p := reply.Error; p != nil {
			return reply, tether.SessionCallbackError{
				Independent:   callbackErrorSentinel(kind, p),
				Interrupted:   p.Interrupted,
				NotSent:       p.NotSent,
				RequestScoped: p.RequestScoped,
				Status:        p.Status,
				Category:      p.Category,
				PublicMessage: p.PublicMessage,
			}, false
		}
		return reply, tether.SessionCallbackError{}, true
	case <-ctx.Done():
		return reply, interrupted, false
	}
}

// callTool bridges one authorized tool call to the host tool callback.
func (e *runEntry) callTool(ctx context.Context, call tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
	if e.ijsonToolArgs && hasLossyJSONNumber(call.Arguments) {
		// The call did not run: the model must see a tool error, not a result.
		return tether.ToolResult{Text: lossyArgumentsRefusal, IsError: true}, tether.SessionCallbackError{}
	}
	reply, fault, ok := e.awaitCallback(ctx, "tool", StreamEvent{Type: "tool_callback", Call: &call})
	if !ok {
		return tether.ToolResult{}, fault
	}
	if reply.ToolResult == nil {
		return tether.ToolResult{}, tether.SessionCallbackError{Independent: tether.ErrOutput}
	}
	return *reply.ToolResult, tether.SessionCallbackError{}
}

// attemptFault narrows a callback fault to the fields attempt mode carries.
func attemptFault(f tether.SessionCallbackError) tether.CallbackError {
	return tether.CallbackError{Independent: f.Independent, Interrupted: f.Interrupted, NotSent: f.NotSent}
}

// finish publishes the run's terminal event and retains it for status reads.
// ev carries the result; modelCalls is the count the result reports.
func (s *Server) finish(e *runEntry, ev StreamEvent, runErr error, modelCalls int) {
	e.stream.closeCallbacks()
	status := "completed"
	if runErr != nil {
		coded := tether.ClassifyError(runErr, max(modelCalls, int(e.modelDispatched.Load())))
		status = "failed"
		ev.Error = &coded
	}
	ev.Type = status
	e.stream.appendEvidenceWithHook(ev, true, func(stored StreamEvent) {
		e.mu.Lock()
		e.attempt = stored.AttemptResult
		e.session = stored.SessionResult
		e.truncated = stored.Truncated
		e.status = status
		e.coded = stored.Error
		e.mu.Unlock()
	})
	s.recordCompleted(e, e.stream.retainedBytes())
}

type completedRun struct {
	id          string
	completedAt time.Time
	retained    int64
}

// Server serves the C1 HTTP+JSON API over a local Unix socket.
type Server struct {
	socketPath       string
	socketInfo       os.FileInfo
	loader           func(ctx context.Context, id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error)
	maxBodyBytes     int64
	maxEventItems    int
	maxEventBytes    int
	maxCompletedRuns int
	completedRunTTL  time.Duration
	maxRetainedBytes int64
	maxActiveRuns    int
	runtimes         tether.RuntimePolicy
	ln               net.Listener
	httpSrv          *http.Server
	stopJanitor      chan struct{}
	janitorDone      chan struct{}

	mu   sync.Mutex
	runs map[string]*runEntry
	// launching holds sessions whose sandbox is still starting. They are not
	// in runs yet, so Close revokes them from here.
	launching      map[*runEntry]struct{}
	activeRuns     int
	completed      []completedRun
	completedBytes int64
	closed         bool
}

// New creates and starts a C1 HTTP+JSON server listening on opts.SocketPath.
func New(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.SocketPath) == "" {
		return nil, tether.ErrConfig
	}
	if opts.MaxBodyBytes < 0 || opts.MaxBodyBytes > int64(tether.HardMaxFrame) || opts.MaxEventItems < 0 ||
		opts.MaxEventBytes < 0 || (opts.MaxEventBytes > 0 && opts.MaxEventBytes < MinMaxEventBytes) ||
		opts.MaxCompletedRuns < 0 || opts.CompletedRunTTL < 0 || opts.MaxRetainedBytes < 0 || opts.MaxActiveRuns < 0 {
		return nil, tether.ErrConfig
	}
	ln, socketInfo, err := listenRestricted(opts.SocketPath)
	if err != nil {
		return nil, err
	}
	loader := tether.BuiltinForDocker
	switch {
	case opts.ProfileLoader != nil:
		custom := opts.ProfileLoader
		loader = func(_ context.Context, id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return custom(id, runtime, model, cfg)
		}
	case opts.Registry != nil:
		reg := opts.Registry
		loader = func(ctx context.Context, id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return reg.DockerProfile(ctx, id, runtime, model, cfg)
		}
	}
	maxBody := opts.MaxBodyBytes
	if maxBody == 0 {
		maxBody = int64(tether.HardMaxFrame)
	}
	maxEvItems := opts.MaxEventItems
	if maxEvItems == 0 {
		maxEvItems = DefaultMaxEventItems
	}
	maxEvBytes := opts.MaxEventBytes
	if maxEvBytes == 0 {
		maxEvBytes = DefaultMaxEventBytes
	}
	maxCompleted := opts.MaxCompletedRuns
	if maxCompleted == 0 {
		maxCompleted = DefaultMaxCompletedRuns
	}
	completedTTL := opts.CompletedRunTTL
	if completedTTL == 0 {
		completedTTL = DefaultCompletedRunTTL
	}
	maxRetained := opts.MaxRetainedBytes
	if maxRetained == 0 {
		maxRetained = DefaultMaxRetainedBytes
	}
	maxActive := opts.MaxActiveRuns
	if maxActive == 0 {
		maxActive = DefaultMaxActiveRuns
	}
	s := &Server{
		socketPath:       opts.SocketPath,
		socketInfo:       socketInfo,
		loader:           loader,
		maxBodyBytes:     maxBody,
		maxEventItems:    maxEvItems,
		maxEventBytes:    maxEvBytes,
		maxCompletedRuns: maxCompleted,
		completedRunTTL:  completedTTL,
		maxRetainedBytes: maxRetained,
		maxActiveRuns:    maxActive,
		runtimes:         tether.RuntimePolicy{AllowRunc: opts.AllowRunc},
		ln:               ln,
		stopJanitor:      make(chan struct{}),
		janitorDone:      make(chan struct{}),
		runs:             map[string]*runEntry{},
		launching:        map[*runEntry]struct{}{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleNotFound)
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/attempts", s.handleAttempts)
	mux.HandleFunc("/v1/attempts/", func(w http.ResponseWriter, r *http.Request) { s.handleRunSubroute(w, r, "attempt") })
	mux.HandleFunc("/v1/sessions", s.handleSessions)
	mux.HandleFunc("/v1/sessions/", func(w http.ResponseWriter, r *http.Request) { s.handleRunSubroute(w, r, "session") })
	s.httpSrv = &http.Server{Handler: mux}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	sweepInterval := completedTTL / 2
	if sweepInterval < 10*time.Millisecond {
		sweepInterval = 10 * time.Millisecond
	}
	if sweepInterval > 30*time.Second {
		sweepInterval = 30 * time.Second
	}
	go s.runJanitor(sweepInterval)
	return s, nil
}

func (s *Server) runJanitor(interval time.Duration) {
	defer close(s.janitorDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopJanitor:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			if !s.closed {
				s.evictCompletedLocked(now)
			}
			s.mu.Unlock()
		}
	}
}

// admit takes one active-run slot for entry, or says why it cannot: the
// service is closed (ErrSessionClosed) or full (ErrQueueFull). A launching
// run is tracked so Close can revoke it but is not routable until publish;
// any other run is routable at once. admit, publish and releaseSlotLocked are
// the only code that touches the active-run count.
func (s *Server) admit(entry *runEntry, launching bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictCompletedLocked(time.Now())
	if s.closed {
		return tether.ErrSessionClosed
	}
	if s.activeRuns >= s.maxActiveRuns {
		return tether.ErrQueueFull
	}
	s.activeRuns++
	entry.slotHeld = true
	if launching {
		s.launching[entry] = struct{}{}
	} else {
		s.runs[entry.id] = entry
	}
	return nil
}

// publish makes a launched run routable. It reports false, and gives the slot
// back, when the service closed while the run was launching.
func (s *Server) publish(entry *runEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.launching, entry)
	if s.closed {
		s.releaseSlotLocked(entry)
		return false
	}
	s.runs[entry.id] = entry
	return true
}

// abandon gives back the slot of a run that never became routable.
func (s *Server) abandon(entry *runEntry) {
	s.mu.Lock()
	s.releaseSlotLocked(entry)
	s.mu.Unlock()
}

// releaseSlotLocked gives entry's active-run slot back exactly once, however
// many paths reach it.
func (s *Server) releaseSlotLocked(entry *runEntry) {
	delete(s.launching, entry)
	if entry.slotHeld {
		entry.slotHeld = false
		s.activeRuns--
	}
}

// writeAdmissionError answers a run the service did not admit.
func writeAdmissionError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	if errors.Is(err, tether.ErrQueueFull) {
		status = http.StatusTooManyRequests
	}
	writeCodedError(w, status, err, 0)
}

func (s *Server) recordCompleted(entry *runEntry, retained int64) {
	id := entry.id
	now := time.Now()
	s.mu.Lock()
	s.releaseSlotLocked(entry)
	if s.closed {
		delete(s.runs, id)
		s.mu.Unlock()
		return
	}
	s.completed = append(s.completed, completedRun{
		id:          id,
		completedAt: now,
		retained:    retained,
	})
	s.completedBytes += retained
	s.evictCompletedLocked(now)
	s.mu.Unlock()
}

func (s *Server) evictCompletedLocked(now time.Time) {
	for len(s.completed) > 0 {
		head := s.completed[0]
		expired := now.Sub(head.completedAt) >= s.completedRunTTL
		overCount := len(s.completed) > s.maxCompletedRuns
		overBytes := s.completedBytes > s.maxRetainedBytes
		if !expired && !overCount && !overBytes {
			break
		}
		s.completed = s.completed[1:]
		s.completedBytes -= head.retained
		if s.completedBytes < 0 {
			s.completedBytes = 0
		}
		delete(s.runs, head.id)
	}
}

// SocketPath returns the listening Unix socket path.
func (s *Server) SocketPath() string { return s.socketPath }

// ErrCloseConnections reports that Close could not force the remaining HTTP
// connections shut after the graceful shutdown timed out.
var ErrCloseConnections = errors.New("close remaining service connections")

// Close revokes all active attempts/sessions, stops HTTP serving, closes any
// connection still open after the graceful shutdown window, and removes the
// Unix socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	runs := s.runs
	s.runs = map[string]*runEntry{}
	launching := s.launching
	s.launching = nil
	s.completed = nil
	s.completedBytes = 0
	s.mu.Unlock()

	close(s.stopJanitor)
	<-s.janitorDone

	for _, e := range runs {
		e.revoke()
	}
	for e := range launching {
		e.revoke()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var closeErr error
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		// A connection that never finishes its request (a stalled body, an
		// open event stream) outlives a graceful shutdown. Close forces every
		// remaining connection shut so its handler returns.
		if forceErr := s.httpSrv.Close(); forceErr != nil {
			closeErr = fmt.Errorf("%w: %w", ErrCloseConnections, forceErr)
		}
	}
	_ = s.ln.Close()
	removeOwnedSocket(s.socketPath, s.socketInfo)
	return closeErr
}

func removeOwnedSocket(path string, owner os.FileInfo) {
	if path == "" || owner == nil {
		return
	}
	cur, err := os.Lstat(path)
	if err != nil || cur.Mode()&os.ModeSocket == 0 || !os.SameFile(owner, cur) {
		return
	}
	_ = os.Remove(path)
}

func randomID(prefix string) string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return prefix + "_" + hex.EncodeToString(buf[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeCreated answers a creation request with the run's id and sends it at
// once. A client that cannot be told the id can never stream, answer or
// revoke the run, so a response that cannot be written or sent revokes it.
func writeCreated(w http.ResponseWriter, entry *runEntry) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	err := json.NewEncoder(w).Encode(CreateResponse{ID: entry.id, Status: "running"})
	if err == nil {
		err = http.NewResponseController(w).Flush()
	}
	if err != nil {
		entry.revoke()
	}
}

func writeCodedError(w http.ResponseWriter, status int, err error, modelCalls int) {
	coded := tether.ClassifyError(err, modelCalls)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	writeJSON(w, status, ErrorResponse{Error: coded, Message: msg})
}

func writeNotFound(w http.ResponseWriter, msg string, modelCalls int) {
	coded := tether.ClassifyError(tether.ErrInput, modelCalls)
	if msg == "" {
		msg = "not found"
	}
	writeJSON(w, http.StatusNotFound, ErrorResponse{Error: coded, Message: msg})
}

func writeMethodNotAllowed(w http.ResponseWriter, allow string, modelCalls int) {
	if allow != "" {
		w.Header().Set("Allow", allow)
	}
	coded := tether.ClassifyError(tether.ErrInput, modelCalls)
	writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: coded, Message: "method not allowed"})
}

// resolveProfile resolves an admitted run's profile. Resolution may ask the
// Docker daemon, so it comes after admission (a full service refuses without
// starting anything) and is bounded by the run's own context, which its
// timeout, a revoke and Close all end, and by its startup window, the initial
// lease.
//
// The bound holds for any loader: one that does not return when its context
// ends (an Options.ProfileLoader takes none) is left behind, and the run is
// refused, so a stuck loader never keeps an active-run slot.
//
// The runtime a request names is admitted here, once, under the service's
// runtime policy, and the loader receives the admitted value. A loader's
// profile is used only if it has that runtime, so a custom loader cannot answer
// with one the client did not ask for or the operator did not allow.
func (s *Server) resolveProfile(runCtx context.Context, id, runtimeName, model string, cfg tether.Config) (tether.Profile, error) {
	runtime, err := s.runtimes.Admit(runtimeName)
	if err != nil {
		return tether.Profile{}, err
	}
	ctx, cancel := context.WithTimeout(runCtx, cfg.Lease)
	defer cancel()
	type resolved struct {
		prof tether.Profile
		err  error
	}
	done := make(chan resolved, 1)
	go func() {
		prof, err := s.loader(ctx, id, runtime, model, cfg)
		done <- resolved{prof, err}
	}()
	select {
	case r := <-done:
		// A profile that arrives as the window ends is not used: the run
		// would start with a window it has already spent.
		if contextSpent(ctx) == nil {
			if r.err != nil {
				return tether.Profile{}, r.err
			}
			if got := r.prof.Runtime.Name(); got != runtime.Name() {
				return tether.Profile{}, fmt.Errorf("profile %q uses runtime %q and not the requested %q: %w: %w", id, got, runtime.Name(), tether.ErrConfig, tether.ErrRuntimePinned)
			}
			return r.prof, nil
		}
	case <-ctx.Done():
	}
	cause := context.Cause(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		return tether.Profile{}, fmt.Errorf("resolve profile %q: %w", id, cause)
	}
	return tether.Profile{}, fmt.Errorf("resolve profile %q: %w: %w", id, tether.ErrSandbox, cause)
}

// contextSpent returns why ctx can no longer be used: its cause once it has ended,
// and also once its deadline has passed even if the timer that ends it has not
// run yet. A result that arrives after the deadline is late whichever
// goroutine the scheduler ran first.
func contextSpent(ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		<-ctx.Done()
	}
	return context.Cause(ctx)
}

// revokeIfCreatorLeaves revokes a run whose creating request ends before the
// handler has answered it: that client never learns the run's id, so nothing
// could ever stream, answer or revoke it. The handler calls the returned stop
// before it answers, and defers it for the paths that answer with an error.
func revokeIfCreatorLeaves(r *http.Request, entry *runEntry) (stop func()) {
	cancel := context.AfterFunc(r.Context(), entry.revoke)
	return func() { cancel() }
}

// profileLoadStatus is the HTTP status for a profile that did not resolve: an
// unavailable sandbox is the service's condition, anything else the request's.
func profileLoadStatus(err error) int {
	if errors.Is(err, tether.ErrSandbox) {
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeNotFound(w, "route not found", 0)
}

func (s *Server) decodeBody(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, s.maxBodyBytes+1))
	if err != nil {
		return tether.ErrInput
	}
	if int64(len(body)) > s.maxBodyBytes {
		return tether.ErrSize
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	decodeLimit := int(s.maxBodyBytes)
	if decodeLimit < tether.HardMinFrame {
		decodeLimit = tether.HardMinFrame
	}
	if err := tether.StrictDecodeWithLimit(body, dst, decodeLimit); err != nil {
		if errors.Is(err, tether.ErrSize) {
			return err
		}
		return fmt.Errorf("%w: %w", tether.ErrInput, err)
	}
	return refuseNullOptions(body)
}

// refuseNullOptions refuses a request whose top-level members, or whose
// limits, are null. Decoding reads null as "not set" and the service would
// apply its default, so a client whose encoder turned a bad number into null
// (JSON has no NaN or infinity) would have its option replaced without notice.
// This is the one place that rule lives; clients send options as given.
func refuseNullOptions(body []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil // not an object; the typed decode has already judged it
	}
	isNull := func(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }
	for name, raw := range top {
		if isNull(raw) {
			return fmt.Errorf("%w: %s is null; leave an unset option out", tether.ErrInput, name)
		}
	}
	var limits map[string]json.RawMessage
	if raw, ok := top["limits"]; ok && json.Unmarshal(raw, &limits) == nil {
		for name, raw := range limits {
			if isNull(raw) {
				return fmt.Errorf("%w: limits.%s is null; leave an unset limit out", tether.ErrInput, name)
			}
		}
	}
	return nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"protocol": tether.ProtocolVersion, "status": "ok"})
}

// ErrDurationRange reports a request duration in milliseconds that is
// negative or too large to represent, which would otherwise wrap into a
// different, valid-looking duration.
var ErrDurationRange = errors.New("duration in milliseconds is out of range")

// maxDurationMS is the largest millisecond count a time.Duration can hold.
const maxDurationMS = int64(math.MaxInt64 / int64(time.Millisecond))

// msDuration converts a request field in milliseconds to a duration, refusing
// values that are negative or would overflow.
func msDuration(field string, ms int64) (time.Duration, error) {
	if ms < 0 || ms > maxDurationMS {
		return 0, fmt.Errorf("%s=%d: %w: %w", field, ms, ErrDurationRange, tether.ErrConfig)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func buildConfig(image string, heartbeatMS, leaseMS, graceMS, leaseCeilingMS, maxPauseMS int64, limits tether.Limits) (tether.Config, error) {
	cfg := tether.Config{Image: image, Limits: limits}
	for _, f := range []struct {
		name  string
		ms    int64
		dst   *time.Duration
		unset time.Duration
	}{
		{"heartbeat_ms", heartbeatMS, &cfg.Heartbeat, time.Second},
		{"lease_ms", leaseMS, &cfg.Lease, 15 * time.Second},
		{"grace_ms", graceMS, &cfg.Grace, 2 * time.Second},
		{"lease_ceiling_ms", leaseCeilingMS, &cfg.LeaseCeiling, 0},
		{"max_pause_ms", maxPauseMS, &cfg.MaxPause, 0},
	} {
		d, err := msDuration(f.name, f.ms)
		if err != nil {
			return tether.Config{}, err
		}
		if d == 0 {
			d = f.unset
		}
		*f.dst = d
	}
	return cfg, nil
}

func (s *Server) handleAttempts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost, 0)
		return
	}
	var req CreateAttemptRequest
	if err := s.decodeBody(r, &req); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	runtime := req.Runtime
	if runtime == "" {
		runtime = tether.DefaultProductionRuntime
	}
	timeout, err := msDuration("timeout_ms", req.TimeoutMS)
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	cfg, err := buildConfig(req.Image, req.HeartbeatMS, req.LeaseMS, req.GraceMS, req.LeaseCeilingMS, 0, req.Limits)
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	if err := cfg.Validate(); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	if err := req.Input.ValidateWithLimits(cfg.Limits); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), timeout)
	runCtx, cancelCause := context.WithCancelCause(timeoutCtx)
	entry := s.newRunEntry("attempt", "att", cancelCause, req.IJSONToolArguments)

	if err := s.admit(entry, true); err != nil {
		cancelCause(err)
		cancelTimeout()
		writeAdmissionError(w, err)
		return
	}
	stopCreatorWatch := revokeIfCreatorLeaves(r, entry)
	defer stopCreatorWatch()
	prof, err := s.resolveProfile(runCtx, req.Profile, runtime, req.Input.Model, cfg)
	if err != nil {
		s.abandon(entry)
		cancelCause(err)
		cancelTimeout()
		writeCodedError(w, profileLoadStatus(err), err, 0)
		return
	}

	h := tether.Host{
		Profile:   prof,
		Authority: entry.auth,
		Model: func(ctx context.Context, conv tether.Conversation) (tether.Answer, tether.CallbackError) {
			reply, fault, ok := entry.awaitCallback(ctx, "model", StreamEvent{Type: "model_callback", Conversation: &conv})
			// A failed or refused reply still hands its usage to the host,
			// which accounts every call the provider received.
			answer, stated := attemptAnswerFromReply(reply)
			if !ok {
				return tether.Answer{Usage: answer.Usage}, attemptFault(fault)
			}
			if !stated {
				return tether.Answer{}, tether.CallbackError{Independent: tether.ErrResponse}
			}
			return answer, tether.CallbackError{}
		},
	}
	if len(req.Input.Tools) > 0 {
		h.Tool = func(ctx context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
			res, fault := entry.callTool(ctx, call)
			return res, attemptFault(fault)
		}
	}

	if !s.publish(entry) {
		cancelCause(tether.ErrSessionClosed)
		cancelTimeout()
		writeCodedError(w, http.StatusServiceUnavailable, tether.ErrSessionClosed, 0)
		return
	}

	go func() {
		defer cancelTimeout()
		defer cancelCause(nil)
		defer close(entry.done)
		res, runErr := h.Run(runCtx, req.Input)
		s.finish(entry, StreamEvent{AttemptResult: &res}, runErr, res.ModelCalls)
	}()

	// From here a failed write revokes the run. The watch must be over before the
	// client can read the id: a client may hang up as soon as it has it.
	stopCreatorWatch()
	writeCreated(w, entry)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost, 0)
		return
	}
	var req CreateSessionRequest
	if err := s.decodeBody(r, &req); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	runtime := req.Runtime
	if runtime == "" {
		runtime = tether.DefaultProductionRuntime
	}
	timeout, err := msDuration("timeout_ms", req.TimeoutMS)
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	cfg, err := buildConfig(req.Image, req.HeartbeatMS, req.LeaseMS, req.GraceMS, req.LeaseCeilingMS, req.MaxPauseMS, req.Limits)
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	if err := cfg.Validate(); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	limits, err := cfg.Limits.Resolve(true)
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	if err := req.Input.ValidateWithLimit(limits.MaxFrame, limits.MaxOutputTokens); err != nil {
		writeCodedError(w, http.StatusBadRequest, err, 0)
		return
	}
	baseCtx := context.Background()
	var cancelTimeout context.CancelFunc = func() {}
	if timeout > 0 {
		baseCtx, cancelTimeout = context.WithTimeout(baseCtx, timeout)
	}
	runCtx, cancelCause := context.WithCancelCause(baseCtx)
	entry := s.newRunEntry("session", "ses", cancelCause, req.IJSONToolArguments)
	// Track the launch so Close can revoke it: the session becomes routable
	// only once its sandbox has started.
	if err := s.admit(entry, true); err != nil {
		cancelCause(nil)
		cancelTimeout()
		writeAdmissionError(w, err)
		return
	}
	stopCreatorWatch := revokeIfCreatorLeaves(r, entry)
	defer stopCreatorWatch()
	prof, err := s.resolveProfile(runCtx, req.Profile, runtime, req.Input.Model, cfg)
	if err != nil {
		s.abandon(entry)
		cancelCause(nil)
		cancelTimeout()
		writeCodedError(w, profileLoadStatus(err), err, 0)
		return
	}

	modelFn := func(ctx context.Context, mreq tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
		dto := SessionModelRequestDTO{
			RequestID:    mreq.RequestID,
			Route:        mreq.Route,
			Query:        mreq.Query,
			IsTokenCount: mreq.IsTokenCount,
			Model:        mreq.Model,
			MaxTokens:    mreq.MaxTokens,
			Body:         mreq.Body,
			Attribution: AttributionDTO{
				Role:     mreq.Attribution.Role,
				AgentID:  mreq.Attribution.AgentID,
				Positive: mreq.Attribution.Positive,
			},
			Wrappers: mreq.Wrappers,
		}
		reply, fault, ok := entry.awaitCallback(ctx, "model", StreamEvent{Type: "model_callback", Request: &dto})
		// A failed or refused reply still hands its usage to the session,
		// which accounts every call the provider received.
		resp, valid := sessionResponseFromReply(reply)
		if !ok {
			return resp, fault
		}
		if !valid {
			return resp, tether.SessionCallbackError{Independent: tether.ErrResponse}
		}
		return resp, tether.SessionCallbackError{}
	}

	var toolFn tether.SessionTool
	if len(req.Input.Tools) > 0 {
		toolFn = entry.callTool
	}

	onIdle := func(ev tether.IdleEvent) {
		entry.stream.appendEvidence(StreamEvent{
			Type: "idle",
			Idle: &IdleEventDTO{LastMessageID: ev.LastMessageID, Status: ev.Status},
		}, false)
	}

	sh := tether.SessionHost{
		Profile:   prof,
		Authority: entry.auth,
		Model:     modelFn,
		Tool:      toolFn,
		OnIdle:    onIdle,
	}
	sess, err := sh.Start(runCtx, req.Input)
	if err != nil {
		s.abandon(entry)
		cancelCause(nil)
		cancelTimeout()
		status := http.StatusBadRequest
		if tether.ErrorCodeOf(err) == tether.ErrorCodeSandbox {
			status = http.StatusServiceUnavailable
		}
		writeCodedError(w, status, err, entry.observedModelCalls())
		return
	}
	entry.sess = sess

	if !s.publish(entry) {
		entry.revoke()
		res, _ := sess.Wait()
		cancelTimeout()
		writeCodedError(w, http.StatusServiceUnavailable, tether.ErrSessionClosed, max(res.ModelCalls, entry.observedModelCalls()))
		return
	}

	go func() {
		defer cancelTimeout()
		defer cancelCause(nil)
		defer close(entry.done)
		_, _ = sess.Wait()
		// Usage and faults of callbacks that outlived the session belong to
		// its result. None waits for its client any longer, so on the finished
		// session this returns as soon as they have.
		entry.stream.closeCallbacks()
		res, runErr := sess.Shutdown(context.Background(), tether.ShutdownNoLongerNeeded)
		s.finish(entry, StreamEvent{SessionResult: &res}, runErr, res.ModelCalls)
	}()

	// From here a failed write revokes the run. The watch must be over before the
	// client can read the id: a client may hang up as soon as it has it.
	stopCreatorWatch()
	writeCreated(w, entry)
}

// handleRunSubroute serves every route under /v1/attempts/{id} and
// /v1/sessions/{id}. Status, event streams, revoke and callbacks are the same
// for both kinds; sessions add messages, pause, resume and terminate.
func (s *Server) handleRunSubroute(w http.ResponseWriter, r *http.Request, kind string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"+kind+"s/"), "/")
	if parts[0] == "" {
		writeNotFound(w, kind+" id required", 0)
		return
	}
	s.mu.Lock()
	s.evictCompletedLocked(time.Now())
	entry, ok := s.runs[parts[0]]
	s.mu.Unlock()
	if !ok || entry.kind != kind {
		// Conservative not_sent=false: an unknown ID may be an evicted run that already dispatched calls.
		writeNotFound(w, kind+" not found", 1)
		return
	}
	// allow reports whether the request uses the route's one method.
	allow := func(method string) bool {
		if r.Method != method {
			writeMethodNotAllowed(w, method, entry.observedModelCalls())
			return false
		}
		return true
	}
	route := ""
	if len(parts) == 2 {
		route = parts[1]
	}
	switch {
	case len(parts) == 1:
		if allow(http.MethodGet) {
			writeJSON(w, http.StatusOK, entry.statusResponse())
		}
	case route == "events":
		if !allow(http.MethodGet) {
			return
		}
		switch r.URL.Query().Get("mode") {
		case "", "live":
			if err := entry.stream.stream(w, r, true); errors.Is(err, errConsumerAttached) {
				writeCodedError(w, http.StatusConflict, tether.ErrConcurrent, entry.observedModelCalls())
			}
		case "evidence":
			_ = entry.stream.stream(w, r, false)
		default:
			writeCodedError(w, http.StatusBadRequest, tether.ErrInput, entry.observedModelCalls())
		}
	case route == "evidence":
		if allow(http.MethodGet) {
			_ = entry.stream.stream(w, r, false)
		}
	case route == "revoke":
		if allow(http.MethodPost) {
			entry.revoke()
			writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
		}
	case (len(parts) == 3 || len(parts) == 4) && parts[1] == "callbacks" && parts[2] != "" && (len(parts) == 3 || parts[3] == "claim"):
		if allow(http.MethodPost) {
			s.handleCallback(w, r, entry, parts[2], len(parts) == 4)
		}
	case kind == "session" && (route == "messages" || route == "pause" || route == "resume" || route == "terminate"):
		if allow(http.MethodPost) {
			s.handleSessionControl(w, r, entry, route)
		}
	default:
		// There is no /cancel route.
		writeNotFound(w, kind+" subroute not found", entry.observedModelCalls())
	}
}

func (s *Server) handleSessionControl(w http.ResponseWriter, r *http.Request, entry *runEntry, route string) {
	switch route {
	case "messages":
		var mreq SendMessageRequest
		if err := s.decodeBody(r, &mreq); err != nil {
			writeCodedError(w, http.StatusBadRequest, err, entry.observedModelCalls())
			return
		}
		msgID, err := entry.sess.SendMessage(r.Context(), tether.Message{
			Parts:             mreq.Parts,
			CleanTurnBoundary: mreq.CleanTurnBoundary,
		})
		if err != nil {
			status := http.StatusConflict
			switch tether.ErrorCodeOf(err) {
			case tether.ErrorCodeConfig:
				status = http.StatusBadRequest
			case tether.ErrorCodeQueueFull:
				status = http.StatusTooManyRequests
			}
			writeCodedError(w, status, err, entry.observedModelCalls())
			return
		}
		writeJSON(w, http.StatusOK, SendMessageResponse{MessageID: msgID})
	case "pause", "resume":
		op := entry.sess.Pause
		if route == "resume" {
			op = entry.sess.Resume
		}
		if err := op(); err != nil {
			writeCodedError(w, http.StatusConflict, err, entry.observedModelCalls())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"paused": route == "pause"})
	case "terminate":
		var treq TerminateRequest
		if err := s.decodeBody(r, &treq); err != nil {
			writeCodedError(w, http.StatusBadRequest, err, entry.observedModelCalls())
			return
		}
		if treq.Reason != "" && !treq.Reason.Valid() {
			writeCodedError(w, http.StatusBadRequest, fmt.Errorf("shutdown reason: %w", tether.ErrConfig), entry.observedModelCalls())
			return
		}
		var res tether.SessionResult
		var err error
		if treq.Reason == "" {
			res, err = entry.sess.Terminate(r.Context())
		} else {
			res, err = entry.sess.Shutdown(r.Context(), treq.Reason)
		}
		if r.Context().Err() == nil {
			select {
			case <-entry.done:
			case <-r.Context().Done():
			}
		}
		var resp StatusResponse
		select {
		case <-entry.done:
			resp = entry.statusResponse()
		default:
			resCopy := res
			var codedCopy *tether.CodedError
			status := "completed"
			termType := "completed"
			if err != nil {
				coded := tether.ClassifyError(err, max(res.ModelCalls, entry.observedModelCalls()))
				status = "failed"
				termType = "failed"
				codedCopy = &coded
			}
			compacted, _, compErr := compactTerminalEvent(StreamEvent{
				Type:          termType,
				SessionResult: &resCopy,
				Error:         codedCopy,
			}, s.maxEventBytes)
			if compErr == nil {
				resp = StatusResponse{
					ID:            entry.id,
					Status:        status,
					Truncated:     compacted.Truncated,
					SessionResult: compacted.SessionResult,
					Error:         compacted.Error,
				}
			} else {
				resp = StatusResponse{
					ID:            entry.id,
					Status:        status,
					SessionResult: &resCopy,
					Error:         codedCopy,
				}
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// handleCallback serves POST .../callbacks/{id}/claim and POST
// .../callbacks/{id} for both run kinds. A submission the service rejects
// fails that callback, so the run ends without client involvement.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request, entry *runEntry, id string, claim bool) {
	modelCalls := entry.observedModelCalls
	if claim {
		if err := entry.stream.claimCallback(id); err != nil {
			writeCodedError(w, http.StatusConflict, err, modelCalls())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"claimed": true})
		return
	}
	var cbReq CallbackReplyRequest
	err := s.decodeBody(r, &cbReq)
	if err == nil {
		err = validateCallbackReply(&cbReq)
	}
	if err != nil {
		_ = entry.stream.failCallback(id)
		writeCodedError(w, http.StatusBadRequest, err, modelCalls())
		return
	}
	err = entry.stream.answerCallback(id, cbReq, func(kind string) error { return replyFitsCallback(entry.kind, kind, &cbReq) })
	if errors.Is(err, tether.ErrSessionClosed) {
		writeCodedError(w, http.StatusConflict, err, modelCalls())
		return
	}
	if err != nil {
		writeCodedError(w, http.StatusBadRequest, err, modelCalls())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
