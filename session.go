package agenttether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrSessionClosed is returned when an operation targets a session that has
// already started shutting down or ended.
var ErrSessionClosed = errors.New("session is closed")

// ErrQueueFull is returned by SendMessage when the host-side pending message
// queue reaches its item or byte bound.
var ErrQueueFull = errors.New("session message queue is full")

const (
	defaultMaxIdleQueue            = 64
	defaultMaxQueuedMessages       = 64
	defaultMaxLedgerPendingEntries = 256
	defaultMaxLedgerSeenIDs        = 16384
	defaultMaxRequestErrorRecords  = 256
	defaultMaxLateFaults           = 256
	defaultMaxReqStates            = 16384
)

// ShutdownReason names the closed set of clean host-initiated session ends (S1).
type ShutdownReason string

const (
	ShutdownIdle           ShutdownReason = "idle"
	ShutdownCompleted      ShutdownReason = "completed"
	ShutdownNoLongerNeeded ShutdownReason = "no_longer_needed"
	ShutdownForceDrain     ShutdownReason = "force_drain"
	ShutdownCapacity       ShutdownReason = "capacity"
)

// AgentRole identifies whether a session model request came from the main agent,
// a subagent, or could not be positively attributed (S3).
type AgentRole string

const (
	AgentUnknown  AgentRole = "unknown"
	AgentMain     AgentRole = "main"
	AgentSubagent AgentRole = "subagent"
)

// Attribution describes which agent sent a model request in session mode (S3).
type Attribution struct {
	Role     AgentRole
	AgentID  string
	Positive bool
}

// Message is a host message sent into a running session (S1).
type Message struct {
	Parts             []string `json:"parts"`
	CleanTurnBoundary bool     `json:"clean_turn_boundary,omitempty"`
}

func (m Message) validate() error {
	if len(m.Parts) == 0 {
		return ErrInput
	}
	for i, part := range m.Parts {
		if !utf8.ValidString(part) {
			return fmt.Errorf("part %d: %w", i, ErrUnicode)
		}
	}
	return nil
}

// IdleEvent reports that the session CLI became ready (TurnReady) or finished a
// turn (TurnCompleted, TurnFailed, TurnInterrupted) with no active work.
type IdleEvent struct {
	LastMessageID int
	Status        TurnStatus
}

// SessionInput configures an opt-in long-lived session (S1, S3, S4).
type SessionInput struct {
	Instructions   string        `json:"instructions"`
	Parts          []string      `json:"parts,omitempty"`
	Seed           []SeedMessage `json:"seed,omitempty"`
	Model          string        `json:"model"`
	AllowedModels  []string      `json:"allowed_models,omitempty"`
	MaxTokens      int           `json:"max_tokens"`
	Tools          []Definition  `json:"tools,omitempty"`
	NativeFeatures bool          `json:"native_features,omitempty"`
}

// ValidateWithLimit checks SessionInput against the configured frame and token bounds.
func (in SessionInput) ValidateWithLimit(maxFrame, maxOutputTokens int) error {
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	if maxFrame < HardMinFrame || maxFrame > HardMaxFrame {
		return ErrConfig
	}
	if maxOutputTokens == 0 {
		maxOutputTokens = DefaultMaxOutputTokens
	}
	if maxOutputTokens < 1 || maxOutputTokens > HardMaxOutputTokens {
		return ErrConfig
	}
	if in.MaxTokens < 1 || in.MaxTokens > maxOutputTokens || strings.TrimSpace(in.Model) == "" || !launchText(in.Instructions) || !launchText(in.Model) {
		return ErrInput
	}
	if len(in.Seed) > 0 {
		if err := ValidateSeedWithLimit(in.Seed, maxFrame); err != nil {
			return err
		}
	}
	for i, part := range in.Parts {
		if !utf8.ValidString(part) {
			return fmt.Errorf("part %d: %w", i, ErrUnicode)
		}
	}
	for i, m := range in.AllowedModels {
		if strings.TrimSpace(m) == "" || !utf8.ValidString(m) {
			return fmt.Errorf("allowed model %d: %w", i, ErrInput)
		}
	}
	if err := validateDefinitions(in.Tools, maxFrame); err != nil {
		return err
	}
	b, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode session input: %w", err)
	}
	if len(b) > maxFrame {
		return ErrSize
	}
	return nil
}

func (in SessionInput) allowedModels() []string {
	if len(in.AllowedModels) > 0 {
		return slices.Clone(in.AllowedModels)
	}
	return []string{in.Model}
}

func (in SessionInput) clone() SessionInput {
	in.Parts = slices.Clone(in.Parts)
	in.Seed = cloneSeed(in.Seed)
	in.AllowedModels = in.allowedModels()
	in.Tools = slices.Clone(in.Tools)
	for i, d := range in.Tools {
		in.Tools[i].Schema = bytes.Clone(d.Schema)
	}
	return in
}

// VerifiedRequest is the adopter-neutral result of verifying a native session
// model request against the profile's stateless rules.
type VerifiedRequest struct {
	Model        string
	MaxTokens    int
	IsTokenCount bool
	Body         json.RawMessage
	Attribution  Attribution
	Wrappers     []string
}

// SessionModelRequest is passed to a host's SessionModel callback.
type SessionModelRequest struct {
	RequestID    int
	Route        string
	Query        string
	IsTokenCount bool
	Model        string
	MaxTokens    int
	Body         json.RawMessage
	Attribution  Attribution
	Wrappers     []string
}

// SessionModelResponse carries the provider response returned by SessionModel.
// Callers provide either RawBody or structured Calls/Answer (combining them is
// refused). Authorized host tool calls are derived from the actual encoded wire
// response and committed at choice when the reply frame is queued on the single
// writer (G3). Usage, when set, is the call's usage record and replaces
// Answer.Usage; a model that adjusts the provider's figures sets it.
type SessionModelResponse struct {
	Calls   []Call
	Answer  *Answer
	RawBody json.RawMessage
	Usage   *Usage
}

// SessionCallbackError distinguishes per-request errors (RequestScoped: true,
// returned as request_error without ending the session) from session-fatal
// errors (which trigger the completion fence and end the session).
// Independent carries the internal host-side cause and never crosses into the
// sandbox. PublicMessage optionally supplies an explicitly public, bounded
// (<= MaxPublicErrorMessage bytes), single-line message for request_error;
// empty or invalid values fall back to PublicFaultMessage(Category).
type SessionCallbackError struct {
	Independent   error
	Interrupted   bool
	NotSent       bool
	RequestScoped bool
	Status        int
	Category      string
	PublicMessage string
}

func (e SessionCallbackError) hasFault() bool {
	return e.Independent != nil || e.Interrupted || e.NotSent
}

// errNoCallbackCause is the recorded cause of a request-scoped error whose
// callback named none.
var errNoCallbackCause = errors.New("callback reported a request-scoped error without a cause")

// withCause returns e with a cause of kind when it reports a request-scoped
// error and names none: RequestScoped alone already says that the call failed.
func (e SessionCallbackError) withCause(kind error) SessionCallbackError {
	if e.RequestScoped && e.Independent == nil && !e.Interrupted {
		e.Independent = fmt.Errorf("%w: %w", kind, errNoCallbackCause)
	}
	return e
}

type SessionModel func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError)
type SessionTool func(context.Context, Call) (ToolResult, SessionCallbackError)

// SessionCodec extends Codec with stateless session-mode verification and encoding.
type SessionCodec interface {
	Codec
	VerifySession(route, query string, body json.RawMessage, input SessionInput) (VerifiedRequest, error)
	EncodeSession(SessionModelResponse) (json.RawMessage, error)
	ExtractToolCalls(rawBody json.RawMessage, tools []Definition) ([]Call, error)
}

// RequestErrorRecord retains the host-side internal cause for a request-scoped
// error while only a bounded public message crosses into the sandbox.
type RequestErrorRecord struct {
	RequestID int
	Category  string
	Status    int
	Cause     error
}

// SessionResult summarizes a completed session.
type SessionResult struct {
	ShutdownReason    ShutdownReason
	Calls, ModelCalls int
	ToolCalls         int
	MessagesSent      int
	LeaseRenewals     int
	Reason            string
	Evidence          *ExitEvidence
	Late, Egress      uint64
	Usage             UsageTotals
	CallUsage         []CallUsage `json:"CallUsage,omitempty"`
	RequestErrors     []RequestErrorRecord
	LateFaults        []error
}

// callbackOutcome is what a dispatched callback leaves on its completion
// channel when the owner had exited before it could take the callback's
// result: the callback's independent cause or prevented-send evidence, and the
// usage the provider reported for the request. An outcome the owner handled
// itself is left empty, so nothing is counted twice.
type callbackOutcome struct {
	fault error
	// interrupted marks a fault the callback reported as the result of its
	// own cancellation; such a fault stays diagnostic.
	interrupted bool
	reqID       int
	usage       *Usage
}

func (c callbackOutcome) empty() bool { return c.fault == nil && c.usage == nil }

// clone returns a copy of the result that shares no mutable storage with r:
// the usage counters, the per-call records, the request-error and late-fault
// lists and the exit evidence are all copied. The errors in the lists are
// shared, and are read-only like every error this package returns.
func (r SessionResult) clone() SessionResult {
	r.Usage = r.Usage.clone()
	r.CallUsage = cloneCallUsage(r.CallUsage)
	r.RequestErrors = slices.Clone(r.RequestErrors)
	r.LateFaults = slices.Clone(r.LateFaults)
	if r.Evidence != nil {
		e := ExitEvidence{
			Code:   clonePtr(r.Evidence.Code),
			Signal: clonePtr(r.Evidence.Signal),
			Sent:   clonePtr(r.Evidence.Sent),
			Before: clonePtr(r.Evidence.Before),
			After:  clonePtr(r.Evidence.After),
		}
		r.Evidence = &e
	}
	return r
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// callbackFence provides the external completion notification for dispatched
// Model, Tool, and OnIdle callbacks without locks or atomics. While the
// session owner runs, active callback tracking and pre-exit late faults live
// exclusively on sessionOwner; on owner exit, seal hands any remaining
// per-callback completion channels and accumulated faults to an external
// watcher that writes its fields once and closes done after every remaining
// callback exits. Every field but done is read only after done is closed.
type callbackFence struct {
	done chan struct{}
	// lateFaults is every late fault: the owner's own, then those of
	// callbacks that finished after the owner exited.
	lateFaults []error
	// afterExit holds the outcomes of callbacks that finished after the
	// owner exited, which the session's published result does not include.
	afterExit []callbackOutcome
	// endedInError records, at seal, whether the session itself failed. Late
	// callback evidence joins the returned error only then; after a clean
	// shutdown it stays diagnostic.
	endedInError bool
}

func newCallbackFence() *callbackFence {
	return &callbackFence{done: make(chan struct{})}
}

func appendLateFault(faults []error, err error) []error {
	if err == nil {
		return faults
	}
	if len(faults) >= defaultMaxLateFaults {
		copy(faults, faults[1:])
		faults[len(faults)-1] = err
		return faults
	}
	return append(faults, err)
}

func (f *callbackFence) seal(remaining []<-chan callbackOutcome, baseFaults []error, endedInError bool) {
	if f == nil {
		return
	}
	f.endedInError = endedInError
	if len(remaining) == 0 {
		f.lateFaults = slices.Clone(baseFaults)
		close(f.done)
		return
	}
	faults := slices.Clone(baseFaults)
	go func() {
		var afterExit []callbackOutcome
		for _, ch := range remaining {
			out := <-ch
			if out.empty() {
				continue
			}
			afterExit = append(afterExit, out)
			faults = appendLateFault(faults, out.fault)
		}
		f.lateFaults = faults
		f.afterExit = afterExit
		close(f.done)
	}()
}

// fenceSnapshot is everything a completed fence holds, read at one moment.
type fenceSnapshot struct {
	lateFaults   []error
	afterExit    []callbackOutcome
	endedInError bool
}

// completed returns what the fence holds once every callback has returned. ok
// is false until then. A caller that needs the late faults, the outcomes of
// callbacks that outlived the owner and the session's verdict together takes
// them from one call, so they describe the same moment.
func (f *callbackFence) completed() (snap fenceSnapshot, ok bool) {
	if f == nil {
		return fenceSnapshot{}, false
	}
	select {
	case <-f.done:
		return fenceSnapshot{lateFaults: f.lateFaults, afterExit: f.afterExit, endedInError: f.endedInError}, true
	default:
		return fenceSnapshot{}, false
	}
}

func (f *callbackFence) wait(ctx context.Context) error {
	if f == nil {
		return nil
	}
	// A fence that has already completed wins over an ended ctx: with both
	// ready, a plain select would pick either.
	select {
	case <-f.done:
		return nil
	default:
	}
	select {
	case <-f.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *callbackFence) lateFaultsOr(fallback []error) []error {
	if f != nil {
		select {
		case <-f.done:
			return slices.Clone(f.lateFaults)
		default:
		}
	}
	return slices.Clone(fallback)
}

func isDiagnosticFault(err error) bool {
	var ae *AttemptError
	return errors.As(err, &ae) && (ae.Callback != nil || ae.NotSent)
}

// withCallbackEvidence returns the error of a failed session carrying the
// independent callback causes and prevented-send evidence found in faults
// (HOST-3). The error's own cause stays the cause: a late callback fault never
// replaces what ended the session. A nil err stays nil, so a clean shutdown
// never becomes an error here, and evidence err already carries is not added
// a second time.
func withCallbackEvidence(err error, faults []error) error {
	if err == nil {
		return nil
	}
	// err may already carry evidence, itself or in an error joined into it. A
	// caller's errors.As finds one AttemptError, so the result holds it all.
	var have AttemptError
	var nested *AttemptError
	if errors.As(err, &nested) {
		have = *nested
	}
	notSent := have.NotSent
	// Only the AttemptError a caller finds holds a callback failure. The error
	// that ended the session may match one by its sentinel, such as a deadline
	// both ran into, and does not stand for it.
	known := have.Callback
	var added error
	for _, fault := range faults {
		var fa *AttemptError
		if !errors.As(fault, &fa) {
			continue
		}
		if fa.Callback != nil && !errors.Is(known, fa.Callback) && !errors.Is(added, fa.Callback) {
			if added == nil {
				added = fa.Callback
			} else {
				added = errors.Join(added, fa.Callback)
			}
		}
		notSent = notSent || fa.NotSent
	}
	if added == nil && notSent == have.NotSent {
		return err
	}
	cause := err
	if err == error(nested) {
		cause = have.Cause
	}
	callback := have.Callback
	if callback == nil {
		callback = added
	} else if added != nil {
		callback = errors.Join(callback, added)
	}
	return &AttemptError{Cause: cause, Callback: callback, NotSent: notSent, joined: true, ending: have.endingCallback()}
}

// endingEvidence is the part of an abandoned callback's fault that joins the
// error of a failed session. What a callback reported as its own interruption
// is a consequence of the teardown and stays diagnostic, but a prevented send
// is a fact about the provider however the callback ended.
func endingEvidence(fault error, interrupted bool) error {
	if !interrupted {
		return fault
	}
	var ae *AttemptError
	if errors.As(fault, &ae) && ae.NotSent {
		return &AttemptError{Cause: ae.Cause, NotSent: true}
	}
	return nil
}

type sessionOwnerHooks struct {
	onShutdownAccepted func(reason ShutdownReason)
	onCallbackDispatch func(kind string, id int)
}

// SessionHost launches opt-in long-lived sessions (S1, S3, S4).
type SessionHost struct {
	Profile   Profile
	Model     SessionModel
	Tool      SessionTool
	OnIdle    func(IdleEvent)
	Observer  Observer
	Authority Authority

	ownerHooks *sessionOwnerHooks
}

type msgReply struct {
	id  int
	err error
}

type pendingMessage struct {
	msg     Message
	bytes   int
	reply   chan msgReply
	replied bool
}

func (m *pendingMessage) finish(r msgReply) {
	if m == nil || m.replied {
		return
	}
	m.replied = true
	m.reply <- r
}

type sessionOp interface {
	isSessionOp()
}

type sendMsgOp struct {
	ctx   context.Context
	entry *pendingMessage
}

func (sendMsgOp) isSessionOp() {}

type shutdownOp struct {
	ctx    context.Context
	reason ShutdownReason
	reply  chan error
}

func (shutdownOp) isSessionOp() {}

type pauseOp struct {
	reply chan error
}

func (pauseOp) isSessionOp() {}

type resumeOp struct {
	reply chan error
}

func (resumeOp) isSessionOp() {}

type outAuthDoneOp struct {
	gen      uint64
	err      error
	aborted  bool
	verified bool
	req      SessionModelRequest
	res      *sessionDispatchResult
}

func (outAuthDoneOp) isSessionOp() {}

type reqDoneOp struct {
	id   int
	cbID uint64
	res  sessionDispatchResult
}

func (reqDoneOp) isSessionOp() {}

type beatDoneOp struct {
	gen     uint64
	isRenew bool
	err     error
	aborted bool
}

func (beatDoneOp) isSessionOp() {}

type startAuthDoneOp struct {
	gen uint64
	err error
}

func (startAuthDoneOp) isSessionOp() {}

type openRenewDoneOp struct {
	gen uint64
	err error
}

func (openRenewDoneOp) isSessionOp() {}

type shutdownAuthDoneOp struct {
	gen uint64
	err error
}

func (shutdownAuthDoneOp) isSessionOp() {}

type writeFailedOp struct {
	err error
}

func (writeFailedOp) isSessionOp() {}

type exitedAuthDoneOp struct {
	gen   uint64
	event Event
	err   error
}

func (exitedAuthDoneOp) isSessionOp() {}

type idleDoneOp struct {
	cbID uint64
}

func (idleDoneOp) isSessionOp() {}

// Session is a handle to a running long-lived session.
type Session struct {
	ops         chan sessionOp
	ownerExited chan struct{}
	done        chan struct{}
	fence       *callbackFence
	res         SessionResult
	err         error
}

// Start launches a new isolated container in opt-in session mode.
func (h SessionHost) Start(parent context.Context, input SessionInput) (*Session, error) {
	p := h.Profile
	// Session mode launches containers only; the production rule is asked
	// again here, at the launch boundary.
	if err := p.Runtime.containerised(); err != nil {
		return nil, err
	}
	if p.Config.Validate() != nil || p.Starter == nil || p.ID == "" || !pinnedImage.MatchString(p.Policy) || h.Authority == nil || h.Model == nil {
		return nil, ErrConfig
	}
	sc, ok := p.Codec.(SessionCodec)
	if !ok || sc == nil {
		return nil, ErrConfig
	}
	if c, ok := p.Codec.(*wireCodec); ok && !c.policy.SupportsSessions() {
		return nil, fmt.Errorf("profile %q declares no session launch: %w", p.ID, ErrConfig)
	}
	limits, err := p.Config.Limits.Resolve(true)
	if err != nil {
		return nil, err
	}
	// The codec carries the run's resolved frame limit from here on.
	sc = boundCodec(p.Codec, limits.MaxFrame).(SessionCodec)
	if err := input.ValidateWithLimit(limits.MaxFrame, limits.MaxOutputTokens); err != nil {
		return nil, err
	}
	if err := launchInstructionsFit(p.Codec, input.Instructions); err != nil {
		return nil, err
	}
	if len(input.Tools) > 0 && h.Tool == nil {
		return nil, ErrConfig
	}
	if cause := context.Cause(parent); cause != nil {
		return nil, cause
	}
	started := time.Now()
	lifetimeDeadline := started.Add(limits.MaxLifetime)
	if parentDeadline, hasDeadline := parent.Deadline(); hasDeadline && parentDeadline.Before(lifetimeDeadline) {
		lifetimeDeadline = parentDeadline
	}
	ceiling := p.Config.LeaseCeiling
	if ceiling == 0 {
		ceiling = limits.MaxLifetime
	}
	ceilingDeadline := started.Add(ceiling)
	guardDeadline := lifetimeDeadline
	lifetimeCtx, stopLifetime := context.WithDeadlineCause(parent, lifetimeDeadline, context.DeadlineExceeded)
	runCtx := lifetimeCtx
	stopCeiling := func() {}
	if ceilingDeadline.Before(guardDeadline) {
		guardDeadline = ceilingDeadline
		runCtx, stopCeiling = context.WithDeadlineCause(lifetimeCtx, ceilingDeadline, ErrLeaseCeiling)
	}
	cleanup := true
	defer func() {
		if cleanup {
			stopCeiling()
			stopLifetime()
		}
	}()
	initialLeaseDeadline := started.Add(p.Config.Lease)
	if err := checkAuthorityBoundedAt(runCtx, h.Authority, initialLeaseDeadline); err != nil {
		return nil, err
	}
	in := input.clone()
	start := startFrame(p, limits)
	start.Session = &SessionStart{
		Mode:                 "session",
		AllowedModels:        in.AllowedModels,
		MaxConcurrency:       limits.MaxConcurrency,
		MaxModelCalls:        limits.MaxModelCalls,
		RequestTimeoutMillis: SessionCLIRequestTimeout(p.Config.maxPause()).Milliseconds(),
		NativeFeatures:       in.NativeFeatures,
		Instructions:         in.Instructions,
		Parts:                in.Parts,
		Seed:                 in.Seed,
		Model:                in.Model,
		MaxTokens:            in.MaxTokens,
		Tools:                in.Tools,
	}
	if _, err := encodeFrameWithLimit(start, limits.MaxFrame); err != nil {
		return nil, err
	}

	instance, err := launch(runCtx, p, guardDeadline, initialLeaseDeadline, nil)
	if err != nil {
		return nil, err
	}

	sess := &Session{
		ops:         make(chan sessionOp),
		ownerExited: make(chan struct{}),
		done:        make(chan struct{}),
		fence:       newCallbackFence(),
	}
	cleanup = false
	go func() {
		defer stopLifetime()
		defer stopCeiling()
		res, runErr := superviseSession(runCtx, instance, h, sc, in, limits, start, started, lifetimeDeadline, ceilingDeadline, sess.ops, sess.ownerExited, sess.fence)
		runErr = attributeOOM(parent, runCtx, instance, p.Config.Grace, runErr)
		if h.Observer != nil {
			h.Observer(Observation{
				Profile:    p.ID,
				Elapsed:    time.Since(started),
				ModelCalls: res.ModelCalls,
				ToolCalls:  res.ToolCalls,
				Egress:     res.Egress,
				Outcome:    runErr,
			})
		}
		sess.res = res
		sess.err = runErr
		close(sess.done)
	}()
	return sess, nil
}

// post hands op to the session owner. It reports ErrSessionClosed once the
// owner has gone and ctx's error when ctx ends first.
func (s *Session) post(ctx context.Context, op sessionOp) error {
	select {
	case <-s.done:
		return ErrSessionClosed
	case <-s.ownerExited:
		return ErrSessionClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.done:
		return ErrSessionClosed
	case <-s.ownerExited:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	case s.ops <- op:
		return nil
	}
}

// awaitReply waits for the owner's answer to a posted op. An answer the owner
// sent before it exited still counts; ok is false when the owner exited without
// answering, and err is ctx's error when ctx ends first.
func awaitReply[T any](ctx context.Context, s *Session, reply <-chan T) (v T, ok bool, err error) {
	select {
	case v = <-reply:
		return v, true, nil
	case <-ctx.Done():
		return v, false, ctx.Err()
	case <-s.ownerExited:
	case <-s.done:
	}
	select {
	case v = <-reply:
		return v, true, nil
	default:
		return v, false, nil
	}
}

// ask posts an op whose only answer is an error and waits for it.
func (s *Session) ask(op sessionOp, reply chan error) error {
	if err := s.post(context.Background(), op); err != nil {
		return err
	}
	if err, ok, _ := awaitReply(context.Background(), s, reply); ok {
		return err
	}
	return ErrSessionClosed
}

// SendMessage delivers a host message into a running session.
func (s *Session) SendMessage(ctx context.Context, msg Message) (int, error) {
	if err := msg.validate(); err != nil {
		return 0, err
	}
	entry := &pendingMessage{
		msg:   Message{Parts: slices.Clone(msg.Parts), CleanTurnBoundary: msg.CleanTurnBoundary},
		reply: make(chan msgReply, 1),
	}
	if err := s.post(ctx, sendMsgOp{ctx: ctx, entry: entry}); err != nil {
		return 0, err
	}
	if r, ok, _ := awaitReply(context.Background(), s, entry.reply); ok {
		return r.id, r.err
	}
	return 0, ErrSessionClosed
}

// Pause stops the session owner from dispatching new work. Already-dispatched
// model and tool callbacks run to completion with their replies held until
// Resume. New infer/tool requests and SendMessage messages queue in arrival
// order. Pause is idempotent and returns ErrSessionClosed if the session is
// already shutting down or closed.
func (s *Session) Pause() error {
	reply := make(chan error, 1)
	return s.ask(pauseOp{reply: reply}, reply)
}

// Resume opens the pause gate so held replies, queued requests, queued
// messages, and queued OnIdle notifications are authorized and drained by kind
// priority (replies, then requests, then messages, then OnIdle), FIFO within
// each kind. Resume is idempotent and is a no-op when not paused. It returns
// ErrSessionClosed if the session is already shutting down or closed.
func (s *Session) Resume() error {
	reply := make(chan error, 1)
	return s.ask(resumeOp{reply: reply}, reply)
}

// Terminate initiates a clean host-driven shutdown (ShutdownNoLongerNeeded),
// abandoning in-flight and paused work, receives immediate owner acceptance,
// and waits for the session and external callback completion fence to finish,
// or for ctx to end, whichever happens first. Calling Terminate reentrantly
// from an active Model, Tool, or OnIdle callback initiates shutdown on the
// owner and then waits on the fence for its own callback until ctx ends; pass
// a bounded ctx or use Wait() inside OnIdle.
func (s *Session) Terminate(ctx context.Context) (SessionResult, error) {
	return s.Shutdown(ctx, ShutdownNoLongerNeeded)
}

// Shutdown initiates a clean host-driven end (shutdown -> exited). Once taken
// by sessionOwner, it receives immediate owner acceptance (preventing new
// admissions, cancelling in-flight callbacks, dropping queued idle
// notifications, and failing queued messages) and then waits for the session
// and external callback completion fence to finish, or for ctx to end,
// whichever happens first. Calling Shutdown reentrantly from an active Model,
// Tool, or OnIdle callback initiates shutdown on the owner and then waits on
// the fence for its own callback until ctx ends; pass a bounded ctx or use
// Wait() inside OnIdle.
func (s *Session) Shutdown(ctx context.Context, reason ShutdownReason) (SessionResult, error) {
	if !validShutdownReason(string(reason)) {
		return SessionResult{}, ErrConfig
	}
	select {
	case <-s.done:
		// A finished session reports its result even through an ended ctx.
	default:
		reply := make(chan error, 1)
		switch err := s.post(ctx, shutdownOp{ctx: ctx, reason: reason, reply: reply}); {
		case err == nil:
			refused, _, ctxErr := awaitReply(ctx, s, reply)
			if ctxErr != nil {
				return SessionResult{}, ctxErr
			}
			if refused != nil {
				return SessionResult{}, refused
			}
		case !errors.Is(err, ErrSessionClosed):
			return SessionResult{}, err
		}
		// A session that has finished wins over an ended ctx here too.
		select {
		case <-s.done:
		default:
			select {
			case <-s.done:
			case <-ctx.Done():
				return SessionResult{}, ctx.Err()
			}
		}
	}
	if err := s.fence.wait(ctx); err != nil {
		return SessionResult{}, err
	}
	return s.outcome()
}

// outcome returns the finished session's result and error. Once every callback
// has returned it adds what the callbacks that outlived the owner left behind:
// provider usage joins Usage and CallUsage (C5), their faults go on
// LateFaults, and when the session itself failed the independent causes and
// prevented-send evidence of callbacks that were not interrupted join the
// returned error. Each call builds its answer from the published result, so
// repeated calls never count a late outcome twice.
func (s *Session) outcome() (SessionResult, error) {
	// Every caller gets its own copy of the published result, so nothing a
	// caller changes in one result shows in another or in the session's own.
	res := s.res.clone()
	// The fence is read once: the fault list, the usage and the error
	// evidence of a late callback appear together or not at all.
	snap, ok := s.fence.completed()
	if !ok {
		return res, s.err
	}
	res.LateFaults = slices.Clone(snap.lateFaults)
	afterExit, endedInError := snap.afterExit, snap.endedInError
	if len(afterExit) == 0 {
		return res, s.err
	}
	faults := make([]error, 0, len(afterExit))
	for _, out := range afterExit {
		if evidence := endingEvidence(out.fault, out.interrupted); evidence != nil {
			faults = append(faults, evidence)
		}
		if out.usage == nil {
			continue
		}
		res.Usage.Add(*out.usage)
		if len(res.CallUsage) < HardMaxModelCalls {
			res.CallUsage = append(res.CallUsage, CallUsage{RequestID: out.reqID, Usage: out.usage.recorded()})
		}
	}
	err := s.err
	if endedInError {
		err = withCallbackEvidence(err, faults)
	}
	return res, err
}

// Wait blocks until the session terminates and returns its result. It does not
// wait for callbacks: what one that is still running leaves behind (its error
// evidence, LateFaults entry and usage) is in the result only once it has
// returned. Call Shutdown after Wait for the complete result; on a finished
// session it waits for the callbacks alone, until its ctx ends.
func (s *Session) Wait() (SessionResult, error) {
	<-s.done
	return s.outcome()
}

type ledgerKey struct {
	name     string
	argsHash [32]byte
}

type preparedCall struct {
	call     Call
	idHash   [32]byte
	argsHash [32]byte
	bytes    int
}

func callByteSize(c Call) int {
	return len(c.ID) + len(c.Name) + len(c.Arguments) + 64
}

// decodeCanonicalObject strictly decodes raw as a non-null JSON object within
// maxBytes, normalizes all JSON numbers to exact canonical form in place, and
// returns both the normalized object and its canonical SHA-256 digest.
func decodeCanonicalObject(raw json.RawMessage, maxBytes int) (map[string]any, [32]byte, error) {
	var obj map[string]any
	if err := StrictDecodeWithLimit(raw, &obj, maxBytes); err != nil {
		return nil, [32]byte{}, err
	}
	if obj == nil {
		return nil, [32]byte{}, ErrInput
	}
	normalizeExactJSONValue(obj)
	canon, err := json.Marshal(obj)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return obj, sha256.Sum256(canon), nil
}

// callLedger tracks unconsumed host tool calls returned in queued model
// responses (G3) indexed by (tool name, canonical arguments digest), bounded
// in both entry count and bytes (G10), while retaining fixed-size hashed call
// IDs for single-use replay protection. Owned exclusively by the session owner
// goroutine.
type callLedger struct {
	maxPendingEntries int
	maxPendingBytes   int
	maxSeenIDs        int
	pendingEntries    int
	pendingBytes      int
	pending           map[ledgerKey][]preparedCall
	seenIDs           map[[32]byte]struct{}
	claimed           map[ledgerKey]struct{}
}

func newCallLedgerWithLimits(maxPendingEntries, maxPendingBytes, maxSeenIDs int) *callLedger {
	if maxPendingEntries < 1 {
		maxPendingEntries = 1
	}
	if maxPendingBytes < 1 {
		maxPendingBytes = 1
	}
	if maxSeenIDs < 1 {
		maxSeenIDs = 1
	}
	return &callLedger{
		maxPendingEntries: maxPendingEntries,
		maxPendingBytes:   maxPendingBytes,
		maxSeenIDs:        maxSeenIDs,
		pending:           map[ledgerKey][]preparedCall{},
		seenIDs:           map[[32]byte]struct{}{},
		claimed:           map[ledgerKey]struct{}{},
	}
}

func (l *callLedger) clear() {
	if l == nil {
		return
	}
	clear(l.pending)
	l.pendingEntries = 0
	l.pendingBytes = 0
}

// recordSeeded marks all tool call IDs from a structured conversation seed as
// already seen without authorizing them for execution, so seeded tool calls
// can never run again or be replayed by a later model response.
func (l *callLedger) recordSeeded(seed []SeedMessage) {
	if l == nil || len(seed) == 0 {
		return
	}
	for _, msg := range seed {
		for _, tc := range msg.ToolCalls {
			if tc.ID != "" && len(l.seenIDs) < l.maxSeenIDs {
				l.seenIDs[sha256.Sum256([]byte(tc.ID))] = struct{}{}
			}
		}
	}
}

func (l *callLedger) prepare(calls []Call, tools []Definition, maxFrame int) ([]preparedCall, error) {
	if len(calls) == 0 {
		return nil, nil
	}
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	batchIDs := make(map[[32]byte]struct{}, len(calls))
	prepared := make([]preparedCall, 0, len(calls))
	batchBytes := 0
	for _, c := range calls {
		if c.ID == "" || !utf8.ValidString(c.ID) {
			return nil, ErrResponse
		}
		idHash := sha256.Sum256([]byte(c.ID))
		if _, exists := l.seenIDs[idHash]; exists {
			return nil, ErrResponse
		}
		if _, dup := batchIDs[idHash]; dup {
			return nil, ErrResponse
		}
		if !slices.ContainsFunc(tools, func(t Definition) bool { return t.Name == c.Name }) {
			return nil, ErrResponse
		}
		_, argsHash, err := decodeCanonicalObject(c.Arguments, maxFrame)
		if err != nil {
			return nil, fmt.Errorf("model tool arguments: %w: %w", ErrResponse, err)
		}
		batchIDs[idHash] = struct{}{}
		cp := c
		cp.Arguments = bytes.Clone(c.Arguments)
		sz := callByteSize(cp)
		batchBytes += sz
		prepared = append(prepared, preparedCall{
			call:     cp,
			idHash:   idHash,
			argsHash: argsHash,
			bytes:    sz,
		})
	}
	if l.pendingEntries+len(prepared) > l.maxPendingEntries ||
		l.pendingBytes+batchBytes > l.maxPendingBytes ||
		len(l.seenIDs)+len(prepared) > l.maxSeenIDs {
		return nil, ErrLimit
	}
	return prepared, nil
}

func (l *callLedger) commit(prepared []preparedCall) {
	if len(prepared) == 0 {
		return
	}
	for _, p := range prepared {
		l.seenIDs[p.idHash] = struct{}{}
		key := ledgerKey{name: p.call.Name, argsHash: p.argsHash}
		l.pending[key] = append(l.pending[key], p)
		l.pendingEntries++
		l.pendingBytes += p.bytes
	}
}

func (l *callLedger) removePendingAt(key ledgerKey, idx int) preparedCall {
	list := l.pending[key]
	entry := list[idx]
	copy(list[idx:], list[idx+1:])
	list[len(list)-1] = preparedCall{}
	list = list[:len(list)-1]
	if len(list) == 0 {
		delete(l.pending, key)
	} else {
		l.pending[key] = list
	}
	l.pendingEntries--
	l.pendingBytes -= entry.bytes
	if l.pendingBytes < 0 {
		l.pendingBytes = 0
	}
	return entry
}

// claim finds, removes, and returns one unconsumed authorized host tool call
// matching name and exact JSON arguments (JSON-2 / G3) via its canonical
// digest bucket, preserving FIFO order while releasing consumed payloads and
// maintaining replay protection. On a miss it classifies the mismatch and,
// when recoverable, retires unmatched pending call(s) for name.
func (l *callLedger) claim(name string, reqObj map[string]any, argsHash [32]byte, maxFrame int) (Call, ToolClaimMismatch, bool) {
	key := ledgerKey{name: name, argsHash: argsHash}
	list := l.pending[key]
	for i, entry := range list {
		if equivalentNormalizedWithLimit(reqObj, entry.call.Arguments, maxFrame) {
			removed := l.removePendingAt(key, i)
			l.claimed[key] = struct{}{}
			return removed.call, "", false
		}
	}
	mismatch, recoverable := l.retireOnMiss(key, reqObj, maxFrame)
	return Call{}, mismatch, recoverable
}

// sessionPhase is the one value that says where a session is in its life. It
// mirrors `hs` in model/SessionStateMachine.tla one-to-one, with one split: the
// model's "Closing" is sessionClosing while shutdownSent is FALSE and
// sessionShutdownSent once it is TRUE. The model's "Done" is the owner
// goroutine returning. A session moves forward only:
//
//	Start -> Starting -> Open -> Closing -> ShutdownSent -> Committing
//
// and RefusalPending or Draining can be entered from any phase before
// Committing. Pause (paused) and an accepted shutdown that is waiting for the
// session to open (shutdownReason) are data beside the phase, as in the model.
type sessionPhase uint8

const (
	sessionStart          sessionPhase = iota // the start authority check is running; nothing is written yet
	sessionStarting                           // the start frame is queued; waiting for the first session frame
	sessionOpen                               // serving requests, messages and OnIdle
	sessionClosing                            // work abandoned; the shutdown authority check is running
	sessionShutdownSent                       // the shutdown frame is queued; waiting for exited
	sessionCommitting                         // exited received; the final authority check is running
	sessionRefusalPending                     // a session-fatal refuse is queued; waiting for the runner to end
	sessionDraining                           // the writer failed or filled; waiting for the runner to end
)

// starting reports that no session frame has arrived yet.
func (p sessionPhase) starting() bool { return p == sessionStart || p == sessionStarting }

// teardown reports that the session has left Open for good.
func (p sessionPhase) teardown() bool { return p >= sessionClosing }

type reqState uint8

const (
	reqActive reqState = iota + 1
	reqReplied
	reqErrored
)

type sessionDispatchResult struct {
	id   int
	kind string
	body json.RawMessage
	// isError marks a tool reply the host tool reported as failed, so the
	// model sees a tool error instead of a successful result.
	isError       bool
	authCalls     []Call
	usage         *Usage
	requestScoped bool
	status        int
	category      string
	message       string
	internalErr   error
	fault         error
	// scopedFault is the callback fault behind a request-scoped error. It is
	// evidence only: it never ends the session, and it is kept when the
	// request_error it explains is abandoned.
	scopedFault error
	// interrupted records that the callback reported its fault as the result
	// of its own cancellation (SessionCallbackError.Interrupted).
	interrupted bool
}

// callbackEvidence returns the callback's independent cause or prevented-send
// evidence carried by this result, whether the callback failed the session or
// only its own request, and nil when the result carries none.
func (r sessionDispatchResult) callbackEvidence() error {
	if isDiagnosticFault(r.fault) {
		return r.fault
	}
	return r.scopedFault
}

type inFlightCall struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func sessionCallbackFault(kind error, fault SessionCallbackError) error {
	return callbackFault(kind, CallbackError{Independent: fault.Independent, Interrupted: fault.Interrupted, NotSent: fault.NotSent})
}

func verifySessionInfer(sc SessionCodec, in SessionInput, maxFrame int, event Event) (SessionModelRequest, *sessionDispatchResult) {
	if !utf8.ValidString(event.Route) || !utf8.ValidString(event.Query) {
		return SessionModelRequest{}, &sessionDispatchResult{
			id:            event.ID,
			kind:          "infer",
			requestScoped: true,
			status:        400,
			category:      "request",
			message:       PublicFaultMessage("request"),
			internalErr:   ErrUnicode,
		}
	}
	if err := objectWithLimit(event.Body, maxFrame); err != nil {
		return SessionModelRequest{}, &sessionDispatchResult{
			id:            event.ID,
			kind:          "infer",
			requestScoped: true,
			status:        400,
			category:      "request",
			message:       PublicFaultMessage("request"),
			internalErr:   err,
		}
	}
	verified, err := sc.VerifySession(event.Route, event.Query, bytes.Clone(event.Body), in.clone())
	if err != nil {
		cat := faultCategoryForVerify(err)
		status := 400
		if errors.Is(err, ErrAuxiliary) {
			status = 403
		}
		return SessionModelRequest{}, &sessionDispatchResult{
			id:            event.ID,
			kind:          "infer",
			requestScoped: true,
			status:        status,
			category:      cat,
			message:       PublicFaultMessage(cat),
			internalErr:   err,
		}
	}
	return SessionModelRequest{
		RequestID:    event.ID,
		Route:        event.Route,
		Query:        event.Query,
		IsTokenCount: verified.IsTokenCount,
		Model:        verified.Model,
		MaxTokens:    verified.MaxTokens,
		Body:         bytes.Clone(verified.Body),
		Attribution:  verified.Attribution,
		Wrappers:     slices.Clone(verified.Wrappers),
	}, nil
}

func extractSessionCallUsage(sc SessionCodec, resp SessionModelResponse, maxFrame int) (*Usage, error) {
	switch {
	case resp.Usage != nil:
		if err := validateUsageErr(*resp.Usage); err != nil {
			return nil, err
		}
		u := resp.Usage.clone()
		return &u, nil
	case resp.Answer != nil && !resp.Answer.Usage.isEmpty():
		if err := validateUsageErr(resp.Answer.Usage); err != nil {
			return nil, err
		}
		u := resp.Answer.Usage.clone()
		return &u, nil
	case len(resp.RawBody) > 0:
		extractor, ok := sc.(UsageExtractor)
		if !ok {
			return nil, nil
		}
		extractLimit := maxFrame
		if extractLimit <= 0 {
			extractLimit = DefaultMaxFrame
		}
		if len(resp.RawBody) > extractLimit {
			extractLimit = min(len(resp.RawBody), HardMaxFrame)
		}
		if u, ok := extractor.ExtractUsage(resp.RawBody, extractLimit); ok {
			if err := validateUsageErr(u); err != nil {
				return nil, err
			}
			return &u, nil
		}
	}
	return nil, nil
}

func invokeSessionModel(ctx context.Context, sc SessionCodec, model SessionModel, in SessionInput, maxFrame int, event Event, req SessionModelRequest) sessionDispatchResult {
	resp, cbErr := model(ctx, req)
	cbErr = cbErr.withCause(ErrProvider)
	// Capture valid provider-reported usage independently of reply acceptance
	// so failed, oversized, or rejected calls are still accounted (C5).
	var callUsage *Usage
	var usageErr error
	if !req.IsTokenCount && !cbErr.NotSent {
		callUsage, usageErr = extractSessionCallUsage(sc, resp, maxFrame)
	}
	if cbErr.hasFault() {
		if cbErr.RequestScoped && cbErr.Independent != nil {
			status := cbErr.Status
			if status < 400 || status > 599 {
				status = 400
			}
			cat := cbErr.Category
			if !validFaultCategory(cat) {
				cat = refusalCategory(cbErr.Independent)
			}
			msg := SanitizePublicErrorMessage(cbErr.PublicMessage, cat)
			return sessionDispatchResult{
				id:            event.ID,
				kind:          "infer",
				usage:         callUsage,
				requestScoped: true,
				status:        status,
				category:      cat,
				message:       msg,
				internalErr:   cbErr.Independent,
				scopedFault:   sessionCallbackFault(ErrProvider, cbErr),
				interrupted:   cbErr.Interrupted,
			}
		}
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: sessionCallbackFault(ErrProvider, cbErr), interrupted: cbErr.Interrupted}
	}
	if cause := context.Cause(ctx); cause != nil {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: cause}
	}

	// Refuse ambiguous responses that mix RawBody with structured Calls or Answer.
	if len(resp.RawBody) > 0 && (len(resp.Calls) > 0 || resp.Answer != nil) {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: fmt.Errorf("ambiguous session model response: %w", ErrResponse)}
	}
	// Refuse a response that names tool calls in both places it can: the wire
	// form carries one list, so one of them would be dropped unseen.
	if resp.Answer != nil && resp.Answer.Call != nil && len(resp.Calls) > 0 {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: fmt.Errorf("ambiguous session model response: tool calls in both Answer.Call and Calls: %w", ErrResponse)}
	}
	// Pre-validate structured tool calls before encoding so invalid host tool
	// declarations are rejected rather than silently omitted from wire output.
	if len(resp.RawBody) == 0 {
		structured := resp.Calls
		if len(structured) == 0 && resp.Answer != nil && resp.Answer.Call != nil {
			structured = []Call{*resp.Answer.Call}
		}
		for _, c := range structured {
			if c.ID == "" || !utf8.ValidString(c.ID) || !slices.ContainsFunc(in.Tools, func(t Definition) bool { return t.Name == c.Name }) {
				return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: ErrResponse}
			}
			if err := objectWithLimit(c.Arguments, maxFrame); err != nil {
				return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: fmt.Errorf("model tool arguments: %w: %w", ErrResponse, err)}
			}
		}
	}

	wire, err := sc.EncodeSession(resp)
	if err != nil {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: fmt.Errorf("encode session model reply: %w: %w", ErrResponse, err)}
	}
	if len(wire) > maxFrame {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: ErrSize}
	}
	// A reply body is a non-null JSON string on the wire. A codec that encodes
	// anything else is refused here, before tool calls are extracted from it
	// and before the owner can commit the reply or its tool authorizations.
	if err := validateSessionReplyBody(wire, maxFrame); err != nil {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: err}
	}
	if _, err := encodeFrameWithLimit(Response{Kind: "reply", ID: event.ID, Body: wire}, maxFrame); err != nil {
		return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: err}
	}

	// Derive G3 tool authorizations exclusively from the actual encoded wire
	// response; they are committed atomically by the session owner only when
	// reply delivery succeeds.
	var authCalls []Call
	if !req.IsTokenCount {
		extracted, err := sc.ExtractToolCalls(wire, in.Tools)
		if err != nil {
			return sessionDispatchResult{id: event.ID, kind: "infer", usage: callUsage, fault: fmt.Errorf("extract tool calls: %w: %w", ErrResponse, err)}
		}
		authCalls = extracted
		if usageErr != nil {
			return sessionDispatchResult{id: event.ID, kind: "infer", fault: usageErr}
		}
	}
	return sessionDispatchResult{id: event.ID, kind: "infer", body: wire, authCalls: authCalls, usage: callUsage}
}

// errSessionReplyBody reports session codec output that is not a non-null JSON
// string. It wraps ErrResponse.
var errSessionReplyBody = fmt.Errorf("%w: session reply body is not a non-null JSON string", ErrResponse)

// validateSessionReplyBody checks that an encoded session reply body, for a
// model reply or a token count alike, is the non-null JSON string the reply
// frame carries.
func validateSessionReplyBody(wire json.RawMessage, maxFrame int) error {
	var body *string
	if err := StrictDecodeWithLimit(wire, &body, maxFrame); err != nil {
		return fmt.Errorf("%w: %w", errSessionReplyBody, err)
	}
	if body == nil {
		return errSessionReplyBody
	}
	return nil
}

func invokeSessionTool(ctx context.Context, tool SessionTool, call Call, maxFrame int, event Event) sessionDispatchResult {
	out, cbErr := tool(ctx, call)
	cbErr = cbErr.withCause(ErrTool)
	if cbErr.hasFault() {
		if cbErr.RequestScoped && cbErr.Independent != nil {
			cat := cbErr.Category
			if !validFaultCategory(cat) {
				cat = "tool"
			}
			msg := SanitizePublicErrorMessage(cbErr.PublicMessage, cat)
			return sessionDispatchResult{
				id:            event.ID,
				kind:          "tool",
				requestScoped: true,
				category:      cat,
				message:       msg,
				internalErr:   cbErr.Independent,
				scopedFault:   sessionCallbackFault(ErrTool, cbErr),
				interrupted:   cbErr.Interrupted,
			}
		}
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: sessionCallbackFault(ErrTool, cbErr), interrupted: cbErr.Interrupted}
	}
	if cause := context.Cause(ctx); cause != nil {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: cause}
	}
	if out.Stop {
		// G6: questions are host tools in session mode and never end the session.
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: ErrOutput}
	}
	if len(out.Text) > maxFrame {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: ErrSize}
	}
	if !utf8.ValidString(out.Text) {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: ErrOutput}
	}
	body, err := json.Marshal(out.Text)
	if err != nil {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: fmt.Errorf("encode tool output: %w", err)}
	}
	if _, err := encodeFrameWithLimit(Response{Kind: "reply", ID: event.ID, Body: body, IsError: out.IsError}, maxFrame); err != nil {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: err}
	}
	if len(body)+256 > maxFrame {
		return sessionDispatchResult{id: event.ID, kind: "tool", fault: ErrSize}
	}
	return sessionDispatchResult{id: event.ID, kind: "tool", body: body, isError: out.IsError}
}

func faultCategoryForVerify(err error) string {
	var rf *RequestFault
	if errors.As(err, &rf) && validFaultCategory(rf.Category) {
		return rf.Category
	}
	return refusalCategory(err)
}

type sessionFrame struct {
	event Event
	size  int
}

func readSessionWorker(ctx context.Context, src io.Reader, frames chan<- sessionFrame, maxFrame int) error {
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	return scanFrames(ctx, src, maxFrame, func(msg Event, size int) (bool, error) {
		select {
		case frames <- sessionFrame{event: msg, size: size}:
		case <-ctx.Done():
			return false, context.Cause(ctx)
		}
		return msg.Kind == "exited" || msg.Kind == "failure", nil
	})
}

// outKind is the priority lane of an outbox item. The four kinds are numbered
// in the order the outbox drains them: replies, requests, messages, OnIdle,
// FIFO within each kind.
type outKind uint8

const (
	outReply   outKind = iota // a finished callback's reply, request_error or refusal
	outRequest                // an admitted infer/tool request waiting for dispatch
	outMessage                // a SendMessage message
	outIdle                   // an OnIdle notification
)

// outItem is one thing the host still owes the agent or the adopter. Every
// reply, request dispatch, message and OnIdle notification passes through the
// owner's outbox as an outItem; there is no other path to the wire or to a
// callback.
type outItem struct {
	seq   uint64
	kind  outKind
	reply sessionDispatchResult
	event Event
	msg   *pendingMessage
	idle  IdleEvent

	// An infer request is verified once, alongside its first authority check.
	verified  bool
	modelReq  SessionModelRequest
	verifyRes *sessionDispatchResult
}

// sessionOwner is the single goroutine that owns all mutable session state:
// phase, pause/resume state and queues, per-request terminal states, shutdown
// intent, message queue, in-flight request registrations, G3 call ledger,
// heartbeat/egress accounting, liveness and teardown grace timers, and terminal
// result/error retention. Every external call (SendMessage, Pause, Resume,
// Shutdown, Terminate) and every off-owner worker (authority checks,
// verification, callbacks, single writer failure) posts a message on ops; the
// owner never waits for workers and uses no locks.
type sessionOwner struct {
	ctx             context.Context
	cancel          context.CancelCauseFunc
	conn            Instance
	h               SessionHost
	sc              SessionCodec
	in              SessionInput
	cfg             Config
	limits          Limits
	start           Start
	started         time.Time
	writer          *frameWriter
	lc              *leaseController
	maxIdleQueue    int
	idleActive      bool
	frames          <-chan sessionFrame
	readDone        <-chan error
	ops             chan sessionOp
	ownerExited     chan struct{}
	fence           *callbackFence
	nextCallbackID  uint64
	activeCallbacks map[uint64]chan callbackOutcome
	lateFaults      []error
	// abandonedFaults is the part of lateFaults that joins the error of a
	// failed session: the evidence of callbacks that failed on their own and
	// were not interrupted by teardown.
	abandonedFaults []error
	fenceSealed     bool
	// endedInError is set at owner exit, before the fence is sealed, when the
	// session itself failed.
	endedInError     bool
	hooks            *sessionOwnerHooks
	shutdownGraceErr error
	drainGraceErr    error
	// writeFailure is the cause the writer gave for the failure that put the
	// session into Draining.
	writeFailure error
	// drainedStarting is set if Draining began before the runner's first
	// session frame, until that frame arrives. The runner can have reported a failed start before it could
	// know that the host had stopped.
	drainedStarting bool
	// outputEnded is set once the runner's output ended without a terminal
	// frame.
	outputEnded bool

	state            sessionPhase
	nowFn            func() time.Time
	livenessTimer    *time.Timer
	livenessDeadline time.Time
	heartbeatsSent   int
	heartbeatsAcked  int
	egressFrames     int64
	shutdownReason   ShutdownReason
	paused           bool
	pauseTimer       *time.Timer
	pauseDeadline    time.Time
	outbox           []*outItem
	outSeq           uint64
	authorizing      *outItem
	// Authority lanes: one for outbox items, one for heartbeats, and one for
	// each call that runs once in the session's life.
	outAuth             authLane
	beat                authLane
	openRenew           authLane
	startAuth           authLane
	shutdownAuth        authLane
	exitAuth            authLane
	reqStates           map[int]reqState
	activeReqs          int
	graceTimer          *time.Timer
	refusal             error
	retainedCause       error
	retainedCallback    error
	retainedNotSent     bool
	nextReqID           int
	modelCallsReserved  int
	nextMsgID           int
	lastIdleMsgID       int
	maxPendingMsgBytes  int
	pendingMsgCount     int
	pendingMsgBytes     int
	ledger              *callLedger
	toolClaimMismatches int
	inFlight            map[int]*inFlightCall
	result              SessionResult
}

func (o *sessionOwner) sendBgOp(op sessionOp) bool {
	select {
	case <-o.ownerExited:
		return false
	default:
	}
	select {
	case o.ops <- op:
		return true
	case <-o.ownerExited:
		return false
	}
}

// authCall names the Authority method an owner call runs.
type authCall uint8

const (
	authCheck authCall = iota
	authCheckLease
	authRenew
)

// startAuthority is the only place the owner starts an authority call. done
// runs off the owner goroutine and builds the op that reports the result; the
// lane decides what that result is worth when the owner handles it.
func (o *sessionOwner) startAuthority(l *authLane, call authCall, before func(), done func(gen uint64, err error, aborted bool) sessionOp) {
	gen, callCtx := l.begin(o.ctx)
	go func() {
		// Host-side work that needs no authority runs first, so nothing
		// separates the authority answer from the owner acting on it.
		if before != nil {
			before()
		}
		var err error
		var aborted bool
		if call == authRenew {
			err, aborted = o.lc.renewCancellable(o.ctx, callCtx)
		} else {
			err, aborted = o.lc.checkCancellable(o.ctx, callCtx, call == authCheckLease)
		}
		o.sendBgOp(done(gen, err, aborted))
	}()
}

func (o *sessionOwner) enqueueFrame(frame any) error {
	if o.writer == nil {
		return errWorkerWrite
	}
	return o.writer.enqueue(frame)
}

// send queues one frame for the single writer. It is the only place that
// decides what a failed write means: a writer that is closed, failed or full
// drains the session and reports the frame unsent with no error, and a frame
// that cannot be encoded ends the session with that error.
func (o *sessionOwner) send(frame any) (bool, error) {
	err := o.enqueueFrame(frame)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, errWorkerWrite):
		o.enterDraining(err)
		return false, nil
	}
	return false, err
}

func (o *sessionOwner) now() time.Time {
	if o.nowFn != nil {
		return o.nowFn()
	}
	return time.Now()
}

func (o *sessionOwner) stopLiveness() {
	if o.livenessTimer != nil {
		o.livenessTimer.Stop()
		o.livenessTimer = nil
	}
	o.livenessDeadline = time.Time{}
}

func (o *sessionOwner) armLiveness() {
	o.stopLiveness()
	o.livenessDeadline = o.now().Add(o.cfg.Lease)
	o.livenessTimer = time.NewTimer(o.cfg.Lease)
}

func (o *sessionOwner) resetLiveness() {
	if o.livenessTimer != nil && o.cfg.Lease > 0 {
		o.livenessDeadline = o.now().Add(o.cfg.Lease)
		o.livenessTimer.Reset(o.cfg.Lease)
	}
}

func (o *sessionOwner) livenessExpired() bool {
	if o.state == sessionCommitting {
		return false
	}
	if !o.livenessDeadline.IsZero() && !o.now().Before(o.livenessDeadline) {
		return true
	}
	if o.livenessTimer != nil {
		select {
		case <-o.livenessTimer.C:
			return true
		default:
		}
	}
	return false
}

// stopGrace is called once when the session owner exits.
func (o *sessionOwner) stopGrace() {
	if o.graceTimer != nil {
		o.graceTimer.Stop()
		o.graceTimer = nil
	}
}

// shutdownAccepted reports that a shutdown was accepted. Before the session
// opens, the accepted reason waits here until the first session frame arrives.
func (o *sessionOwner) shutdownAccepted() bool { return o.shutdownReason != "" }

// enterTeardown is the only way into sessionClosing, sessionRefusalPending, or
// sessionDraining. Its first call arms Config.Grace with graceCause; nothing
// stops or re-arms the grace timer until the owner exits. The box is owed no
// heartbeat from here on, so its missing acknowledgements say nothing: the
// grace timer and the grant bound the teardown, and the liveness timer stops.
func (o *sessionOwner) enterTeardown(target sessionPhase, graceCause error) {
	o.state = target
	o.stopLiveness()
	if o.graceTimer == nil {
		o.graceTimer = time.AfterFunc(o.cfg.Grace, func() {
			o.cancel(graceCause)
		})
	}
}

func (o *sessionOwner) stopPauseTimer() {
	if o.pauseTimer != nil {
		o.pauseTimer.Stop()
		o.pauseTimer = nil
	}
	o.pauseDeadline = time.Time{}
}

func (o *sessionOwner) armPauseTimer() {
	o.stopPauseTimer()
	d := o.cfg.maxPause()
	o.pauseDeadline = o.now().Add(d)
	o.pauseTimer = time.NewTimer(d)
}

func (o *sessionOwner) pauseExpired() bool {
	if !o.paused || o.shutdownAccepted() {
		return false
	}
	if !o.pauseDeadline.IsZero() && !o.now().Before(o.pauseDeadline) {
		return true
	}
	if o.pauseTimer != nil {
		select {
		case <-o.pauseTimer.C:
			return true
		default:
		}
	}
	return false
}

func (o *sessionOwner) enforcePauseDeadline() bool {
	if !o.pauseExpired() {
		return false
	}
	o.onPauseExpired()
	return true
}

func (o *sessionOwner) admitRequest(id int) {
	if o.reqStates == nil {
		o.reqStates = map[int]reqState{}
	}
	if len(o.reqStates) >= defaultMaxReqStates {
		cutoff := id - defaultMaxReqStates/2
		for k, st := range o.reqStates {
			if st != reqActive && k < cutoff {
				delete(o.reqStates, k)
			}
		}
	}
	if o.reqStates[id] != reqActive {
		o.activeReqs++
	}
	o.reqStates[id] = reqActive
}

func (o *sessionOwner) isRequestActive(id int) bool {
	return o.reqStates != nil && o.reqStates[id] == reqActive
}

func (o *sessionOwner) settleRequest(id int, target reqState) bool {
	if o.reqStates == nil {
		return false
	}
	st, ok := o.reqStates[id]
	if !ok || st != reqActive {
		return false
	}
	o.reqStates[id] = target
	if target != reqActive && o.activeReqs > 0 {
		o.activeReqs--
	}
	return true
}

func (o *sessionOwner) unansweredRequestCount() int {
	return o.activeReqs
}

func (o *sessionOwner) trackCallback() (uint64, chan callbackOutcome) {
	o.nextCallbackID++
	id := o.nextCallbackID
	done := make(chan callbackOutcome, 1)
	if o.activeCallbacks == nil {
		o.activeCallbacks = make(map[uint64]chan callbackOutcome)
	}
	o.activeCallbacks[id] = done
	return id, done
}

func (o *sessionOwner) untrackCallback(id uint64) {
	if id != 0 && o.activeCallbacks != nil {
		delete(o.activeCallbacks, id)
	}
}

func (o *sessionOwner) recordLateFault(err error) {
	o.lateFaults = appendLateFault(o.lateFaults, err)
}

// abandonReply keeps the callback evidence of a result whose reply will never
// be queued. Every such fault is a late fault, and its endingEvidence is also
// kept for the error of a failed session.
func (o *sessionOwner) abandonReply(res sessionDispatchResult) {
	evidence := res.callbackEvidence()
	if evidence == nil {
		return
	}
	o.recordLateFault(evidence)
	if ending := endingEvidence(evidence, res.interrupted); ending != nil {
		o.abandonedFaults = appendLateFault(o.abandonedFaults, ending)
	}
}

func (o *sessionOwner) sealFence() {
	if o.fenceSealed {
		return
	}
	o.fenceSealed = true
	var remaining []<-chan callbackOutcome
	if len(o.activeCallbacks) > 0 {
		ids := make([]uint64, 0, len(o.activeCallbacks))
		for id := range o.activeCallbacks {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		remaining = make([]<-chan callbackOutcome, 0, len(ids))
		for _, id := range ids {
			remaining = append(remaining, o.activeCallbacks[id])
		}
		o.activeCallbacks = nil
	}
	o.fence.seal(remaining, o.lateFaults, o.endedInError)
}

func (o *sessionOwner) markShutdownRequested(reason ShutdownReason) {
	if !o.shutdownAccepted() {
		o.shutdownReason = reason
		if o.hooks != nil && o.hooks.onShutdownAccepted != nil {
			o.hooks.onShutdownAccepted(reason)
		}
	}
}

func (o *sessionOwner) retain(e error) {
	var a *AttemptError
	if errors.As(e, &a) && (a.Callback != nil || a.NotSent) {
		if a.Cause != nil && !errors.Is(o.retainedCause, a.Cause) {
			switch {
			case o.retainedCause == nil:
				o.retainedCause = a.Cause
			case o.retainedCause == ErrTeardown && a.Cause != ErrTeardown:
				o.retainedCause = a.Cause
			case a.Cause != ErrTeardown:
				o.retainedCause = errors.Join(o.retainedCause, a.Cause)
			}
		}
		if a.Callback != nil && !errors.Is(o.retainedCallback, a.Callback) {
			if o.retainedCallback == nil {
				o.retainedCallback = a.Callback
			} else {
				o.retainedCallback = errors.Join(o.retainedCallback, a.Callback)
			}
		}
		if a.NotSent {
			o.retainedNotSent = true
		}
	}
}

func (o *sessionOwner) cancelAllInFlight(cause error) {
	for id, call := range o.inFlight {
		call.cancel(cause)
		delete(o.inFlight, id)
	}
	for id, st := range o.reqStates {
		if st == reqActive {
			o.reqStates[id] = reqErrored
		}
	}
	o.activeReqs = 0
}

func (o *sessionOwner) cancelBackgroundChecks(cause error) {
	o.beat.invalidate(cause)
	o.openRenew.abandon(cause)
}

// settleAuth settles an authority lane. This is where the owner consumes an
// authority answer, so the grant is tested here, at that moment: an answer
// that granted authority but reaches the owner after the host refused another
// call, or after the grant or ceiling ran out, is a failure, and nothing is
// dispatched, emitted or accepted on the strength of it.
//
// A refusal by the host wins over whatever became of the call it answered: a
// call withdrawn by a pause or abandoned by a teardown reports a failure too
// once the host has refused. A failure ends the session at once in every
// phase, so each caller handles it before it looks at the phase. When the
// session was cancelled as well, err says why it was, for every lane alike.
func (o *sessionOwner) settleAuth(l *authLane, gen uint64, err *error, aborted bool) authVerdict {
	verdict := l.settle(gen, *err, aborted)
	var lost error
	switch verdict {
	case authFailed:
		lost = *err
	case authGranted:
		lost = o.lastLook()
	default:
		lost = o.lc.refused()
	}
	if lost == nil {
		return verdict
	}
	if cause := o.ended(); cause != nil {
		lost = cause
	}
	*err = o.lc.verdict(lost)
	return authFailed
}

// gateOpen is the one predicate that lets the outbox drain. Pause, the opening
// lease renewal and every way out of Open close it; nothing else decides
// whether a callback, notification, reply or message may go.
func (o *sessionOwner) gateOpen() bool {
	return o.state == sessionOpen &&
		!o.paused &&
		!o.openRenew.busy &&
		!o.shutdownAccepted() &&
		(o.ctx == nil || o.ctx.Err() == nil)
}

// push stamps an item with its arrival order at the owner and appends it to
// the outbox. An item keeps that place until it is committed or abandoned.
func (o *sessionOwner) push(it *outItem) {
	o.outSeq++
	it.seq = o.outSeq
	o.outbox = append(o.outbox, it)
	if it.kind == outMessage {
		o.pendingMsgCount++
		o.pendingMsgBytes += it.msg.bytes
	}
	o.pump()
}

func (o *sessionOwner) remove(it *outItem) {
	idx := slices.Index(o.outbox, it)
	if idx < 0 {
		return
	}
	o.outbox = slices.Delete(o.outbox, idx, idx+1)
	if len(o.outbox) == 0 {
		o.outbox = nil
	}
	if it.kind == outMessage {
		o.pendingMsgCount--
		o.pendingMsgBytes -= it.msg.bytes
	}
}

// pump is the only place that starts work from the outbox. With the gate open
// it authorizes one item at a time by kind priority (replies, then requests,
// then messages, then OnIdle notifications, skipping OnIdle while an OnIdle
// callback is active), in FIFO arrival order within each kind.
func (o *sessionOwner) pump() {
	if !o.gateOpen() || o.authorizing != nil {
		return
	}
	var next *outItem
	for _, it := range o.outbox {
		if it.kind == outIdle && o.idleActive {
			continue
		}
		if next == nil || it.kind < next.kind {
			next = it
		}
	}
	if next != nil {
		o.authorize(next)
	}
}

// authorize checks session authority for one outbox item. The item stays in
// the outbox, in place, until onOutAuthDone commits it.
func (o *sessionOwner) authorize(it *outItem) {
	o.authorizing = it
	verify := it.kind == outRequest && it.event.Kind == "infer" && !it.verified
	ev := it.event
	var req SessionModelRequest
	var res *sessionDispatchResult
	var before func()
	if verify {
		// Verification emits nothing, so it runs ahead of the authority
		// check: a slow codec never widens the gap between the check and
		// the dispatch it authorizes.
		before = func() { req, res = verifySessionInfer(o.sc, o.in, o.limits.MaxFrame, ev) }
	}
	o.startAuthority(&o.outAuth, authCheck, before, func(gen uint64, err error, aborted bool) sessionOp {
		op := outAuthDoneOp{gen: gen, err: err, aborted: aborted}
		if err == nil && verify {
			op.req, op.res, op.verified = req, res, true
		}
		return op
	})
}

// onOutAuthDone commits the authorized item if the gate is still open and the
// check was not invalidated by a pause. If the check was invalidated while
// running, the authorization slot stayed occupied until the underlying
// Authority.Check returned; its stale result is discarded and pump starts a
// fresh authorization if the gate is open.
func (o *sessionOwner) onOutAuthDone(op outAuthDoneOp) error {
	it := o.authorizing
	verdict := o.settleAuth(&o.outAuth, op.gen, &op.err, op.aborted)
	switch {
	case it == nil && verdict == authFailed:
		return op.err
	case it == nil || verdict == authIgnored:
		return nil
	}
	o.authorizing = nil
	switch verdict {
	case authDropped:
		o.pump()
		return nil
	case authFailed:
		return o.failAuthorization(it, op.err)
	}
	if op.verified {
		it.verified = true
		it.modelReq = op.req
		it.verifyRes = op.res
	}
	if !o.gateOpen() {
		return nil
	}
	o.remove(it)
	var err error
	switch it.kind {
	case outReply:
		err = o.commitReply(it.reply)
	case outRequest:
		err = o.commitRequest(it)
	case outMessage:
		err = o.commitMessage(it.msg)
	case outIdle:
		o.startIdle(it.idle)
	}
	if err != nil {
		return err
	}
	o.pump()
	return nil
}

// failAuthorization ends the session: lost authority is session-fatal for
// every kind of item.
func (o *sessionOwner) failAuthorization(it *outItem, authErr error) error {
	o.remove(it)
	switch it.kind {
	case outReply:
		return o.replyAuthorityLost(it.reply, authErr)
	case outMessage:
		it.msg.finish(msgReply{err: authErr})
	}
	return authErr
}

// replyAuthorityLost ends the session for a reply whose authority is gone,
// keeping the callback's own fault beside the authority error.
func (o *sessionOwner) replyAuthorityLost(reply sessionDispatchResult, authErr error) error {
	if reply.fault == nil || reply.interrupted {
		o.abandonReply(reply)
		return authErr
	}
	o.retain(reply.fault)
	if errors.Is(initiatingCause(reply.fault), ErrTeardown) {
		return authErr
	}
	return joinSecondary(authErr, reply.fault)
}

// ended returns why the session was cancelled, or nil while it was not.
func (o *sessionOwner) ended() error {
	if o.ctx == nil {
		return nil
	}
	return o.lc.ended(o.ctx)
}

// lastLook tests at the point of effect that the session was not cancelled and
// that the grant still stands. settleAuth tests it when the authority answer is
// consumed, but an authorized request or reply is then validated, claimed or
// prepared before it is dispatched, queued or refused, and the lease can run
// out during that work. No such work may sit between this call and the dispatch
// or the queueing it guards.
func (o *sessionOwner) lastLook() error {
	if cause := o.ended(); cause != nil {
		return cause
	}
	return o.lc.live(time.Now())
}

// clearOutbox abandons everything not yet committed and ends any pause. The
// callback evidence of undelivered replies, request-scoped errors included, is
// kept as late faults; waiting SendMessage callers get ErrSessionClosed.
func (o *sessionOwner) clearOutbox() {
	o.outAuth.abandon(ErrTeardown)
	o.authorizing = nil
	for _, it := range o.outbox {
		switch it.kind {
		case outReply:
			o.abandonReply(it.reply)
		case outMessage:
			it.msg.finish(msgReply{err: ErrSessionClosed})
		}
	}
	o.outbox = nil
	o.pendingMsgCount = 0
	o.pendingMsgBytes = 0
	o.stopPauseTimer()
	o.paused = false
}

// abandonWork is the one teardown step shared by every way out of Open.
func (o *sessionOwner) abandonWork() {
	o.clearOutbox()
	o.cancelAllInFlight(ErrTeardown)
	o.cancelBackgroundChecks(ErrTeardown)
}

// enqueueIdle stamps an OnIdle notification into the outbox, dropping the
// oldest waiting notification when the bound is reached.
func (o *sessionOwner) enqueueIdle(ev IdleEvent) {
	if o.h.OnIdle == nil || o.shutdownAccepted() || o.state != sessionOpen || (o.ctx != nil && o.ctx.Err() != nil) {
		return
	}
	maxItems := o.maxIdleQueue
	if maxItems < 1 {
		maxItems = defaultMaxIdleQueue
	}
	var oldest *outItem
	waiting := 0
	for _, it := range o.outbox {
		if it.kind == outIdle {
			waiting++
			if oldest == nil {
				oldest = it
			}
		}
	}
	if waiting >= maxItems {
		if oldest == o.authorizing {
			o.outAuth.invalidate(nil)
		}
		o.remove(oldest)
	}
	o.push(&outItem{kind: outIdle, idle: ev})
}

func (o *sessionOwner) startIdle(ev IdleEvent) {
	o.idleActive = true
	if o.hooks != nil && o.hooks.onCallbackDispatch != nil {
		o.hooks.onCallbackDispatch("idle", ev.LastMessageID)
	}
	cbID, cbDone := o.trackCallback()
	fn := o.h.OnIdle
	go func() {
		defer close(cbDone)
		fn(ev)
		o.sendBgOp(idleDoneOp{cbID: cbID})
	}()
}

func (o *sessionOwner) onIdleDone(op idleDoneOp) {
	o.untrackCallback(op.cbID)
	o.idleActive = false
	o.pump()
}

func (o *sessionOwner) onPause(req pauseOp) {
	if o.shutdownAccepted() || o.state.teardown() {
		req.reply <- ErrSessionClosed
		return
	}
	if cause := o.ended(); cause != nil {
		req.reply <- cause
		return
	}
	if o.enforcePauseDeadline() {
		req.reply <- ErrSessionClosed
		return
	}
	if !o.paused {
		o.paused = true
		o.outAuth.invalidate(nil)
		o.armPauseTimer()
	}
	req.reply <- nil
}

func (o *sessionOwner) onResume(req resumeOp) {
	if o.shutdownAccepted() || o.state.teardown() {
		req.reply <- ErrSessionClosed
		return
	}
	if cause := o.ended(); cause != nil {
		req.reply <- cause
		return
	}
	if o.enforcePauseDeadline() {
		req.reply <- ErrSessionClosed
		return
	}
	if o.paused {
		o.paused = false
		o.stopPauseTimer()
		o.pump()
	}
	req.reply <- nil
}

func (o *sessionOwner) onPauseExpired() {
	wasPaused := o.paused
	o.stopPauseTimer()
	if !wasPaused || o.shutdownAccepted() {
		return
	}
	o.paused = false
	o.onShutdown(shutdownOp{reason: ShutdownIdle})
}

// enterDraining is the single owner transition for any write failure or full
// write queue: Draining, ledger cleared, queued messages failed, Grace armed
// once if not already armed. cause is the writer's own account of the failure
// and is kept for the session's final error.
func (o *sessionOwner) enterDraining(cause error) {
	// Committing already holds the runner's exited frame, so a writer failure
	// can no longer change how the session ends.
	if o.state == sessionCommitting {
		return
	}
	o.noteWriteFailure(cause)
	if o.state == sessionDraining {
		return
	}
	o.drainedStarting = o.state.starting()
	o.abandonWork()
	o.ledger.clear()
	if o.writer != nil {
		o.writer.close()
	}
	graceCause := o.drainGraceErr
	if graceCause == nil {
		graceCause = ErrTransport
	}
	o.enterTeardown(sessionDraining, graceCause)
}

// noteWriteFailure keeps cause for the session's final error. A refused enqueue
// says only that the writer is closed, failed or full; the writer's own report
// names what failed, so it replaces that.
func (o *sessionOwner) noteWriteFailure(cause error) {
	if cause != nil && (o.writeFailure == nil || o.writeFailure == errWorkerWrite) {
		o.writeFailure = cause
	}
}

// withWriteFailure joins the writer's failure onto a session that ended on the
// transport or on its own refusal, so the final error names what the write
// failed with. The session's error stays first: a refusal is not replaced by
// the failed write of its refuse frame. Any other end the runner reported in a
// terminal frame, a lost lease or a cancelled context keeps its own error
// unchanged.
func (o *sessionOwner) withWriteFailure(err error) error {
	endedOnRefusal := o.refusal != nil && errors.Is(err, o.refusal)
	if !endedOnRefusal && !errors.Is(initiatingCause(err), ErrTransport) {
		return err
	}
	return joinWriteFailure(err, o.writeFailure)
}

// beginRefusal records fault as the session's refusal and queues the refuse
// frame. The refusal is kept apart from the phase: if the frame cannot be
// written the phase moves on to Draining, and the refusal remains the error
// the session ends with.
func (o *sessionOwner) beginRefusal(reqID int, fault error) error {
	o.retain(fault)
	o.abandonWork()
	o.refusal = fault
	o.enterTeardown(sessionRefusalPending, fault)
	_, err := o.send(Response{Kind: "refuse", ID: reqID, Category: refusalCategory(fault)})
	return err
}

func (o *sessionOwner) enterClosing(reason ShutdownReason) {
	o.abandonWork()
	o.markShutdownRequested(reason)
	o.enterTeardown(sessionClosing, o.shutdownGraceErr)
	o.startAuthority(&o.shutdownAuth, authCheck, nil, func(gen uint64, err error, _ bool) sessionOp {
		return shutdownAuthDoneOp{gen: gen, err: err}
	})
}

func (o *sessionOwner) onShutdownAuthDone(op shutdownAuthDoneOp) error {
	verdict := o.settleAuth(&o.shutdownAuth, op.gen, &op.err, false)
	if verdict == authFailed {
		return op.err
	}
	if verdict == authIgnored || o.state != sessionClosing {
		return nil
	}
	sent, err := o.send(Response{Kind: "shutdown", Reason: string(o.shutdownReason)})
	if sent {
		o.state = sessionShutdownSent
	}
	return err
}

func (o *sessionOwner) startExitedAuth(m Event) {
	o.state = sessionCommitting
	o.result.Evidence = m.Evidence
	o.result.Reason = m.Reason
	o.startAuthority(&o.exitAuth, authCheck, nil, func(gen uint64, err error, _ bool) sessionOp {
		return exitedAuthDoneOp{gen: gen, event: m, err: err}
	})
}

func (o *sessionOwner) onStartAuthDone(op startAuthDoneOp) error {
	switch o.settleAuth(&o.startAuth, op.gen, &op.err, false) {
	case authIgnored:
		return nil
	case authFailed:
		return op.err
	}
	if o.state != sessionStart {
		return nil
	}
	sent, err := o.send(o.start)
	if sent {
		o.state = sessionStarting
	}
	return err
}

func (o *sessionOwner) onShutdown(req shutdownOp) {
	if req.ctx != nil && req.ctx.Err() != nil {
		if req.reply != nil {
			req.reply <- req.ctx.Err()
		}
		return
	}
	if !o.shutdownAccepted() && !o.state.teardown() {
		o.abandonWork()
		o.markShutdownRequested(req.reason)
		if o.state == sessionOpen {
			o.enterClosing(req.reason)
		}
	}
	if req.reply != nil {
		req.reply <- nil
	}
}

// openSession moves a Starting session to Open and starts the opening lease
// renewal. It starts no work from the outbox: the frame that opened the session
// is stamped into the outbox first, so the caller's push or pump is the first
// scheduling step and sees that frame beside anything queued during startup.
func (o *sessionOwner) openSession() {
	o.state = sessionOpen
	if o.heartbeatsSent > 0 {
		o.startAuthority(&o.openRenew, authRenew, nil, func(gen uint64, err error, _ bool) sessionOp {
			return openRenewDoneOp{gen: gen, err: err}
		})
	}
}

// enterOpen opens the session on a turn_idle frame. The opening notification
// is stamped now, ahead of any later turn_idle, and waits behind the gate
// while the lease renews.
func (o *sessionOwner) enterOpen(idleEv *IdleEvent) {
	o.openSession()
	if idleEv != nil {
		o.enqueueIdle(*idleEv)
	}
	o.pump()
}

func (o *sessionOwner) onOpenRenewDone(op openRenewDoneOp) error {
	verdict := o.settleAuth(&o.openRenew, op.gen, &op.err, false)
	if verdict == authFailed {
		return op.err
	}
	if verdict == authIgnored || o.state != sessionOpen || o.shutdownAccepted() {
		return nil
	}
	o.pump()
	return nil
}

func (o *sessionOwner) onSendMsg(op sendMsgOp) {
	if op.ctx != nil && op.ctx.Err() != nil {
		op.entry.finish(msgReply{err: op.ctx.Err()})
		return
	}
	if o.shutdownAccepted() || o.state.teardown() {
		op.entry.finish(msgReply{err: ErrSessionClosed})
		return
	}
	if o.enforcePauseDeadline() {
		op.entry.finish(msgReply{err: ErrSessionClosed})
		return
	}
	// A message keeps its outbox slot, bytes and prospective id until it is
	// committed or abandoned, so admission counts it for as long as it waits.
	probe := Response{
		Kind:              "message",
		ID:                o.nextMsgID + o.pendingMsgCount + 1,
		Parts:             op.entry.msg.Parts,
		CleanTurnBoundary: op.entry.msg.CleanTurnBoundary,
	}
	raw, encErr := encodeFrameWithLimit(probe, o.limits.MaxFrame)
	if encErr != nil {
		op.entry.finish(msgReply{err: encErr})
		return
	}
	if o.pendingMsgCount >= defaultMaxQueuedMessages || o.pendingMsgBytes+len(raw) > o.maxPendingMsgBytes {
		op.entry.finish(msgReply{err: ErrQueueFull})
		return
	}
	op.entry.bytes = len(raw)
	o.push(&outItem{kind: outMessage, msg: op.entry})
}

// commitMessage queues one authorized message frame.
func (o *sessionOwner) commitMessage(entry *pendingMessage) error {
	id := o.nextMsgID + 1
	frame := Response{
		Kind:              "message",
		ID:                id,
		Parts:             entry.msg.Parts,
		CleanTurnBoundary: entry.msg.CleanTurnBoundary,
	}
	sent, err := o.send(frame)
	if !sent {
		if err == nil {
			entry.finish(msgReply{err: ErrTransport})
			return nil
		}
		entry.finish(msgReply{err: err})
		return err
	}
	// Sent means queued: commit message id, MessagesSent, and SendMessage reply at choice.
	o.nextMsgID = id
	o.result.MessagesSent++
	entry.finish(msgReply{id: id})
	return nil
}

// onBeatTick starts the heartbeat's authority call unless the previous one is
// still running. Only an Open session renews its lease; startup and teardown
// never extend authority beyond the active grant, and a tick that lands while
// the opening renewal runs checks the lease instead of renewing it twice.
func (o *sessionOwner) onBeatTick() {
	if o.state == sessionCommitting || o.beat.busy {
		return
	}
	call := authCheckLease
	if o.state == sessionOpen && !o.shutdownAccepted() && !o.openRenew.busy {
		call = authRenew
	}
	o.startAuthority(&o.beat, call, nil, func(gen uint64, err error, aborted bool) sessionOp {
		return beatDoneOp{gen: gen, isRenew: call == authRenew, err: err, aborted: aborted}
	})
}

func (o *sessionOwner) onBeatDone(op beatDoneOp) error {
	switch o.settleAuth(&o.beat, op.gen, &op.err, op.aborted) {
	case authIgnored, authDropped:
		return nil
	case authFailed:
		return op.err
	}
	if o.shutdownAccepted() || (o.state != sessionStarting && o.state != sessionOpen) {
		return nil
	}
	beatID := o.heartbeatsSent + 1
	sent, err := o.send(Response{Kind: "heartbeat", ID: beatID})
	if sent {
		o.heartbeatsSent = beatID
	}
	return err
}

// errFrameBeforeStart reports a runner frame that arrived before the host
// queued the start frame. It wraps ErrFrame.
var errFrameBeforeStart = fmt.Errorf("%w: runner frame before the start frame was queued", ErrFrame)

func (o *sessionOwner) onFrame(sf sessionFrame) (done bool, err error) {
	m := sf.event
	if o.state == sessionStart {
		// Nothing was written yet, so the runner cannot have read a start
		// frame: no frame of any kind is counted, acknowledged or interpreted.
		return true, errFrameBeforeStart
	}
	if m.Kind == "egress" {
		o.egressFrames++
		elapsed := o.now().Sub(o.started)
		elapsedSecs := int64(elapsed / time.Second)
		if elapsed%time.Second != 0 || elapsedSecs == 0 {
			elapsedSecs++
		}
		// Rate bounded by elapsed container seconds rounded up plus two,
		// plus one exempt terminal flush.
		if o.egressFrames > elapsedSecs+3 || m.Count > ^uint64(0)-o.result.Egress {
			return true, ErrFrame
		}
		o.result.Egress += m.Count
		return false, nil
	}
	if m.Kind == "ack" {
		if !validAck(m, sf.size, o.heartbeatsAcked, o.heartbeatsSent) {
			return true, ErrFrame
		}
		o.heartbeatsAcked = m.ID
		// Heartbeat acks alone never prove the session opened; only reset
		// the liveness watchdog once a real session frame has arrived.
		if !o.state.starting() {
			o.resetLiveness()
		}
		return false, nil
	}
	terminal := m.Kind == "exited" || m.Kind == "failure"
	if terminal {
		o.stopLiveness()
	} else if o.state == sessionStarting {
		// The first session frame proves the session opened.
		o.resetLiveness()
	}
	if !terminal {
		o.drainedStarting = false
	}
	if gvisorReportsCgroupCounters(m, o.start.Runtime) {
		return true, ErrFrame
	}
	switch m.Kind {
	case "failure":
		// A refusal stays the session's intent after a failed write has moved
		// the phase on to Draining, so the runner's refused failure still ends
		// the session with the refusal.
		failErr := terminalFailure(m, o.state.starting() || o.drainedStarting, o.refusal != nil, false, o.refusal)
		if keepsExitEvidence(m, failErr) {
			o.result.Evidence = m.Evidence
			o.result.Reason = m.Reason
		}
		return true, failErr
	case "exited":
		if o.state != sessionShutdownSent {
			return true, ErrFrame
		}
		o.startExitedAuth(m)
		return false, nil
	case "stopped":
		return true, ErrFrame
	case "turn_idle":
		lastID := *m.LastMessageID
		if lastID > o.nextMsgID || lastID < o.lastIdleMsgID {
			return true, ErrFrame
		}
		o.lastIdleMsgID = lastID
		turnStatus := TurnReady
		if m.Status != "" {
			turnStatus = TurnStatus(m.Status)
		}
		switch o.state {
		case sessionStarting:
			if o.shutdownAccepted() {
				o.enterClosing(o.shutdownReason)
				return false, nil
			}
			ev := IdleEvent{LastMessageID: lastID, Status: turnStatus}
			o.enterOpen(&ev)
			return false, nil
		case sessionOpen:
			o.enqueueIdle(IdleEvent{LastMessageID: lastID, Status: turnStatus})
			return false, nil
		default:
			return false, nil
		}
	case "infer", "tool":
		if m.ID != o.nextReqID {
			return true, ErrFrame
		}
		if m.Provenance != nil {
			return true, fmt.Errorf("%w: request %d claims a program, and a session runs none", ErrFrame, m.ID)
		}
		o.nextReqID++
		switch {
		case o.state.teardown():
			// Request crossed shutdown/refusal in flight; ignore without dispatching.
			return false, nil
		case o.state == sessionStarting:
			if o.shutdownAccepted() {
				o.enterClosing(o.shutdownReason)
				return false, nil
			}
			// The request that opens the session is admitted and stamped
			// below before anything is pumped, so a message queued during
			// startup cannot take the authorization slot ahead of it.
			o.openSession()
		}
		if o.unansweredRequestCount() >= o.limits.MaxConcurrency {
			return true, ErrConcurrent
		}
		o.admitRequest(m.ID)
		o.push(&outItem{kind: outRequest, event: m})
		return false, nil
	default:
		return true, ErrFrame
	}
}

func (o *sessionOwner) nextToolClaimError(reqID int, safeTool string, mismatch ToolClaimMismatch) *ToolClaimError {
	o.toolClaimMismatches++
	return &ToolClaimError{
		Tool:      safeTool,
		Mismatch:  mismatch,
		RequestID: reqID,
		Count:     o.toolClaimMismatches,
	}
}

func (o *sessionOwner) refuseToolClaim(reqID int, safeTool string, mismatch ToolClaimMismatch) error {
	claimErr := o.nextToolClaimError(reqID, safeTool, mismatch)
	if o.settleRequest(reqID, reqErrored) {
		return o.beginRefusal(reqID, claimErr)
	}
	return nil
}

// commitRequest dispatches an authorized request to its callback. It runs only
// from onOutAuthDone, so a callback never starts while the gate is closed.
func (o *sessionOwner) commitRequest(it *outItem) error {
	ev := it.event
	if !o.isRequestActive(ev.ID) {
		return nil
	}
	if ev.Kind == "infer" {
		if it.verifyRes != nil {
			o.push(&outItem{kind: outReply, reply: *it.verifyRes})
			return nil
		}
		if lost := o.lastLook(); lost != nil {
			return o.failAuthorization(it, lost)
		}
		if o.modelCallsReserved >= o.limits.MaxModelCalls {
			if o.settleRequest(ev.ID, reqErrored) {
				return o.beginRefusal(ev.ID, ErrLimit)
			}
			return nil
		}
		if o.h.Model == nil {
			if o.settleRequest(ev.ID, reqErrored) {
				return o.beginRefusal(ev.ID, ErrProvider)
			}
			return nil
		}
		call := o.trackInFlight(ev)
		o.modelCallsReserved++
		o.result.Calls++
		o.result.ModelCalls++
		if o.hooks != nil && o.hooks.onCallbackDispatch != nil {
			o.hooks.onCallbackDispatch("model", ev.ID)
		}
		cbID, cbDone := o.trackCallback()
		req := it.modelReq
		go func() {
			var late callbackOutcome
			defer func() {
				cbDone <- late
				close(cbDone)
			}()
			res := invokeSessionModel(call.ctx, o.sc, o.h.Model, o.in, o.limits.MaxFrame, ev, req)
			if !o.sendBgOp(reqDoneOp{id: ev.ID, cbID: cbID, res: res}) {
				late = lateCallbackOutcome(res)
			}
		}()
		return nil
	}
	declared := slices.ContainsFunc(o.in.Tools, func(t Definition) bool { return t.Name == ev.Name })
	safeTool := UnapprovedToolName
	if declared {
		safeTool = ev.Name
	}
	reqObj, argsHash, bodyErr := decodeCanonicalObject(ev.Body, o.limits.MaxFrame)
	var claimed Call
	var mismatch ToolClaimMismatch
	var recoverable bool
	if bodyErr == nil && declared {
		claimed, mismatch, recoverable = o.ledger.claim(ev.Name, reqObj, argsHash, o.limits.MaxFrame)
	}
	if lost := o.lastLook(); lost != nil {
		return o.failAuthorization(it, lost)
	}
	if bodyErr != nil {
		return o.refuseToolClaim(ev.ID, safeTool, ToolMismatchInvalidBody)
	}
	if !declared {
		return o.refuseToolClaim(ev.ID, safeTool, ToolMismatchUndeclaredTool)
	}
	if mismatch != "" {
		if recoverable && o.toolClaimMismatches < defaultMaxToolClaimRefusals {
			return o.commitReply(sessionDispatchResult{
				id:            ev.ID,
				kind:          "tool",
				requestScoped: true,
				category:      "tool",
				message:       toolClaimMismatchPublicMessage,
				internalErr:   o.nextToolClaimError(ev.ID, safeTool, mismatch),
			})
		}
		return o.refuseToolClaim(ev.ID, safeTool, mismatch)
	}
	if o.h.Tool == nil {
		if o.settleRequest(ev.ID, reqErrored) {
			return o.beginRefusal(ev.ID, ErrTool)
		}
		return nil
	}
	call := o.trackInFlight(ev)
	o.result.Calls++
	o.result.ToolCalls++
	if o.hooks != nil && o.hooks.onCallbackDispatch != nil {
		o.hooks.onCallbackDispatch("tool", ev.ID)
	}
	cbID, cbDone := o.trackCallback()
	go func() {
		var late callbackOutcome
		defer func() {
			cbDone <- late
			close(cbDone)
		}()
		res := invokeSessionTool(call.ctx, o.h.Tool, claimed, o.limits.MaxFrame, ev)
		if !o.sendBgOp(reqDoneOp{id: ev.ID, cbID: cbID, res: res}) {
			late = lateCallbackOutcome(res)
		}
	}()
	return nil
}

// lateCallbackOutcome is what a callback result leaves for the fence when the
// owner exited before taking it: its callback evidence and the usage the
// provider billed. The reply and any tool authorization in the result are
// abandoned with it.
func lateCallbackOutcome(res sessionDispatchResult) callbackOutcome {
	return callbackOutcome{fault: res.callbackEvidence(), interrupted: res.interrupted, reqID: res.id, usage: res.usage}
}

func (o *sessionOwner) trackInFlight(ev Event) *inFlightCall {
	reqCtx, reqCancel := context.WithCancelCause(o.ctx)
	call := &inFlightCall{ctx: reqCtx, cancel: reqCancel}
	o.inFlight[ev.ID] = call
	return call
}

// onReqDone stamps a finished callback's result into the outbox. The stamp
// fixes the reply's place in completion order before any authorization runs.
func (o *sessionOwner) onReqDone(op reqDoneOp) {
	o.untrackCallback(op.cbID)
	if call, ok := o.inFlight[op.id]; ok {
		call.cancel(ErrTeardown)
		delete(o.inFlight, op.id)
	}
	if op.res.usage != nil {
		o.result.Usage.Add(*op.res.usage)
		if len(o.result.CallUsage) < HardMaxModelCalls {
			o.result.CallUsage = append(o.result.CallUsage, CallUsage{RequestID: op.id, Usage: op.res.usage.recorded()})
		}
	}
	// Late results are dropped by id: a callback result counts only if
	// its request is still active when the owner handles it.
	if !o.isRequestActive(op.id) || o.state != sessionOpen {
		o.abandonReply(op.res)
		return
	}
	o.push(&outItem{kind: outReply, reply: op.res})
}

// commitReply chooses and queues the terminal frame for one request id.
func (o *sessionOwner) commitReply(outcome sessionDispatchResult) error {
	if !o.isRequestActive(outcome.id) {
		o.abandonReply(outcome)
		return nil
	}
	var prepared []preparedCall
	if !outcome.requestScoped && outcome.fault == nil && len(outcome.authCalls) > 0 {
		var prepErr error
		prepared, prepErr = o.ledger.prepare(outcome.authCalls, o.in.Tools, o.limits.MaxFrame)
		if prepErr != nil {
			outcome.fault = prepErr
		}
	}
	if lost := o.lastLook(); lost != nil {
		return o.replyAuthorityLost(outcome, lost)
	}
	switch {
	case outcome.requestScoped:
		reply := Response{
			Kind:     "request_error",
			ID:       outcome.id,
			Category: outcome.category,
			Status:   outcome.status,
			Message:  SanitizePublicErrorMessage(outcome.message, outcome.category),
		}
		if sent, err := o.send(reply); !sent {
			// The request_error was never queued, so no record is kept for
			// it; the callback's cause survives as a late fault.
			o.abandonReply(outcome)
			return err
		}
		o.settleRequest(outcome.id, reqErrored)
		rec := RequestErrorRecord{
			RequestID: outcome.id,
			Category:  outcome.category,
			Status:    outcome.status,
			Cause:     outcome.internalErr,
		}
		if len(o.result.RequestErrors) >= defaultMaxRequestErrorRecords {
			copy(o.result.RequestErrors, o.result.RequestErrors[1:])
			o.result.RequestErrors[len(o.result.RequestErrors)-1] = rec
		} else {
			o.result.RequestErrors = append(o.result.RequestErrors, rec)
		}
		return nil
	case outcome.fault != nil:
		o.settleRequest(outcome.id, reqErrored)
		return o.beginRefusal(outcome.id, outcome.fault)
	default:
		reply := Response{Kind: "reply", ID: outcome.id, Body: outcome.body, IsError: outcome.isError}
		if sent, err := o.send(reply); !sent {
			return err
		}
		// Sent means queued: commit request state and G3 authorizations at choice.
		o.settleRequest(outcome.id, reqReplied)
		o.ledger.commit(prepared)
		return nil
	}
}

func (o *sessionOwner) handleOp(rawOp sessionOp) (done bool, err error) {
	switch op := rawOp.(type) {
	case shutdownOp:
		o.onShutdown(op)
	case pauseOp:
		o.onPause(op)
	case resumeOp:
		o.onResume(op)
	case sendMsgOp:
		o.onSendMsg(op)
	case outAuthDoneOp:
		if err := o.onOutAuthDone(op); err != nil {
			return true, err
		}
	case reqDoneOp:
		o.onReqDone(op)
	case idleDoneOp:
		o.onIdleDone(op)
	case beatDoneOp:
		if err := o.onBeatDone(op); err != nil {
			return true, err
		}
	case startAuthDoneOp:
		if err := o.onStartAuthDone(op); err != nil {
			return true, err
		}
	case openRenewDoneOp:
		if err := o.onOpenRenewDone(op); err != nil {
			return true, err
		}
	case shutdownAuthDoneOp:
		if err := o.onShutdownAuthDone(op); err != nil {
			return true, err
		}
	case writeFailedOp:
		if cause := o.ended(); cause != nil {
			// The end of the session closes the box from this side, and a
			// write that fails on that says nothing.
			return true, cause
		}
		o.enterDraining(op.err)
	case exitedAuthDoneOp:
		switch o.settleAuth(&o.exitAuth, op.gen, &op.err, false) {
		case authIgnored:
			return false, nil
		case authFailed:
			return true, op.err
		}
		o.result.ShutdownReason = o.shutdownReason
		o.result.Late = *op.event.Late
		return true, nil
	}
	return false, nil
}

const maxPriorityOpsPerTurn = 8

func (o *sessionOwner) onLivenessExpired() error {
	o.stopLiveness()
	cause := ErrLease
	if o.state.starting() {
		cause = ErrSandbox
	}
	// A session that was cancelled already keeps that cause.
	o.cancel(cause)
	return o.ended()
}

func (o *sessionOwner) onReadDone(e error) (bool, error) {
	o.readDone = nil
	if o.state == sessionCommitting && e == nil {
		return false, nil
	}
	if cause := o.ended(); cause != nil {
		return true, cause
	}
	o.outputEnded = e == nil || errors.Is(e, ErrTransport)
	if o.refusal != nil && errors.Is(e, ErrTransport) {
		// The runner going away is the expected end of a refusal, also when
		// the refuse frame itself could not be written (HOST-3).
		return true, o.refusal
	}
	if e == nil {
		e = ErrTransport
	}
	return true, e
}

// pollLifecycle checks cancellation, liveness, pause deadline, transport EOF,
// and periodic heartbeat ticks without blocking so continuous host requests
// cannot starve lifecycle events. Every deadline check runs before any receive.
func (o *sessionOwner) pollLifecycle(beatC <-chan time.Time) (bool, error) {
	select {
	case <-o.ctx.Done():
		return true, o.ended()
	default:
	}
	if o.livenessExpired() {
		return true, o.onLivenessExpired()
	}
	o.enforcePauseDeadline()
	select {
	case e := <-o.readDone:
		if done, err := o.onReadDone(e); done {
			return true, err
		}
	default:
	}
	select {
	case <-beatC:
		o.onBeatTick()
	default:
	}
	return false, nil
}

func (o *sessionOwner) run(beatC <-chan time.Time) error {
	o.armLiveness()
	defer o.stopLiveness()

	o.startAuthority(&o.startAuth, authCheck, nil, func(gen uint64, err error, _ bool) sessionOp {
		return startAuthDoneOp{gen: gen, err: err}
	})

	for {
		if done, err := o.pollLifecycle(beatC); done {
			return err
		}

		// Prioritize a bounded batch of pending host requests and worker
		// completions ahead of reading the next container frame, checking
		// cancellation and expired deadlines before each receive and handling
		// every received value directly.
		drained := 0
		for drained < maxPriorityOpsPerTurn {
			select {
			case <-o.ctx.Done():
				return o.ended()
			default:
			}
			if o.livenessExpired() {
				return o.onLivenessExpired()
			}
			o.enforcePauseDeadline()
			select {
			case rawOp := <-o.ops:
				drained++
				if done, err := o.handleOp(rawOp); done {
					return err
				}
			default:
				drained = -1
			}
			if drained < 0 {
				break
			}
		}

		if drained == maxPriorityOpsPerTurn {
			if done, err := o.pollLifecycle(beatC); done {
				return err
			}
			select {
			case sf := <-o.frames:
				if done, err := o.onFrame(sf); done {
					return err
				}
			default:
			}
			continue
		}

		var livenessC <-chan time.Time
		if o.livenessTimer != nil {
			livenessC = o.livenessTimer.C
		}
		var pauseC <-chan time.Time
		if o.pauseTimer != nil {
			pauseC = o.pauseTimer.C
		}

		// Deadline checks happened above before receiving; handle whichever
		// channel fires directly without an intervening deadline check.
		select {
		case <-o.ctx.Done():
			return o.ended()
		case <-livenessC:
			return o.onLivenessExpired()
		case <-pauseC:
			o.onPauseExpired()
		case e := <-o.readDone:
			if done, err := o.onReadDone(e); done {
				return err
			}
		case <-beatC:
			o.onBeatTick()
		case sf := <-o.frames:
			if done, err := o.onFrame(sf); done {
				return err
			}
		case rawOp := <-o.ops:
			if done, err := o.handleOp(rawOp); done {
				return err
			}
		}
	}
}

// errInstanceClose reports that Instance.Close failed while the session's
// sandbox was cleaned up.
var errInstanceClose = errors.New("close sandbox")

func superviseSession(
	parent context.Context,
	conn Instance,
	h SessionHost,
	sc SessionCodec,
	in SessionInput,
	limits Limits,
	start Start,
	started time.Time,
	lifetimeDeadline time.Time,
	ceilingDeadline time.Time,
	ops chan sessionOp,
	ownerExited chan struct{},
	fence *callbackFence,
) (result SessionResult, err error) {
	cfg := h.Profile.Config
	lifetimeCtx, stopLifetime := context.WithDeadlineCause(parent, lifetimeDeadline, context.DeadlineExceeded)
	defer stopLifetime()
	ctx, cancel := context.WithCancelCause(lifetimeCtx)
	frames := make(chan sessionFrame)
	readDone := make(chan error, 1)
	go func() {
		readDone <- readSessionWorker(ctx, conn, frames, limits.MaxFrame)
	}()
	closeReq := make(chan struct{}, 1)
	closeDone := make(chan error, 1)
	go func() {
		<-closeReq
		closeDone <- conn.Close()
	}()
	// startClose asks the cleanup goroutine to close the instance, once, and
	// returns the channel that delivers what Close reported.
	startClose := func() <-chan error {
		select {
		case closeReq <- struct{}{}:
		default:
		}
		return closeDone
	}
	closeInstance := context.AfterFunc(ctx, func() {
		startClose()
	})
	beat := time.NewTicker(cfg.Heartbeat)
	defer beat.Stop()

	lc := newLeaseController(h.Authority, cfg.Lease, ceilingDeadline, started, cancel)
	defer lc.stop()

	owner := &sessionOwner{
		ctx:                ctx,
		cancel:             cancel,
		conn:               conn,
		h:                  h,
		sc:                 sc,
		in:                 in,
		cfg:                cfg,
		limits:             limits,
		start:              start,
		started:            started,
		lc:                 lc,
		maxIdleQueue:       defaultMaxIdleQueue,
		frames:             frames,
		readDone:           readDone,
		ops:                ops,
		ownerExited:        ownerExited,
		fence:              fence,
		hooks:              h.ownerHooks,
		shutdownGraceErr:   fmt.Errorf("shutdown grace expired: %w", ErrTransport),
		drainGraceErr:      fmt.Errorf("drain grace expired: %w", ErrTransport),
		state:              sessionStart,
		reqStates:          map[int]reqState{},
		nextReqID:          1,
		maxPendingMsgBytes: max(4*limits.MaxFrame, 1<<20),
		ledger:             newCallLedgerWithLimits(defaultMaxLedgerPendingEntries, max(4*limits.MaxFrame, 1<<20), defaultMaxLedgerSeenIDs),
		inFlight:           map[int]*inFlightCall{},
	}
	owner.ledger.recordSeeded(in.Seed)
	writeQueueCap := max(4*limits.MaxConcurrency, defaultWriteQueueCap)
	owner.writer = newFrameWriter(conn, limits.MaxFrame, writeQueueCap, func(wErr error) {
		owner.sendBgOp(writeFailedOp{err: wErr})
	})

	defer func() {
		owner.stopLiveness()
		owner.stopGrace()
		owner.clearOutbox()
		lc.stop()
		err = lc.verdict(err)
		cancelCause := ErrTeardown
		if errors.Is(initiatingCause(err), ErrLease) {
			cancelCause = err
		}
		owner.cancelAllInFlight(cancelCause)
		owner.cancelBackgroundChecks(cancelCause)
		// Once ctx has ended the box is being closed from this side, and a write
		// failing on that says nothing. From here on only startClose closes it.
		boxOpen := closeInstance()
		if boxOpen {
			owner.noteWriteFailure(owner.writer.failure())
		}
		owner.writer.close()
		cancel(ErrTeardown)
		// The owner's own verdict is fixed here, before cleanup can add to
		// it: callback evidence joins the error of a failed session only.
		owner.endedInError = err != nil
		close(owner.ownerExited)
		owner.sealFence()
		if boxOpen && owner.outputEnded {
			// The end of the box's output can be seen before the write that
			// failed first has returned.
			owner.noteWriteFailure(owner.writer.settle(parent, cfg.Grace))
		}
		closeErr := <-startClose()
		err = owner.withWriteFailure(lc.verdict(err))
		// HOST-3: a failed session returns the independent causes and
		// prevented-send evidence of the callbacks whose replies it abandoned,
		// beside the fault that started a refusal. The initiating cause stays
		// the cause.
		err = withCallbackEvidence(err, append([]error{&AttemptError{Callback: owner.retainedCallback, NotSent: owner.retainedNotSent}}, owner.abandonedFaults...))
		if closeErr != nil {
			// A sandbox that could not be removed is reported even when the
			// session itself ended cleanly.
			err = joinSecondary(err, fmt.Errorf("%w %s: %w", errInstanceClose, conn.Name(), closeErr))
		}
		result = owner.result
		result.LeaseRenewals = lc.renewalCount()
		result.LateFaults = owner.fence.lateFaultsOr(owner.lateFaults)
	}()

	if cause := context.Cause(ctx); cause != nil {
		return result, cause
	}

	err = owner.run(beat.C)
	return owner.result, err
}
