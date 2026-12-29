package agenttether

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	// MinAllowedModelOutput is the minimum MaxModelBytes accepted by OutputConfig,
	// guaranteeing enough room for the worst-case structured ProgramToolError
	// envelope across every ProgramFailureKind without turning recoverable
	// program failures into attempt refusals (E5/E6).
	MinAllowedModelOutput = 256
	// DefaultMaxModelOutput caps the program output returned to the model by
	// default. Codex shortens a tool result of about 12,000 bytes itself, and
	// verification refuses the shortened one, so the default stays below that.
	DefaultMaxModelOutput = 10 << 10
	// MaxAllowedModelOutput guarantees model output plus tool/MCP framing stays under MaxFrame.
	MaxAllowedModelOutput = MaxFrame - 2048
	// DefaultOutputChunkBytes bounds each raw output chunk so JSON-escaped frames stay well under MaxFrame.
	DefaultOutputChunkBytes = 32 << 10
	// DefaultMaxAuditOutput caps total streamed output per program invocation
	// when no streaming OutputSink is configured. Matches DefaultMaxAuditMemoryBytes
	// so every accepted byte is retained in LocalToolAudit without silent loss.
	DefaultMaxAuditOutput = DefaultMaxAuditMemoryBytes
	// MaxAllowedAuditOutput is the hard ceiling on OutputConfig.MaxAuditBytes
	// when no streaming OutputSink is configured. Matches MaxAllowedAuditMemory
	// so accepting larger logs requires OutputConfig.OutputSink.
	MaxAllowedAuditOutput = int64(MaxAllowedAuditMemory)
	// DefaultMaxStreamAuditOutput is the default streaming throughput cap when
	// a host supplies OutputConfig.OutputSink (multi-gigabyte E5 logs).
	DefaultMaxStreamAuditOutput = int64(2) << 30
	// MaxAllowedStreamAuditOutput is the hard ceiling on OutputConfig.MaxAuditBytes
	// when a host supplies OutputConfig.OutputSink. Host RAM retention remains
	// independently bounded by MaxAuditMemoryBytes (<= MaxAllowedAuditMemory).
	MaxAllowedStreamAuditOutput = int64(16) << 30
	// DefaultMaxAuditMemoryBytes caps in-memory host retention for LocalToolAudit.Stdout/Stderr.
	DefaultMaxAuditMemoryBytes = 1 << 20
	// MaxAllowedAuditMemory is the hard ceiling on host in-memory audit buffering per call.
	MaxAllowedAuditMemory = 4 << 20

	// OutputEncodingBase64 identifies standard base64-encoded binary output chunks
	// and retained audit buffers so arbitrary non-UTF-8 stdout/stderr bytes survive
	// JSON transport and audit serialization losslessly.
	OutputEncodingBase64 = "base64"
)

// OutputChunk carries a single bounded stdout or stderr chunk streamed from a
// running sandbox program to the host's audit sink (E5). When Encoding is "",
// Data holds valid UTF-8 text; when Encoding is OutputEncodingBase64, Data
// holds standard base64 of the exact original bytes.
type OutputChunk struct {
	CallID    string `json:"call_id"`
	ProgramID string `json:"program_id,omitempty"`
	Seq       int    `json:"seq"`
	Stream    string `json:"stream"`
	Encoding  string `json:"encoding,omitempty"`
	Data      string `json:"data"`
}

// ErrCodeModeFrameLimit reports code mode configured with a frame limit below
// the default.
var ErrCodeModeFrameLimit = errors.New("code mode needs a frame limit of at least the default")

// codeModeFrameLimit refuses code mode under a frame limit smaller than
// DefaultMaxFrame. Code mode sizes its output chunks, model-facing results and
// tool replies against that default (MaxAllowedModelOutput,
// DefaultOutputChunkBytes), so under a smaller limit a valid program result
// would be an oversized frame and end the attempt. maxFrame zero means the
// default.
func codeModeFrameLimit(codeMode bool, maxFrame int) error {
	if !codeMode || maxFrame == 0 || maxFrame >= DefaultMaxFrame {
		return nil
	}
	return fmt.Errorf("frame limit %d is below %d: %w: %w", maxFrame, DefaultMaxFrame, ErrCodeModeFrameLimit, ErrConfig)
}

// Bytes returns the exact original bytes carried by this OutputChunk.
func (c OutputChunk) Bytes() ([]byte, error) {
	return DecodeOutputChunk(c.Encoding, c.Data)
}

// EncodeOutputChunk encodes raw output bytes for bounded wire and audit delivery.
// Valid UTF-8 is returned directly with encoding ""; non-UTF-8 binary bytes are
// encoded with standard base64 and encoding OutputEncodingBase64.
func EncodeOutputChunk(raw []byte) (encoding, data string) {
	if utf8.Valid(raw) {
		return "", string(raw)
	}
	return OutputEncodingBase64, base64.StdEncoding.EncodeToString(raw)
}

// DecodeOutputChunk decodes an output payload produced by EncodeOutputChunk.
func DecodeOutputChunk(encoding, data string) ([]byte, error) {
	switch encoding {
	case "":
		if !utf8.ValidString(data) {
			return nil, ErrUnicode
		}
		return []byte(data), nil
	case OutputEncodingBase64:
		if data == "" || strings.ContainsAny(data, "\r\n") {
			return nil, ErrFrame
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(data)
		if err != nil {
			return nil, ErrFrame
		}
		return raw, nil
	default:
		return nil, ErrFrame
	}
}

func decodeLocalOutputData(encoding, data string) ([]byte, error) {
	if data == "" {
		return nil, ErrFrame
	}
	raw, err := DecodeOutputChunk(encoding, data)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, ErrFrame
	}
	return raw, nil
}

// DecodedOutputLen returns the exact original byte length represented by an
// encoded output chunk after validating its encoding.
func DecodedOutputLen(encoding, data string) (int, error) {
	raw, err := DecodeOutputChunk(encoding, data)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func encodeAuditBytes(raw []byte) (encoding, data string) {
	if len(raw) == 0 {
		return "", ""
	}
	return EncodeOutputChunk(raw)
}

// OutputConfig bounds program output returned to the model while delivering
// full program logs to the host audit hook and optional streaming OutputSink.
type OutputConfig struct {
	// MaxModelBytes caps output returned to the model (default 10 KiB, range [MinAllowedModelOutput, MaxAllowedModelOutput]).
	// Codex cuts a result of about 12,000 bytes, which ends the run, so do not raise it with Codex.
	MaxModelBytes int
	// MaxAuditBytes caps total raw bytes accepted per program invocation.
	// Without OutputSink, defaults to MaxAuditMemoryBytes when set or
	// DefaultMaxAuditOutput (1 MiB) otherwise, with ceiling MaxAllowedAuditOutput
	// (4 MiB == MaxAllowedAuditMemory), and must not exceed MaxAuditMemoryBytes
	// so every accepted byte is retained in LocalToolAudit without silent loss.
	// With OutputSink, defaults to DefaultMaxStreamAuditOutput (2 GiB) with
	// ceiling MaxAllowedStreamAuditOutput (16 GiB).
	MaxAuditBytes int64
	// MaxAuditMemoryBytes caps in-memory retention in LocalToolAudit.Stdout/Stderr/Output
	// (default 1 MiB, ceiling MaxAllowedAuditMemory = 4 MiB). Without OutputSink,
	// defaults to MaxAuditBytes when MaxAuditBytes is set and must be >= MaxAuditBytes
	// so no accepted output is lost. With OutputSink, independently bounds RAM
	// retention while OutputSink receives every accepted chunk up to MaxAuditBytes.
	MaxAuditMemoryBytes int
	// OutputSink optionally receives every streamed chunk as it arrives (as well
	// as any non-empty inline local_audit output) so large logs do not need to
	// be buffered in memory.
	OutputSink func(OutputChunk)
}

func (c OutputConfig) normalizeAndValidate() (OutputConfig, error) {
	out := c
	if out.MaxModelBytes == 0 {
		out.MaxModelBytes = DefaultMaxModelOutput
	}
	if out.MaxModelBytes < MinAllowedModelOutput || out.MaxModelBytes > MaxAllowedModelOutput {
		return OutputConfig{}, fmt.Errorf("max_model_bytes %d out of range [%d, %d]: %w", out.MaxModelBytes, MinAllowedModelOutput, MaxAllowedModelOutput, ErrConfig)
	}
	if out.MaxAuditMemoryBytes < 0 || out.MaxAuditMemoryBytes > MaxAllowedAuditMemory {
		return OutputConfig{}, fmt.Errorf("max_audit_memory_bytes %d out of range [0, %d]: %w", out.MaxAuditMemoryBytes, MaxAllowedAuditMemory, ErrConfig)
	}
	if out.OutputSink != nil {
		if out.MaxAuditBytes == 0 {
			out.MaxAuditBytes = DefaultMaxStreamAuditOutput
		}
		if out.MaxAuditBytes < int64(out.MaxModelBytes) || out.MaxAuditBytes > MaxAllowedStreamAuditOutput {
			return OutputConfig{}, fmt.Errorf("max_audit_bytes %d out of range [%d, %d]: %w", out.MaxAuditBytes, out.MaxModelBytes, MaxAllowedStreamAuditOutput, ErrConfig)
		}
		if out.MaxAuditMemoryBytes == 0 {
			out.MaxAuditMemoryBytes = DefaultMaxAuditMemoryBytes
		}
		return out, nil
	}
	// Without OutputSink, every accepted byte must be retained in memory so
	// E5 never silently loses log content past MaxAuditMemoryBytes.
	if out.MaxAuditBytes == 0 {
		if out.MaxAuditMemoryBytes > 0 {
			out.MaxAuditBytes = int64(out.MaxAuditMemoryBytes)
		} else {
			out.MaxAuditBytes = DefaultMaxAuditOutput
		}
	}
	if out.MaxAuditBytes < int64(out.MaxModelBytes) || out.MaxAuditBytes > MaxAllowedAuditOutput {
		return OutputConfig{}, fmt.Errorf("max_audit_bytes %d out of range [%d, %d] without OutputSink (supply OutputSink for larger logs): %w", out.MaxAuditBytes, out.MaxModelBytes, MaxAllowedAuditOutput, ErrConfig)
	}
	if out.MaxAuditMemoryBytes == 0 {
		out.MaxAuditMemoryBytes = int(out.MaxAuditBytes)
	}
	if out.MaxAuditBytes > int64(out.MaxAuditMemoryBytes) {
		return OutputConfig{}, fmt.Errorf("max_audit_bytes %d exceeds max_audit_memory_bytes %d without OutputSink (supply OutputSink or raise MaxAuditMemoryBytes): %w", out.MaxAuditBytes, out.MaxAuditMemoryBytes, ErrConfig)
	}
	return out, nil
}

// OutputBudget enforces a shared byte limit across one or more
// OutputChunkWriters and invokes an optional callback at most once when the
// limit is breached so callers can immediately cancel execution.
type OutputBudget struct {
	mu       sync.Mutex
	maxTotal int64
	used     int64
	exceeded bool
	onLimit  func()
	once     sync.Once
}

// NewOutputBudget creates a shared output byte budget. When maxTotal <= 0, no
// byte limit is enforced unless MarkExceeded is called explicitly.
func NewOutputBudget(maxTotal int64, onLimit func()) *OutputBudget {
	return &OutputBudget{
		maxTotal: maxTotal,
		onLimit:  onLimit,
	}
}

// Exceeded reports whether this budget has been breached.
func (b *OutputBudget) Exceeded() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

// MarkExceeded records a breach and invokes onLimit at most once.
func (b *OutputBudget) MarkExceeded() {
	if b == nil {
		return
	}
	b.markExceededNoCallback()
	b.triggerLimit()
}

func (b *OutputBudget) markExceededNoCallback() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	b.exceeded = true
	b.mu.Unlock()
	return true
}

func (b *OutputBudget) triggerLimit() {
	if b != nil && b.onLimit != nil {
		b.once.Do(b.onLimit)
	}
}

func (b *OutputBudget) reserve(n int64) (allowed, dropped int64, hitLimit, alreadyExceeded bool) {
	if b == nil {
		return n, 0, false, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// An explicit breach stops a budget that has no byte limit as well.
	if b.exceeded {
		return 0, n, false, true
	}
	if b.maxTotal <= 0 {
		return n, 0, false, false
	}
	rem := b.maxTotal - b.used
	if rem <= 0 {
		b.exceeded = true
		return 0, n, true, false
	}
	if n > rem {
		b.used += rem
		b.exceeded = true
		return rem, n - rem, true, false
	}
	b.used += n
	return n, 0, false, false
}

// OutputChunkWriter splits arbitrarily large output streams into bounded
// chunks below MaxFrame without buffering the entire stream in memory.
// Original bytes are preserved losslessly: valid UTF-8 chunks are emitted with
// encoding "", while chunks containing non-UTF-8 binary bytes are emitted with
// encoding OutputEncodingBase64 so audit capture never corrupts binary output.
// Budgeting, TotalBytes, DroppedBytes, and ObservedBytes all track exact raw
// byte counts.
type OutputChunkWriter struct {
	mu        sync.Mutex
	stream    string
	chunkSize int
	budget    *OutputBudget
	emit      func(stream, encoding, data string) error
	rawCarry  []byte // at most 3 bytes of an incomplete valid trailing UTF-8 rune
	buf       []byte // raw bytes already reserved in budget, awaiting emit
	total     int64  // raw bytes emitted
	observed  int64  // raw input bytes observed in Write
	dropped   int64  // raw bytes omitted due to budget/emit limit
	exceeded  bool
	emitErr   error
}

// NewOutputChunkWriter constructs a streaming writer for "stdout" or "stderr".
func NewOutputChunkWriter(stream string, chunkSize int, maxTotal int64, emit func(stream, encoding, data string) error) *OutputChunkWriter {
	var budget *OutputBudget
	if maxTotal > 0 {
		budget = NewOutputBudget(maxTotal, nil)
	}
	return NewOutputChunkWriterWithBudget(stream, chunkSize, budget, emit)
}

// NewOutputChunkWriterWithBudget constructs a streaming writer bound to a
// shared OutputBudget so single-stream and combined-stream overflows both
// trigger immediate limit enforcement and cancellation.
func NewOutputChunkWriterWithBudget(stream string, chunkSize int, budget *OutputBudget, emit func(stream, encoding, data string) error) *OutputChunkWriter {
	if chunkSize <= 0 || chunkSize > DefaultOutputChunkBytes {
		chunkSize = DefaultOutputChunkBytes
	} else if chunkSize < utf8.UTFMax {
		chunkSize = utf8.UTFMax
	}
	return &OutputChunkWriter{
		stream:    stream,
		chunkSize: chunkSize,
		budget:    budget,
		emit:      emit,
	}
}

// Write emits bounded encoded chunks incrementally (plain UTF-8 when valid,
// base64 when non-UTF-8), keeping no more than one incomplete chunk buffered
// however large p is. Incomplete trailing valid UTF-8 rune prefixes (at most 3
// bytes) are held briefly across Write boundaries so valid UTF-8 text is not
// needlessly split, and flushed losslessly as original bytes on Flush. If
// writing would exceed the budget, Write emits up to the budget, accounts for
// all dropped raw bytes, marks the limit exceeded, triggers any budget onLimit
// callback, and returns ErrSize.
//
// Write follows io.Writer: beside a nil error it returns len(p), and beside an
// error it returns how many leading bytes of p the writer took. On a budget
// breach that is the part of p inside the budget, which has been emitted; on an
// emission failure it is the part of p already emitted, and the rest is
// dropped.
func (w *OutputChunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	triggerLimit := false
	defer func() {
		if triggerLimit && w.budget != nil {
			w.budget.triggerLimit()
		}
	}()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.observed += int64(len(p))
	if w.emitErr != nil {
		w.dropped += int64(len(p))
		return 0, w.emitErr
	}
	if w.exceeded {
		w.dropped += int64(len(p))
		return 0, ErrSize
	}

	// The stream this call continues is the held rune prefix followed by p.
	// It is handled as head followed by rest so p is never copied whole: head
	// is a few bytes that begin with the held prefix, and rest is the
	// remainder of p. When p is long enough, head ends where the rune the
	// prefix began ends (or where it proves invalid), so in valid UTF-8 the
	// seam between head and rest is a rune boundary.
	held := len(w.rawCarry)
	var headBuf [4 * utf8.UTFMax]byte
	var head []byte
	rest := p
	if held > 0 {
		head = append(headBuf[:0], w.rawCarry...)
		w.rawCarry = w.rawCarry[:0]
		if len(p) < 2*utf8.UTFMax {
			head = append(head, p...)
			rest = nil
		} else {
			taken := 0
			for !utf8.FullRune(head) {
				head = append(head, p[taken])
				taken++
			}
			rest = p[taken:]
		}
	}
	// Hold back an incomplete trailing rune. utf8SafeCut reads at most the
	// last UTFMax bytes, which all lie in rest whenever rest is not empty.
	var carry []byte
	if len(rest) > 0 {
		end := utf8SafeCut(rest, len(rest))
		carry, rest = rest[end:], rest[:end]
	} else {
		end := utf8SafeCut(head, len(head))
		carry, head = head[end:], head[:end]
	}
	complete := len(head) + len(rest)

	if complete == 0 {
		if w.budget != nil && w.budget.Exceeded() {
			w.exceeded = true
			w.dropped += int64(len(carry))
			triggerLimit = true
			return 0, ErrSize
		}
		w.rawCarry = append(w.rawCarry[:0], carry...)
		return len(p), nil
	}

	accepted := complete
	hitLimit := false
	if w.budget != nil {
		allowed, _, hit, already := w.budget.reserve(int64(complete))
		if already {
			w.exceeded = true
			w.dropped += int64(complete) + int64(len(carry))
			triggerLimit = true
			if err := w.flushBufLocked(); err != nil {
				return 0, err
			}
			return 0, ErrSize
		}
		if hit {
			triggerLimit = true
			hitLimit = true
			accepted = 0
			if allowed > 0 {
				accepted = budgetCutPoint(head, rest, int(allowed))
			}
			w.dropped += int64(complete-accepted) + int64(len(carry))
			carry = nil
		}
	}
	if len(carry) > 0 {
		w.rawCarry = append(w.rawCarry[:0], carry...)
	}

	// Bytes leave in the order they arrived: those buffered by earlier calls,
	// then the held prefix, then p. emitted counts what this call emits, so
	// the bytes of p among them are those past the first two groups.
	pendingBefore := len(w.buf)
	var emitted int
	tookFromP := func() int {
		n := emitted - pendingBefore - held
		if n < 0 {
			return 0
		}
		if n > len(p) {
			return len(p)
		}
		return n
	}
	headTake := accepted
	if headTake > len(head) {
		headTake = len(head)
	}
	segments := [2][]byte{head[:headTake], rest[:accepted-headTake]}
	remaining := accepted
	if bound := w.chunkSize + 1 + utf8.UTFMax; len(w.buf)+remaining >= w.chunkSize && cap(w.buf) < bound {
		// One chunk, the byte past it, and a rune prefix Flush may append.
		w.buf = append(make([]byte, 0, bound), w.buf...)
	}
	for len(w.buf)+remaining >= w.chunkSize {
		// Top the buffer up to one byte past a chunk, which is everything the
		// cut point reads, so the buffer never grows with the size of p.
		for i := range segments {
			need := w.chunkSize + 1 - len(w.buf)
			if need <= 0 {
				break
			}
			if need > len(segments[i]) {
				need = len(segments[i])
			}
			w.buf = append(w.buf, segments[i][:need]...)
			segments[i] = segments[i][need:]
			remaining -= need
		}
		cut := chunkCutPoint(w.buf, w.chunkSize)
		if cut <= 0 || cut > len(w.buf) {
			cut = len(w.buf)
		}
		encoding, data := EncodeOutputChunk(w.buf[:cut])
		if w.emit != nil {
			if err := w.emit(w.stream, encoding, data); err != nil {
				w.dropped += int64(len(w.buf)) + int64(remaining) + int64(len(w.rawCarry))
				w.buf = w.buf[:0]
				w.rawCarry = w.rawCarry[:0]
				if errors.Is(err, ErrSize) {
					w.exceeded = true
					if w.budget != nil {
						w.budget.markExceededNoCallback()
						triggerLimit = true
					}
				} else if w.emitErr == nil {
					w.emitErr = err
				}
				return tookFromP(), err
			}
		}
		w.total += int64(cut)
		emitted += cut
		w.buf = w.buf[:copy(w.buf, w.buf[cut:])]
	}
	for _, segment := range segments {
		w.buf = append(w.buf, segment...)
	}
	if hitLimit {
		before := w.total
		err := w.flushBufLocked()
		emitted += int(w.total - before)
		if err != nil {
			if errors.Is(err, ErrSize) {
				w.exceeded = true
				if w.budget != nil {
					w.budget.markExceededNoCallback()
				}
			}
			return tookFromP(), err
		}
		w.exceeded = true
		return tookFromP(), ErrSize
	}
	return len(p), nil
}

// budgetCutPoint returns how many leading bytes of head followed by rest fit
// in allowed bytes, where allowed is positive and less than their combined
// length. Valid UTF-8 is cut on a rune boundary; anything else is cut at the
// byte. In valid UTF-8 the seam between head and rest is a rune boundary.
func budgetCutPoint(head, rest []byte, allowed int) int {
	if !utf8.Valid(head) || !utf8.Valid(rest) {
		return allowed
	}
	if allowed <= len(head) {
		return utf8SafeCut(head, allowed)
	}
	return len(head) + utf8SafeCut(rest, allowed-len(head))
}

// Flush emits any trailing buffered bytes (including incomplete UTF-8 carry
// bytes preserved losslessly) under the budget.
func (w *OutputChunkWriter) Flush() error {
	triggerLimit := false
	defer func() {
		if triggerLimit && w.budget != nil {
			w.budget.triggerLimit()
		}
	}()
	w.mu.Lock()
	defer w.mu.Unlock()
	var carryErr error
	if w.emitErr != nil {
		w.dropped += int64(len(w.rawCarry)) + int64(len(w.buf))
		w.rawCarry = w.rawCarry[:0]
		w.buf = w.buf[:0]
		return w.emitErr
	}
	if len(w.rawCarry) > 0 {
		carry := append([]byte(nil), w.rawCarry...)
		w.rawCarry = w.rawCarry[:0]
		if w.exceeded {
			w.dropped += int64(len(carry))
			carryErr = ErrSize
		} else if w.budget != nil {
			allowed, _, hit, already := w.budget.reserve(int64(len(carry)))
			if already {
				w.exceeded = true
				w.dropped += int64(len(carry))
				triggerLimit = true
				carryErr = ErrSize
			} else if hit {
				triggerLimit = true
				cut := int(allowed)
				if cut < 0 {
					cut = 0
				}
				if cut > len(carry) {
					cut = len(carry)
				}
				w.dropped += int64(len(carry) - cut)
				if cut > 0 {
					w.buf = append(w.buf, carry[:cut]...)
				}
				w.exceeded = true
				carryErr = ErrSize
			} else {
				w.buf = append(w.buf, carry...)
			}
		} else {
			w.buf = append(w.buf, carry...)
		}
	}
	if err := w.flushBufLocked(); err != nil {
		if errors.Is(err, ErrSize) && w.budget != nil {
			w.budget.markExceededNoCallback()
			triggerLimit = true
		}
		return err
	}
	return carryErr
}

func chunkCutPoint(buf []byte, limit int) int {
	if limit <= 0 || len(buf) == 0 {
		return 0
	}
	if len(buf) <= limit {
		return len(buf)
	}
	if utf8.Valid(buf[:limit]) {
		return limit
	}
	if c := utf8SafeCut(buf, limit); c > 0 && utf8.Valid(buf[:c]) {
		return c
	}
	return limit
}

func (w *OutputChunkWriter) flushBufLocked() error {
	for len(w.buf) > 0 {
		cut := chunkCutPoint(w.buf, w.chunkSize)
		if cut == 0 {
			cut = len(w.buf)
		}
		rawChunk := make([]byte, cut)
		copy(rawChunk, w.buf[:cut])
		w.buf = append(w.buf[:0], w.buf[cut:]...)
		encoding, data := EncodeOutputChunk(rawChunk)
		if w.emit != nil {
			if err := w.emit(w.stream, encoding, data); err != nil {
				w.dropped += int64(len(rawChunk)) + int64(len(w.buf))
				w.buf = w.buf[:0]
				if errors.Is(err, ErrSize) {
					w.exceeded = true
				} else if w.emitErr == nil {
					w.emitErr = err
				}
				return err
			}
		}
		w.total += int64(len(rawChunk))
	}
	return nil
}

// TotalBytes returns the total number of raw bytes emitted so far.
func (w *OutputChunkWriter) TotalBytes() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.total
}

// DroppedBytes returns the total number of raw bytes that could not be emitted
// because the audit output budget was exceeded or emission failed.
func (w *OutputChunkWriter) DroppedBytes() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped
}

// ObservedBytes returns the total number of raw input bytes written into this writer.
func (w *OutputChunkWriter) ObservedBytes() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.observed
}

// LimitExceeded reports whether this writer or its shared budget hit maxTotal.
func (w *OutputChunkWriter) LimitExceeded() bool {
	w.mu.Lock()
	exceeded := w.exceeded
	budget := w.budget
	w.mu.Unlock()
	return exceeded || budget.Exceeded()
}

func utf8SafeCut(b []byte, limit int) int {
	if limit <= 0 || len(b) == 0 {
		return 0
	}
	n := limit
	if len(b) < n {
		n = len(b)
	}
	// Walk back at most 3 bytes to check whether b[:n] ends with an incomplete
	// multi-byte UTF-8 rune (including when len(b) == limit). If so, exclude
	// that incomplete trailing sequence; when limit is shorter than the first
	// rune, this returns 0 (an empty valid prefix).
	start := n - 1
	for start > 0 && n-start < utf8.UTFMax && !utf8.RuneStart(b[start]) {
		start--
	}
	if utf8.RuneStart(b[start]) && !utf8.FullRune(b[start:n]) {
		return start
	}
	return n
}

type modelSpan struct {
	renderedEnd int
	rawEnd      int
	replacement bool
}

// modelStreamBuf holds sanitized valid UTF-8 model-facing text for one stream
// alongside an exact mapping from UTF-8-aligned rendered byte offsets back to
// original raw byte counts so binary replacement (\uFFFD) never inflates raw
// returned-byte accounting.
type modelStreamBuf struct {
	text  bytes.Buffer
	spans []modelSpan
}

func (b *modelStreamBuf) Len() int {
	if b == nil {
		return 0
	}
	return b.text.Len()
}

func (b *modelStreamBuf) String() string {
	if b == nil {
		return ""
	}
	return b.text.String()
}

func (b *modelStreamBuf) rawLen() int {
	if b == nil || len(b.spans) == 0 {
		return 0
	}
	return b.spans[len(b.spans)-1].rawEnd
}

func (b *modelStreamBuf) appendValid(raw []byte) {
	if len(raw) == 0 {
		return
	}
	b.text.Write(raw)
	if n := len(b.spans); n > 0 && !b.spans[n-1].replacement {
		b.spans[n-1].renderedEnd += len(raw)
		b.spans[n-1].rawEnd += len(raw)
		return
	}
	b.spans = append(b.spans, modelSpan{
		renderedEnd: b.text.Len(),
		rawEnd:      b.rawLen() + len(raw),
		replacement: false,
	})
}

func (b *modelStreamBuf) appendReplacement(rawCount int) {
	if rawCount <= 0 {
		return
	}
	b.text.WriteString("\uFFFD")
	b.spans = append(b.spans, modelSpan{
		renderedEnd: b.text.Len(),
		rawEnd:      b.rawLen() + rawCount,
		replacement: true,
	})
}

// appendRaw sanitizes raw bytes into valid UTF-8 (replacing each maximal run
// of invalid bytes with U+FFFD, matching strings.ToValidUTF8) within rem
// rendered bytes and records the raw-to-rendered span map.
func (b *modelStreamBuf) appendRaw(raw []byte, rem int) (added int, truncated bool) {
	if len(raw) == 0 {
		return 0, false
	}
	if rem <= 0 {
		return 0, true
	}
	if utf8.Valid(raw) {
		if len(raw) <= rem {
			b.appendValid(raw)
			return len(raw), false
		}
		cut := utf8SafeCut(raw, rem)
		if cut > 0 {
			b.appendValid(raw[:cut])
		}
		return cut, true
	}

	const replLen = len("\uFFFD")
	i := 0
	for i < len(raw) {
		j := i
		for j < len(raw) {
			r, size := utf8.DecodeRune(raw[j:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			j += size
		}
		if j > i {
			seg := raw[i:j]
			if len(seg) <= rem {
				b.appendValid(seg)
				added += len(seg)
				rem -= len(seg)
				i = j
				continue
			}
			cut := utf8SafeCut(seg, rem)
			if cut > 0 {
				b.appendValid(seg[:cut])
				added += cut
			}
			return added, true
		}

		// Maximal contiguous run of invalid UTF-8 bytes -> single U+FFFD.
		for j < len(raw) {
			r, size := utf8.DecodeRune(raw[j:])
			if r != utf8.RuneError || size != 1 {
				break
			}
			j += size
		}
		if replLen > rem {
			return added, true
		}
		b.appendReplacement(j - i)
		added += replLen
		rem -= replLen
		i = j
	}
	return added, false
}

// rawBytesForRendered returns the exact raw input byte count represented by the
// UTF-8-aligned rendered prefix of length renderedLen.
func (b *modelStreamBuf) rawBytesForRendered(renderedLen int) int {
	if b == nil || renderedLen <= 0 || len(b.spans) == 0 {
		return 0
	}
	if renderedLen >= b.text.Len() {
		return b.spans[len(b.spans)-1].rawEnd
	}
	idx := sort.Search(len(b.spans), func(i int) bool {
		return b.spans[i].renderedEnd >= renderedLen
	})
	if idx >= len(b.spans) {
		return b.spans[len(b.spans)-1].rawEnd
	}
	sp := b.spans[idx]
	prevRendered, prevRaw := 0, 0
	if idx > 0 {
		prevRendered = b.spans[idx-1].renderedEnd
		prevRaw = b.spans[idx-1].rawEnd
	}
	if sp.replacement {
		if renderedLen == sp.renderedEnd {
			return sp.rawEnd
		}
		return prevRaw
	}
	return prevRaw + (renderedLen - prevRendered)
}

// TruncateUTF8 returns the longest valid UTF-8 prefix of s within maxBytes
// without splitting a multi-byte rune, returning an empty string when maxBytes
// is shorter than the first rune.
func TruncateUTF8(s string, maxBytes int) (string, bool) {
	return truncateUTF8(s, maxBytes)
}

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes <= 0 {
		return "", true
	}
	cut := utf8SafeCut([]byte(s), maxBytes)
	return s[:cut], true
}

type outputAccumulator struct {
	callID            string
	programID         string
	cfg               OutputConfig
	nextSeq           int
	totalBytes        int64
	modelUsed         int
	truncated         bool
	auditMemUsed      int
	auditMemTruncated bool
	auditMemDropped   int64
	modelStdout       modelStreamBuf
	modelStderr       modelStreamBuf
	auditStdout       bytes.Buffer
	auditStderr       bytes.Buffer
}

func newOutputAccumulator(callID, programID string, cfg OutputConfig) *outputAccumulator {
	return &outputAccumulator{
		callID:    callID,
		programID: programID,
		cfg:       cfg,
		nextSeq:   1,
	}
}

func (a *outputAccumulator) addChunkRecord(seq int, stream, encoding, data string) (OutputChunk, bool, error) {
	if seq != a.nextSeq {
		return OutputChunk{}, false, ErrFrame
	}
	if stream != "stdout" && stream != "stderr" {
		return OutputChunk{}, false, ErrFrame
	}
	raw, err := decodeLocalOutputData(encoding, data)
	if err != nil {
		return OutputChunk{}, false, err
	}
	if a.totalBytes+int64(len(raw)) > a.cfg.MaxAuditBytes {
		return OutputChunk{}, false, ErrSize
	}
	a.nextSeq++
	a.totalBytes += int64(len(raw))

	a.appendAuditMem(stream, raw)
	a.appendModel(stream, raw)
	if a.cfg.OutputSink == nil {
		return OutputChunk{}, false, nil
	}
	return OutputChunk{
		CallID:    a.callID,
		ProgramID: a.programID,
		Seq:       seq,
		Stream:    stream,
		Encoding:  encoding,
		Data:      data,
	}, true, nil
}

func (a *outputAccumulator) addChunk(seq int, stream, encoding, data string) error {
	ch, emit, err := a.addChunkRecord(seq, stream, encoding, data)
	if err != nil {
		return err
	}
	if emit {
		a.cfg.OutputSink(ch)
	}
	return nil
}

func (a *outputAccumulator) appendAuditMem(stream string, raw []byte) {
	if len(raw) == 0 {
		return
	}
	if a.auditMemTruncated {
		a.auditMemDropped += int64(len(raw))
		return
	}
	rem := a.cfg.MaxAuditMemoryBytes - a.auditMemUsed
	if rem <= 0 {
		a.auditMemTruncated = true
		a.auditMemDropped += int64(len(raw))
		return
	}
	piece := raw
	if len(piece) > rem {
		cut := rem
		if utf8.Valid(piece) {
			cut = utf8SafeCut(piece, rem)
		}
		piece = piece[:cut]
		a.auditMemTruncated = true
		a.auditMemDropped += int64(len(raw) - len(piece))
	}
	a.auditMemUsed += len(piece)
	if stream == "stdout" {
		a.auditStdout.Write(piece)
	} else {
		a.auditStderr.Write(piece)
	}
}

func (a *outputAccumulator) appendModel(stream string, raw []byte) {
	if len(raw) == 0 {
		return
	}
	if a.truncated {
		return
	}
	rem := a.cfg.MaxModelBytes - a.modelUsed
	if rem <= 0 {
		a.truncated = true
		return
	}
	var added int
	var trunc bool
	if stream == "stdout" {
		added, trunc = a.modelStdout.appendRaw(raw, rem)
	} else {
		added, trunc = a.modelStderr.appendRaw(raw, rem)
	}
	a.modelUsed += added
	if trunc {
		a.truncated = true
	}
}

func combineOutputBytes(stdout, stderr []byte) []byte {
	if len(stderr) == 0 {
		return stdout
	}
	if len(stdout) == 0 {
		return stderr
	}
	if stdout[len(stdout)-1] == '\n' {
		out := make([]byte, len(stdout)+len(stderr))
		copy(out, stdout)
		copy(out[len(stdout):], stderr)
		return out
	}
	out := make([]byte, len(stdout)+1+len(stderr))
	copy(out, stdout)
	out[len(stdout)] = '\n'
	copy(out[len(stdout)+1:], stderr)
	return out
}

func localReplyFits(eventID int, text string, isError bool) (json.RawMessage, bool) {
	if !utf8.ValidString(text) {
		return nil, false
	}
	body, err := json.Marshal(text)
	if err != nil {
		return nil, false
	}
	if len(body)+256 > MaxFrame {
		return nil, false
	}
	if _, err := encodeFrame(Response{Kind: "reply", ID: eventID, Body: body, IsError: isError}); err != nil {
		return nil, false
	}
	return body, true
}

func combineOutputStreams(stdout, stderr string) string {
	if stderr == "" {
		return stdout
	}
	if stdout == "" {
		return stderr
	}
	if strings.HasSuffix(stdout, "\n") {
		return stdout + stderr
	}
	return stdout + "\n" + stderr
}

// buildBoundedModelText builds the complete model-facing output string (including
// any truncation notice) strictly within both maxModelBytes and the encoded
// Response frame + MCP relay margin, returning exact raw returned bytes and
// rendered UTF-8 output bytes separately so binary sanitization and synthetic
// stream separators never inflate raw byte counts relative to totalBytes.
func buildBoundedModelText(stdoutBuf, stderrBuf *modelStreamBuf, totalBytes int64, alreadyTruncated bool, maxModelBytes, eventID int) (string, int, int, bool) {
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()
	combined := combineOutputStreams(stdout, stderr)
	sepLen := 0
	if stdout != "" && stderr != "" && !strings.HasSuffix(stdout, "\n") {
		sepLen = 1
	}

	measurePrefix := func(prefix string) (string, int, int) {
		// Avoid emitting a dangling synthetic separator when 0 bytes of stderr fit.
		if sepLen == 1 && len(prefix) == len(stdout)+1 {
			prefix = prefix[:len(stdout)]
		}
		outRendered := len(prefix)
		if outRendered > len(stdout) {
			outRendered = len(stdout)
		}
		errRendered := 0
		if len(prefix) > len(stdout)+sepLen {
			errRendered = len(prefix) - len(stdout) - sepLen
		}
		rawCount := stdoutBuf.rawBytesForRendered(outRendered) + stderrBuf.rawBytesForRendered(errRendered)
		return prefix, rawCount, len(prefix)
	}

	if !alreadyTruncated && len(combined) <= maxModelBytes {
		if _, ok := localReplyFits(eventID, combined, false); ok {
			_, rawCount, renderedCount := measurePrefix(combined)
			return combined, rawCount, renderedCount, false
		}
	}

	makeCandidate := func(prefixLimit int) (string, int, int) {
		prefix, _ := truncateUTF8(combined, prefixLimit)
		prefix, rawCount, renderedCount := measurePrefix(prefix)
		notice := fmt.Sprintf("\n[output truncated: returned %d of %d bytes]", rawCount, totalBytes)
		if len(prefix) == 0 && len(notice) > maxModelBytes {
			short := strings.TrimPrefix(notice, "\n")
			short, _ = truncateUTF8(short, maxModelBytes)
			return short, 0, 0
		}
		return prefix + notice, rawCount, renderedCount
	}

	hi := len(combined)
	if hi > maxModelBytes {
		hi = maxModelBytes
	}
	lo := 0
	bestText, bestRaw, bestRendered := "", 0, 0
	bestValid := false

	// Check 0-byte prefix first as fallback.
	if cand, rawCount, renderedCount := makeCandidate(0); len(cand) <= maxModelBytes {
		if _, ok := localReplyFits(eventID, cand, false); ok {
			bestText, bestRaw, bestRendered, bestValid = cand, rawCount, renderedCount, true
		}
	}

	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand, rawCount, renderedCount := makeCandidate(mid)
		if len(cand) <= maxModelBytes {
			if _, ok := localReplyFits(eventID, cand, false); ok {
				bestText, bestRaw, bestRendered, bestValid = cand, rawCount, renderedCount, true
				lo = mid + 1
				continue
			}
		}
		hi = mid - 1
	}

	if bestValid {
		return bestText, bestRaw, bestRendered, true
	}
	// Extreme case (tiny maxModelBytes with heavily escaped chars): shrink notice directly.
	short := "[truncated]"
	for lim := min(len(short), maxModelBytes); lim >= 0; lim-- {
		cand, _ := truncateUTF8(short, lim)
		if _, ok := localReplyFits(eventID, cand, false); ok {
			return cand, 0, 0, true
		}
	}
	return "", 0, 0, true
}
