package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) {
	return 0, r.err
}

func isNonBlockingMemoryReader(r io.Reader) bool {
	switch r.(type) {
	case *strings.Reader, *bytes.Reader, *bytes.Buffer:
		return true
	default:
		return false
	}
}

// ownedReadCloser transfers explicit ownership of an io.ReadCloser so context
// cancellation may Close the underlying reader to interrupt a blocked Read
// when SetReadDeadline is unavailable or unsupported (for example
// io.PipeReader or an attachmentFile opened by readAttachmentFile).
type ownedReadCloser struct {
	io.ReadCloser
}

func ownReadCloser(rc io.ReadCloser) io.ReadCloser {
	if rc == nil {
		return nil
	}
	return ownedReadCloser{ReadCloser: rc}
}

// watchReadInterrupt validates that r can be interrupted when ctx is
// cancelable and registers a context cancellation callback that interrupts a
// blocked Read on r:
//   - Known non-blocking in-memory readers (*strings.Reader, *bytes.Reader,
//     *bytes.Buffer) never block on I/O and require no interrupt hook.
//   - Readers carrying explicit ownership via ownReadCloser attempt
//     SetReadDeadline first (when supported) and fall back to Close.
//   - Borrowed readers must implement SetReadDeadline(time.Time) error and
//     accept a zero-time deadline probe before reading; unsupported borrowed
//     readers are rejected rather than allowed to block synchronously past
//     timeout or signal cancellation.
//
// Borrowed readers without explicit ownership are never closed. The returned
// cleanup function is idempotent: it unregisters the callback before it can
// run, or waits for an already-started callback to finish before returning.
func watchReadInterrupt(ctx context.Context, r io.Reader) (func(), error) {
	if r == nil {
		return nil, fmt.Errorf("input reader: %w", tether.ErrConfig)
	}
	if fr, ok := r.(failingReader); ok {
		return nil, fr.err
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if ctx.Done() == nil || isNonBlockingMemoryReader(r) {
		return func() {}, nil
	}
	var deadliner readDeadliner
	var closer io.Closer
	switch v := r.(type) {
	case ownedReadCloser:
		if v.ReadCloser == nil {
			return nil, fmt.Errorf("input reader: %w", tether.ErrConfig)
		}
		deadliner, _ = v.ReadCloser.(readDeadliner)
		closer = v.ReadCloser
	default:
		var ok bool
		deadliner, ok = r.(readDeadliner)
		if !ok {
			return nil, fmt.Errorf("input reader is not interruptible: %w", tether.ErrConfig)
		}
		if err := deadliner.SetReadDeadline(time.Time{}); err != nil {
			return nil, fmt.Errorf("input reader does not support read deadlines: %w: %w", tether.ErrConfig, err)
		}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		if deadliner != nil {
			if err := deadliner.SetReadDeadline(time.Now()); err == nil {
				return
			}
		}
		if closer != nil {
			_ = closer.Close()
		}
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}, nil
}

// ctxReader wraps an io.Reader for synchronous, cancellation-aware reading.
// Reads run directly on the caller's goroutine and are interrupted on context
// cancellation via SetReadDeadline or explicit-ownership Close, guaranteeing
// no detached reader goroutine remains blocked after cancellation or early
// scanner rejection.
type ctxReader struct {
	ctx           context.Context
	r             io.Reader
	stopInterrupt func()
	closeOnce     sync.Once
}

func newCtxReader(ctx context.Context, r io.Reader) (*ctxReader, error) {
	stopInterrupt, err := watchReadInterrupt(ctx, r)
	if err != nil {
		return nil, err
	}
	return &ctxReader{
		ctx:           ctx,
		r:             r,
		stopInterrupt: stopInterrupt,
	}, nil
}

func (r *ctxReader) Close() {
	r.closeOnce.Do(func() {
		if r.stopInterrupt != nil {
			r.stopInterrupt()
		}
	})
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if cause := context.Cause(r.ctx); cause != nil {
		return 0, cause
	}
	n, err := r.r.Read(p)
	if cause := context.Cause(r.ctx); cause != nil {
		return 0, cause
	}
	return n, err
}

type cliInputScanner struct {
	ctx             context.Context
	br              *bufio.Reader
	envBuf          []byte
	envBytes        int
	totalDataBytes  int
	extractedData   map[int][]byte
	seenAttachments bool
}

// scanCLIInput streams stdin JSON while enforcing the non-data envelope ceiling
// (maxCLIEnvelopeBytes), attachment count ceiling (MaxAttachments), and inline
// base64 data ceilings before buffering megabytes into memory. It returns the
// envelope JSON (with attachments[*].data values replaced by empty strings) and
// the extracted raw JSON string tokens keyed by attachment index.
func scanCLIInput(ctx context.Context, r io.Reader) ([]byte, map[int][]byte, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}
	cr, err := newCtxReader(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	defer cr.Close()

	s := &cliInputScanner{
		ctx:           ctx,
		br:            bufio.NewReaderSize(cr, 8<<10),
		envBuf:        make([]byte, 0, 1024),
		extractedData: make(map[int][]byte),
	}
	if err := s.scanTopLevel(); err != nil {
		if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
			return nil, nil, cause
		}
		return nil, nil, err
	}
	return s.envBuf, s.extractedData, nil
}

func (s *cliInputScanner) peekByte() (byte, bool, error) {
	if cause := context.Cause(s.ctx); cause != nil {
		return 0, false, cause
	}
	b, err := s.br.Peek(1)
	if err == io.EOF {
		return 0, true, nil
	}
	if err != nil {
		if cause := context.Cause(s.ctx); cause != nil {
			return 0, false, cause
		}
		return 0, false, fmt.Errorf("read JSON: %w", err)
	}
	return b[0], false, nil
}

func (s *cliInputScanner) readEnvByte() (byte, error) {
	if s.envBytes&0xfff == 0 {
		if cause := context.Cause(s.ctx); cause != nil {
			return 0, cause
		}
	}
	b, err := s.br.ReadByte()
	if err != nil {
		if cause := context.Cause(s.ctx); cause != nil {
			return 0, cause
		}
		if err == io.EOF {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("read JSON: %w", err)
	}
	s.envBytes++
	if s.envBytes > maxCLIEnvelopeBytes {
		return 0, tether.ErrSize
	}
	s.envBuf = append(s.envBuf, b)
	return b, nil
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func (s *cliInputScanner) skipEnvWS() (byte, bool, error) {
	for {
		b, eof, err := s.peekByte()
		if err != nil || eof {
			return 0, eof, err
		}
		if !isJSONSpace(b) {
			return b, false, nil
		}
		if _, err := s.readEnvByte(); err != nil {
			return 0, false, err
		}
	}
}

func (s *cliInputScanner) drainEnv() error {
	for {
		_, err := s.readEnvByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (s *cliInputScanner) readEnvString() ([]byte, error) {
	start := len(s.envBuf)
	if _, err := s.readEnvByte(); err != nil {
		return nil, err
	}
	for {
		b, err := s.readEnvByte()
		if err != nil {
			if err == io.EOF {
				return s.envBuf[start:], nil
			}
			return nil, err
		}
		if b == '\\' {
			if _, err := s.readEnvByte(); err != nil {
				if err == io.EOF {
					return s.envBuf[start:], nil
				}
				return nil, err
			}
			continue
		}
		if b == '"' {
			return s.envBuf[start:], nil
		}
	}
}

func (s *cliInputScanner) decodeKey(raw []byte) (string, error) {
	var key string
	if err := tether.StrictDecodeContext(s.ctx, raw, &key); err != nil {
		return "", err
	}
	return key, nil
}

func (s *cliInputScanner) readEnvValue(depth int) error {
	if depth > 128 {
		return tether.ErrDepth
	}
	b, eof, err := s.skipEnvWS()
	if err != nil || eof {
		return err
	}
	switch b {
	case '"':
		_, err := s.readEnvString()
		return err
	case '{':
		if depth >= 128 {
			return tether.ErrDepth
		}
		if _, err := s.readEnvByte(); err != nil {
			return err
		}
		first := true
		for {
			b, eof, err := s.skipEnvWS()
			if err != nil || eof {
				return err
			}
			if b == '}' {
				_, err := s.readEnvByte()
				return err
			}
			if !first {
				if b != ',' {
					return s.drainEnv()
				}
				if _, err := s.readEnvByte(); err != nil {
					return err
				}
				b, eof, err = s.skipEnvWS()
				if err != nil || eof {
					return err
				}
			}
			first = false
			if b != '"' {
				return s.drainEnv()
			}
			if _, err := s.readEnvString(); err != nil {
				return err
			}
			b, eof, err = s.skipEnvWS()
			if err != nil || eof {
				return err
			}
			if b != ':' {
				return s.drainEnv()
			}
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
			if err := s.readEnvValue(depth + 1); err != nil {
				return err
			}
		}
	case '[':
		if depth >= 128 {
			return tether.ErrDepth
		}
		if _, err := s.readEnvByte(); err != nil {
			return err
		}
		first := true
		for {
			b, eof, err := s.skipEnvWS()
			if err != nil || eof {
				return err
			}
			if b == ']' {
				_, err := s.readEnvByte()
				return err
			}
			if !first {
				if b != ',' {
					return s.drainEnv()
				}
				if _, err := s.readEnvByte(); err != nil {
					return err
				}
				b, eof, err = s.skipEnvWS()
				if err != nil || eof {
					return err
				}
				if b == ']' {
					return s.drainEnv()
				}
			}
			first = false
			if err := s.readEnvValue(depth + 1); err != nil {
				return err
			}
		}
	default:
		for {
			b, eof, err := s.peekByte()
			if err != nil || eof {
				return err
			}
			if isJSONSpace(b) || b == ',' || b == '}' || b == ']' {
				return nil
			}
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
		}
	}
}

func (s *cliInputScanner) readDataString(idx int) ([]byte, error) {
	openQuote, err := s.br.ReadByte()
	if err != nil {
		if cause := context.Cause(s.ctx); cause != nil {
			return nil, cause
		}
		return nil, fmt.Errorf("read JSON: %w", err)
	}
	if openQuote != '"' {
		return nil, fmt.Errorf("attachment %d: %w", idx, tether.ErrInput)
	}
	buf := make([]byte, 1, 1024)
	buf[0] = '"'
	for {
		if cause := context.Cause(s.ctx); cause != nil {
			return nil, cause
		}
		frag, err := s.br.ReadSlice('"')
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			if cause := context.Cause(s.ctx); cause != nil {
				return nil, cause
			}
			return nil, fmt.Errorf("read JSON: %w", err)
		}
		nextLen := len(buf) + len(frag)
		if nextLen > maxCLISingleEncodedAttachmentBytes {
			return nil, fmt.Errorf("attachment %d: %w", idx, tether.ErrAttachmentSize)
		}
		if s.totalDataBytes+nextLen > maxCLIEncodedAttachmentBytes {
			return nil, tether.ErrAttachmentTotalSize
		}
		buf = append(buf, frag...)
		if err == nil {
			// Check whether the closing quote is escaped by counting preceding backslashes.
			backslashes := 0
			for i := len(buf) - 2; i >= 1 && buf[i] == '\\'; i-- {
				backslashes++
			}
			if backslashes%2 == 0 {
				s.totalDataBytes += len(buf)
				return buf, nil
			}
		}
		if err == io.EOF {
			return nil, fmt.Errorf("attachment %d: %w", idx, io.ErrUnexpectedEOF)
		}
	}
}

func (s *cliInputScanner) scanAttachmentObject(idx int) error {
	if _, err := s.readEnvByte(); err != nil { // '{'
		return err
	}
	seenData := false
	first := true
	for {
		b, eof, err := s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if b == '}' {
			_, err := s.readEnvByte()
			return err
		}
		if !first {
			if b != ',' {
				return s.drainEnv()
			}
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
			b, eof, err = s.skipEnvWS()
			if err != nil || eof {
				return err
			}
		}
		first = false
		if b != '"' {
			return s.drainEnv()
		}
		keyRaw, err := s.readEnvString()
		if err != nil {
			return err
		}
		keyName, err := s.decodeKey(keyRaw)
		if err != nil {
			return err
		}
		b, eof, err = s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if b != ':' {
			return s.drainEnv()
		}
		if _, err := s.readEnvByte(); err != nil {
			return err
		}
		b, eof, err = s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if keyName == "data" {
			if seenData {
				return tether.ErrDuplicate
			}
			seenData = true
			if b != '"' {
				return fmt.Errorf("attachment %d: %w", idx, tether.ErrInput)
			}
			rawData, err := s.readDataString(idx)
			if err != nil {
				return err
			}
			s.extractedData[idx] = rawData
			// Keep a valid empty string placeholder in envBuf so StrictDecode
			// still checks field names and duplicate keys across the envelope.
			s.envBuf = append(s.envBuf, '"', '"')
		} else {
			if err := s.readEnvValue(3); err != nil {
				return err
			}
		}
	}
}

func (s *cliInputScanner) scanAttachmentsArray() error {
	if _, err := s.readEnvByte(); err != nil { // '['
		return err
	}
	idx := 0
	for {
		b, eof, err := s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if b == ']' {
			_, err := s.readEnvByte()
			return err
		}
		if idx > 0 {
			if b != ',' {
				return s.drainEnv()
			}
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
			b, eof, err = s.skipEnvWS()
			if err != nil || eof {
				return err
			}
			if b == ']' {
				return s.drainEnv()
			}
		}
		if idx >= tether.MaxAttachments {
			return tether.ErrAttachmentCount
		}
		if b == '{' {
			if err := s.scanAttachmentObject(idx); err != nil {
				return err
			}
		} else {
			if err := s.readEnvValue(2); err != nil {
				return err
			}
		}
		idx++
	}
}

func (s *cliInputScanner) scanTopLevel() error {
	b, eof, err := s.skipEnvWS()
	if err != nil || eof {
		return err
	}
	if b != '{' {
		return s.drainEnv()
	}
	if _, err := s.readEnvByte(); err != nil {
		return err
	}
	first := true
	for {
		b, eof, err := s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if b == '}' {
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
			return s.drainEnv()
		}
		if !first {
			if b != ',' {
				return s.drainEnv()
			}
			if _, err := s.readEnvByte(); err != nil {
				return err
			}
			b, eof, err = s.skipEnvWS()
			if err != nil || eof {
				return err
			}
		}
		first = false
		if b != '"' {
			return s.drainEnv()
		}
		keyRaw, err := s.readEnvString()
		if err != nil {
			return err
		}
		keyName, err := s.decodeKey(keyRaw)
		if err != nil {
			return err
		}
		b, eof, err = s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if b != ':' {
			return s.drainEnv()
		}
		if _, err := s.readEnvByte(); err != nil {
			return err
		}
		b, eof, err = s.skipEnvWS()
		if err != nil || eof {
			return err
		}
		if keyName == "attachments" {
			if s.seenAttachments {
				return tether.ErrDuplicate
			}
			s.seenAttachments = true
			if b == '[' {
				if err := s.scanAttachmentsArray(); err != nil {
					return err
				}
				continue
			}
		}
		if err := s.readEnvValue(1); err != nil {
			return err
		}
	}
}
