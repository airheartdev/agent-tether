package agenttether

import (
	"errors"
	"io"
	"sync"
)

// ErrOutputSinkStalled reports that a stdout or stderr writer passed to
// RunWithStreams was still inside Write after the program's pipe was drained,
// timed out and closed. The executor stops writing to both writers and returns
// without the output it was holding.
var ErrOutputSinkStalled = errors.New("program output sink did not return from Write")

// OutputDrainAborter is optionally implemented by a stdout or stderr writer
// passed to RunWithStreams whose Write can block, for example on a channel
// send. AbortOutputDrain is called at most once for each stream the writer was
// passed for, from another goroutine than the one inside Write, when the
// output drain deadline has passed and the program's pipe is closed but a
// Write has still not returned. It must make that Write, and every later one,
// return promptly with an error. Output the writer handed on before the call
// is unaffected.
type OutputDrainAborter interface {
	AbortOutputDrain(cause error)
}

// programOutput owns every Write to the stdout and stderr writers of one run.
// The writers are not required to be safe for concurrent use, and whether two
// of them end in the same place cannot be known from the values: they can be
// two wrappers of one buffer. So one Write runs at a time across both streams,
// always, and there is no other path to either writer.
//
// A Write that never returns cannot be interrupted. Once the run gives up on
// it the output is sealed: no Write begins on either stream any more.
type programOutput struct {
	mu   sync.Mutex
	turn *sync.Cond
	// writing is the stream whose Write is running, if one is.
	writing *programStream
	sealed  bool
}

// programStream is one of a run's two streams. Its Write is the only way to
// the stream's writer.
type programStream struct {
	out  *programOutput
	name string
	dst  io.Writer
	// capture marks a writer of the executor's own, which only copies memory
	// and so always returns.
	capture bool
	// aborted is guarded by out.mu.
	aborted bool
}

func newProgramOutput() *programOutput {
	o := &programOutput{}
	o.turn = sync.NewCond(&o.mu)
	return o
}

func (o *programOutput) stream(name string, dst io.Writer) *programStream {
	_, capture := dst.(*boundedBufferWriter)
	return &programStream{out: o, name: name, dst: dst, capture: capture}
}

// Write waits for its turn and passes p on. It returns ErrOutputSinkStalled
// without writing once the output is sealed.
func (s *programStream) Write(p []byte) (int, error) {
	if !s.out.begin(s) {
		return 0, ErrOutputSinkStalled
	}
	defer s.out.end()
	return s.dst.Write(p)
}

func (o *programOutput) begin(s *programStream) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for o.writing != nil && !o.sealed {
		o.turn.Wait()
	}
	if o.sealed {
		return false
	}
	o.writing = s
	return true
}

func (o *programOutput) end() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.writing = nil
	o.turn.Broadcast()
}

// abortStalled asks the writer a Write is running on to return, if it can be
// interrupted and was not asked before. It reports whether it asked.
func (o *programOutput) abortStalled(cause error) bool {
	o.mu.Lock()
	s := o.writing
	if s == nil || s.aborted {
		o.mu.Unlock()
		return false
	}
	aborter, ok := s.dst.(OutputDrainAborter)
	s.aborted = ok
	o.mu.Unlock()
	if ok {
		aborter.AbortOutputDrain(cause)
	}
	return ok
}

// seal ends all writing and returns the stream whose Write is still running,
// or nil. The executor reads its own capture buffers after this, so a copy into
// one of them is waited for.
func (o *programOutput) seal() *programStream {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sealed = true
	o.turn.Broadcast()
	for o.writing != nil && o.writing.capture {
		o.turn.Wait()
	}
	return o.writing
}

func (o *programOutput) isSealed() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sealed
}
