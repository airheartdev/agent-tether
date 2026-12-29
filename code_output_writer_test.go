package agenttether

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"
	"unicode/utf8"
)

// chunkCollector records what an OutputChunkWriter emits, decoded back to raw
// bytes, and fails from a chosen emission onward when failFrom is positive.
type chunkCollector struct {
	t        *testing.T
	raw      []byte
	sizes    []int
	base64   int
	failFrom int
	failErr  error
}

func (c *chunkCollector) emit(_, encoding, data string) error {
	if c.failFrom > 0 && len(c.sizes)+1 >= c.failFrom {
		return c.failErr
	}
	raw, err := DecodeOutputChunk(encoding, data)
	if err != nil {
		c.t.Fatalf("emitted chunk does not decode: %v", err)
	}
	if encoding == OutputEncodingBase64 {
		c.base64++
	}
	c.raw = append(c.raw, raw...)
	c.sizes = append(c.sizes, len(raw))
	return nil
}

// SECURITY.md, "Lossless binary audit capture and exact accounting": the
// writer splits output into bounded chunks without holding the stream in
// memory. One very large Write must leave no more than an incomplete chunk
// buffered.
func TestOutputChunkWriterKeepsOnlyAnIncompleteChunkAfterALargeWrite(t *testing.T) {
	const chunk = 1 << 10
	input := bytes.Repeat([]byte("0123456789abcdef"), (4<<20)/16)
	input = append(input, "tail"...)
	c := &chunkCollector{t: t}
	w := NewOutputChunkWriter("stdout", chunk, 0, c.emit)

	n, err := w.Write(input)
	if err != nil || n != len(input) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(input))
	}
	if got := cap(w.buf); got > chunk+2*utf8.UTFMax {
		t.Fatalf("writer retains a %d-byte buffer after one Write, want at most one chunk (%d bytes)", got, chunk)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if !bytes.Equal(c.raw, input) {
		t.Fatalf("emitted %d bytes that differ from the %d written", len(c.raw), len(input))
	}
	for i, size := range c.sizes[:len(c.sizes)-1] {
		if size != chunk {
			t.Fatalf("chunk %d is %d bytes, want %d", i, size, chunk)
		}
	}
}

// SECURITY.md, "Lossless binary audit capture and exact accounting": Write
// follows io.Writer, so the count it returns beside an error is the number of
// bytes of that call the writer took.
func TestOutputChunkWriterReportsTheBytesItTookBesideAnError(t *testing.T) {
	t.Run("budget_reached_inside_one_write", func(t *testing.T) {
		c := &chunkCollector{t: t}
		w := NewOutputChunkWriter("stdout", 0, 5, c.emit)
		n, err := w.Write([]byte("abcdef"))
		if n != 5 || !errors.Is(err, ErrSize) {
			t.Fatalf("Write = (%d, %v), want (5, ErrSize)", n, err)
		}
		if string(c.raw) != "abcde" || w.TotalBytes() != 5 || w.DroppedBytes() != 1 {
			t.Fatalf("emitted %q, total %d, dropped %d", c.raw, w.TotalBytes(), w.DroppedBytes())
		}
		if n, err := w.Write([]byte("g")); n != 0 || !errors.Is(err, ErrSize) {
			t.Fatalf("Write after the limit = (%d, %v), want (0, ErrSize)", n, err)
		}
	})

	t.Run("budget_reached_with_a_held_rune_prefix", func(t *testing.T) {
		c := &chunkCollector{t: t}
		w := NewOutputChunkWriter("stdout", 0, 3, c.emit)
		if n, err := w.Write([]byte{0xE2}); n != 1 || err != nil {
			t.Fatalf("Write of a rune prefix = (%d, %v), want (1, nil)", n, err)
		}
		// The held byte and the next two complete the euro sign, which uses
		// the whole budget; only those two bytes of this call are taken.
		n, err := w.Write([]byte{0x82, 0xAC, 'a', 'b'})
		if n != 2 || !errors.Is(err, ErrSize) {
			t.Fatalf("Write = (%d, %v), want (2, ErrSize)", n, err)
		}
		if string(c.raw) != "\u20ac" || w.DroppedBytes() != 2 {
			t.Fatalf("emitted %q, dropped %d", c.raw, w.DroppedBytes())
		}
	})

	t.Run("emission_fails_after_earlier_chunks", func(t *testing.T) {
		sinkErr := errors.New("sink closed")
		c := &chunkCollector{t: t, failFrom: 3, failErr: sinkErr}
		w := NewOutputChunkWriter("stdout", 4, 0, c.emit)
		n, err := w.Write([]byte("aaaabbbbccccdd"))
		if n != 8 || !errors.Is(err, sinkErr) {
			t.Fatalf("Write = (%d, %v), want (8, sink error)", n, err)
		}
		if string(c.raw) != "aaaabbbb" || w.TotalBytes() != 8 || w.DroppedBytes() != 6 {
			t.Fatalf("emitted %q, total %d, dropped %d", c.raw, w.TotalBytes(), w.DroppedBytes())
		}
	})

	t.Run("emission_fails_on_bytes_buffered_by_an_earlier_write", func(t *testing.T) {
		sinkErr := errors.New("sink closed")
		c := &chunkCollector{t: t, failFrom: 1, failErr: sinkErr}
		w := NewOutputChunkWriter("stdout", 4, 0, c.emit)
		if n, err := w.Write([]byte("aa")); n != 2 || err != nil {
			t.Fatalf("first Write = (%d, %v), want (2, nil)", n, err)
		}
		n, err := w.Write([]byte("bbbb"))
		if n != 0 || !errors.Is(err, sinkErr) {
			t.Fatalf("Write = (%d, %v), want (0, sink error)", n, err)
		}
		if w.TotalBytes() != 0 || w.DroppedBytes() != 6 {
			t.Fatalf("total %d, dropped %d", w.TotalBytes(), w.DroppedBytes())
		}
	})
}

// SECURITY.md, "Output-limit kill enforcement, bounded host capture, and
// dispatch-time grant proofs": a budget with no byte limit still stops every
// writer bound to it once it is marked exceeded.
func TestOutputBudgetWithoutAByteLimitStopsWritersOnceMarkedExceeded(t *testing.T) {
	calls := 0
	budget := NewOutputBudget(0, func() { calls++ })
	c := &chunkCollector{t: t}
	stdout := NewOutputChunkWriterWithBudget("stdout", 4, budget, c.emit)
	stderr := NewOutputChunkWriterWithBudget("stderr", 4, budget, c.emit)
	if n, err := stdout.Write([]byte("abcd")); n != 4 || err != nil {
		t.Fatalf("Write before the breach = (%d, %v), want (4, nil)", n, err)
	}

	budget.MarkExceeded()
	if !budget.Exceeded() || calls != 1 {
		t.Fatalf("Exceeded = %v, callback ran %d times", budget.Exceeded(), calls)
	}
	for _, w := range []*OutputChunkWriter{stdout, stderr} {
		if n, err := w.Write([]byte("efgh")); n != 0 || !errors.Is(err, ErrSize) {
			t.Fatalf("Write after the breach = (%d, %v), want (0, ErrSize)", n, err)
		}
		if err := w.Flush(); err != nil && !errors.Is(err, ErrSize) {
			t.Fatalf("Flush after the breach: %v", err)
		}
		if w.DroppedBytes() != 4 {
			t.Fatalf("dropped %d bytes, want 4", w.DroppedBytes())
		}
	}
	if string(c.raw) != "abcd" {
		t.Fatalf("emitted %q after the breach, want only %q", c.raw, "abcd")
	}
	var plain bytes.Buffer
	if n, err := (&boundedBufferWriter{budget: budget, buf: &plain}).Write([]byte("x")); n != 0 || !errors.Is(err, ErrSize) {
		t.Fatalf("bounded capture after the breach = (%d, %v), want (0, ErrSize)", n, err)
	}
}

// SECURITY.md, "Lossless binary audit capture and exact accounting": however
// the input is split across Write calls, the emitted chunks are the written
// bytes in order, every chunk is bounded, valid UTF-8 is never emitted as
// base64, the counts returned by Write add up to what was taken, and
// TotalBytes + DroppedBytes == ObservedBytes.
func TestOutputChunkWriterIsLosslessForAnySplitOfTheInput(t *testing.T) {
	rng := rand.New(rand.NewSource(20260101))
	alphabet := []string{"a", "é", "€", "😀", "\n"}
	for round := 0; round < 400; round++ {
		valid := round%2 == 0
		var input []byte
		for len(input) < 40+rng.Intn(400) {
			if valid || rng.Intn(4) > 0 {
				input = append(input, alphabet[rng.Intn(len(alphabet))]...)
			} else {
				input = append(input, byte(0x80+rng.Intn(0x80)))
			}
		}
		chunk := 4 + rng.Intn(24)
		var maxTotal int64
		if rng.Intn(3) == 0 {
			maxTotal = int64(1 + rng.Intn(len(input)+8))
		}
		c := &chunkCollector{t: t}
		w := NewOutputChunkWriter("stdout", chunk, maxTotal, c.emit)

		var taken int
		var writeErr error
		for rest := input; len(rest) > 0 && writeErr == nil; {
			size := 1 + rng.Intn(len(rest))
			if rng.Intn(2) == 0 && size > 12 {
				size = 1 + rng.Intn(12)
			}
			var n int
			n, writeErr = w.Write(rest[:size])
			if n < 0 || n > size || (writeErr == nil && n != size) {
				t.Fatalf("round %d: Write of %d bytes = (%d, %v)", round, size, n, writeErr)
			}
			taken += n
			rest = rest[size:]
		}
		if writeErr != nil && !errors.Is(writeErr, ErrSize) {
			t.Fatalf("round %d: Write: %v", round, writeErr)
		}
		if err := w.Flush(); err != nil && !errors.Is(err, ErrSize) {
			t.Fatalf("round %d: Flush: %v", round, err)
		}
		if !bytes.HasPrefix(input, c.raw) {
			t.Fatalf("round %d: emitted bytes are not a prefix of the input", round)
		}
		if int64(len(c.raw)) != w.TotalBytes() || w.TotalBytes()+w.DroppedBytes() != w.ObservedBytes() {
			t.Fatalf("round %d: emitted %d, total %d, dropped %d, observed %d", round, len(c.raw), w.TotalBytes(), w.DroppedBytes(), w.ObservedBytes())
		}
		if maxTotal > 0 && w.TotalBytes() > maxTotal {
			t.Fatalf("round %d: emitted %d bytes over a budget of %d", round, w.TotalBytes(), maxTotal)
		}
		if maxTotal == 0 && (writeErr != nil || !bytes.Equal(c.raw, input)) {
			t.Fatalf("round %d: an unlimited writer lost output (err %v)", round, writeErr)
		}
		// A byte Write took is emitted unless Flush had to drop a held rune
		// prefix at the budget, which is at most three bytes.
		if diff := taken - len(c.raw); diff < 0 || diff >= utf8.UTFMax {
			t.Fatalf("round %d: Write took %d bytes but %d were emitted", round, taken, len(c.raw))
		}
		for i, size := range c.sizes {
			if size > chunk {
				t.Fatalf("round %d: chunk %d is %d bytes, over the %d-byte bound", round, i, size, chunk)
			}
		}
		if valid && c.base64 != 0 {
			t.Fatalf("round %d: valid UTF-8 input produced %d base64 chunks", round, c.base64)
		}
	}
}

var _ io.Writer = (*OutputChunkWriter)(nil)
