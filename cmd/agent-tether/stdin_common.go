package main

import (
	"io"
	"os"
	"sync"
	"time"
)

type devNullReader struct {
	mu       sync.Mutex
	deadline time.Time
}

func (r *devNullReader) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	r.deadline = t
	r.mu.Unlock()
	return nil
}

func (r *devNullReader) Read([]byte) (int, error) {
	r.mu.Lock()
	dl := r.deadline
	r.mu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	return 0, io.EOF
}
