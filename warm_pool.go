package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// PoolEventKind identifies lifecycle and startup events emitted by WarmPool.
type PoolEventKind string

const (
	PoolEventWarmHit   PoolEventKind = "warm_hit"
	PoolEventColdStart PoolEventKind = "cold_start"
	PoolEventRefill    PoolEventKind = "refill"
	PoolEventEvict     PoolEventKind = "evict"
	PoolEventDestroy   PoolEventKind = "destroy"
)

// PoolEvent records startup latency and box lifecycle transitions for WarmPool.
type PoolEvent struct {
	Kind      PoolEventKind
	Instance  string
	Warm      bool
	Startup   time.Duration
	BoxAge    time.Duration
	PoolDepth int
	Err       error
	Timestamp time.Time
}

// StartupMetrics is implemented by instances returned from WarmPool.Start so
// callers and event streams can inspect startup latency and warm-hit status.
type StartupMetrics interface {
	StartupDuration() time.Duration
	WasWarm() bool
	BoxAge() time.Duration
}

// WarmPoolConfig configures a single-use pre-started sandbox pool.
type WarmPoolConfig struct {
	// Starter is the underlying production starter (for example, Docker).
	// Warm boxes receive the exact same confinement spec as cold boxes.
	Starter Starter
	// Runtime is the admitted container runtime the pool pre-starts and
	// serves. The zero value is DefaultProductionRuntime ("runsc"); "runc"
	// comes from RuntimePolicy.Admit with AllowRunc. A request for another
	// runtime is cold-started only if it asks for gVisor.
	Runtime AdmittedRuntime
	// Image must be a pinned sha256 digest.
	Image string
	// Lease and Grace match the target attempt Isolation parameters.
	Lease time.Duration
	Grace time.Duration
	// Size is the target number of pre-started single-use boxes kept ready (>= 1).
	Size int
	// MaxAge bounds how long an unused box may remain in the pool before being
	// destroyed and replaced. Must be > 0 and strictly less than Lease so idle
	// boxes never outlive the container watchdog's initial lease.
	MaxAge time.Duration
	// MaxAttemptDuration bounds the absolute guard deadline given to pre-started
	// boxes (boxDeadline = now + MaxAge + MaxAttemptDuration). Defaults to 5m.
	MaxAttemptDuration time.Duration
	// RefillInterval controls periodic age-eviction and refill checks.
	RefillInterval time.Duration
	// OnEvent optionally receives startup and lifecycle events (including Startup latency).
	// It is called synchronously on the pool's own goroutines, including
	// during Close, so it must return promptly and must not call Close on
	// the pool or on a pooled instance: Close waits for the goroutine the
	// callback is running on. Hand the event to another goroutine to react.
	OnEvent func(PoolEvent)
	// Clock optionally overrides time.Now for deterministic testing.
	Clock func() time.Time
}

type warmEntry struct {
	inst        Instance
	cancelStart context.CancelFunc
	created     time.Time
	deadline    time.Time
}

// WarmPool pre-starts isolated boxes to reduce attempt startup latency.
// Every box serves at most one attempt and is destroyed on Close; no box is ever reused.
type WarmPool struct {
	cfg           WarmPoolConfig
	ctx           context.Context
	cancel        context.CancelFunc
	wake          chan struct{}
	ready         chan struct{}
	mu            sync.Mutex
	boxes         []warmEntry
	closed        bool
	inFlight      int
	refillSeq     uint64
	refillCancels map[uint64]context.CancelFunc
	discardErrs   []error
	wg            sync.WaitGroup
	closeOne      sync.Once
	closeErr      error
}

// NewWarmPool validates cfg, creates a single-use WarmPool, and starts background replenishment.
func NewWarmPool(cfg WarmPoolConfig) (*WarmPool, error) {
	if cfg.Starter == nil || cfg.Size < 1 || cfg.MaxAge <= 0 || cfg.MaxAge >= cfg.Lease {
		return nil, ErrConfig
	}
	if cfg.MaxAttemptDuration == 0 {
		cfg.MaxAttemptDuration = maxLeaseDuration
	}
	if cfg.MaxAttemptDuration < cfg.Lease {
		return nil, ErrConfig
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if err := validateIsolation(Isolation{
		Runtime:  cfg.Runtime,
		Image:    cfg.Image,
		Lease:    cfg.Lease,
		Grace:    cfg.Grace,
		Deadline: cfg.Clock().Add(cfg.MaxAttemptDuration),
	}); err != nil {
		return nil, err
	}
	if cfg.RefillInterval <= 0 {
		cfg.RefillInterval = cfg.MaxAge / 4
		if cfg.RefillInterval < 10*time.Millisecond {
			cfg.RefillInterval = 10 * time.Millisecond
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &WarmPool{
		cfg:           cfg,
		ctx:           ctx,
		cancel:        cancel,
		wake:          make(chan struct{}, 1),
		ready:         make(chan struct{}),
		refillCancels: make(map[uint64]context.CancelFunc),
	}
	p.wg.Add(1)
	go p.manage()
	p.signalWake()
	return p, nil
}

func (p *WarmPool) now() time.Time { return p.cfg.Clock() }

func (p *WarmPool) emit(ev PoolEvent) {
	if p.cfg.OnEvent == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = p.now()
	}
	p.cfg.OnEvent(ev)
}

func (p *WarmPool) signalWake() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Depth returns the current number of idle warm boxes in the pool.
func (p *WarmPool) Depth() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.boxes)
}

// WaitReady blocks until the pool holds at least one warm box or ctx ends.
func (p *WarmPool) WaitReady(ctx context.Context) error {
	for {
		p.mu.Lock()
		n := len(p.boxes)
		closed := p.closed
		ch := p.ready
		p.mu.Unlock()
		if n > 0 {
			return nil
		}
		if closed {
			return ErrSandbox
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (p *WarmPool) notifyReadyLocked() {
	if len(p.boxes) > 0 {
		close(p.ready)
		p.ready = make(chan struct{})
	}
}

func (p *WarmPool) manage() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.cfg.RefillInterval)
	defer ticker.Stop()
	for {
		p.evictExpired()
		p.scheduleRefills()
		select {
		case <-p.ctx.Done():
			return
		case <-p.wake:
		case <-ticker.C:
		}
	}
}

func (p *WarmPool) evictExpired() {
	now := p.now()
	var expired []warmEntry
	var depth int
	p.mu.Lock()
	if !p.closed {
		kept := p.boxes[:0]
		for _, entry := range p.boxes {
			if now.Sub(entry.created) >= p.cfg.MaxAge {
				expired = append(expired, entry)
			} else {
				kept = append(kept, entry)
			}
		}
		p.boxes = kept
		depth = len(p.boxes)
	}
	p.mu.Unlock()

	for _, entry := range expired {
		closeErr := entry.inst.Close()
		if entry.cancelStart != nil {
			entry.cancelStart()
		}
		p.emit(PoolEvent{
			Kind:      PoolEventEvict,
			Instance:  entry.inst.Name(),
			Warm:      true,
			BoxAge:    now.Sub(entry.created),
			PoolDepth: depth,
			Err:       closeErr,
		})
	}
}

func (p *WarmPool) scheduleRefills() {
	for {
		p.mu.Lock()
		if p.closed || len(p.boxes)+p.inFlight >= p.cfg.Size {
			p.mu.Unlock()
			return
		}
		p.inFlight++
		p.mu.Unlock()

		p.wg.Add(1)
		go p.refillOne()
	}
}

func (p *WarmPool) refillOne() {
	defer p.wg.Done()
	refillCtx, cancelRefill := context.WithCancel(context.Background())
	p.mu.Lock()
	if p.closed {
		p.inFlight--
		p.mu.Unlock()
		cancelRefill()
		return
	}
	p.refillSeq++
	refillID := p.refillSeq
	p.refillCancels[refillID] = cancelRefill
	p.mu.Unlock()

	started := p.now()
	boxDeadline := started.Add(p.cfg.MaxAge + p.cfg.MaxAttemptDuration)
	iso := Isolation{
		Runtime:  p.cfg.Runtime,
		Image:    p.cfg.Image,
		Lease:    p.cfg.Lease,
		Grace:    p.cfg.Grace,
		Deadline: boxDeadline,
	}
	// Bound startup without using context.WithTimeout so the context stays uncancelled
	// after Start succeeds (preserving checked-out worker lifetime if Starter binds it).
	stopStartup := make(chan struct{})
	startupDone := make(chan bool, 1)
	go func() {
		timer := time.NewTimer(p.cfg.Lease)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancelRefill()
			startupDone <- true
		case <-stopStartup:
			startupDone <- false
		}
	}()
	// The runtime was admitted when the pool was made. Each launch asks it
	// again, so a box it no longer allows never reaches the starter.
	var inst Instance
	err := p.cfg.Runtime.containerised()
	if err == nil {
		inst, err = p.cfg.Starter.Start(refillCtx, iso)
	}
	close(stopStartup)
	startupTimedOut := <-startupDone
	elapsed := p.now().Sub(started)
	// This goroutine serves no caller, so it waits for a removal to finish.
	inst, err = acceptInstance(context.Background(), inst, err)

	if err != nil {
		p.mu.Lock()
		delete(p.refillCancels, refillID)
		p.inFlight--
		depth := len(p.boxes)
		closed := p.closed
		if closed && errors.Is(err, errDiscardInstance) {
			// Close waits for this refill and reports a box it left behind.
			p.discardErrs = append(p.discardErrs, err)
		}
		p.mu.Unlock()
		cancelRefill()
		if !closed {
			p.emit(PoolEvent{
				Kind:      PoolEventRefill,
				Startup:   elapsed,
				PoolDepth: depth,
				Err:       err,
			})
		}
		return
	}

	var discard bool
	var depth int
	now := p.now()
	p.mu.Lock()
	delete(p.refillCancels, refillID)
	p.inFlight--
	// Measure box age from pre-start (`started`), when the container's watchdog lease
	// began ticking; discard immediately if startup alone consumed MaxAge or raced timeout.
	if p.closed || startupTimedOut || len(p.boxes) >= p.cfg.Size || now.Sub(started) >= p.cfg.MaxAge {
		discard = true
	} else {
		p.boxes = append(p.boxes, warmEntry{
			inst:        inst,
			cancelStart: cancelRefill,
			created:     started,
			deadline:    boxDeadline,
		})
		p.notifyReadyLocked()
	}
	depth = len(p.boxes)
	p.mu.Unlock()

	if discard {
		closeErr := inst.Close()
		cancelRefill()
		if closeErr != nil {
			p.mu.Lock()
			if p.closed {
				p.discardErrs = append(p.discardErrs, fmt.Errorf("close discarded box %s: %w", inst.Name(), closeErr))
			}
			p.mu.Unlock()
		}
		p.emit(PoolEvent{
			Kind:      PoolEventDestroy,
			Instance:  inst.Name(),
			Warm:      true,
			Startup:   elapsed,
			BoxAge:    now.Sub(started),
			PoolDepth: depth,
			Err:       closeErr,
		})
		return
	}
	p.emit(PoolEvent{
		Kind:      PoolEventRefill,
		Instance:  inst.Name(),
		Warm:      true,
		Startup:   elapsed,
		PoolDepth: depth,
	})
}

func (p *WarmPool) matches(s Isolation) bool {
	// Warm boxes carry no code-mode /scratch mount, so code-mode attempts
	// always cold start.
	return s.CodeMode == nil &&
		s.Runtime == p.cfg.Runtime &&
		s.Image == p.cfg.Image &&
		s.Lease == p.cfg.Lease &&
		s.Grace == p.cfg.Grace &&
		s.Limits.usesDefaultBox()
}

func (p *WarmPool) isClosed() bool {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	return closed
}

// Start acquires a single-use warm box when available and matching s, or falls
// back to a cold start through the backing Starter. Startup time is recorded on
// both the returned Instance (StartupMetrics) and PoolEvent. Calls after Close
// fail closed with ErrSandbox without checking out or starting a cold box.
func (p *WarmPool) Start(ctx context.Context, s Isolation) (Instance, error) {
	if err := validateIsolation(s); err != nil {
		return nil, err
	}
	// The pool is pinned to its own runtime, as a Docker starter is: besides
	// that runtime it cold-starts only gVisor, so a gVisor pool never
	// launches a host-kernel box.
	if s.Runtime != p.cfg.Runtime && s.Runtime != (AdmittedRuntime{}) {
		return nil, fmt.Errorf("warm pool for runtime %q asked for %q: %w: %w", p.cfg.Runtime, s.Runtime, ErrConfig, ErrRuntimePinned)
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if p.isClosed() {
		return nil, fmt.Errorf("warm pool closed: %w", ErrSandbox)
	}
	started := p.now()

	if p.matches(s) {
		for {
			var expired []warmEntry
			var picked *warmEntry
			var depth int
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return nil, fmt.Errorf("warm pool closed: %w", ErrSandbox)
			}
			now := p.now()
			var kept []warmEntry
			for i, entry := range p.boxes {
				if now.Sub(entry.created) >= p.cfg.MaxAge {
					expired = append(expired, entry)
					continue
				}
				if s.Deadline.After(entry.deadline) {
					kept = append(kept, entry)
					continue
				}
				e := entry
				picked = &e
				kept = append(kept, p.boxes[i+1:]...)
				break
			}
			p.boxes = kept
			depth = len(p.boxes)
			p.mu.Unlock()

			for _, entry := range expired {
				closeErr := entry.inst.Close()
				if entry.cancelStart != nil {
					entry.cancelStart()
				}
				p.emit(PoolEvent{
					Kind:      PoolEventEvict,
					Instance:  entry.inst.Name(),
					Warm:      true,
					BoxAge:    p.now().Sub(entry.created),
					PoolDepth: depth,
					Err:       closeErr,
				})
			}

			if picked == nil {
				if len(expired) > 0 {
					p.signalWake()
				}
				break
			}

			// Revalidate age and caller cancellation after synchronous eviction cleanup:
			// closing expired boxes may have exhausted the picked box's MaxAge or
			// watchdog lease, or outlasted the caller's checkout context.
			now = p.now()
			age := now.Sub(picked.created)
			if age >= p.cfg.MaxAge {
				closeErr := picked.inst.Close()
				if picked.cancelStart != nil {
					picked.cancelStart()
				}
				p.emit(PoolEvent{
					Kind:      PoolEventEvict,
					Instance:  picked.inst.Name(),
					Warm:      true,
					BoxAge:    p.now().Sub(picked.created),
					PoolDepth: p.Depth(),
					Err:       closeErr,
				})
				p.signalWake()
				if err := context.Cause(ctx); err != nil {
					return nil, joinSecondary(err, closeErr)
				}
				continue
			}

			if err := context.Cause(ctx); err != nil {
				var closeErr error
				var returned bool
				var expiredOnReturn bool
				p.mu.Lock()
				if !p.closed && len(p.boxes) < p.cfg.Size {
					if p.now().Sub(picked.created) >= p.cfg.MaxAge {
						expiredOnReturn = true
					} else {
						p.boxes = append([]warmEntry{*picked}, p.boxes...)
						p.notifyReadyLocked()
						returned = true
					}
				}
				p.mu.Unlock()
				if !returned {
					closeErr = picked.inst.Close()
					if picked.cancelStart != nil {
						picked.cancelStart()
					}
					kind := PoolEventDestroy
					if expiredOnReturn {
						kind = PoolEventEvict
					}
					p.emit(PoolEvent{
						Kind:      kind,
						Instance:  picked.inst.Name(),
						Warm:      true,
						BoxAge:    p.now().Sub(picked.created),
						PoolDepth: p.Depth(),
						Err:       closeErr,
					})
				}
				p.signalWake()
				return nil, joinSecondary(err, closeErr)
			}

			p.signalWake()
			elapsed := now.Sub(started)
			p.emit(PoolEvent{
				Kind:      PoolEventWarmHit,
				Instance:  picked.inst.Name(),
				Warm:      true,
				Startup:   elapsed,
				BoxAge:    age,
				PoolDepth: depth,
			})
			return &singleUseInstance{
				Instance:         picked.inst,
				cancelStart:      picked.cancelStart,
				pool:             p,
				warm:             true,
				startup:          elapsed,
				age:              age,
				checkoutDeadline: s.Deadline,
			}, nil
		}
	}

	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if p.isClosed() {
		return nil, fmt.Errorf("warm pool closed: %w", ErrSandbox)
	}

	inst, err := p.cfg.Starter.Start(ctx, s)
	elapsed := p.now().Sub(started)
	inst, err = acceptInstance(ctx, inst, err)
	depth := p.Depth()
	if err != nil {
		p.emit(PoolEvent{
			Kind:      PoolEventColdStart,
			Warm:      false,
			Startup:   elapsed,
			PoolDepth: depth,
			Err:       err,
		})
		return nil, err
	}
	p.emit(PoolEvent{
		Kind:      PoolEventColdStart,
		Instance:  inst.Name(),
		Warm:      false,
		Startup:   elapsed,
		PoolDepth: depth,
	})
	return &singleUseInstance{
		Instance: inst,
		pool:     p,
		warm:     false,
		startup:  elapsed,
	}, nil
}

// Close stops background replenishment, cancels in-flight pre-starts, waits for
// them to finish, and destroys every idle box in the pool without interrupting
// already checked-out instances.
func (p *WarmPool) Close() error {
	p.closeOne.Do(func() {
		p.mu.Lock()
		p.closed = true
		idle := p.boxes
		p.boxes = nil
		inFlightCancels := make([]context.CancelFunc, 0, len(p.refillCancels))
		for _, cancelFn := range p.refillCancels {
			inFlightCancels = append(inFlightCancels, cancelFn)
		}
		clear(p.refillCancels)
		close(p.ready)
		p.mu.Unlock()

		p.cancel()
		for _, cancelFn := range inFlightCancels {
			cancelFn()
		}
		var closeErrs []error
		for _, entry := range idle {
			closeErr := entry.inst.Close()
			if entry.cancelStart != nil {
				entry.cancelStart()
			}
			p.emit(PoolEvent{
				Kind:      PoolEventDestroy,
				Instance:  entry.inst.Name(),
				Warm:      true,
				BoxAge:    p.now().Sub(entry.created),
				PoolDepth: 0,
				Err:       closeErr,
			})
			if closeErr != nil {
				closeErrs = append(closeErrs, fmt.Errorf("close idle box %s: %w", entry.inst.Name(), closeErr))
			}
		}
		p.wg.Wait()
		p.mu.Lock()
		closeErrs = append(closeErrs, p.discardErrs...)
		p.discardErrs = nil
		p.mu.Unlock()
		p.closeErr = errors.Join(closeErrs...)
	})
	return p.closeErr
}

type singleUseInstance struct {
	Instance
	cancelStart      context.CancelFunc
	pool             *WarmPool
	warm             bool
	startup          time.Duration
	age              time.Duration
	checkoutDeadline time.Time
	writeMu          sync.Mutex
	startForwarded   bool
	startErr         error
	startBuf         []byte
	once             sync.Once
	err              error
}

func (s *singleUseInstance) StartupDuration() time.Duration { return s.startup }
func (s *singleUseInstance) WasWarm() bool                  { return s.warm }
func (s *singleUseInstance) BoxAge() time.Duration          { return s.age }

// Write ensures warm checkouts strictly validate the initial start frame per
// JSON-1 before transmitting a checkout deadline_ms clamped to the requested
// attempt deadline so the box's independent watchdog enforces the checkout
// deadline rather than the pool's longer pre-start ceiling.
func (s *singleUseInstance) Write(b []byte) (int, error) {
	if !s.warm || s.checkoutDeadline.IsZero() {
		return s.Instance.Write(b)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.startErr != nil {
		return 0, s.startErr
	}
	if s.startForwarded {
		return s.Instance.Write(b)
	}
	nl := bytes.IndexByte(b, '\n')
	if nl < 0 {
		if len(s.startBuf)+len(b) > MaxFrame {
			s.startBuf = nil
			s.startErr = ErrSize
			return 0, ErrSize
		}
		s.startBuf = append(s.startBuf, b...)
		return len(b), nil
	}
	if len(s.startBuf)+nl > MaxFrame {
		s.startBuf = nil
		s.startErr = ErrSize
		return 0, ErrSize
	}
	line := make([]byte, 0, len(s.startBuf)+nl)
	line = append(line, s.startBuf...)
	line = append(line, b[:nl]...)
	rest := b[nl+1:]
	rewritten, err := clampStartDeadline(line, s.checkoutDeadline.UnixMilli())
	if err != nil {
		s.startBuf = nil
		s.startErr = err
		return 0, err
	}
	out := make([]byte, 0, len(rewritten)+1+len(rest))
	out = append(out, rewritten...)
	out = append(out, '\n')
	out = append(out, rest...)
	s.startBuf = nil
	if _, err := s.Instance.Write(out); err != nil {
		s.startErr = err
		return 0, err
	}
	s.startForwarded = true
	return len(b), nil
}

func clampStartDeadline(line []byte, limitMs int64) ([]byte, error) {
	parsed, fields, hasDeadline, err := decodeStartWithFields(line)
	if err != nil {
		return nil, err
	}
	if hasDeadline && parsed.DeadlineMillis <= limitMs {
		return line, nil
	}
	if limitMs <= 0 {
		return nil, ErrConfig
	}
	encodedLimit, err := json.Marshal(limitMs)
	if err != nil {
		return nil, err
	}
	fields["deadline_ms"] = encodedLimit
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxFrame {
		return nil, ErrSize
	}
	return out, nil
}

func (s *singleUseInstance) Close() error {
	s.once.Do(func() {
		s.err = s.Instance.Close()
		if s.cancelStart != nil {
			s.cancelStart()
		}
		s.pool.emit(PoolEvent{
			Kind:      PoolEventDestroy,
			Instance:  s.Instance.Name(),
			Warm:      s.warm,
			BoxAge:    s.age,
			PoolDepth: s.pool.Depth(),
			Err:       s.err,
		})
	})
	return s.err
}
