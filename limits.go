package agenttether

import "time"

// Default resource bounds matching attempt mode at v0.1.0-rc.3.
const (
	DefaultMaxFrame                = MaxFrame // 256 KiB
	DefaultMaxConcurrency          = 1
	DefaultSessionConcurrency      = 8
	DefaultSessionLifetime         = 24 * time.Hour
	DefaultSessionModelCalls       = 256
	DefaultMemory                  = int64(1 << 30)  // 1 GiB
	DefaultTmpfs                   = int64(64 << 20) // 64 MiB
	DefaultPIDs                    = 128
	DefaultCPUs                    = 1
	DefaultMaxOutputTokens         = 65536
	DefaultMaxPause                = 30 * time.Minute
	DefaultCLIRequestTimeoutMargin = 5 * time.Minute
	minSessionCLIRequestTimeout    = 10 * time.Minute
)

// Hard ceilings that operator configuration may never exceed (D2).
const (
	HardMinFrame        = 4 << 10            // 4 KiB
	HardMaxFrame        = 16 << 20           // 16 MiB
	HardMaxConcurrency  = 32                 // max concurrent in-flight requests
	HardMaxLifetime     = 7 * 24 * time.Hour // 7 days absolute lifetime ceiling
	HardMaxPause        = HardMaxLifetime    // maximum configurable pause ceiling
	HardMaxLease        = 5 * time.Minute    // single lease window ceiling
	HardMaxLeaseCeiling = 7 * 24 * time.Hour // cumulative lease renewal ceiling (D7)
	HardMaxModelCalls   = 10000              // max model calls per attempt or session
	HardMaxOutputTokens = 262144             // max output tokens per model request
	HardMinMemory       = int64(256 << 20)   // 256 MiB
	HardMaxMemory       = int64(4 << 30)     // 4 GiB
	HardMinTmpfs        = int64(16 << 20)    // 16 MiB
	HardMaxTmpfs        = int64(512 << 20)   // 512 MiB
	HardMinPIDs         = 32
	HardMaxPIDs         = 512
	HardMaxCPUs         = 4
)

// Limits configures bounded resources under hard library ceilings (D2).
// Zero values select safe defaults. Negative values or values outside the
// library's hard bounds fail validation with ErrConfig.
type Limits struct {
	MaxFrame        int           `json:"max_frame,omitempty"`
	MaxConcurrency  int           `json:"max_concurrency,omitempty"`
	MaxLifetime     time.Duration `json:"max_lifetime,omitempty"`
	MaxModelCalls   int           `json:"max_model_calls,omitempty"`
	MaxOutputTokens int           `json:"max_output_tokens,omitempty"`
	MemoryBytes     int64         `json:"memory_bytes,omitempty"`
	TmpfsBytes      int64         `json:"tmpfs_bytes,omitempty"`
	MaxPIDs         int           `json:"max_pids,omitempty"`
	CPUs            int           `json:"cpus,omitempty"`
}

// Validate checks every configured limit against the hard library ceilings.
func (l Limits) Validate() error {
	const mib = int64(1 << 20)
	if l.MaxFrame < 0 || (l.MaxFrame > 0 && (l.MaxFrame < HardMinFrame || l.MaxFrame > HardMaxFrame)) {
		return ErrConfig
	}
	if l.MaxConcurrency < 0 || l.MaxConcurrency > HardMaxConcurrency {
		return ErrConfig
	}
	if l.MaxLifetime < 0 || l.MaxLifetime > HardMaxLifetime {
		return ErrConfig
	}
	if l.MaxModelCalls < 0 || l.MaxModelCalls > HardMaxModelCalls {
		return ErrConfig
	}
	if l.MaxOutputTokens < 0 || l.MaxOutputTokens > HardMaxOutputTokens {
		return ErrConfig
	}
	if l.MemoryBytes < 0 || (l.MemoryBytes > 0 && (l.MemoryBytes < HardMinMemory || l.MemoryBytes > HardMaxMemory || l.MemoryBytes%mib != 0)) {
		return ErrConfig
	}
	if l.TmpfsBytes < 0 || (l.TmpfsBytes > 0 && (l.TmpfsBytes < HardMinTmpfs || l.TmpfsBytes > HardMaxTmpfs || l.TmpfsBytes%mib != 0)) {
		return ErrConfig
	}
	if l.MaxPIDs < 0 || (l.MaxPIDs > 0 && (l.MaxPIDs < HardMinPIDs || l.MaxPIDs > HardMaxPIDs)) {
		return ErrConfig
	}
	if l.CPUs < 0 || l.CPUs > HardMaxCPUs {
		return ErrConfig
	}
	return nil
}

// usesDefaultBox reports whether l asks for the box a zero Limits gets: the
// default memory, tmpfs, PID and CPU confinement and the default runner frame
// limit. Those are fixed when a box starts, so a box started ahead of time
// (a warm pool) only fits a request for which this holds.
func (l Limits) usesDefaultBox() bool {
	return (l.MemoryBytes == 0 || l.MemoryBytes == DefaultMemory) &&
		(l.TmpfsBytes == 0 || l.TmpfsBytes == DefaultTmpfs) &&
		(l.MaxPIDs == 0 || l.MaxPIDs == DefaultPIDs) &&
		(l.CPUs == 0 || l.CPUs == DefaultCPUs) &&
		(l.MaxFrame == 0 || l.MaxFrame == DefaultMaxFrame)
}

// Resolve fills zero fields with defaults for either attempt mode or session mode.
func (l Limits) Resolve(session bool) (Limits, error) {
	if err := l.Validate(); err != nil {
		return Limits{}, err
	}
	if !session && l.MaxConcurrency > 1 {
		return Limits{}, ErrConfig
	}
	out := l
	if out.MaxFrame == 0 {
		out.MaxFrame = DefaultMaxFrame
	}
	if out.MaxConcurrency == 0 {
		if session {
			out.MaxConcurrency = DefaultSessionConcurrency
		} else {
			out.MaxConcurrency = DefaultMaxConcurrency
		}
	}
	if out.MaxLifetime == 0 && session {
		out.MaxLifetime = DefaultSessionLifetime
	}
	if out.MaxModelCalls == 0 {
		if session {
			out.MaxModelCalls = DefaultSessionModelCalls
		} else {
			out.MaxModelCalls = MaxTurns
		}
	}
	if out.MaxOutputTokens == 0 {
		out.MaxOutputTokens = DefaultMaxOutputTokens
	}
	if out.MemoryBytes == 0 {
		out.MemoryBytes = DefaultMemory
	}
	if out.TmpfsBytes == 0 {
		out.TmpfsBytes = DefaultTmpfs
	}
	if out.MaxPIDs == 0 {
		out.MaxPIDs = DefaultPIDs
	}
	if out.CPUs == 0 {
		out.CPUs = DefaultCPUs
	}
	return out, nil
}

// SessionCLIRequestTimeout returns the CLI request timeout configured for a
// session with the given maximum pause duration, always strictly above
// maxPause so a held call is never timed out or retried by the CLI.
func SessionCLIRequestTimeout(maxPause time.Duration) time.Duration {
	if maxPause <= 0 {
		maxPause = DefaultMaxPause
	}
	return max(maxPause+DefaultCLIRequestTimeoutMargin, minSessionCLIRequestTimeout)
}
