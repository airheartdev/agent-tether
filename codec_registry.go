package agenttether

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
)

// CodecSpec provides a CodecFactory with the verified policy, its versioned
// fixture data (when present), the optional pinned model label, and opt-in capabilities.
type CodecSpec struct {
	Policy                Policy
	Fixture               Fixture
	Model                 string
	Thinking              bool
	RequireActiveThinking bool
	ModelNeutral          bool
	// MaxFrame is the attempt frame limit the codec verifies requests under;
	// zero means DefaultMaxFrame.
	MaxFrame int
}

// WithNeutralModelLaunch opts a profile into passing Input.Model directly to
// the CLI launch arguments and wire verification, overriding any pinned model
// flag in the policy or top-level wire_model in its fixture.
func WithNeutralModelLaunch() ProfileOption {
	return func(s *CodecSpec) {
		s.ModelNeutral = true
	}
}

// CodecFactory constructs a Codec for a profile from its policy and fixture data.
type CodecFactory func(CodecSpec) (Codec, error)

// CodecRegistry maps codec identifiers to their factories. Its zero value is empty.
type CodecRegistry struct {
	mu        sync.RWMutex
	factories map[string]CodecFactory
}

// NewCodecRegistry returns a CodecRegistry pre-populated with the built-in codecs.
func NewCodecRegistry() *CodecRegistry {
	r := &CodecRegistry{
		factories: map[string]CodecFactory{
			"claude": func(spec CodecSpec) (Codec, error) { return newWireCodec(spec) },
			"codex":  func(spec CodecSpec) (Codec, error) { return newWireCodec(spec) },
		},
	}
	return r
}

func (r *CodecRegistry) clone() *CodecRegistry {
	if r == nil {
		return &CodecRegistry{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	copied := make(map[string]CodecFactory, len(r.factories))
	for k, v := range r.factories {
		copied[k] = v
	}
	return &CodecRegistry{factories: copied}
}

// Register binds a codec name to a factory. Duplicate or invalid names fail with ErrConfig.
func (r *CodecRegistry) Register(name string, factory CodecFactory) error {
	if r == nil || !ValidProfileID(name) || factory == nil {
		return ErrConfig
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.factories == nil {
		r.factories = map[string]CodecFactory{}
	}
	if _, exists := r.factories[name]; exists {
		return fmt.Errorf("codec %s already registered: %w", name, ErrConfig)
	}
	r.factories[name] = factory
	return nil
}

// Build constructs the Codec named by spec.Policy.CodecName().
func (r *CodecRegistry) Build(spec CodecSpec) (Codec, error) {
	if r == nil {
		return nil, ErrConfig
	}
	if spec.RequireActiveThinking && !spec.Thinking && !spec.Policy.AllowThinking {
		return nil, ErrConfig
	}
	name := spec.Policy.CodecName()
	r.mu.RLock()
	factory, ok := r.factories[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown codec %s: %w", name, ErrConfig)
	}
	c, err := factory(spec)
	if err != nil {
		return nil, err
	}
	if isNilCodec(c) {
		return nil, ErrConfig
	}
	if spec.RequireActiveThinking {
		ac, ok := c.(ActiveThinkingCodec)
		if !ok {
			return nil, fmt.Errorf("codec %T does not support active thinking qualification: %w", c, ErrConfig)
		}
		c, err = ac.WithActiveThinkingRequired()
		if err != nil {
			return nil, err
		}
		if isNilCodec(c) {
			return nil, ErrConfig
		}
	}
	return c, nil
}

// Names returns the sorted list of registered codec identifiers.
func (r *CodecRegistry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.factories))
	for name := range r.factories {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RegisterCodec registers a custom codec factory on the profile registry.
func (r *Registry) RegisterCodec(name string, factory CodecFactory) error {
	if r == nil {
		return ErrConfig
	}
	r.mu.Lock()
	if r.codecs == nil {
		r.codecs = &CodecRegistry{}
	}
	codecs := r.codecs
	r.mu.Unlock()
	return codecs.Register(name, factory)
}

// CodecNames returns the sorted list of codec identifiers registered on r.
func (r *Registry) CodecNames() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	codecs := r.codecs
	r.mu.RUnlock()
	if codecs == nil {
		return nil
	}
	return codecs.Names()
}

// RegisterFixture adds a versioned profile fixture to the registry.
func (r *Registry) RegisterFixture(f Fixture) error {
	if r == nil || !ValidProfileID(f.Profile) || !ValidVersion(f.Version) {
		return ErrConfig
	}
	key := fixtureKey(f.Profile, f.Version)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fixtures == nil {
		r.fixtures = map[string]Fixture{}
	}
	if _, exists := r.fixtures[key]; exists {
		return fmt.Errorf("fixture %s already registered: %w", key, ErrConfig)
	}
	r.fixtures[key] = f.clone()
	return nil
}

// RegisterFixtureFS loads every *.json fixture at the root of fsys into the registry atomically.
func (r *Registry) RegisterFixtureFS(fsys fs.FS) error {
	if r == nil || fsys == nil {
		return ErrConfig
	}
	matches, err := fs.Glob(fsys, "*.json")
	if err != nil {
		return fmt.Errorf("list fixtures: %w", err)
	}
	if len(matches) == 0 {
		return ErrConfig
	}
	sort.Strings(matches)
	batch := make(map[string]Fixture, len(matches))
	for _, name := range matches {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("read fixture %s: %w", name, err)
		}
		f, err := decodeFixtureBytes(name, b)
		if err != nil {
			return err
		}
		base := strings.TrimSuffix(path.Base(name), ".json")
		if base != f.Profile+"-"+f.Version {
			return ErrConfig
		}
		key := fixtureKey(f.Profile, f.Version)
		if _, dup := batch[key]; dup {
			return fmt.Errorf("duplicate fixture %s: %w", key, ErrConfig)
		}
		batch[key] = f
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fixtures == nil {
		r.fixtures = make(map[string]Fixture, len(batch))
	}
	for key := range batch {
		if _, exists := r.fixtures[key]; exists {
			return fmt.Errorf("fixture %s already registered: %w", key, ErrConfig)
		}
	}
	for key, f := range batch {
		r.fixtures[key] = f
	}
	return nil
}

// RegisterFixtureDir loads every *.json fixture in dir into the registry.
func (r *Registry) RegisterFixtureDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ErrConfig
	}
	return r.RegisterFixtureFS(os.DirFS(dir))
}

// LoadFixture returns the registered fixture for (profile, version), or ErrConfig if unknown.
func (r *Registry) LoadFixture(profile, version string) (Fixture, error) {
	if r == nil || !ValidProfileID(profile) || !ValidVersion(version) {
		return Fixture{}, ErrConfig
	}
	r.mu.RLock()
	f, ok := r.fixtures[fixtureKey(profile, version)]
	r.mu.RUnlock()
	if !ok {
		return Fixture{}, ErrConfig
	}
	return f.clone(), nil
}

// SetFixture inserts or replaces a versioned profile fixture on the registry.
func (r *Registry) SetFixture(f Fixture) error {
	if r == nil || !ValidProfileID(f.Profile) || !ValidVersion(f.Version) {
		return ErrConfig
	}
	key := fixtureKey(f.Profile, f.Version)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fixtures == nil {
		r.fixtures = map[string]Fixture{}
	}
	r.fixtures[key] = f.clone()
	return nil
}

// RegisterModelFixture adds or updates model-specific fixture data on an already
// registered (profile, version) fixture without modifying Go code.
func (r *Registry) RegisterModelFixture(profile, version, model string, mf ModelFixture) error {
	if r == nil || !ValidProfileID(profile) || !ValidVersion(version) || strings.TrimSpace(model) == "" {
		return ErrConfig
	}
	key := fixtureKey(profile, version)
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.fixtures[key]
	if !ok {
		return ErrConfig
	}
	f = f.clone()
	if f.Models == nil {
		f.Models = map[string]ModelFixture{}
	}
	f.Models[model] = mf
	r.fixtures[key] = f
	return nil
}

// Profile resolves a registered policy, its versioned fixture (if registered),
// and its registered codec factory into a ready-to-run Profile for
// runtime.GOARCH. The zero AdmittedRuntime is DefaultProductionRuntime
// ("runsc"). Passing an empty label creates a model-neutral profile that
// accepts the model named on each attempt's Input.
func (r *Registry) Profile(id string, rt AdmittedRuntime, label string, cfg Config) (Profile, error) {
	return r.ProfileForArch(id, rt, label, runtime.GOARCH, cfg)
}

// ProfileWithOptions resolves a registered profile for runtime.GOARCH and
// applies optional capabilities such as WithThinking.
func (r *Registry) ProfileWithOptions(id string, rt AdmittedRuntime, label string, cfg Config, opts ...ProfileOption) (Profile, error) {
	return r.ProfileForArch(id, rt, label, runtime.GOARCH, cfg, opts...)
}

// ProfileForArch resolves a registered profile for the target architecture
// ("arm64" or "amd64"), binding its architecture-bound policy digest. The zero
// AdmittedRuntime is DefaultProductionRuntime ("runsc"). The returned
// Profile pins its Docker starter to the resolved runtime; a "runc" runtime
// exists only through RuntimePolicy.Admit with AllowRunc.
func (r *Registry) ProfileForArch(id string, rt AdmittedRuntime, label, arch string, cfg Config, opts ...ProfileOption) (Profile, error) {
	if r == nil || cfg.Validate() != nil {
		return Profile{}, ErrConfig
	}
	if err := rt.containerised(); err != nil {
		// Keep the cause (ErrRuntimePinned in production) next to ErrConfig.
		return Profile{}, err
	}
	p, digest, err := r.LoadForArch(id, arch)
	if err != nil {
		return Profile{}, err
	}
	r.mu.RLock()
	fix, ok := r.fixtures[fixtureKey(p.ID, p.Version)]
	if !ok && p.BaseID() != p.ID {
		// Code-mode profiles share their CLI family's versioned fixture.
		fix = r.fixtures[fixtureKey(p.BaseID(), p.Version)]
	}
	codecs := r.codecs
	r.mu.RUnlock()
	if codecs == nil {
		return Profile{}, ErrConfig
	}
	maxFrame := cfg.Limits.MaxFrame
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	spec := CodecSpec{
		Policy:   p,
		Fixture:  fix.clone(),
		Model:    label,
		Thinking: p.AllowThinking,
		MaxFrame: maxFrame,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&spec)
		}
	}
	codec, err := codecs.Build(spec)
	if err != nil {
		return Profile{}, err
	}
	return Profile{
		ID:            id,
		Policy:        digest,
		Runtime:       rt,
		LocalTools:    slices.Clone(p.LocalTools),
		Config:        cfg,
		Codec:         codec,
		Starter:       Docker{RequireRuntime: rt.Name()},
		AllowThinking: spec.Thinking,
		pinnedModel:   spec.Model,
		modelNeutral:  spec.ModelNeutral,
	}, nil
}
