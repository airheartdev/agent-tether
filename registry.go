package agenttether

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
)

var profileIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func validPathComponent(s string) bool {
	return profileIDPattern.MatchString(s) && !strings.Contains(s, "..")
}

// ValidProfileID reports whether id is a safe single-component profile identifier.
func ValidProfileID(id string) bool { return validPathComponent(id) }

// ValidVersion reports whether version is a safe single-component version string
// suitable for versioned fixture filenames and paths.
func ValidVersion(version string) bool { return validPathComponent(version) }

// ValidCredentialHeader reports whether name is a canonical credential header
// enforced by the runner listener.
func ValidCredentialHeader(name string) bool {
	switch name {
	case "Authorization", "X-Api-Key":
		return true
	default:
		return false
	}
}

func validCredential(header, value string) bool {
	return ValidCredentialHeader(header) && strings.TrimSpace(value) != "" && !strings.ContainsAny(value, "\r\n\x00")
}

type registeredPolicy struct {
	policy Policy
	raw    []byte
}

// Registry loads profile policies from embedded built-ins, filesystems,
// directories, and host-supplied Policy values. Its zero value is an empty
// registry ready for use.
type Registry struct {
	mu       sync.RWMutex
	policies map[string]registeredPolicy
	fixtures map[string]Fixture
	codecs   *CodecRegistry
}

var builtinRegistry = func() *Registry {
	r := &Registry{codecs: NewCodecRegistry()}
	sub, err := fs.Sub(policies, "profiles")
	if err != nil {
		panic(fmt.Errorf("open embedded profiles: %w", err))
	}
	if err := r.RegisterFS(sub); err != nil {
		panic(fmt.Errorf("load embedded profiles: %w", err))
	}
	fixSub, err := fs.Sub(embeddedFixtures, "profiles/fixtures")
	if err != nil {
		panic(fmt.Errorf("open embedded fixtures: %w", err))
	}
	if err := r.RegisterFixtureFS(fixSub); err != nil {
		panic(fmt.Errorf("load embedded fixtures: %w", err))
	}
	return r
}()

// NewRegistry returns a registry pre-populated with the embedded built-in profiles,
// versioned fixtures, and codecs.
func NewRegistry() *Registry {
	builtinRegistry.mu.RLock()
	defer builtinRegistry.mu.RUnlock()
	copied := make(map[string]registeredPolicy, len(builtinRegistry.policies))
	for k, v := range builtinRegistry.policies {
		copied[k] = registeredPolicy{policy: v.policy.clone(), raw: slices.Clone(v.raw)}
	}
	copiedFixtures := make(map[string]Fixture, len(builtinRegistry.fixtures))
	for k, f := range builtinRegistry.fixtures {
		copiedFixtures[k] = f.clone()
	}
	return &Registry{
		policies: copied,
		fixtures: copiedFixtures,
		codecs:   builtinRegistry.codecs.clone(),
	}
}

func (p Policy) clone() Policy {
	p.Args = slices.Clone(p.Args)
	p.Env = slices.Clone(p.Env)
	p.Disabled = slices.Clone(p.Disabled)
	p.OmittedSchemaKeywords = slices.Clone(p.OmittedSchemaKeywords)
	p.Discard = slices.Clone(p.Discard)
	p.SHA256ByArch = maps.Clone(p.SHA256ByArch)
	p.LocalTools = slices.Clone(p.LocalTools)
	p.Session.Args = slices.Clone(p.Session.Args)
	p.Session.NativeArgs = slices.Clone(p.Session.NativeArgs)
	p.Session.NativeEnv = slices.Clone(p.Session.NativeEnv)
	p.Session.NativeDisabled = slices.Clone(p.Session.NativeDisabled)
	p.Session.ServerTools = slices.Clone(p.Session.ServerTools)
	p.Session.NativeRXPaths = slices.Clone(p.Session.NativeRXPaths)
	p.Session.Wrappers = slices.Clone(p.Session.Wrappers)
	return p
}

func decodePolicyBytes(id string, b []byte) (registeredPolicy, error) {
	var p Policy
	if err := StrictDecode(b, &p); err != nil {
		return registeredPolicy{}, fmt.Errorf("decode profile %s: %w", id, err)
	}
	if !ValidProfileID(p.ID) || p.ID != id || !pinnedImage.MatchString("sha256:"+p.SHA256) || (p.Version != "" && !ValidVersion(p.Version)) || !validCredential(p.Credential, p.Value) {
		return registeredPolicy{}, ErrConfig
	}
	if err := validatePolicyPins(p); err != nil {
		return registeredPolicy{}, err
	}
	return registeredPolicy{
		policy: p.clone(),
		raw:    slices.Clone(b),
	}, nil
}

// Load returns the policy for id and its architecture-bound policy digest for
// runtime.GOARCH (see LoadForArch), or ErrConfig if unknown.
func (r *Registry) Load(id string) (Policy, string, error) {
	return r.LoadForArch(id, runtime.GOARCH)
}

// LoadForArch returns the policy for id and its architecture-bound SHA-256
// policy digest ("sha256:" + hex(SHA-256("arch:" + arch + "\nbin:" + binSHA +
// "\n" + rawJSON))), so a policy digest cannot be replayed across
// architectures. Unknown ids, and policies without a pinned executable digest
// for arch, fail with ErrConfig, and code-mode policies for any architecture but
// arm64 with ErrConfig and ErrCodeModeArch.
func (r *Registry) LoadForArch(id, arch string) (Policy, string, error) {
	if r == nil || !ValidProfileID(id) {
		return Policy{}, "", ErrConfig
	}
	r.mu.RLock()
	entry, ok := r.policies[id]
	r.mu.RUnlock()
	if !ok {
		return Policy{}, "", ErrConfig
	}
	if err := entry.policy.checkCodeModeArch(arch); err != nil {
		return Policy{}, "", err
	}
	digest, err := policyArchDigest(entry.policy, entry.raw, arch)
	if err != nil {
		return Policy{}, "", err
	}
	return entry.policy.clone(), digest, nil
}

// VerifyForArch loads the policy for (id, arch) and verifies that policyDigest
// matches its architecture-bound digest, returning ErrStart on any mismatch.
func (r *Registry) VerifyForArch(id, arch, policyDigest string) (Policy, error) {
	p, want, err := r.LoadForArch(id, arch)
	if err != nil || want != policyDigest {
		return Policy{}, ErrStart
	}
	return p, nil
}

// IDs returns the sorted list of registered profile IDs.
func (r *Registry) IDs() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.policies))
	for id := range r.policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// RegisterPolicy validates and adds a host-supplied Policy value.
func (r *Registry) RegisterPolicy(p Policy) error {
	if r == nil || !ValidProfileID(p.ID) || !pinnedImage.MatchString("sha256:"+p.SHA256) || (p.Version != "" && !ValidVersion(p.Version)) || !validCredential(p.Credential, p.Value) {
		return ErrConfig
	}
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode profile %s: %w", p.ID, err)
	}
	entry, err := decodePolicyBytes(p.ID, b)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policies == nil {
		r.policies = map[string]registeredPolicy{}
	}
	if _, exists := r.policies[p.ID]; exists {
		return fmt.Errorf("profile %s already registered: %w", p.ID, ErrConfig)
	}
	r.policies[p.ID] = entry
	return nil
}

// RegisterFS loads every *.json profile at the root of fsys into the registry.
// Registration is atomic: if any file fails validation or collides with an
// existing ID, the registry is left unchanged.
func (r *Registry) RegisterFS(fsys fs.FS) error {
	if r == nil || fsys == nil {
		return ErrConfig
	}
	matches, err := fs.Glob(fsys, "*.json")
	if err != nil {
		return fmt.Errorf("list profiles: %w", err)
	}
	if len(matches) == 0 {
		return ErrConfig
	}
	sort.Strings(matches)
	batch := make(map[string]registeredPolicy, len(matches))
	for _, name := range matches {
		id := strings.TrimSuffix(path.Base(name), ".json")
		if !ValidProfileID(id) {
			return ErrConfig
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("read profile %s: %w", id, err)
		}
		entry, err := decodePolicyBytes(id, b)
		if err != nil {
			return err
		}
		if _, dup := batch[id]; dup {
			return fmt.Errorf("duplicate profile %s: %w", id, ErrConfig)
		}
		batch[id] = entry
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policies == nil {
		r.policies = make(map[string]registeredPolicy, len(batch))
	}
	for id := range batch {
		if _, exists := r.policies[id]; exists {
			return fmt.Errorf("profile %s already registered: %w", id, ErrConfig)
		}
	}
	for id, entry := range batch {
		r.policies[id] = entry
	}
	return nil
}

// RegisterDir loads every *.json profile in dir into the registry.
func (r *Registry) RegisterDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ErrConfig
	}
	return r.RegisterFS(os.DirFS(dir))
}
