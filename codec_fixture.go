package agenttether

import (
	"embed"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
)

//go:embed profiles/fixtures/*.json
var embeddedFixtures embed.FS

// ModelFixture holds model-specific verification data within a versioned profile fixture.
type ModelFixture struct {
	WireModel       string `json:"wire_model,omitempty"`
	Reminder        string `json:"reminder,omitempty"`
	ReminderPattern string `json:"reminder_pattern,omitempty"`
	PermissionsHash string `json:"permissions_hash,omitempty"`
	SkillsHash      string `json:"skills_hash,omitempty"`
	EnvironmentHash string `json:"environment_hash,omitempty"`
}

// Fixture holds versioned CLI request fingerprints and patterns for a profile codec.
type Fixture struct {
	Profile                string                  `json:"profile"`
	Version                string                  `json:"version"`
	Codec                  string                  `json:"codec,omitempty"`
	WireModel              string                  `json:"wire_model,omitempty"`
	BillingPattern         string                  `json:"billing_pattern,omitempty"`
	SDKIdentity            string                  `json:"sdk_identity,omitempty"`
	KernelPattern          string                  `json:"kernel_pattern,omitempty"`
	KernelReplacement      string                  `json:"kernel_replacement,omitempty"`
	EnvironmentHash        string                  `json:"environment_hash,omitempty"`
	PermissionsHash        string                  `json:"permissions_hash,omitempty"`
	SkillsHash             string                  `json:"skills_hash,omitempty"`
	CounterPattern         string                  `json:"counter_pattern,omitempty"`
	DatePattern            string                  `json:"date_pattern,omitempty"`
	DateReplacement        string                  `json:"date_replacement,omitempty"`
	WallPattern            string                  `json:"wall_pattern,omitempty"`
	Namespace              string                  `json:"namespace,omitempty"`
	DefaultReminderPattern string                  `json:"default_reminder_pattern,omitempty"`
	Pinned                 *ModelFixture           `json:"pinned,omitempty"`
	Models                 map[string]ModelFixture `json:"models,omitempty"`
}

func fixtureKey(profile, version string) string {
	return profile + "@" + version
}

func (f Fixture) clone() Fixture {
	if f.Pinned != nil {
		p := *f.Pinned
		f.Pinned = &p
	}
	if f.Models != nil {
		f.Models = maps.Clone(f.Models)
	}
	return f
}

func decodeFixtureBytes(name string, b []byte) (Fixture, error) {
	var f Fixture
	if err := StrictDecode(b, &f); err != nil {
		return Fixture{}, fmt.Errorf("decode fixture %s: %w", name, err)
	}
	if !ValidProfileID(f.Profile) || !ValidVersion(f.Version) {
		return Fixture{}, ErrConfig
	}
	return f.clone(), nil
}

// LoadFixture returns the embedded fixture for a built-in profile and CLI version.
func LoadFixture(profile, version string) (Fixture, error) {
	return builtinRegistry.LoadFixture(profile, version)
}

// LoadFixtureFile reads and strictly decodes a single versioned fixture JSON file.
func LoadFixtureFile(path string) (Fixture, error) {
	f, err := os.Open(path)
	if err != nil {
		return Fixture{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFrame+1))
	if err != nil {
		return Fixture{}, err
	}
	return decodeFixtureBytes(filepath.Base(path), b)
}

func normalizeWithPattern(text string, re *regexp.Regexp, replacement string) string {
	return re.ReplaceAllString(text, replacement)
}

func (f Fixture) normalizeClaudeEnv(text string) (string, error) {
	if f.KernelPattern == "" {
		return "", ErrConfig
	}
	re, err := regexp.Compile(f.KernelPattern)
	if err != nil {
		return "", fmt.Errorf("compile kernel pattern: %w: %w", ErrConfig, err)
	}
	return normalizeWithPattern(text, re, f.KernelReplacement), nil
}

func (f Fixture) normalizeCodexEnv(text string) (string, error) {
	if f.DatePattern == "" {
		return "", ErrConfig
	}
	re, err := regexp.Compile(f.DatePattern)
	if err != nil {
		return "", fmt.Errorf("compile date pattern: %w: %w", ErrConfig, err)
	}
	return normalizeWithPattern(text, re, f.DateReplacement), nil
}
