package agenttether

import (
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
)

//go:embed profiles/*.json
var policies embed.FS

type SessionPolicy struct {
	Args            []string `json:"args,omitempty"`
	TokenCountPath  string   `json:"token_count_path,omitempty"`
	TokenCountQuery string   `json:"token_count_query,omitempty"`
	NativeArgs      []string `json:"native_args,omitempty"`
	NativeEnv       []string `json:"native_env,omitempty"`
	NativeDisabled  []string `json:"native_disabled,omitempty"`
	ServerTools     []string `json:"server_tools,omitempty"`
	NativeRXPaths   []string `json:"native_rx_paths,omitempty"`
	Wrappers        []string `json:"wrappers,omitempty"`
}

// BaseID returns the underlying vendor CLI family ("claude" or "codex") for
// both default attempt-mode policies and their opt-in code-mode counterparts.
func (p Policy) BaseID() string {
	switch p.ID {
	case "claude", "claude-code":
		return "claude"
	case "codex", "codex-code":
		return "codex"
	default:
		return p.ID
	}
}

type Policy struct {
	ID                    string            `json:"id"`
	Version               string            `json:"version"`
	Codec                 string            `json:"codec,omitempty"`
	Launch                string            `json:"launch,omitempty"`
	SHA256                string            `json:"sha256"`
	SHA256ByArch          map[string]string `json:"sha256_by_arch,omitempty"`
	Executable            string            `json:"executable"`
	Path                  string            `json:"path"`
	Query                 string            `json:"query"`
	Credential            string            `json:"credential"`
	Value                 string            `json:"value"`
	Args                  []string          `json:"args"`
	Env                   []string          `json:"env"`
	Disabled              []string          `json:"disabled"`
	OmittedSchemaKeywords []string          `json:"omitted_schema_keywords"`
	Discard               []string          `json:"discard"`
	Prefix                string            `json:"prefix"`
	Session               SessionPolicy     `json:"session,omitempty"`
	LocalTools            []string          `json:"local_tools,omitempty"`
	AllowThinking         bool              `json:"allow_thinking,omitempty"`
}

// CodecName returns the codec identifier named by the policy, defaulting to
// its CLI family (BaseID), so code-mode profiles share their family's codec.
func (p Policy) CodecName() string {
	if p.Codec != "" {
		return p.Codec
	}
	return p.BaseID()
}

// SupportsSessions reports whether the policy declares a session launch. A
// policy with no session block, such as the code-mode profiles, runs attempts
// only: launched as a session it would start the attempt command line and
// speak the wrong protocol.
func (p Policy) SupportsSessions() bool {
	s := p.Session
	return len(s.Args) > 0 || len(s.Wrappers) > 0 || s.TokenCountPath != ""
}

// LaunchAdapter returns the runner launch adapter named by the policy, defaulting to its codec.
func (p Policy) LaunchAdapter() string {
	if p.Launch != "" {
		return p.Launch
	}
	return p.CodecName()
}

// builtinPolicyID reports whether id names an embedded profile policy: the
// default attempt-mode policies and their opt-in code-mode counterparts.
func builtinPolicyID(id string) bool {
	switch id {
	case "claude", "codex", "claude-code", "codex-code":
		return true
	}
	return false
}

func (p Policy) tokenCountQueryName() string {
	if p.Session.TokenCountQuery != "" {
		return "beta"
	}
	return "none"
}

// ErrPolicyArch reports a policy that pins no executable digest for the
// requested architecture.
var ErrPolicyArch = errors.New("policy pins no executable digest for this architecture")

// ErrCodeModeArch reports a code-mode policy requested for an architecture other
// than arm64, the only one code mode supports for now.
var ErrCodeModeArch = errors.New("code mode supports linux/arm64 only")

// checkCodeModeArch refuses a policy with sandbox-local tools on any
// architecture but arm64, whether or not the policy pins a binary for it.
func (p Policy) checkCodeModeArch(arch string) error {
	if len(p.LocalTools) > 0 && arch != "arm64" {
		return fmt.Errorf("profile %q on %q: %w: %w", p.ID, arch, ErrConfig, ErrCodeModeArch)
	}
	return nil
}

// BinarySHA256 returns the pinned executable digest for the target Go
// architecture. A policy without a sha256_by_arch entry for arch fails with
// ErrPolicyArch; its top-level sha256 pins arm64 only.
func (p Policy) BinarySHA256(arch string) (string, error) {
	if digest, ok := p.SHA256ByArch[arch]; ok {
		if !pinnedImage.MatchString("sha256:" + digest) {
			return "", fmt.Errorf("profile %q: sha256_by_arch[%q] is not a sha256 digest: %w", p.ID, arch, ErrConfig)
		}
		return digest, nil
	}
	if arch == "arm64" && pinnedImage.MatchString("sha256:"+p.SHA256) {
		return p.SHA256, nil
	}
	return "", fmt.Errorf("profile %q has no sha256_by_arch entry for %q: %w: %w", p.ID, arch, ErrConfig, ErrPolicyArch)
}

// LoadPolicy loads a builtin profile policy bound to the current runtime.GOARCH.
func LoadPolicy(id string) (Policy, string, error) {
	return builtinRegistry.Load(id)
}

// PolicyFileSHA256 returns the lowercase hex SHA-256 of the embedded profile JSON file bytes.
func PolicyFileSHA256(id string) (string, error) {
	if !builtinPolicyID(id) {
		return "", ErrConfig
	}
	b, e := policies.ReadFile("profiles/" + id + ".json")
	if e != nil {
		return "", fmt.Errorf("read profile %s: %w", id, e)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// LoadPolicyForArch loads a builtin profile policy and computes its architecture-bound
// SHA-256 policy digest ("sha256:" + hex(SHA-256("arch:" + arch + "\nbin:" + binSHA + "\n" + rawJSON)))
// so arm64 and amd64 policies cannot be substituted across arches.
func LoadPolicyForArch(id, arch string) (Policy, string, error) {
	return builtinRegistry.LoadForArch(id, arch)
}

// VerifyPolicyForArch loads the policy for (id, arch) and verifies that policyDigest
// matches the architecture-bound digest, returning ErrStart on any mismatch.
func VerifyPolicyForArch(id, arch, policyDigest string) (Policy, error) {
	return builtinRegistry.VerifyForArch(id, arch, policyDigest)
}

// policyArchDigest binds the raw policy JSON to arch and the pinned executable
// digest for that arch.
func policyArchDigest(p Policy, raw []byte, arch string) (string, error) {
	binSHA, err := p.BinarySHA256(arch)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("arch:"))
	h.Write([]byte(arch))
	h.Write([]byte("\nbin:"))
	h.Write([]byte(binSHA))
	h.Write([]byte("\n"))
	h.Write(raw)
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

// validatePolicyPins checks the per-arch executable digests and approved
// sandbox-local tools of a decoded policy.
func validatePolicyPins(p Policy) error {
	if err := ValidateLocalTools(p.LocalTools); err != nil {
		return err
	}
	for a, digest := range p.SHA256ByArch {
		if a == "" || !pinnedImage.MatchString("sha256:"+digest) {
			return ErrConfig
		}
		if a == "arm64" && digest != p.SHA256 {
			return ErrConfig
		}
	}
	return nil
}
