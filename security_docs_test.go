package agenttether

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SHA-256 digests of disallowed lowercase 8-letter product/brand names, held
// as hashes so no private product name appears in clear in this public test.
var disallowedNameHashes = map[[sha256.Size]byte]struct{}{
	mustHexSHA256("3d51c213ad5c8526b6867f487d313e7d88c8964df7f938c15dd44c580a0cc353"): {},
	mustHexSHA256("cd50fc998e7e535b8908c8efc8233cfc25ffa79ed9067abf1ebd32c52ffc87df"): {},
}

const disallowedNameLen = 8

func mustHexSHA256(s string) [sha256.Size]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		panic("invalid sha256 hex digest: " + s)
	}
	var out [sha256.Size]byte
	copy(out[:], b)
	return out
}

// containsDisallowedName reports whether lowerText contains any disallowed
// word (as an exact ASCII word or an 8-byte substring of an ASCII word).
func containsDisallowedName(lowerText string) bool {
	n := len(lowerText)
	for i := 0; i < n; {
		if lowerText[i] < 'a' || lowerText[i] > 'z' {
			i++
			continue
		}
		j := i + 1
		for j < n && lowerText[j] >= 'a' && lowerText[j] <= 'z' {
			j++
		}
		if j-i >= disallowedNameLen {
			for k := i; k+disallowedNameLen <= j; k++ {
				if _, hit := disallowedNameHashes[sha256.Sum256([]byte(lowerText[k:k+disallowedNameLen]))]; hit {
					return true
				}
			}
		}
		i = j
	}
	return false
}

// F5: verify SECURITY.md links the published threat model and vendor-terms
// guidance, that the threat model covers the box, relay, host, code mode,
// session mode and roadmap features while staying adopter-neutral.
func TestThreatModelAndVendorTermsDocs(t *testing.T) {
	secBytes, err := os.ReadFile("SECURITY.md")
	require.NoError(t, err)
	secText := string(secBytes)
	require.Contains(t, secText, "docs/threat-model.md")
	require.Contains(t, secText, "docs/vendor-terms.md")

	tmBytes, err := os.ReadFile("docs/threat-model.md")
	require.NoError(t, err)
	tmText := string(tmBytes)
	for _, required := range []string{
		"G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10",
		"The box", "The relay", "The host", "Code mode",
		"Session mode", "S1", "S2", "S3", "S4", "S5",
		"E1", "E2", "E3", "E4", "E5", "E6",
		"B1", "B3", "B4", "B5", "B7",
		"C1", "C2", "C3", "C4", "C5", "C6", "C7",
		"D1", "D2", "D3", "D4", "D5", "D6", "D7",
		"A1", "A2", "A3", "A4", "A5",
		"F1", "F2", "F3", "F4", "F5",
		"opt-in",
		"[Implemented]", "[Planned]",
		"cancel", "SIGTERM", "traceparent",
		"seeded", "replay", "truncated", "streaming", "Kubernetes",
	} {
		require.Contains(t, tmText, required, "threat model missing coverage for %q", required)
	}

	vtBytes, err := os.ReadFile("docs/vendor-terms.md")
	require.NoError(t, err)
	vtText := string(vtBytes)
	for _, required := range []string{
		"Claude Code", "Codex", "profiles/claude.json", "profiles/codex.json",
		"API", "subscription", "redistribution", "SHA-256", "legal advice",
	} {
		require.Contains(t, vtText, required, "vendor terms doc missing %q", required)
	}

	// Adopter-neutrality check: docs must not name a specific downstream product
	// (ignoring the repository's own Go module import path).
	for name, content := range map[string]string{
		"docs/threat-model.md":      tmText,
		"docs/vendor-terms.md":      vtText,
		"docs/production-gvisor.md": mustReadDoc(t, "docs/production-gvisor.md"),
		"SECURITY-REVIEW.md":        mustReadDoc(t, "SECURITY-REVIEW.md"),
	} {
		scrubbed := strings.ReplaceAll(strings.ToLower(content), "github.com/airheartdev/agent-tether", "")
		require.False(t, containsDisallowedName(scrubbed), "%s must stay adopter-neutral", name)
	}
}

// The module is host-neutral: outside its own import path, no file names a
// product that uses it, and none holds a path of somebody's machine.
func TestRepositoryIsHostNeutral(t *testing.T) {
	homePath := regexp.MustCompile(`/Users/[A-Za-z]|/home/[a-z]`)
	// Only tracked files: a checkout also holds build outputs and local settings.
	files, err := exec.Command("git", "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("needs a Git checkout: %v", err)
	}
	for _, path := range strings.Split(strings.TrimRight(string(files), "\x00"), "\x00") {
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // Deleted, and not committed yet.
		}
		require.NoError(t, err)
		text := strings.ReplaceAll(strings.ToLower(string(raw)), "airheartdev", "")
		if containsDisallowedName(text) {
			t.Errorf("%s names a host product or its domain", path)
		}
		// "/Users/dev" is the made-up home of a test.
		if found := homePath.Find(bytes.ReplaceAll(raw, []byte("/Users/dev"), nil)); found != nil {
			t.Errorf("%s holds a personal path (%s...)", path, found)
		}
	}
}

func mustReadDoc(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}
