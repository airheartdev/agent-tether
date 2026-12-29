package agenttether

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// F4: verify gVisor production configuration invariants and the presence of
// the production guide, outside-review package and CI fuzzing job.
func TestProductionGVisorAndReviewPackage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}

	for _, id := range []string{"claude", "codex"} {
		p, err := Builtin(id, runscForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		require.Equal(t, "runsc", p.Runtime.Name())
	}
	_, err := RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}.Admit("insecure")
	require.ErrorIs(t, err, ErrConfig)

	gvisorDoc, err := os.ReadFile("docs/production-gvisor.md")
	require.NoError(t, err)
	gvisorText := string(gvisorDoc)
	for _, needle := range []string{"runsc", "--oci-seccomp", "release-20261214.0", "--network=none", "OOM", "conformance.Profile", "SECURITY-REVIEW.md"} {
		require.Contains(t, gvisorText, needle)
	}
	require.NotContains(t, gvisorText, "go test -fuzz=...")

	// Every -fuzz=<pattern> command documented in docs/ must match exactly one
	// Fuzz* target in fuzz_test.go (Go rejects patterns matching multiple targets).
	fuzzSrc, err := os.ReadFile("fuzz_test.go")
	require.NoError(t, err)
	targetMatches := regexp.MustCompile(`(?m)^func (Fuzz\w+)\(`).FindAllStringSubmatch(string(fuzzSrc), -1)
	var fuzzTargets []string
	for _, m := range targetMatches {
		fuzzTargets = append(fuzzTargets, m[1])
	}
	require.NotEmpty(t, fuzzTargets)
	docFiles, err := filepath.Glob("docs/*.md")
	require.NoError(t, err)
	fuzzFlagRe := regexp.MustCompile(`go test[^\n` + "`" + `]*-fuzz=(?:'([^']+)'|"([^"]+)"|([^\s` + "`" + `)]+))`)
	for _, path := range docFiles {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, m := range fuzzFlagRe.FindAllStringSubmatch(string(body), -1) {
			pat := m[1]
			if pat == "" {
				pat = m[2]
			}
			if pat == "" {
				pat = m[3]
			}
			re, err := regexp.Compile(pat)
			require.NoError(t, err, "%s has invalid -fuzz pattern %q", path, pat)
			var matched []string
			for _, name := range fuzzTargets {
				if re.MatchString(name) {
					matched = append(matched, name)
				}
			}
			require.Len(t, matched, 1, "%s: -fuzz=%s must match exactly 1 fuzz target, matched %v", path, pat, matched)
		}
	}

	reviewDoc, err := os.ReadFile("SECURITY-REVIEW.md")
	require.NoError(t, err)
	reviewText := string(reviewDoc)
	for _, needle := range []string{
		"G1", "G10", "FuzzStrictDecode", "FuzzFrameParsing", "FuzzWireCodecClaude", "FuzzWireCodecCodex", "model/run.sh", "Findings",
		"Confirmed CLI exits", "Question stops", "Infrastructure", "Unavailable counters",
		"BLOCKED", "not yet satisfied", "fixed or published",
	} {
		require.Contains(t, reviewText, needle)
	}
	require.NotContains(t, reviewText, "Every attempt yields exit and OOM evidence")

	workflow, err := os.ReadFile(".github/workflows/verify.yml")
	require.NoError(t, err)
	wfText := string(workflow)
	require.Contains(t, wfText, "fuzz:")
	require.Contains(t, wfText, "scripts/fuzz.sh")

	secDoc, err := os.ReadFile("SECURITY.md")
	require.NoError(t, err)
	secText := string(secDoc)
	require.Contains(t, secText, "SECURITY-REVIEW.md")
	require.Contains(t, secText, "docs/production-gvisor.md")
	for _, needle := range []string{"independent external review", "pending", "blocks `v1.0.0`", "fixed or published"} {
		require.Contains(t, secText, needle, "SECURITY.md must retain the F4 pre-1.0 release gate")
	}

	readmeDoc, err := os.ReadFile("README.md")
	require.NoError(t, err)
	readmeText := string(readmeDoc)
	for _, needle := range []string{"SECURITY-REVIEW.md", "independent external security review", "blocks `v1.0.0`", "fixed or published"} {
		require.Contains(t, readmeText, needle, "README.md must retain the F4 pre-1.0 release gate")
	}

	// Docs must not overstate images/check.sh as proving zero credentials or
	// credential-free images; they must state its actual env/history variable-name
	// scope and residual risk.
	for _, path := range docFiles {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		lower := strings.ToLower(string(body))
		require.NotContains(t, lower, "zero credential", "%s must not overstate images/check.sh coverage", path)
		require.NotContains(t, lower, "credential-free", "%s must not overstate images/check.sh coverage", path)
	}
	for _, path := range []string{"docs/production-gvisor.md", "SECURITY-REVIEW.md", "docs/threat-model.md"} {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		text := string(body)
		require.Contains(t, text, "Config.Env", "%s must state images/check.sh inspects Config.Env", path)
		require.Contains(t, text, "image history", "%s must state images/check.sh inspects docker image history", path)
		require.Contains(t, strings.ToLower(text), "does not scan", "%s must document images/check.sh residual risk", path)
	}
}

// shellDocFiles lists every markdown document that may carry operator shell
// snippets: the docs/ guides plus the root review, security, protocol and
// README documents.
func shellDocFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("docs/*.md")
	require.NoError(t, err)
	return append(files, "README.md", "SECURITY.md", "SECURITY-REVIEW.md", "PROTOCOL.md")
}

func extractShellBlocks(t *testing.T, markdown string) []string {
	t.Helper()
	re := regexp.MustCompile("(?s)```(?:sh|bash)\\n(.*?)\\n[ \\t]*```")
	matches := re.FindAllStringSubmatch(markdown, -1)
	blocks := make([]string, 0, len(matches))
	for _, m := range matches {
		blocks = append(blocks, m[1])
	}
	return blocks
}

// Documented download-and-extract installation snippets must abort before
// privileged extraction if download or checksum verification fails.
func TestPrivilegedInstallSnippetsAreFailFast(t *testing.T) {
	docFiles := shellDocFiles(t)

	checked := 0
	for _, path := range docFiles {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, block := range extractShellBlocks(t, string(body)) {
			if !strings.Contains(block, "sha512sum") && !strings.Contains(block, "sudo tar") {
				continue
			}
			checked++
			require.Regexp(t, `(?m)^\s*set\s+-[a-zA-Z]*e`, block, "%s privileged install block must enable fail-fast mode (set -e)", path)
			require.Regexp(t, `(?s)curl[^\n]*&&\s*\n[^\n]*sha512sum --check\s*&&\s*\n[^\n]*sudo tar`, block, "%s must chain curl, sha512sum --check, and sudo tar with &&", path)
		}
	}
	require.GreaterOrEqual(t, checked, 1, "expected at least one documented gVisor install snippet")

	wfBytes, err := os.ReadFile(".github/workflows/verify.yml")
	require.NoError(t, err)
	wfText := string(wfBytes)
	require.Regexp(t, `(?s)set -euo pipefail[^\n]*\n.*?curl[^\n]*&&\s*\n[^\n]*sha512sum --check\s*&&\s*\n[^\n]*sudo tar`, wfText, ".github/workflows/verify.yml must fail fast and chain curl, sha512sum --check, and sudo tar with &&")
}

// Image build and verification snippets must separate assignment from
// export, require nonempty image IDs and abort on build or check failure so
// container conformance tests cannot silently skip.
func TestImageBuildAndCheckSnippetsFailFast(t *testing.T) {
	docFiles := shellDocFiles(t)

	checked := 0
	for _, path := range docFiles {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, block := range extractShellBlocks(t, string(body)) {
			require.NotRegexp(t, `(?m)^\s*export\s+[A-Za-z_][A-Za-z0-9_]*="?\$\(`, block, "%s must separate command substitution assignment from export", path)
			if !strings.Contains(block, "images/check.sh") && !(strings.Contains(block, "TETHER_IMAGE_") && strings.Contains(block, "go test")) {
				continue
			}
			checked++
			require.Regexp(t, `(?m)^\s*set\s+-[a-zA-Z]*e`, block, "%s image verification block must enable fail-fast mode (set -e)", path)
			require.Contains(t, block, `test -n "$TETHER_IMAGE_claude"`, "%s must require nonempty TETHER_IMAGE_claude", path)
			require.Contains(t, block, `test -n "$TETHER_IMAGE_codex"`, "%s must require nonempty TETHER_IMAGE_codex", path)
			checkIdx := strings.Index(block, "images/check.sh")
			testIdx := strings.Index(block, "go test")
			require.Greater(t, checkIdx, 0, "%s must run images/check.sh in the same fail-fast block", path)
			require.Greater(t, testIdx, checkIdx, "%s must run go test only after images/check.sh succeeds", path)
		}
	}
	require.GreaterOrEqual(t, checked, 2, "expected fail-fast image verification snippets in docs/production-gvisor.md and SECURITY-REVIEW.md")

	wfBytes, err := os.ReadFile(".github/workflows/verify.yml")
	require.NoError(t, err)
	wfText := string(wfBytes)
	require.NotRegexp(t, `(?m)^\s*export\s+[A-Za-z_][A-Za-z0-9_]*="?\$\(`, wfText, ".github/workflows/verify.yml must separate command substitution assignment from export")
	require.Contains(t, wfText, `test -n "$TETHER_IMAGE_claude"`)
	require.Contains(t, wfText, `test -n "$TETHER_IMAGE_codex"`)

	// images/check.sh must fail closed when invoked with no image IDs or an empty ID.
	for name, args := range map[string][]string{
		"no_args":  {"images/check.sh"},
		"empty_id": {"images/check.sh", ""},
	} {
		t.Run("check_sh_"+name, func(t *testing.T) {
			out, runErr := exec.Command("bash", args...).CombinedOutput()
			require.Error(t, runErr, "images/check.sh (%s) must reject missing/empty image IDs; output=%s", name, string(out))
		})
	}
}

func TestImagesCheckScriptRejectsCredentialAndProxyVars(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("images/check.sh test requires POSIX bash")
	}
	binDir := t.TempDir()
	stub := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "image" && "${2:-}" == "inspect" ]]; then
  printf '%s\n' "${STUB_DOCKER_ENV:-}"
  exit 0
fi
if [[ "${1:-}" == "image" && "${2:-}" == "history" ]]; then
  printf '%s\n' "${STUB_DOCKER_HISTORY:-}"
  exit 0
fi
exit 2
`
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(stub), 0o755))

	runCheck := func(envOut, histOut string) ([]byte, error) {
		cmd := exec.Command("bash", filepath.Join("images", "check.sh"), "sha256:"+strings.Repeat("a", 64))
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"STUB_DOCKER_ENV="+envOut,
			"STUB_DOCKER_HISTORY="+histOut,
		)
		return cmd.CombinedOutput()
	}

	out, err := runCheck("PATH=/usr/local/bin:/usr/bin:/bin\nLANG=C.UTF-8", "COPY runner /agent-tether-runner")
	require.NoError(t, err, "clean image must pass images/check.sh; output=%s", string(out))

	for _, badEnv := range []string{
		"CUSTOM_API_KEY=placeholder",
		"SERVICE_AUTH_TOKEN=placeholder",
		"APP_SECRET=placeholder",
		"CLOUD_CREDENTIAL=placeholder",
		"DB_PASSWORD=placeholder",
		"SIGNING_PRIVATE_KEY=placeholder",
		"STORAGE_ACCESS_KEY_ID=placeholder",
		"HTTP_PROXY=http://proxy.example:8080",
		"HTTPS_PROXY=https://proxy.example:8443",
		"FTP_PROXY=http://proxy.example:2121",
		"ALL_PROXY=socks5://proxy.example:1080",
		"http_proxy=http://proxy.example:8080",
	} {
		t.Run("env_"+strings.SplitN(badEnv, "=", 2)[0], func(t *testing.T) {
			out, err := runCheck("PATH=/usr/bin\n"+badEnv, "COPY runner /agent-tether-runner")
			require.Error(t, err, "images/check.sh must reject %s in Config.Env; output=%s", badEnv, string(out))
		})
	}

	for name, badHist := range map[string]string{
		"history_https_proxy": "ENV HTTPS_PROXY=https://proxy.example:8443",
		"history_api_key":     "RUN MY_API_KEY=placeholder true",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runCheck("PATH=/usr/bin", badHist)
			require.Error(t, err, "images/check.sh must reject %s in image history; output=%s", badHist, string(out))
		})
	}
}
