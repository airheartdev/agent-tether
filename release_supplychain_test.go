package agenttether_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestReleaseWorkflowStandardToolsAndPinning(t *testing.T) {
	// Custom supply-chain Go code must be removed.
	_, err := os.Stat("supplychain")
	require.True(t, os.IsNotExist(err), "supplychain/ directory must be deleted")
	_, err = os.Stat(filepath.Join("cmd", "agent-tether-supplychain"))
	require.True(t, os.IsNotExist(err), "cmd/agent-tether-supplychain/ directory must be deleted")

	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	require.NoError(t, err)
	yml := string(raw)

	// Must not reference removed custom supply-chain tooling.
	require.NotContains(t, yml, "run_supplychain")
	require.NotContains(t, yml, "agent-tether-supplychain")

	// Must use standard tools: syft, actions/attest-build-provenance, actions/attest-sbom.
	require.Contains(t, yml, "ghcr.io/anchore/syft:")
	require.Contains(t, yml, "spdx-json")
	require.Contains(t, yml, "actions/attest-build-provenance@")
	require.Contains(t, yml, "actions/attest-sbom@")

	// Every `uses:` action reference across all workflows must be pinned by full
	// 40-char hex commit SHA with a version comment, non-pushing workflows must
	// not keep checkout credentials, and curl downloads must require https,
	// fail fast, and verify checksums before use.
	usesLineRe := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*([^\s#]+)(.*)$`)
	pinnedActionRe := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	versionCommentRe := regexp.MustCompile(`#\s*v[0-9]+(?:\.[0-9]+)*\b`)
	checkoutRe := regexp.MustCompile(`(?m)^[ \t]*-[ \t]*uses:[ \t]*actions/checkout@[^\n]+(?:\n[ \t]+[^-\n][^\n]*)*`)
	curlLineRe := regexp.MustCompile(`(?m)^.*curl\b.*$`)
	for _, wf := range []struct {
		file       string
		needsPush  bool
		needChecks []*regexp.Regexp
	}{
		{file: "release.yml"},
		{
			file: "verify.yml",
			needChecks: []*regexp.Regexp{
				regexp.MustCompile(`(?s)set -euo pipefail[^\n]*\n.*?curl[^\n]*--proto '=https' --proto-redir '=https'[^\n]*&&\s*\n[^\n]*sha256sum --check\s*&&\s*\n[^\n]*bash model/run\.sh`),
				regexp.MustCompile(`(?s)set -euo pipefail[^\n]*\n.*?curl[^\n]*--proto '=https' --proto-redir '=https'[^\n]*&&\s*\n[^\n]*sha512sum --check\s*&&\s*\n[^\n]*sudo tar`),
			},
		},
		{
			file:      "cli-upgrade.yml",
			needsPush: true,
			needChecks: []*regexp.Regexp{
				regexp.MustCompile(`(?s)set -euo pipefail[^\n]*\n.*?curl[^\n]*--proto '=https' --proto-redir '=https'[^\n]*&&\s*\n[^\n]*sha512sum --check\s*&&\s*\n[^\n]*sudo tar`),
			},
		},
	} {
		wfBytes, err := os.ReadFile(filepath.Join(".github", "workflows", wf.file))
		require.NoError(t, err)
		wfText := string(wfBytes)
		matches := usesLineRe.FindAllStringSubmatch(wfText, -1)
		require.NotEmpty(t, matches, "%s: expected at least one action uses: entry", wf.file)
		for _, m := range matches {
			ref := m[1]
			comment := m[2]
			require.True(t, pinnedActionRe.MatchString(ref), "%s: action %q must be pinned by full 40-char commit SHA", wf.file, ref)
			require.Regexp(t, versionCommentRe, comment, "%s: action %q must carry its version in a comment", wf.file, ref)
		}
		if !wf.needsPush {
			checkouts := checkoutRe.FindAllString(wfText, -1)
			require.NotEmpty(t, checkouts, "%s: expected at least one actions/checkout step", wf.file)
			for _, block := range checkouts {
				require.Contains(t, block, "persist-credentials: false", "%s: non-pushing checkout must set persist-credentials: false", wf.file)
			}
		}
		for _, curlLine := range curlLineRe.FindAllString(wfText, -1) {
			require.Contains(t, curlLine, "--proto '=https' --proto-redir '=https'", "%s: curl download must restrict to https: %s", wf.file, strings.TrimSpace(curlLine))
		}
		for _, checkRe := range wf.needChecks {
			require.Regexp(t, checkRe, wfText, "%s: download must fail fast and verify checksum before use", wf.file)
		}
	}

	// Container images used as tools must be pinned by sha256 digest.
	digestPinRe := regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
	syftImage := regexp.MustCompile(`(?m)^\s*SYFT_IMAGE:.*$`).FindString(yml)
	require.Regexp(t, digestPinRe, syftImage, "SYFT_IMAGE must be pinned by sha256 digest")

	// Least-privilege permissions only: actions: read, contents: read, id-token: write, attestations: write.
	require.Contains(t, yml, "actions: read")
	require.Contains(t, yml, "contents: read")
	require.Contains(t, yml, "id-token: write")
	require.Contains(t, yml, "attestations: write")
	require.NotContains(t, yml, "contents: write")
	require.NotContains(t, yml, "write-all")
	// Keyless only: no long-lived signing key secrets.
	require.NotContains(t, yml, "COSIGN_PRIVATE_KEY")
	require.NotContains(t, yml, "COSIGN_PASSWORD")

	// A release publishes no container image: the vendor terms do not allow
	// redistributing an image that holds the Claude CLI (docs/vendor-terms.md).
	for _, banned := range []string{
		"packages: write", "docker/login-action", "registry: ghcr.io", "push-to-registry", "OCI_PUSH",
		"cosign", "docker buildx", "imagetools", "images/build.sh", "make image", ".oci.tar", "--image",
	} {
		require.NotContains(t, yml, banned, "release workflow must neither build nor publish images")
	}
	require.Contains(t, yml, "scripts/common.sh")
	require.Contains(t, yml, `--release-tag "${RELEASE_TAG}"`)

	// Matrix must cover both arm64 and amd64, and enforce strict supply-chain ordering:
	// build -> verify reproducibility -> generate SBOM -> attest -> self-verify -> upload.
	require.Contains(t, yml, "arch: arm64")
	require.Contains(t, yml, "arch: amd64")
	last := 0
	for _, step := range []string{
		"scripts/build-runner.sh",
		"scripts/verify-reproducibility.sh",
		"Generate SPDX JSON SBOM with Syft",
		"actions/attest-build-provenance@",
		"actions/attest-sbom@",
		"scripts/verify-release.sh",
		"actions/upload-artifact@",
	} {
		idx := strings.Index(yml, step)
		require.Greater(t, idx, last, "%s is missing or out of order", step)
		last = idx
	}

	// Sibling: verify.yml local image builds must also clear OCI push env vars.
	verifyWfRaw, err := os.ReadFile(filepath.Join(".github", "workflows", "verify.yml"))
	require.NoError(t, err)
	require.Contains(t, string(verifyWfRaw), "env -u OCI_PUSH_REF -u OCI_PUSH_BY_DIGEST", "verify workflow must clear OCI_PUSH_REF and OCI_PUSH_BY_DIGEST before make image")

	// No release without a verify.yml run that started boxes under real gVisor.
	gate := strings.Index(yml, "actions/workflows/verify.yml/runs?head_sha=$GITHUB_SHA&status=success")
	require.NotEqual(t, -1, gate, "release workflow must require a green verify.yml run on the released commit")
	require.Less(t, gate, strings.Index(yml, "- name: Build runner binary"))
	require.Contains(t, yml, `select(.event == "push" or .event == "workflow_dispatch")`)
	for _, arch := range []string{"arm64", "amd64"} {
		started := false
		for _, entry := range strings.Split(string(verifyWfRaw), "- arch: ")[1:] {
			started = started || strings.HasPrefix(entry, arch+"\n") && strings.Contains(entry, "runtime: runsc\n")
		}
		require.True(t, started, "verify workflow must start boxes under gVisor on "+arch)
	}

	// The upload holds the runner, its SBOM, the licence texts and the checksums of all three.
	require.Equal(t, []string{
		"dist/agent-tether-runner-linux-${{ matrix.arch }}",
		"dist/agent-tether-runner-linux-${{ matrix.arch }}.spdx.json",
		"dist/LICENSES-linux-${{ matrix.arch }}.txt",
		"dist/SHA256SUMS-linux-${{ matrix.arch }}.txt",
	}, extractUploadArtifactPaths(t, yml))
	require.Contains(t, yml, `"agent-tether-runner-linux-${ARCH}.spdx.json"`)
	require.Contains(t, yml, `"LICENSES-linux-${ARCH}.txt"`)

	// The documents must not send a reader to an image or signature that no release has.
	docs, err := filepath.Glob(filepath.Join("docs", "*.md"))
	require.NoError(t, err)
	require.NotEmpty(t, docs)
	for _, doc := range append(docs, "README.md", "SECURITY.md") {
		raw, err := os.ReadFile(doc)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "ghcr.io", "%s must not refer to published images", doc)
		require.NotContains(t, string(raw), "cosign verify", "%s must not refer to image signatures", doc)
	}

	// The images and releases guide must document how to verify a downloaded release and how to compare images
	// a reader built, with the script and with standard commands.
	guideRaw, err := os.ReadFile("docs/images-and-releases.md")
	require.NoError(t, err)
	guide := string(guideRaw)
	require.Contains(t, guide, "gh attestation verify")
	require.Contains(t, guide, "sha256sum -c SHA256SUMS-linux-")
	require.Contains(t, guide, "--claude-meta")
	require.Contains(t, guide, "--codex-meta")
	require.Contains(t, guide, ".metadata.json")
	require.Contains(t, guide, "skopeo --insecure-policy copy --all --preserve-digests --digestfile")
	require.Contains(t, guide, "skopeo --insecure-policy --override-os linux --override-arch")
	require.Contains(t, guide, `jq -r '.["containerimage.digest"]'`)

	// Reproducibility verification must use standard OCI tooling (skopeo) rather
	// than a custom OCI archive/descriptor parser.
	reproRaw, err := os.ReadFile(filepath.Join("scripts", "verify-reproducibility.sh"))
	require.NoError(t, err)
	reproScript := string(reproRaw)
	for _, banned := range []string{
		"extract_oci_member",
		"verify_oci_blob",
		"verify_oci_descriptor_node",
		"read_oci_tar_digest",
	} {
		require.NotContains(t, reproScript, banned, "verify-reproducibility.sh must not define custom OCI verifier %q", banned)
	}
	require.Contains(t, reproScript, "command -v skopeo")
	require.Contains(t, reproScript, "skopeo --insecure-policy copy")
	require.Contains(t, reproScript, "--preserve-digests")
	require.Contains(t, reproScript, "--digestfile")
	require.Contains(t, reproScript, "skopeo --insecure-policy --override-os linux --override-arch")
}

func TestBuildScriptPushRefValidation(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("images/build.sh test requires POSIX bash")
	}

	// images/build.sh must reject invalid OCI_PUSH_REF tags (e.g. raw +build metadata or commas)
	// even when ambient OCI_PUSH_REF / OCI_PUSH_BY_DIGEST / OCI_OUT are present in the caller's environment.
	guardBin := t.TempDir()
	for _, tool := range []string{"curl", "docker"} {
		require.NoError(t, os.WriteFile(filepath.Join(guardBin, tool), []byte("#!/usr/bin/env bash\necho UNEXPECTED_BUILD_EXECUTION >&2\nexit 99\n"), 0o755))
	}
	t.Setenv("PATH", guardBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OCI_PUSH_REF", "registry.example.com/team/agent-tether/agent-tether-claude")
	t.Setenv("OCI_PUSH_BY_DIGEST", "1")
	t.Setenv("OCI_OUT", filepath.Join(t.TempDir(), "ambient.oci.tar"))

	dummyRunner := filepath.Join(t.TempDir(), "runner")
	require.NoError(t, os.WriteFile(dummyRunner, []byte("stub"), 0o700))
	for _, badRef := range []string{
		"registry.example.com/team/agent-tether/agent-tether-claude:v1.2.3+build.1-amd64",
		"registry.example.com/team/agent-tether/agent-tether-claude:v1.2.3,push=true",
		"registry.example.com/team/agent-tether/agent-tether-claude:" + strings.Repeat("a", 129),
		"registry.example.com/team/agent-tether/agent-tether-claude:bad tag",
		"registry.example.com/team/agent-tether/",
		"registry.example.com/team/:v1.2.3",
	} {
		cmd := exec.Command("bash", filepath.Join("images", "build.sh"), "claude", dummyRunner, "amd64")
		cmd.Env = append(envWithout(os.Environ(), "OCI_PUSH_REF", "OCI_PUSH_BY_DIGEST", "OCI_OUT", "OCI_METADATA_FILE", "ARCH"), "OCI_PUSH_REF="+badRef)
		out, err := cmd.CombinedOutput()
		require.Error(t, err, "images/build.sh must reject invalid OCI_PUSH_REF %q; output: %s", badRef, string(out))
		require.NotContains(t, string(out), "UNEXPECTED_BUILD_EXECUTION")
		require.NotContains(t, string(out), "OCI_PUSH_BY_DIGEST=1", "tagged-ref validation must not inherit ambient OCI_PUSH_BY_DIGEST=1")
		require.Contains(t, string(out), "OCI_PUSH_REF")
	}

	// Sibling: images/build.sh with OCI_PUSH_BY_DIGEST=1 must reject tagged refs, empty ref, and invalid flag values.
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{name: "tagged ref", env: []string{"OCI_PUSH_BY_DIGEST=1", "OCI_PUSH_REF=registry.example.com/team/agent-tether/agent-tether-claude:v1.2.3-amd64"}, want: "must not include a tag"},
		{name: "tagged host-port ref", env: []string{"OCI_PUSH_BY_DIGEST=1", "OCI_PUSH_REF=localhost:5000/org/agent-tether-claude:v1.2.3-amd64"}, want: "must not include a tag"},
		{name: "missing OCI_PUSH_REF", env: []string{"OCI_PUSH_BY_DIGEST=1"}, want: "requires OCI_PUSH_REF"},
		{name: "invalid OCI_PUSH_BY_DIGEST", env: []string{"OCI_PUSH_BY_DIGEST=true", "OCI_PUSH_REF=registry.example.com/team/agent-tether/agent-tether-claude"}, want: "Invalid OCI_PUSH_BY_DIGEST"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", filepath.Join("images", "build.sh"), "claude", dummyRunner, "amd64")
			cmd.Env = append(envWithout(os.Environ(), "OCI_PUSH_REF", "OCI_PUSH_BY_DIGEST", "OCI_OUT", "OCI_METADATA_FILE", "ARCH"), tc.env...)
			out, err := cmd.CombinedOutput()
			require.Error(t, err, "images/build.sh must reject %s; output: %s", tc.name, string(out))
			require.NotContains(t, string(out), "UNEXPECTED_BUILD_EXECUTION")
			require.Contains(t, string(out), tc.want)
		})
	}

	// verify-release.sh must source shared SEMVER_TAG_ERE from scripts/common.sh rather than duplicating it.
	verifyRaw, err := os.ReadFile(filepath.Join("scripts", "verify-release.sh"))
	require.NoError(t, err)
	require.Contains(t, string(verifyRaw), "scripts/common.sh")
	require.NotContains(t, string(verifyRaw), "semver_tag_ere=")
}

// images/build.sh must refuse a code-mode image for amd64 before it downloads
// or builds anything: code mode supports linux/arm64 only.
func TestBuildScriptRefusesCodeModeOnAMD64(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("images/build.sh test requires POSIX bash")
	}
	bin := t.TempDir()
	for _, tool := range []string{"curl", "docker", "go"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, tool), []byte("#!/usr/bin/env bash\necho UNEXPECTED_BUILD_EXECUTION >&2\nexit 99\n"), 0o755))
	}
	for _, profile := range []string{"claude-code", "codex-code"} {
		cmd := exec.Command("bash", filepath.Join("images", "build.sh"), profile, "", "amd64")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		require.Error(t, err)
		require.Contains(t, string(out), "Code mode supports linux/arm64 only")
		require.NotContains(t, string(out), "UNEXPECTED_BUILD_EXECUTION")
	}
}

func TestBuildScriptDigestStaging(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("images/build.sh test requires POSIX bash")
	}

	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)
	realTar, err := exec.LookPath("tar")
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		ref  string
	}{
		{name: "untagged repo", ref: "registry.example.com/team/agent-tether/agent-tether-claude"},
		{name: "registry host with port", ref: "localhost:5000/team/agent-tether-claude"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			binDir := filepath.Join(work, "bin")
			require.NoError(t, os.MkdirAll(binDir, 0o755))

			runner := filepath.Join(work, "runner")
			require.NoError(t, os.WriteFile(runner, []byte("stub-runner"), 0o755))
			metaOut := filepath.Join(work, "staged.metadata.json")
			logFile := filepath.Join(work, "docker.log")

			writeStub := func(name, content string) {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+content), 0o755))
			}
			writeStub("curl", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'archive' > "$out"
`)
			writeStub("openssl", `
if [[ "${1:-}" == "dgst" ]]; then
  printf 'Q6rFxBhRL4snF1iEsAVkDXGYQbSEDjgkbDmmtCBhFHYt1N3v0k7AB0R6MZFbqkUBvRclX5RD9lDNfYMqrPrM8w=='
else
  cat
fi
`)
			writeStub("tar", fmt.Sprintf(`
if [[ "${1:-}" == "-xzf" && "${2:-}" == "archive.tgz" ]]; then
  member=$3
  mkdir -p "$(dirname "$member")"
  printf 'cli-bin' > "$member"
  exit 0
fi
exec %q "$@"
`, realTar))
			writeStub("docker", `
printf '%s\n' "$*" >> "$BUILD_TEST_LOG"
meta=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--metadata-file" ]]; then meta=$2; shift 2; else shift; fi
done
if [[ -n "$meta" ]]; then
  printf '{"containerimage.digest":"sha256:%064d"}\n' 1 > "$meta"
fi
`)

			t.Setenv("OCI_OUT", filepath.Join(work, "ambient.oci.tar"))
			t.Setenv("ARCH", "arm64")

			cmd := exec.Command("bash", filepath.Join(repoRoot, "images", "build.sh"), "claude", runner, "amd64")
			cmd.Env = append(envWithout(os.Environ(), "OCI_PUSH_REF", "OCI_PUSH_BY_DIGEST", "OCI_OUT", "OCI_METADATA_FILE", "ARCH", "SOURCE_DATE_EPOCH"),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"BUILD_TEST_LOG="+logFile,
				"OCI_PUSH_REF="+tc.ref,
				"OCI_PUSH_BY_DIGEST=1",
				"OCI_METADATA_FILE="+metaOut,
				"SOURCE_DATE_EPOCH=1766200000",
			)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "images/build.sh digest staging failed: %s", string(out))

			logBytes, err := os.ReadFile(logFile)
			require.NoError(t, err)
			logText := string(logBytes)
			wantOutput := fmt.Sprintf("type=registry,name=%s,push-by-digest=true,name-canonical=true,rewrite-timestamp=true,oci-mediatypes=true", tc.ref)
			require.Contains(t, logText, wantOutput)
			require.NotContains(t, logText, "type=oci")
			require.Contains(t, logText, "--metadata-file "+metaOut)
		})
	}
}

func TestVerifyReleaseScriptStandardCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script verification test requires POSIX bash")
	}

	stubDir := t.TempDir()
	logFile := filepath.Join(stubDir, "calls.log")

	writeStub := func(name, body string) {
		p := filepath.Join(stubDir, name)
		require.NoError(t, os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body), 0o755))
	}
	writeStub("gh", `printf 'gh %s\n' "$*" >> "$VERIFY_TEST_LOG"`+"\n")

	runner := filepath.Join(stubDir, "agent-tether-runner-linux-amd64")
	require.NoError(t, os.WriteFile(runner, []byte("stub-binary"), 0o755))

	runVerify := func(extraEnv []string, args ...string) ([]byte, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join("scripts", "verify-release.sh")}, args...)...)
		env := append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"VERIFY_TEST_LOG="+logFile,
		)
		cmd.Env = append(env, extraEnv...)
		return cmd.CombinedOutput()
	}

	t.Run("exact release tag verifies binary with gh", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(logFile))
		out, err := runVerify(nil,
			"--repo", "airheartdev/agent-tether",
			"--release-tag", "v1.2.3",
			"--binary", runner,
		)
		require.NoError(t, err, "output: %s", string(out))

		rawLog, err := os.ReadFile(logFile)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
		require.Len(t, lines, 2, "expected 2 gh calls for binary; got:\n%s", string(rawLog))

		wantIdentity := "https://github.com/airheartdev/agent-tether/.github/workflows/release.yml@refs/tags/v1.2.3"
		wantIssuer := "https://token.actions.githubusercontent.com"

		require.Contains(t, lines[0], "gh attestation verify "+runner)
		require.Contains(t, lines[0], "--repo airheartdev/agent-tether")
		require.Contains(t, lines[0], "--cert-identity "+wantIdentity)
		require.Contains(t, lines[0], "--cert-oidc-issuer "+wantIssuer)
		require.Contains(t, lines[0], "--predicate-type https://slsa.dev/provenance/v1")

		require.Contains(t, lines[1], "gh attestation verify "+runner)
		require.Contains(t, lines[1], "--predicate-type https://spdx.dev/Document/v2.3")
	})

	t.Run("semver tag with build metadata retains original signing identity", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(logFile))
		out, err := runVerify(nil,
			"--repo", "airheartdev/agent-tether",
			"--release-tag", "v1.2.3+build.1",
			"--binary", runner,
		)
		require.NoError(t, err, "output: %s", string(out))

		rawLog, err := os.ReadFile(logFile)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
		require.Len(t, lines, 2)

		wantIdentity := "https://github.com/airheartdev/agent-tether/.github/workflows/release.yml@refs/tags/v1.2.3+build.1"
		require.Contains(t, lines[0], "--cert-identity "+wantIdentity)
		require.Contains(t, lines[1], "--cert-identity "+wantIdentity)
	})

	t.Run("default semver tag regex when release-tag omitted", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(logFile))
		out, err := runVerify(nil, "--binary", runner)
		require.NoError(t, err, "output: %s", string(out))

		rawLog, err := os.ReadFile(logFile)
		require.NoError(t, err)
		require.Contains(t, string(rawLog), "--cert-identity-regex ^https://github\\.com/airheartdev/agent-tether/\\.github/workflows/release\\.yml@refs/tags/v")

		// Extract the emitted regex and verify it compiles under Go RE2 (used by gh)
		// and accepts SemVer build-metadata tags while rejecting other refs.
		reExtract := regexp.MustCompile(`--cert-identity-regex (\S+)`)
		m := reExtract.FindStringSubmatch(string(rawLog))
		require.Len(t, m, 2)
		compiled, err := regexp.Compile(m[1])
		require.NoError(t, err, "identity regex must be valid RE2: %s", m[1])
		base := "https://github.com/airheartdev/agent-tether/.github/workflows/release.yml@refs/tags/"
		require.True(t, compiled.MatchString(base+"v1.2.3"))
		require.True(t, compiled.MatchString(base+"v1.2.3-rc.1"))
		require.True(t, compiled.MatchString(base+"v1.2.3+build.1"))
		require.True(t, compiled.MatchString(base+"v1.2.3-rc.1+20261221.abc"))
		require.False(t, compiled.MatchString(base+"v1.2.3_build.1"))
		require.False(t, compiled.MatchString(base+"main"))
	})

	t.Run("has no image verification", func(t *testing.T) {
		out, err := runVerify(nil, "--image", "registry.example.com/image@sha256:"+strings.Repeat("a", 64))
		require.Error(t, err)
		require.Contains(t, string(out), "Unknown flag: --image")
	})

	t.Run("rejects non-semver release tag", func(t *testing.T) {
		out, err := runVerify(nil, "--release-tag", "main", "--binary", runner)
		require.Error(t, err, "expected failure for non-semver tag; output: %s", string(out))
	})

	t.Run("rejects invocation without a binary", func(t *testing.T) {
		out, err := runVerify(nil)
		require.Error(t, err, "expected failure with no subjects; output: %s", string(out))
	})

	t.Run("fails closed when gh fails", func(t *testing.T) {
		failDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(failDir, "gh"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755))
		cmd := exec.Command("bash", filepath.Join("scripts", "verify-release.sh"), "--binary", runner)
		cmd.Env = append(os.Environ(), "PATH="+failDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		_, err := cmd.CombinedOutput()
		require.Error(t, err)
	})
}

func TestBuildRunnerScriptReproducible(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("build-runner.sh test requires POSIX bash")
	}

	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			tmp := t.TempDir()
			out1 := filepath.Join(tmp, "runner-1")
			out2 := filepath.Join(tmp, "runner-2")
			cache1 := filepath.Join(tmp, "gocache-1")
			cache2 := filepath.Join(tmp, "gocache-2")

			runBuild := func(outPath, goCache string) string {
				t.Helper()
				cmd := exec.Command("bash", filepath.Join("scripts", "build-runner.sh"), arch, outPath)
				cmd.Env = append(os.Environ(), "GOCACHE="+goCache)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "build-runner.sh (%s) failed: %s", arch, string(out))
				sha := strings.TrimSpace(string(out))
				require.Regexp(t, `^[0-9a-f]{64}$`, sha)
				return sha
			}

			sha1 := runBuild(out1, cache1)
			sha2 := runBuild(out2, cache2)
			require.Equal(t, sha1, sha2, "reproducible %s runner builds must match byte-for-byte across isolated GOCACHEs", arch)

			b1, err := os.ReadFile(out1)
			require.NoError(t, err)
			b2, err := os.ReadFile(out2)
			require.NoError(t, err)
			require.True(t, bytes.Equal(b1, b2), "%s runner binaries must be byte-for-byte identical", arch)
			require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(b1)), sha1)
		})
	}
}

func makeStubOCITar(t *testing.T, path, arch, layerBody string) string {
	t.Helper()
	layer := []byte(layerBody)
	layerSum := fmt.Sprintf("%x", sha256.Sum256(layer))
	cfg := []byte(fmt.Sprintf(`{"architecture":%q,"os":"linux"}`, arch))
	cfgSum := fmt.Sprintf("%x", sha256.Sum256(cfg))
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cfgSum, "size": len(cfg)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "sha256:" + layerSum, "size": len(layer)}},
	})
	require.NoError(t, err)
	manifestSum := fmt.Sprintf("%x", sha256.Sum256(manifest))
	index, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]any{{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + manifestSum, "size": len(manifest)}},
	})
	require.NoError(t, err)

	f, err := os.Create(path)
	require.NoError(t, err)
	tw := tar.NewWriter(f)
	add := func(name string, body []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}))
		_, werr := tw.Write(body)
		require.NoError(t, werr)
	}
	addDir := func(name string) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}))
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add("index.json", index)
	addDir("blobs/")
	addDir("blobs/sha256/")
	add("blobs/sha256/"+manifestSum, manifest)
	add("blobs/sha256/"+cfgSum, cfg)
	add("blobs/sha256/"+layerSum, layer)
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())
	return "sha256:" + manifestSum
}

func TestVerifyReproducibilityScript(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("verify-reproducibility.sh test requires POSIX bash")
	}

	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)

	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			work := t.TempDir()
			binDir := filepath.Join(work, "bin")
			require.NoError(t, os.MkdirAll(binDir, 0o755))

			claudeTar := filepath.Join(work, "primary-claude.oci.tar")
			codexTar := filepath.Join(work, "primary-codex.oci.tar")
			claudeDigest := makeStubOCITar(t, claudeTar, arch, "claude-"+arch+"-v1")
			codexDigest := makeStubOCITar(t, codexTar, arch, "codex-"+arch+"-v1")
			altTar := filepath.Join(work, "alt.oci.tar")
			altDigest := makeStubOCITar(t, altTar, arch, "drifted-"+arch)

			claudeMeta := filepath.Join(work, "primary-claude.metadata.json")
			codexMeta := filepath.Join(work, "primary-codex.metadata.json")
			require.NoError(t, os.WriteFile(claudeMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, claudeDigest)), 0o644))
			require.NoError(t, os.WriteFile(codexMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, codexDigest)), 0o644))

			primaryRunner := filepath.Join(work, "primary-runner")
			require.NoError(t, os.WriteFile(primaryRunner, []byte("runner-"+arch), 0o755))

			logFile := filepath.Join(work, "invocations.log")

			// Stub go, curl, openssl, tar (only for archive.tgz extraction), skopeo, and docker.
			writeStub := func(name, content string) {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+content), 0o755))
			}
			realTar, err := exec.LookPath("tar")
			require.NoError(t, err)
			writeStub("skopeo", fmt.Sprintf(`
printf 'skopeo %%s\n' "$*" >> "$REPRO_TEST_LOG"
orig_args=("$@")
subcmd=""
digestfile=""
override_os=""
override_arch=""
src=""
dst=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --insecure-policy|--all|--preserve-digests) shift ;;
    --override-os) override_os=$2; shift 2 ;;
    --override-arch) override_arch=$2; shift 2 ;;
    --digestfile) digestfile=$2; shift 2 ;;
    copy|inspect) subcmd=$1; shift ;;
    *)
      if [[ -z "$src" ]]; then src=$1; else dst=$1; fi
      shift ;;
  esac
done
if [[ "$subcmd" == "copy" ]]; then
  tar_path="${src#oci-archive:}"
  out_dir="${dst#oci:}"
  if [[ -n "${STUB_SKOPEO_FAIL_COPY_MATCH:-}" && "$tar_path" == *"$STUB_SKOPEO_FAIL_COPY_MATCH"* ]]; then
    echo "skopeo copy failed for $tar_path" >&2
    exit 1
  fi
  dig=$(%q -xOf "$tar_path" index.json | jq -r '.manifests[0].digest')
  mkdir -p "$out_dir"
  printf '%%s\n' "$tar_path" > "$out_dir/.src"
  if [[ -n "${STUB_SKOPEO_BAD_DIGEST:-}" ]]; then
    printf '%%s\n' "$STUB_SKOPEO_BAD_DIGEST" > "$digestfile"
  else
    printf '%%s\n' "$dig" > "$digestfile"
  fi
  exit 0
fi
if [[ "$subcmd" == "inspect" ]]; then
  out_dir="${src#oci:}"
  src_tar=""
  if [[ -f "$out_dir/.src" ]]; then src_tar=$(cat "$out_dir/.src"); fi
  if [[ -n "${STUB_SKOPEO_FAIL_INSPECT_MATCH:-}" && "$src_tar" == *"$STUB_SKOPEO_FAIL_INSPECT_MATCH"* ]]; then
    echo "skopeo inspect failed for $src_tar" >&2
    exit 1
  fi
  os_val="${STUB_SKOPEO_INSPECT_OS:-linux}"
  arch_val="${STUB_SKOPEO_INSPECT_ARCH:-%s}"
  printf '{"Os":"%%s","Architecture":"%%s"}\n' "$os_val" "$arch_val"
  exit 0
fi
exit 2
`, realTar, arch))
			writeStub("go", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'go GOCACHE=%s GOARCH=%s\n' "${GOCACHE:-}" "${GOARCH:-}" >> "$REPRO_TEST_LOG"
printf '%s' "${STUB_RUNNER_BYTES:-runner-`+arch+`}" > "$out"
`)
			writeStub("curl", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'archive' > "$out"
`)
			var claudeSHA512, codexSHA512, codexMember string
			if arch == "arm64" {
				claudeSHA512 = "iQs5/P0ZcPgI3pkT8wN3m1eQFGrIO9YotOAGJic7Zsx5YNJzMxi2oBroNsj1SJgcY7f2nyQeDj5T/qaYw+lYcA=="
				codexSHA512 = "KmTCB6ST484zeYlPpKP/K5P/gRaYmt6TihVD+zotoe6O9q0JSBP+FYvCz4A/zZXR7xDOHURTSjHp0sD8wWS0YQ=="
				codexMember = "package/vendor/aarch64-unknown-linux-musl/bin/codex"
			} else {
				claudeSHA512 = "Q6rFxBhRL4snF1iEsAVkDXGYQbSEDjgkbDmmtCBhFHYt1N3v0k7AB0R6MZFbqkUBvRclX5RD9lDNfYMqrPrM8w=="
				codexSHA512 = "a4FI3A8sGtwGrOqltrPbrS2hajrHQG591EwmRfiRoLMb10VxdBtUGW4gu6IJVYENiYGA7k3P4jlRHEoCZU/s9Q=="
				codexMember = "package/vendor/x86_64-unknown-linux-musl/bin/codex"
			}
			writeStub("openssl", fmt.Sprintf(`
if [[ "${1:-}" == "dgst" ]]; then
  if [[ -f "${REPRO_PROFILE_HINT:-}" ]]; then cat "${REPRO_PROFILE_HINT}"; exit 0; fi
  # Distinguish claude vs codex by checking whether prior call already ran.
  if [[ ! -f "$REPRO_CURL_COUNT" ]]; then
    echo 1 > "$REPRO_CURL_COUNT"
    printf '%s'
  else
    printf '%s'
  fi
else
  cat
fi
`, claudeSHA512, codexSHA512))
			writeStub("tar", fmt.Sprintf(`
if [[ "${1:-}" == "-xzf" && "${2:-}" == "archive.tgz" ]]; then
  member=$3
  mkdir -p "$(dirname "$member")"
  printf 'cli-bin' > "$member"
  exit 0
fi
exec %q "$@"
`, realTar))
			writeStub("docker", fmt.Sprintf(`
dest=""
meta=""
df=""
has_no_cache=0
has_push=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      if [[ "$2" == type=registry* ]]; then has_push=1; fi
      if [[ "$2" == type=oci* ]]; then dest=$(printf '%%s' "$2" | sed -n 's/.*dest=\([^,]*\).*/\1/p'); fi
      shift 2 ;;
    --metadata-file) meta=$2; shift 2 ;;
    -f) df=$2; shift 2 ;;
    --no-cache) has_no_cache=1; shift ;;
    *) shift ;;
  esac
done
printf 'docker df=%%s no_cache=%%d push=%%d epoch=%%s\n' "$(basename "$df")" "$has_no_cache" "$has_push" "${SOURCE_DATE_EPOCH:-}" >> "$REPRO_TEST_LOG"
case "$(basename "$df")" in
  claude.Dockerfile)
    src=${STUB_CLAUDE_TAR:-%q}
    dig=${STUB_CLAUDE_DIGEST:-%q}
    ;;
  codex.Dockerfile)
    src=${STUB_CODEX_TAR:-%q}
    dig=${STUB_CODEX_DIGEST:-%q}
    ;;
  *) exit 44 ;;
esac
cp "$src" "$dest"
printf '{"containerimage.digest":"%%s"}\n' "$dig" > "$meta"
`, claudeTar, claudeDigest, codexTar, codexDigest))
			_ = codexMember

			runVerifyRepro := func(extraEnv []string, extraArgs ...string) ([]byte, error) {
				_ = os.Remove(logFile)
				curlCount := filepath.Join(work, "curl-count")
				_ = os.Remove(curlCount)
				args := append([]string{
					filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"),
					"--arch", arch,
					"--epoch", "1766200000",
					"--runner", primaryRunner,
					"--claude-oci", claudeTar,
					"--claude-meta", claudeMeta,
					"--codex-oci", codexTar,
					"--codex-meta", codexMeta,
				}, extraArgs...)
				cmd := exec.Command("bash", args...)
				env := append(os.Environ(),
					"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"GOCACHE="+filepath.Join(work, "caller-gocache"),
					"REPRO_TEST_LOG="+logFile,
					"REPRO_CURL_COUNT="+curlCount,
				)
				cmd.Env = append(env, extraEnv...)
				return cmd.CombinedOutput()
			}

			// Matching independent rebuilds pass and must use fresh GOCACHE, NO_CACHE=1, and no registry push
			// even if the caller's environment sets OCI_PUSH_REF and OCI_PUSH_BY_DIGEST=1.
			out, err := runVerifyRepro([]string{
				"OCI_PUSH_REF=registry.example.com/team/agent-tether/agent-tether-claude",
				"OCI_PUSH_BY_DIGEST=1",
			})
			require.NoError(t, err, "verify-reproducibility.sh (%s) failed: %s", arch, string(out))
			logRaw, err := os.ReadFile(logFile)
			require.NoError(t, err)
			logText := string(logRaw)
			require.Contains(t, logText, "GOARCH="+arch)
			require.NotContains(t, logText, "GOCACHE="+filepath.Join(work, "caller-gocache"), "rebuild must use isolated GOCACHE")
			require.Contains(t, logText, "docker df=claude.Dockerfile no_cache=1 push=0 epoch=1766200000")
			require.Contains(t, logText, "docker df=codex.Dockerfile no_cache=1 push=0 epoch=1766200000")
			require.Contains(t, logText, "skopeo --insecure-policy copy --all --preserve-digests --digestfile")
			require.Contains(t, logText, "oci-archive:"+claudeTar)
			require.Contains(t, logText, "oci-archive:"+codexTar)
			require.Contains(t, logText, "skopeo --insecure-policy --override-os linux --override-arch "+arch+" inspect oci:")

			// Fail closed on runner drift.
			out, err = runVerifyRepro([]string{"STUB_RUNNER_BYTES=drifted-runner"})
			require.Error(t, err, "expected failure on runner mismatch; output: %s", string(out))

			// Fail closed on claude OCI digest drift.
			out, err = runVerifyRepro([]string{"STUB_CLAUDE_TAR=" + altTar, "STUB_CLAUDE_DIGEST=" + altDigest})
			require.Error(t, err, "expected failure on claude OCI digest mismatch; output: %s", string(out))

			// Fail closed on codex OCI digest drift.
			out, err = runVerifyRepro([]string{"STUB_CODEX_TAR=" + altTar, "STUB_CODEX_DIGEST=" + altDigest})
			require.Error(t, err, "expected failure on codex OCI digest mismatch; output: %s", string(out))

			// Fail closed when rebuilt metadata digest disagrees with skopeo OCI archive digest.
			out, err = runVerifyRepro([]string{"STUB_CLAUDE_DIGEST=" + altDigest})
			require.Error(t, err, "expected failure when metadata digest disagrees with skopeo OCI archive digest; output: %s", string(out))

			// Fail closed when skopeo copy fails on primary or rebuilt OCI archive.
			for _, tc := range []struct {
				name  string
				match string
			}{
				{name: "primary-claude", match: "primary-claude.oci.tar"},
				{name: "rebuilt-claude", match: "claude-linux-" + arch + ".oci.tar"},
				{name: "primary-codex", match: "primary-codex.oci.tar"},
				{name: "rebuilt-codex", match: "codex-linux-" + arch + ".oci.tar"},
			} {
				out, err = runVerifyRepro([]string{"STUB_SKOPEO_FAIL_COPY_MATCH=" + tc.match})
				require.Error(t, err, "expected failure when skopeo copy fails for %s; output: %s", tc.name, string(out))
			}

			// Fail closed when skopeo inspect fails or reports wrong OS/arch, or digestfile is invalid.
			for _, tc := range []struct {
				name string
				env  []string
			}{
				{name: "inspect-fail-primary-claude", env: []string{"STUB_SKOPEO_FAIL_INSPECT_MATCH=primary-claude.oci.tar"}},
				{name: "inspect-fail-rebuilt-codex", env: []string{"STUB_SKOPEO_FAIL_INSPECT_MATCH=codex-linux-" + arch + ".oci.tar"}},
				{name: "wrong-os", env: []string{"STUB_SKOPEO_INSPECT_OS=windows"}},
				{name: "wrong-arch", env: []string{"STUB_SKOPEO_INSPECT_ARCH=riscv64"}},
				{name: "bad-digest", env: []string{"STUB_SKOPEO_BAD_DIGEST=not-a-digest"}},
			} {
				out, err = runVerifyRepro(tc.env)
				require.Error(t, err, "expected failure for %s; output: %s", tc.name, string(out))
			}

			// Without images only the runner is compared, and neither docker nor skopeo runs.
			runRunnerOnly := func(extraEnv []string, extraArgs ...string) (string, error) {
				_ = os.Remove(logFile)
				cmd := exec.Command("bash", append([]string{
					filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"), "--arch", arch, "--runner", primaryRunner,
				}, extraArgs...)...)
				cmd.Env = append(append(os.Environ(),
					"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"REPRO_TEST_LOG="+logFile,
				), extraEnv...)
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			runnerOut, err := runRunnerOnly(nil)
			require.NoError(t, err, "runner-only verification failed: %s", runnerOut)
			require.Contains(t, runnerOut, "ok    reproducible runner/linux-"+arch)
			logRaw, err = os.ReadFile(logFile)
			require.NoError(t, err)
			require.NotContains(t, string(logRaw), "docker")
			require.NotContains(t, string(logRaw), "skopeo")
			runnerOut, err = runRunnerOnly([]string{"STUB_RUNNER_BYTES=drifted-runner"})
			require.Error(t, err)
			require.Contains(t, runnerOut, "Runner reproducibility mismatch")

			// Part of the image inputs is an error, not a runner-only run.
			runnerOut, err = runRunnerOnly(nil, "--epoch", "1766200000", "--claude-oci", claudeTar)
			require.Error(t, err)
			require.Contains(t, runnerOut, "Missing required input file")
			runnerOut, err = runRunnerOnly(nil, "--claude-oci", claudeTar, "--claude-meta", claudeMeta, "--codex-oci", codexTar, "--codex-meta", codexMeta)
			require.Error(t, err)
			require.Contains(t, runnerOut, "Invalid --epoch")

			// Fail closed when skopeo is unavailable on PATH.
			noSkopeoBin := filepath.Join(work, "bin-no-skopeo")
			require.NoError(t, os.MkdirAll(noSkopeoBin, 0o755))
			for _, tool := range []string{"jq", "dirname"} {
				p, lerr := exec.LookPath(tool)
				require.NoError(t, lerr)
				require.NoError(t, os.Symlink(p, filepath.Join(noSkopeoBin, tool)))
			}
			noSkopeoCmd := exec.Command("bash",
				filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"),
				"--arch", arch,
				"--epoch", "1766200000",
				"--runner", primaryRunner,
				"--claude-oci", claudeTar,
				"--claude-meta", claudeMeta,
				"--codex-oci", codexTar,
				"--codex-meta", codexMeta,
			)
			noSkopeoCmd.Env = append(os.Environ(), "PATH="+noSkopeoBin)
			noSkopeoOut, noSkopeoErr := noSkopeoCmd.CombinedOutput()
			require.Error(t, noSkopeoErr, "expected failure when skopeo is missing; output: %s", string(noSkopeoOut))
			require.Contains(t, string(noSkopeoOut), "skopeo is required")

			// Fail closed when primary metadata digest disagrees with primary oci.tar index.json digest.
			badMeta := filepath.Join(work, "bad-claude.metadata.json")
			require.NoError(t, os.WriteFile(badMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, altDigest)), 0o644))
			badCmd := exec.Command("bash",
				filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"),
				"--arch", arch,
				"--epoch", "1766200000",
				"--runner", primaryRunner,
				"--claude-oci", claudeTar,
				"--claude-meta", badMeta,
				"--codex-oci", codexTar,
				"--codex-meta", codexMeta,
			)
			badCmd.Env = append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"REPRO_TEST_LOG="+logFile,
				"REPRO_CURL_COUNT="+filepath.Join(work, "curl-count-bad"),
			)
			badOut, badErr := badCmd.CombinedOutput()
			require.Error(t, badErr, "expected failure when primary metadata disagrees with primary oci.tar; output: %s", string(badOut))
		})
	}
}

func extractUploadArtifactPaths(t *testing.T, yml string) []string {
	t.Helper()
	idx := strings.Index(yml, "uses: actions/upload-artifact@")
	require.Greater(t, idx, 0, "release.yml must contain actions/upload-artifact step")
	rest := yml[idx:]
	pathIdx := strings.Index(rest, "path: |")
	require.Greater(t, pathIdx, 0, "upload-artifact step must declare multiline path: |")
	lines := strings.Split(rest[pathIdx+len("path: |"):], "\n")
	var paths []string
	var blockIndent int
	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if blockIndent == 0 {
			blockIndent = indent
		}
		if indent < blockIndent {
			break
		}
		paths = append(paths, trimmed)
	}
	require.NotEmpty(t, paths, "expected at least one path entry under upload-artifact")
	return paths
}

func TestVerifyReproducibilityFromDownloadedArtifact(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("verify-reproducibility.sh test requires POSIX bash")
	}

	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)
	rawYML, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	require.NoError(t, err)
	uploadPatterns := extractUploadArtifactPaths(t, string(rawYML))

	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			work := t.TempDir()
			distDir := filepath.Join(work, "dist")
			downloadedDir := filepath.Join(work, "downloaded")
			binDir := filepath.Join(work, "bin")
			for _, dir := range []string{distDir, downloadedDir, binDir} {
				require.NoError(t, os.MkdirAll(dir, 0o755))
			}

			runnerName := "agent-tether-runner-linux-" + arch
			sbomName := runnerName + ".spdx.json"
			sumsName := "SHA256SUMS-linux-" + arch + ".txt"
			licensesName := "LICENSES-linux-" + arch + ".txt"
			require.NoError(t, os.WriteFile(filepath.Join(distDir, licensesName), []byte("licenses"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(distDir, runnerName), []byte("runner-"+arch), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(distDir, sbomName), []byte(`{"spdxVersion":"SPDX-2.3"}`), 0o644))
			var sumsBuf strings.Builder
			for _, name := range []string{runnerName, sbomName, licensesName} {
				b, rerr := os.ReadFile(filepath.Join(distDir, name))
				require.NoError(t, rerr)
				fmt.Fprintf(&sumsBuf, "%x  %s\n", sha256.Sum256(b), name)
			}
			require.NoError(t, os.WriteFile(filepath.Join(distDir, sumsName), []byte(sumsBuf.String()), 0o644))

			// Simulate actions/upload-artifact + download-artifact: copy ONLY files matched by
			// the workflow's upload-artifact path entries, stripping the shared dist/ prefix.
			for _, pattern := range uploadPatterns {
				expanded := strings.ReplaceAll(pattern, "${{ matrix.arch }}", arch)
				matches, gerr := filepath.Glob(filepath.Join(work, expanded))
				require.NoError(t, gerr, "invalid upload-artifact glob %q", expanded)
				require.NotEmpty(t, matches, "upload-artifact entry %q matched no files in simulated dist/", expanded)
				for _, m := range matches {
					b, rerr := os.ReadFile(m)
					require.NoError(t, rerr)
					info, serr := os.Stat(m)
					require.NoError(t, serr)
					require.NoError(t, os.WriteFile(filepath.Join(downloadedDir, filepath.Base(m)), b, info.Mode()))
				}
			}
			require.NoError(t, os.RemoveAll(distDir))

			// Verify SHA256SUMS entries all exist and match inside the downloaded artifact.
			sumsRaw, err := os.ReadFile(filepath.Join(downloadedDir, sumsName))
			require.NoError(t, err)
			for _, line := range strings.Split(strings.TrimSpace(string(sumsRaw)), "\n") {
				parts := strings.Fields(line)
				require.Len(t, parts, 2)
				gotBytes, rerr := os.ReadFile(filepath.Join(downloadedDir, parts[1]))
				require.NoError(t, rerr, "checksummed file %s missing from downloaded artifact", parts[1])
				require.Equal(t, parts[0], fmt.Sprintf("%x", sha256.Sum256(gotBytes)), "checksum mismatch for %s", parts[1])
			}

			// Stub the toolchain and run scripts/verify-reproducibility.sh strictly against downloadedDir.
			require.NoError(t, os.WriteFile(filepath.Join(binDir, "go"), []byte(`#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'runner-`+arch+`' > "$out"
`), 0o755))
			cmd := exec.Command("bash",
				filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"),
				"--arch", arch,
				"--runner", filepath.Join(downloadedDir, runnerName),
			)
			cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "verify-reproducibility.sh from downloaded %s artifact failed: %s", arch, string(out))
			require.Contains(t, string(out), "ok    reproducible runner/linux-"+arch)
		})
	}
}

func envWithout(base []string, keys ...string) []string {
	drop := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		drop[k] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, entry := range base {
		if k, _, ok := strings.Cut(entry, "="); ok {
			if _, skip := drop[k]; skip {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func primaryOCIBuildEnv(base []string, arch, ociTar, meta, epoch string, extra ...string) []string {
	env := envWithout(base,
		"OCI_PUSH_REF",
		"OCI_PUSH_BY_DIGEST",
		"OCI_OUT",
		"OCI_METADATA_FILE",
		"ARCH",
		"SOURCE_DATE_EPOCH",
		"NO_CACHE",
	)
	env = append(env,
		"ARCH="+arch,
		"OCI_OUT="+ociTar,
		"OCI_METADATA_FILE="+meta,
		"SOURCE_DATE_EPOCH="+epoch,
		"NO_CACHE=1",
	)
	return append(env, extra...)
}

func TestPrimaryOCIBuildClearsPushEnv(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("images/build.sh test requires POSIX bash")
	}

	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)
	realTar, err := exec.LookPath("tar")
	require.NoError(t, err)

	cases := []struct {
		name       string
		ambientEnv map[string]string
	}{
		{
			name: "tagged OCI_PUSH_REF",
			ambientEnv: map[string]string{
				"OCI_PUSH_REF":       "registry.example.com/team/agent-tether/agent-tether-claude:v1.2.3-amd64",
				"OCI_PUSH_BY_DIGEST": "0",
			},
		},
		{
			name: "untagged OCI_PUSH_REF with OCI_PUSH_BY_DIGEST=1",
			ambientEnv: map[string]string{
				"OCI_PUSH_REF":       "registry.example.com/team/agent-tether/agent-tether-claude",
				"OCI_PUSH_BY_DIGEST": "1",
			},
		},
		{
			name: "tagged OCI_PUSH_REF with OCI_PUSH_BY_DIGEST=1",
			ambientEnv: map[string]string{
				"OCI_PUSH_REF":       "registry.example.com/team/agent-tether/agent-tether-claude:v1.2.3-amd64",
				"OCI_PUSH_BY_DIGEST": "1",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.ambientEnv {
				t.Setenv(k, v)
			}

			work := t.TempDir()
			binDir := filepath.Join(work, "bin")
			require.NoError(t, os.MkdirAll(binDir, 0o755))

			runner := filepath.Join(work, "runner")
			require.NoError(t, os.WriteFile(runner, []byte("stub-runner"), 0o755))
			ociTar := filepath.Join(work, "claude.oci.tar")
			meta := filepath.Join(work, "claude.metadata.json")
			logFile := filepath.Join(work, "docker.log")

			writeStub := func(name, content string) {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+content), 0o755))
			}
			writeStub("curl", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'archive' > "$out"
`)
			writeStub("openssl", `
if [[ "${1:-}" == "dgst" ]]; then
  printf 'Q6rFxBhRL4snF1iEsAVkDXGYQbSEDjgkbDmmtCBhFHYt1N3v0k7AB0R6MZFbqkUBvRclX5RD9lDNfYMqrPrM8w=='
else
  cat
fi
`)
			writeStub("tar", fmt.Sprintf(`
if [[ "${1:-}" == "-xzf" && "${2:-}" == "archive.tgz" ]]; then
  member=$3
  mkdir -p "$(dirname "$member")"
  printf 'cli-bin' > "$member"
  exit 0
fi
exec %q "$@"
`, realTar))
			writeStub("docker", `
printf '%s\n' "$*" >> "$BUILD_TEST_LOG"
dest=""
meta=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      if [[ "$2" == type=registry* ]]; then
        echo "unexpected registry push output: $2" >&2
        exit 41
      fi
      if [[ "$2" == type=oci* ]]; then
        dest=$(printf '%s' "$2" | sed -n 's/.*dest=\([^,]*\).*/\1/p')
      fi
      shift 2 ;;
    --metadata-file) meta=$2; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$dest" ] || exit 42
printf 'stub-oci' > "$dest"
if [[ -n "$meta" ]]; then
  printf '{"containerimage.digest":"sha256:%064d"}\n' 1 > "$meta"
fi
`)

			cmd := exec.Command("bash", filepath.Join(repoRoot, "images", "build.sh"), "claude", runner, "amd64")
			cmd.Env = primaryOCIBuildEnv(
				os.Environ(),
				"amd64",
				ociTar,
				meta,
				"1766200000",
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"BUILD_TEST_LOG="+logFile,
			)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "primary OCI build must succeed without pushing when ambient push vars are set: %s", string(out))

			logBytes, err := os.ReadFile(logFile)
			require.NoError(t, err)
			logText := string(logBytes)
			require.Contains(t, logText, "type=oci,dest="+ociTar)
			require.NotContains(t, logText, "type=registry", "primary OCI build must never push to registry")
		})
	}
}

func makeOCITarWithFault(t *testing.T, path, arch, layerText, fault string) string {
	t.Helper()
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	content := []byte(layerText)
	require.NoError(t, ltw.WriteHeader(&tar.Header{
		Name: "payload.txt",
		Mode: 0o644,
		Size: int64(len(content)),
	}))
	_, err := ltw.Write(content)
	require.NoError(t, err)
	require.NoError(t, ltw.Close())

	layer := layerBuf.Bytes()
	layerSum := fmt.Sprintf("%x", sha256.Sum256(layer))
	cfgArch := arch
	if fault == "wrong-arch-config" {
		if arch == "arm64" {
			cfgArch = "amd64"
		} else {
			cfgArch = "arm64"
		}
	}
	cfg, err := json.Marshal(map[string]any{
		"architecture": cfgArch,
		"os":           "linux",
		"config":       map[string]any{},
		"rootfs": map[string]any{
			"type":     "layers",
			"diff_ids": []string{"sha256:" + layerSum},
		},
	})
	require.NoError(t, err)
	cfgSum := fmt.Sprintf("%x", sha256.Sum256(cfg))
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cfgSum, "size": len(cfg)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "sha256:" + layerSum, "size": len(layer)}},
	})
	require.NoError(t, err)
	manifestSum := fmt.Sprintf("%x", sha256.Sum256(manifest))
	index, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]any{{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + manifestSum, "size": len(manifest)}},
	})
	require.NoError(t, err)

	f, err := os.Create(path)
	require.NoError(t, err)
	tw := tar.NewWriter(f)
	add := func(name string, body []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}))
		_, werr := tw.Write(body)
		require.NoError(t, werr)
	}
	addDir := func(name string) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}))
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add("index.json", index)
	addDir("blobs/")
	addDir("blobs/sha256/")
	add("blobs/sha256/"+manifestSum, manifest)

	switch fault {
	case "missing-config":
	case "corrupted-config":
		corrupt := append([]byte(nil), cfg...)
		corrupt[0] ^= 0x01
		add("blobs/sha256/"+cfgSum, corrupt)
	default:
		add("blobs/sha256/"+cfgSum, cfg)
	}

	switch fault {
	case "missing-layer":
	case "corrupted-layer":
		corrupt := append([]byte(nil), layer...)
		corrupt[len(corrupt)-1] ^= 0x01
		add("blobs/sha256/"+layerSum, corrupt)
	default:
		add("blobs/sha256/"+layerSum, layer)
	}

	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())
	return "sha256:" + manifestSum
}

func TestVerifyReproducibilityOCICorruption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("verify-reproducibility.sh test requires POSIX bash")
	}
	if _, err := exec.LookPath("skopeo"); err != nil {
		t.Skip("skopeo not found in PATH")
	}

	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)
	realTar, err := exec.LookPath("tar")
	require.NoError(t, err)

	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			work := t.TempDir()
			binDir := filepath.Join(work, "bin")
			require.NoError(t, os.MkdirAll(binDir, 0o755))

			claudeTar := filepath.Join(work, "claude-valid.oci.tar")
			codexTar := filepath.Join(work, "codex-valid.oci.tar")
			claudeDigest := makeOCITarWithFault(t, claudeTar, arch, "claude-"+arch+"-v1", "")
			codexDigest := makeOCITarWithFault(t, codexTar, arch, "codex-"+arch+"-v1", "")

			claudeMeta := filepath.Join(work, "claude-valid.metadata.json")
			codexMeta := filepath.Join(work, "codex-valid.metadata.json")
			require.NoError(t, os.WriteFile(claudeMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, claudeDigest)), 0o644))
			require.NoError(t, os.WriteFile(codexMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, codexDigest)), 0o644))

			primaryRunner := filepath.Join(work, "primary-runner")
			require.NoError(t, os.WriteFile(primaryRunner, []byte("runner-"+arch), 0o755))

			writeStub := func(name, content string) {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+content), 0o755))
			}
			writeStub("go", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'runner-`+arch+`' > "$out"
`)
			writeStub("curl", `
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out=$2; shift 2; else shift; fi
done
printf 'archive' > "$out"
`)
			var claudeSHA512, codexSHA512 string
			if arch == "arm64" {
				claudeSHA512 = "iQs5/P0ZcPgI3pkT8wN3m1eQFGrIO9YotOAGJic7Zsx5YNJzMxi2oBroNsj1SJgcY7f2nyQeDj5T/qaYw+lYcA=="
				codexSHA512 = "KmTCB6ST484zeYlPpKP/K5P/gRaYmt6TihVD+zotoe6O9q0JSBP+FYvCz4A/zZXR7xDOHURTSjHp0sD8wWS0YQ=="
			} else {
				claudeSHA512 = "Q6rFxBhRL4snF1iEsAVkDXGYQbSEDjgkbDmmtCBhFHYt1N3v0k7AB0R6MZFbqkUBvRclX5RD9lDNfYMqrPrM8w=="
				codexSHA512 = "a4FI3A8sGtwGrOqltrPbrS2hajrHQG591EwmRfiRoLMb10VxdBtUGW4gu6IJVYENiYGA7k3P4jlRHEoCZU/s9Q=="
			}
			writeStub("openssl", fmt.Sprintf(`
if [[ "${1:-}" == "dgst" ]]; then
  if [[ ! -f "$REPRO_CURL_COUNT" ]]; then
    echo 1 > "$REPRO_CURL_COUNT"
    printf '%s'
  else
    printf '%s'
  fi
else
  cat
fi
`, claudeSHA512, codexSHA512))
			writeStub("tar", fmt.Sprintf(`
if [[ "${1:-}" == "-xzf" && "${2:-}" == "archive.tgz" ]]; then
  member=$3
  mkdir -p "$(dirname "$member")"
  printf 'cli-bin' > "$member"
  exit 0
fi
exec %q "$@"
`, realTar))
			writeStub("docker", fmt.Sprintf(`
dest=""
meta=""
df=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      if [[ "$2" == type=oci* ]]; then dest=$(printf '%%s' "$2" | sed -n 's/.*dest=\([^,]*\).*/\1/p'); fi
      shift 2 ;;
    --metadata-file) meta=$2; shift 2 ;;
    -f) df=$2; shift 2 ;;
    *) shift ;;
  esac
done
case "$(basename "$df")" in
  claude.Dockerfile)
    src=${STUB_CLAUDE_TAR:-%q}
    dig=${STUB_CLAUDE_DIGEST:-%q}
    ;;
  codex.Dockerfile)
    src=${STUB_CODEX_TAR:-%q}
    dig=${STUB_CODEX_DIGEST:-%q}
    ;;
  *) exit 44 ;;
esac
cp "$src" "$dest"
printf '{"containerimage.digest":"%%s"}\n' "$dig" > "$meta"
`, claudeTar, claudeDigest, codexTar, codexDigest))

			runWith := func(cTar, cMeta, xTar, xMeta string, extraEnv ...string) ([]byte, error) {
				curlCount := filepath.Join(work, "curl-count")
				_ = os.Remove(curlCount)
				cmd := exec.Command("bash",
					filepath.Join(repoRoot, "scripts", "verify-reproducibility.sh"),
					"--arch", arch,
					"--epoch", "1766200000",
					"--runner", primaryRunner,
					"--claude-oci", cTar,
					"--claude-meta", cMeta,
					"--codex-oci", xTar,
					"--codex-meta", xMeta,
				)
				// Keep real skopeo on PATH while stubbing go/curl/openssl/tar(archive.tgz)/docker.
				cmd.Env = append(os.Environ(),
					"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"REPRO_CURL_COUNT="+curlCount,
				)
				cmd.Env = append(cmd.Env, extraEnv...)
				return cmd.CombinedOutput()
			}

			// Baseline: valid OCI archives with real skopeo pass.
			out, err := runWith(claudeTar, claudeMeta, codexTar, codexMeta)
			require.NoError(t, err, "valid OCI archives must pass real skopeo verification: %s", string(out))

			faults := []string{
				"missing-config",
				"corrupted-config",
				"missing-layer",
				"corrupted-layer",
				"wrong-arch-config",
			}
			for _, profile := range []string{"claude", "codex"} {
				for _, fault := range faults {
					t.Run("primary-"+profile+"-"+fault, func(t *testing.T) {
						badTar := filepath.Join(work, "primary-"+profile+"-"+fault+".oci.tar")
						badDigest := makeOCITarWithFault(t, badTar, arch, profile+"-"+arch+"-v1", fault)
						badMeta := filepath.Join(work, "primary-"+profile+"-"+fault+".metadata.json")
						require.NoError(t, os.WriteFile(badMeta, []byte(fmt.Sprintf(`{"containerimage.digest":%q}`, badDigest)), 0o644))

						if profile == "claude" {
							out, err := runWith(badTar, badMeta, codexTar, codexMeta)
							require.Error(t, err, "primary %s/%s must fail on %s; output: %s", profile, arch, fault, string(out))
						} else {
							out, err := runWith(claudeTar, claudeMeta, badTar, badMeta)
							require.Error(t, err, "primary %s/%s must fail on %s; output: %s", profile, arch, fault, string(out))
						}
					})
					t.Run("rebuilt-"+profile+"-"+fault, func(t *testing.T) {
						badTar := filepath.Join(work, "rebuilt-"+profile+"-"+fault+".oci.tar")
						badDigest := makeOCITarWithFault(t, badTar, arch, profile+"-"+arch+"-v1", fault)
						if profile == "claude" {
							out, err := runWith(claudeTar, claudeMeta, codexTar, codexMeta,
								"STUB_CLAUDE_TAR="+badTar,
								"STUB_CLAUDE_DIGEST="+badDigest,
							)
							require.Error(t, err, "rebuilt %s/%s must fail on %s; output: %s", profile, arch, fault, string(out))
						} else {
							out, err := runWith(claudeTar, claudeMeta, codexTar, codexMeta,
								"STUB_CODEX_TAR="+badTar,
								"STUB_CODEX_DIGEST="+badDigest,
							)
							require.Error(t, err, "rebuilt %s/%s must fail on %s; output: %s", profile, arch, fault, string(out))
						}
					})
				}
			}
		})
	}
}

func TestOCIImageBuildReproducible(t *testing.T) {
	tether.ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("OCI image reproducibility test requires POSIX bash")
	}
	if os.Getenv("TETHER_TEST_OCI_REPRO") == "" {
		t.Skip("Set TETHER_TEST_OCI_REPRO=1 (requires Docker Buildx and network access) to run real OCI image reproducibility verification.")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found in PATH")
	}
	if _, err := exec.LookPath("skopeo"); err != nil {
		t.Skip("skopeo not found in PATH")
	}
	if out, err := exec.Command("docker", "buildx", "version").CombinedOutput(); err != nil {
		t.Skipf("docker buildx unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	archs := []string{"arm64", "amd64"}
	if only := os.Getenv("TETHER_TEST_OCI_REPRO_ARCH"); only != "" {
		archs = []string{only}
	}
	const epoch = "1766200000"

	for _, arch := range archs {
		t.Run(arch, func(t *testing.T) {
			work := t.TempDir()
			runner := filepath.Join(work, "runner-"+arch)
			cmd := exec.Command("bash", filepath.Join("scripts", "build-runner.sh"), arch, runner)
			cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(work, "gocache-primary"))
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "primary runner build (%s) failed: %s", arch, string(out))

			for _, profile := range []string{"claude", "codex"} {
				ociTar := filepath.Join(work, profile+".oci.tar")
				meta := filepath.Join(work, profile+".metadata.json")
				bcmd := exec.Command("bash", filepath.Join("images", "build.sh"), profile, runner, arch)
				bcmd.Env = primaryOCIBuildEnv(os.Environ(), arch, ociTar, meta, epoch)
				bout, berr := bcmd.CombinedOutput()
				require.NoError(t, berr, "primary %s/%s OCI build failed: %s", profile, arch, string(bout))
			}

			vcmd := exec.Command("bash", filepath.Join("scripts", "verify-reproducibility.sh"),
				"--arch", arch,
				"--epoch", epoch,
				"--runner", runner,
				"--claude-oci", filepath.Join(work, "claude.oci.tar"),
				"--claude-meta", filepath.Join(work, "claude.metadata.json"),
				"--codex-oci", filepath.Join(work, "codex.oci.tar"),
				"--codex-meta", filepath.Join(work, "codex.metadata.json"),
			)
			vout, verr := vcmd.CombinedOutput()
			require.NoError(t, verr, "reproducibility verification (%s) failed: %s", arch, string(vout))
		})
	}
}

// THIRD_PARTY_LICENSES goes out with the release binaries, so it has to name every
// module they contain.
func TestThirdPartyLicensesCoverReleaseModules(t *testing.T) {
	notices, err := os.ReadFile("THIRD_PARTY_LICENSES")
	require.NoError(t, err)
	cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", "./cmd/agent-tether-runner", "./cmd/agent-tether")
	cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	out, err := cmd.Output()
	require.NoError(t, err)
	modules := strings.Fields(string(out))
	require.NotEmpty(t, modules)
	for _, module := range modules {
		require.Contains(t, string(notices), "\n"+module+"\n---", "THIRD_PARTY_LICENSES has no license for %s", module)
	}
}
