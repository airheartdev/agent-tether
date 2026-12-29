package agenttether_test

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type imageSource struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA512  string `json:"sha512"`
	Member  string `json:"member"`
	Target  string `json:"target"`
	SHA256  string `json:"sha256"`
}

func TestImageSourcesMatchProfiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("images", "sources.json"))
	require.NoError(t, err)
	var sources map[string]imageSource
	require.NoError(t, tether.StrictDecode(raw, &sources))
	require.Contains(t, sources, "claude")
	require.Contains(t, sources, "codex")
	// Every archive of a vendor CLI is at one version, and every policy built
	// from it pins that version: a pin left behind fails only at a run.
	for key, src := range sources {
		id, platform, _ := strings.Cut(key, "@")
		p, _, err := tether.LoadPolicy(id)
		require.NoError(t, err)
		require.Equal(t, p.Version, src.Version, key)
		require.Contains(t, src.URL, p.Version, key)
		require.True(t, strings.HasPrefix(src.URL, "https://"), "source URL for %s must use https://", key)
		require.NotContains(t, src.URL, "?", "source URL for %s must not contain query parameters", key)
		require.NotContains(t, src.URL, "#", "source URL for %s must not contain fragments", key)
		require.NotEmpty(t, src.Member, key)
		require.True(t, strings.HasPrefix(src.Target, id), "%s: target %s", key, src.Target)
		decoded, err := base64.StdEncoding.DecodeString(src.SHA512)
		require.NoError(t, err, key)
		require.Len(t, decoded, sha512.Size, key)
		switch platform {
		case "", "amd64":
			require.Empty(t, src.SHA256, "%s: the profile policy pins the Linux binary", key)
		default:
			require.Regexp(t, "^[0-9a-f]{64}$", src.SHA256, key)
		}
	}
	for _, id := range []string{"claude", "codex"} {
		base, _, err := tether.LoadPolicyForArch(id, "arm64")
		require.NoError(t, err)
		code, _, err := tether.LoadPolicyForArch(id+"-code", "arm64")
		require.NoError(t, err)
		require.Equal(t, base.Version, code.Version)
		require.Equal(t, base.SHA256, code.SHA256)
		for arch, digest := range code.SHA256ByArch {
			require.Equal(t, base.SHA256ByArch[arch], digest, "%s-code %s", id, arch)
		}
	}
}

// make test runs the TypeScript checks, so every job that reaches it needs the
// compiler and a Node that strips types without a flag.
func TestWorkflowsThatRunMakeTestInstallTheTypeScriptToolchain(t *testing.T) {
	for path, runs := range map[string]string{
		filepath.Join(".github", "workflows", "verify.yml"):      "run: make test",
		filepath.Join(".github", "workflows", "cli-upgrade.yml"): "bash scripts/upgrade-cli.sh",
	} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		wf := string(raw)
		node := strings.Index(wf, "node-version: \"22.18.0\"")
		install := strings.Index(wf, "npm --prefix clients/typescript ci --ignore-scripts")
		require.Positive(t, node, path)
		require.Less(t, node, install, path)
		require.Less(t, install, strings.Index(wf, runs), path)
	}
}

func TestUpgradePipelineScriptsAndWorkflow(t *testing.T) {
	for _, script := range []string{
		filepath.Join("images", "build.sh"),
		filepath.Join("scripts", "upgrade-cli.sh"),
		filepath.Join("scripts", "validate-source-pin.sh"),
	} {
		cmd := exec.Command("bash", "-n", script)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "syntax check failed for %s: %s", script, string(out))
	}

	buildScript, err := os.ReadFile(filepath.Join("images", "build.sh"))
	require.NoError(t, err)
	require.Contains(t, string(buildScript), "scripts/validate-source-pin.sh")
	require.Contains(t, string(buildScript), "python3 is required")
	require.NotContains(t, string(buildScript), "jq")
	require.NotContains(t, string(buildScript), "urlsplit")
	require.NotContains(t, string(buildScript), "authority=")

	wf, err := os.ReadFile(filepath.Join(".github", "workflows", "cli-upgrade.yml"))
	require.NoError(t, err)
	wfText := string(wf)
	require.Contains(t, wfText, "workflow_dispatch")
	require.Contains(t, wfText, "scripts/upgrade-cli.sh")
	require.Contains(t, wfText, "gh pr create")
	require.Contains(t, wfText, "model_neutral")
	require.Contains(t, wfText, "--model-neutral")
	require.Contains(t, wfText, "archive_sha512:\n        description: Required")
	require.Contains(t, wfText, "--archive-sha512 \"$UPGRADE_ARCHIVE_SHA512\"")
	require.Contains(t, wfText, "--desktop-sha512 \"$pin\"")
	for _, pinned := range []string{"${UPGRADE_PROFILE}.json", "${UPGRADE_PROFILE}-code.json", "fixtures/${UPGRADE_PROFILE}-${UPGRADE_VERSION}.json"} {
		require.Regexp(t, `(?m)^\s+git add .*"profiles/`+regexp.QuoteMeta(pinned)+`"`, wfText)
	}
	require.Regexp(t, `(?m)^\s+git add .*"images/sources.json"`, wfText)

	doc, err := os.ReadFile(filepath.Join("docs", "cli-upgrade.md"))
	require.NoError(t, err)
	require.Contains(t, string(doc), "agent-tether record")
	require.Contains(t, string(doc), "images/build.sh")
	require.Contains(t, string(doc), "cmd/upgrade-cli")

	containerTest, err := os.ReadFile("container_test.go")
	require.NoError(t, err)
	require.Contains(t, string(containerTest), "conformance.ProfileThinking")
	require.Contains(t, string(containerTest), "TestProfileThinking")
	require.Contains(t, string(containerTest), "TETHER_MODEL")
	require.Contains(t, string(containerTest), "TETHER_MODEL_NEUTRAL")

	upgradeScript, err := os.ReadFile(filepath.Join("scripts", "upgrade-cli.sh"))
	require.NoError(t, err)
	require.Contains(t, string(upgradeScript), "./cmd/upgrade-cli")
	require.NotContains(t, string(upgradeScript), "--recover")
	require.NotContains(t, string(upgradeScript), "python3")
}

func TestTestsDoNotHardcodePinnedCLIVersions(t *testing.T) {
	claudePolicy, _, err := tether.LoadPolicy("claude")
	require.NoError(t, err)
	codexPolicy, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)
	pinned := []string{claudePolicy.Version, codexPolicy.Version}
	var testFiles []string
	err = filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) == ".go" && len(path) > 8 && path[len(path)-8:] == "_test.go" {
			testFiles = append(testFiles, path)
		}
		return nil
	})
	require.NoError(t, err)
	for _, name := range testFiles {
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		for _, ver := range pinned {
			require.False(t, strings.Contains(string(data), ver), "%s hardcodes pinned CLI version %s; bind synthetic tests to independent policies and fixtures", name, ver)
		}
	}
}

func TestBuildScriptSupportsCustomProfileAndPolicy(t *testing.T) {
	tether.ClearBuildEnv(t)
	work := t.TempDir()
	binDir := filepath.Join(work, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0755))

	// Build a synthetic archive containing package/custom-cli.
	cliContent := []byte("#!/bin/sh\necho custom-cli\n")
	cliSHA256 := fmt.Sprintf("%x", sha256.Sum256(cliContent))
	archivePath := filepath.Join(work, "custom-1.0.0.tgz")
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "package/custom-cli", Mode: 0755, Size: int64(len(cliContent))}))
	_, err = tw.Write(cliContent)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	archiveBytes, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	sum512 := sha512.Sum512(archiveBytes)
	archiveSHA512 := base64.StdEncoding.EncodeToString(sum512[:])

	// Fake curl copies archivePath to -o target; fake docker verifies staged files.
	fakeCurl := fmt.Sprintf("#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then cp %q \"$2\"; exit 0; fi\n  shift\ndone\nexit 1\n", archivePath)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "curl"), []byte(fakeCurl), 0755))
	capturedContext := filepath.Join(work, "docker-context.txt")
	fakeDocker := fmt.Sprintf("#!/bin/sh\nls -1 profiles/custom-agent.json custom-cli runner > %q\necho sha256:%s\n", capturedContext, strings.Repeat("b", 64))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0755))

	sourcesPath := filepath.Join(work, "sources.json")
	sourcesJSON := fmt.Sprintf(`{"custom-agent":{"version":"1.0.0","url":"https://example.invalid/custom.tgz","sha512":%q,"member":"package/custom-cli","target":"custom-cli"}}`, archiveSHA512)
	require.NoError(t, os.WriteFile(sourcesPath, []byte(sourcesJSON), 0644))

	dockerfilePath := filepath.Join(work, "custom-agent.Dockerfile")
	require.NoError(t, os.WriteFile(dockerfilePath, []byte("FROM scratch\nCOPY profiles/custom-agent.json /etc/agent-tether/profiles/custom-agent.json\n"), 0644))

	policyPath := filepath.Join(work, "custom-agent.json")
	policyJSON := fmt.Sprintf(`{"id":"custom-agent","version":"1.0.0","codec":"custom-wire","launch":"generic","sha256":%q,"executable":"/opt/custom-cli","path":"/v1/custom","query":"","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":""}`, cliSHA256)
	require.NoError(t, os.WriteFile(policyPath, []byte(policyJSON), 0644))

	runnerStub := filepath.Join(work, "runner-stub")
	require.NoError(t, os.WriteFile(runnerStub, []byte("runner"), 0755))

	cmd := exec.Command("bash", filepath.Join("images", "build.sh"), "custom-agent", runnerStub, "arm64",
		"--sources-file", sourcesPath, "--dockerfile", dockerfilePath, "--policy-file", policyPath)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Equal(t, "sha256:"+strings.Repeat("b", 64), strings.TrimSpace(string(out)))
	staged, err := os.ReadFile(capturedContext)
	require.NoError(t, err)
	require.Contains(t, string(staged), "profiles/custom-agent.json")
	require.Contains(t, string(staged), "custom-cli")

	// Reject invalid profile ID.
	badID := exec.Command("bash", filepath.Join("images", "build.sh"), "../escape", runnerStub)
	require.Error(t, badID.Run())
	badDotDotID := exec.Command("bash", filepath.Join("images", "build.sh"), "a..b", runnerStub)
	require.Error(t, badDotDotID.Run())
}

func TestBuildScriptUsesLocalArchiveWithoutCurl(t *testing.T) {
	tether.ClearBuildEnv(t)
	work := t.TempDir()
	binDir := filepath.Join(work, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0755))

	cliContent := []byte("#!/bin/sh\necho offline-cli\n")
	archivePath := filepath.Join(work, "offline-cli.tgz")
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "package/claude", Mode: 0755, Size: int64(len(cliContent))}))
	_, err = tw.Write(cliContent)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	archiveBytes, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	sum512 := sha512.Sum512(archiveBytes)
	archiveSHA512 := base64.StdEncoding.EncodeToString(sum512[:])

	// Poison curl so any download attempt fails immediately.
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\necho curl-should-not-run >&2\nexit 99\n"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte("#!/bin/sh\necho sha256:"+strings.Repeat("c", 64)+"\n"), 0755))

	sourcesPath := filepath.Join(work, "sources.json")
	sourcesJSON := fmt.Sprintf(`{"claude":{"version":"2.2.0","url":"https://example.invalid/never-downloaded.tgz","sha512":%q,"member":"package/claude","target":"claude"}}`, archiveSHA512)
	require.NoError(t, os.WriteFile(sourcesPath, []byte(sourcesJSON), 0644))

	runnerStub := filepath.Join(work, "runner-stub")
	require.NoError(t, os.WriteFile(runnerStub, []byte("runner"), 0755))

	cmd := exec.Command("bash", filepath.Join("images", "build.sh"), "claude", runnerStub, "arm64",
		"--sources-file", sourcesPath, "--archive-file", archivePath)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Equal(t, "sha256:"+strings.Repeat("c", 64), strings.TrimSpace(string(out)))

	// Tampered local archive must fail SHA-512 verification.
	tamperedPath := filepath.Join(work, "tampered.tgz")
	require.NoError(t, os.WriteFile(tamperedPath, []byte("not-the-right-archive"), 0644))
	badCmd := exec.Command("bash", filepath.Join("images", "build.sh"), "claude", runnerStub, "arm64",
		"--sources-file", sourcesPath, "--archive-file", tamperedPath)
	badCmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	badOut, err := badCmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(badOut), "Archive checksum failed")
}

func TestBuildScriptRequiresCredentialFreeHTTPSAndSHA512(t *testing.T) {
	tether.ClearBuildEnv(t)
	work := t.TempDir()
	for _, rel := range []string{
		"images/build.sh",
		"scripts/common.sh",
		"scripts/validate-source-pin.sh",
	} {
		data, err := os.ReadFile(rel)
		require.NoError(t, err)
		dst := filepath.Join(work, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0755))
		require.NoError(t, os.WriteFile(dst, data, 0755))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(work, "images"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(work, "images", "claude.Dockerfile"), []byte("FROM scratch\n"), 0644))

	binContent := []byte("#!/bin/sh\necho synthetic-claude-2.2.0\n")
	archivePath := filepath.Join(work, "claude-2.2.0.tgz")
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "package/claude", Mode: 0755, Size: int64(len(binContent))}))
	_, err = tw.Write(binContent)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	archiveBytes, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	sum512 := sha512.Sum512(archiveBytes)
	validSHA512 := base64.StdEncoding.EncodeToString(sum512[:])

	binDir := filepath.Join(work, "fakebin")
	require.NoError(t, os.MkdirAll(binDir, 0755))
	curlMarker := filepath.Join(work, "curl-called")
	fakeCurl := fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 99\n", curlMarker)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "curl"), []byte(fakeCurl), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte("#!/bin/sh\necho sha256:"+strings.Repeat("f", 64)+"\n"), 0755))
	envWithPoisonCurl := append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	runnerStub := filepath.Join(work, "runner-stub")
	require.NoError(t, os.WriteFile(runnerStub, []byte("runner"), 0755))

	badURLs := []struct {
		name   string
		url    string
		secret string
	}{
		{name: "http_scheme", url: "http://registry.npmjs.org/@anthropic-ai/claude.tgz"},
		{name: "file_scheme", url: "file:///etc/passwd"},
		{name: "userinfo_password", url: "https://bot:supersecretpass@registry.npmjs.org/claude.tgz", secret: "supersecretpass"},
		{name: "userinfo_token", url: "https://tokensecret123@registry.npmjs.org/claude.tgz", secret: "tokensecret123"},
		{name: "query_token", url: "https://registry.npmjs.org/claude.tgz?token=querysecret999", secret: "querysecret999"},
		{name: "empty_query", url: "https://registry.npmjs.org/claude.tgz?"},
		{name: "fragment", url: "https://registry.npmjs.org/claude.tgz#fragsecret888", secret: "fragsecret888"},
		{name: "missing_host", url: "https:///claude.tgz"},
		{name: "root_only_path", url: "https://registry.npmjs.org/"},
		{name: "missing_host_with_port", url: "https://:443/claude.tgz"},
		{name: "empty_port", url: "https://registry.npmjs.org:/claude.tgz"},
		{name: "port_zero", url: "https://registry.npmjs.org:0/claude.tgz"},
		{name: "port_out_of_range", url: "https://registry.npmjs.org:65536/claude.tgz"},
		{name: "non_numeric_port", url: "https://registry.npmjs.org:notaport/claude.tgz"},
		{name: "negative_port", url: "https://registry.npmjs.org:-1/claude.tgz"},
		{name: "signed_port", url: "https://registry.npmjs.org:+443/claude.tgz"},
		{name: "multiple_ports", url: "https://registry.npmjs.org:443:443/claude.tgz"},
		{name: "unclosed_ipv6", url: "https://[invalid/claude.tgz"},
		{name: "trailing_ipv6_garbage", url: "https://[::1]garbage/claude.tgz"},
		{name: "invalid_ipv6_literal", url: "https://[not-ipv6]/claude.tgz"},
		{name: "empty_dns_label", url: "https://bad..host/claude.tgz"},
		{name: "backslash_authority", url: `https://evil.com\path/claude.tgz`},
		{name: "not_a_url", url: "not-a-url"},
	}

	t.Run("rejects_unsafe_source_urls_and_invalid_sha512", func(t *testing.T) {
		for _, tc := range badURLs {
			t.Run(tc.name, func(t *testing.T) {
				sourcesPath := filepath.Join(t.TempDir(), "sources.json")
				sourcesJSON := fmt.Sprintf(`{"claude":{"version":"2.2.0","url":%q,"sha512":%q,"member":"package/claude","target":"claude"}}`, tc.url, validSHA512)
				require.NoError(t, os.WriteFile(sourcesPath, []byte(sourcesJSON), 0644))
				cmd := exec.Command("bash", filepath.Join(work, "images", "build.sh"), "claude", runnerStub, "arm64", "--sources-file", sourcesPath)
				cmd.Env = envWithPoisonCurl
				out, runErr := cmd.CombinedOutput()
				require.Error(t, runErr, "images/build.sh must reject unsafe URL %q; output: %s", tc.url, string(out))
				require.NotContains(t, string(out), "Traceback", "build.sh must fail cleanly without a Python traceback")
				if tc.secret != "" {
					require.NotContains(t, string(out), tc.secret, "build.sh error must not leak embedded credential")
				}
				_, statErr := os.Stat(curlMarker)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			})
		}

		for _, badDigest := range []string{"", "YWJj", "not!valid!base64"} {
			sourcesPath := filepath.Join(t.TempDir(), "sources.json")
			sourcesJSON := fmt.Sprintf(`{"claude":{"version":"2.2.0","url":"https://registry.npmjs.org/claude.tgz","sha512":%q,"member":"package/claude","target":"claude"}}`, badDigest)
			require.NoError(t, os.WriteFile(sourcesPath, []byte(sourcesJSON), 0644))
			cmd := exec.Command("bash", filepath.Join(work, "images", "build.sh"), "claude", runnerStub, "arm64", "--sources-file", sourcesPath, "--archive-file", archivePath)
			cmd.Env = envWithPoisonCurl
			out, runErr := cmd.CombinedOutput()
			require.Error(t, runErr, "images/build.sh must reject invalid sha512 %q; output: %s", badDigest, string(out))
		}
	})

	t.Run("fails_closed_without_python3", func(t *testing.T) {
		noPyBin := filepath.Join(t.TempDir(), "nopybin")
		require.NoError(t, os.MkdirAll(noPyBin, 0755))
		for _, tool := range []string{"bash", "sh", "dirname", "basename", "mktemp", "cp", "rm", "mv", "mkdir", "openssl", "tar", "wc", "tr", "awk", "cat"} {
			if p, lookupErr := exec.LookPath(tool); lookupErr == nil {
				require.NoError(t, os.Symlink(p, filepath.Join(noPyBin, tool)))
			}
		}
		jqMarker := filepath.Join(t.TempDir(), "nopy-jq-called")
		require.NoError(t, os.WriteFile(filepath.Join(noPyBin, "jq"), []byte(fmt.Sprintf("#!/bin/sh\nprintf 'called\\n' > %q\nexit 99\n", jqMarker)), 0755))
		noPyCurlMarker := filepath.Join(t.TempDir(), "nopy-curl-called")
		require.NoError(t, os.WriteFile(filepath.Join(noPyBin, "curl"), []byte(fmt.Sprintf("#!/bin/sh\nprintf 'called\\n' > %q\nexit 99\n", noPyCurlMarker)), 0755))
		require.NoError(t, os.WriteFile(filepath.Join(noPyBin, "docker"), []byte("#!/bin/sh\necho sha256:"+strings.Repeat("f", 64)+"\n"), 0755))

		sourcesPath := filepath.Join(t.TempDir(), "sources.json")
		require.NoError(t, os.WriteFile(sourcesPath, []byte(`{"claude":{}}`), 0644))

		noPyEnv := []string{
			"PATH=" + noPyBin,
			"HOME=" + t.TempDir(),
			"TMPDIR=" + t.TempDir(),
		}
		buildCmd := exec.Command(filepath.Join(noPyBin, "bash"), filepath.Join(work, "images", "build.sh"), "claude", runnerStub, "arm64", "--sources-file", sourcesPath)
		buildCmd.Env = noPyEnv
		buildOut, buildErr := buildCmd.CombinedOutput()
		require.Error(t, buildErr, "images/build.sh must fail closed without python3; output: %s", string(buildOut))
		require.Contains(t, string(buildOut), "python3 is required")
		_, jqStatErr := os.Stat(jqMarker)
		require.ErrorIs(t, jqStatErr, os.ErrNotExist)
		_, statErr := os.Stat(noPyCurlMarker)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("accepts_valid_https_urls_with_explicit_ports", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			url  string
		}{
			{name: "hostname_port", url: "https://registry.npmjs.org:443/claude.tgz"},
			{name: "ipv6_port", url: "https://[::1]:8443/claude.tgz"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sourcesPath := filepath.Join(t.TempDir(), "sources.json")
				sourcesJSON := fmt.Sprintf(`{"claude":{"version":"2.2.0","url":%q,"sha512":%q,"member":"package/claude","target":"claude"}}`, tc.url, validSHA512)
				require.NoError(t, os.WriteFile(sourcesPath, []byte(sourcesJSON), 0644))
				buildCmd := exec.Command("bash", filepath.Join(work, "images", "build.sh"), "claude", runnerStub, "arm64", "--sources-file", sourcesPath, "--archive-file", archivePath)
				buildCmd.Env = envWithPoisonCurl
				buildOut, buildErr := buildCmd.CombinedOutput()
				require.NoError(t, buildErr, "images/build.sh must accept valid URL %q; output: %s", tc.url, string(buildOut))
			})
		}
	})
}

// images/build.sh takes the files that decide what is built only as flags, and
// an architecture given as an argument beats an inherited one.
func TestBuildScriptRefusesInheritedInputFiles(t *testing.T) {
	work := t.TempDir()
	binDir := filepath.Join(work, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\nexit 99\n"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte("#!/bin/sh\necho \"$@\"\n"), 0755))
	runnerStub := filepath.Join(work, "runner-stub")
	require.NoError(t, os.WriteFile(runnerStub, []byte("runner"), 0755))
	archivePath, digest := writeSingleFileArchive(t, work, "package/claude", []byte("cli"))
	sourcesPath := filepath.Join(work, "sources.json")
	entry := fmt.Sprintf(`{"version":"2.2.0","url":"https://example.invalid/cli.tgz","sha512":%q,"member":"package/claude","target":"claude"}`, digest)
	require.NoError(t, os.WriteFile(sourcesPath, []byte(`{"claude":`+entry+`,"claude@amd64":`+entry+`}`), 0644))

	tether.ClearBuildEnv(t)
	build := func(env []string, args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join("images", "build.sh"), "claude", runnerStub}, args...)...)
		cmd.Env = append(append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH")), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	files := []string{"--sources-file", sourcesPath, "--archive-file", archivePath}

	for name, flag := range map[string]string{"SOURCES_FILE": "--sources-file", "DOCKERFILE": "--dockerfile", "POLICY_FILE": "--policy-file", "ARCHIVE_FILE": "--archive-file"} {
		out, err := build([]string{name + "=" + sourcesPath}, append([]string{"arm64"}, files...)...)
		require.Error(t, err, name)
		require.Contains(t, out, name+" is set in the environment")
		require.Contains(t, out, "pass "+flag+" ")
		require.NotContains(t, out, "--platform")
	}

	out, err := build([]string{"ARCH=amd64"}, append([]string{"arm64"}, files...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "--platform linux/arm64")
	out, err = build([]string{"ARCH=amd64"}, files...)
	require.NoError(t, err, out)
	require.Contains(t, out, "--platform linux/amd64")

	for _, bad := range [][]string{{"--sources-file"}, {"--unknown", "x"}, {"arm64", "extra"}} {
		out, err = build(nil, bad...)
		require.Error(t, err, bad)
		require.NotContains(t, out, "--platform")
	}
}

func writeSingleFileArchive(t *testing.T, dir, member string, content []byte) (path, sha512Base64 string) {
	t.Helper()
	path = filepath.Join(dir, "cli.tgz")
	f, err := os.Create(path)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: member, Mode: 0755, Size: int64(len(content))}))
	_, err = tw.Write(content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha512.Sum512(raw)
	return path, base64.StdEncoding.EncodeToString(sum[:])
}

func TestInstallDesktopCLIsReadsThePinsFromSources(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is required by scripts/install-desktop-clis.sh.")
	}
	work := t.TempDir()
	for _, dir := range []string{"bin", "images", "scripts"} {
		require.NoError(t, os.MkdirAll(filepath.Join(work, dir), 0755))
	}
	script, err := os.ReadFile(filepath.Join("scripts", "install-desktop-clis.sh"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, "scripts", "install-desktop-clis.sh"), script, 0755))
	archivePath, digest := writeSingleFileArchive(t, work, "package/cli", []byte("cli"))
	require.NoError(t, os.WriteFile(filepath.Join(work, "bin", "curl"), []byte(fmt.Sprintf("#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then cp %q \"$2\"; exit 0; fi\n  shift\ndone\nexit 1\n", archivePath)), 0755))

	binSHA256 := fmt.Sprintf("%x", sha256.Sum256([]byte("cli")))
	install := func(codexSHA256 string) (string, error) {
		entry := func(target, sha string) string {
			return fmt.Sprintf(`{"version":"2.2.0","url":"https://example.invalid/cli.tgz","sha512":%q,"member":"package/cli","target":%q,"sha256":%q}`, digest, target, sha)
		}
		require.NoError(t, os.WriteFile(filepath.Join(work, "images", "sources.json"),
			[]byte(`{"claude@darwin-arm64":`+entry("claude", binSHA256)+`,"codex@darwin-arm64":`+entry("codex", codexSHA256)+`}`), 0644))
		cmd := exec.Command("bash", filepath.Join(work, "scripts", "install-desktop-clis.sh"), "darwin-arm64", filepath.Join(work, "clis"))
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(work, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.Output()
		return string(out), err
	}
	out, err := install(binSHA256)
	require.NoError(t, err)
	require.Regexp(t, `(?m)^TETHER_DEV_CLAUDE=.*[/\\]clis[/\\]claude$`, out)
	require.Regexp(t, `(?m)^TETHER_DEV_CODEX=.*[/\\]clis[/\\]codex$`, out)
	require.Contains(t, out, "TETHER_DEV_CLAUDE_SHA256="+binSHA256+"\n")
	require.Contains(t, out, "TETHER_DEV_CODEX_SHA256="+binSHA256+"\n")

	out, err = install(strings.Repeat("0", 64))
	require.Error(t, err)
	require.Empty(t, out, "a failed install must not set anything")
}
