package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type recordedCmd struct {
	dir  string
	name string
	args []string
	env  map[string]string
}

type fakeRunner struct {
	calls []recordedCmd
	fn    func(ctx context.Context, call recordedCmd) (string, error)
}

func (f *fakeRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	call := recordedCmd{
		dir:  dir,
		name: name,
		args: append([]string(nil), args...),
		env:  envMap,
	}
	f.calls = append(f.calls, call)
	if f.fn != nil {
		return f.fn(ctx, call)
	}
	return "", nil
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = stripGitEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v failed: %s", args, string(out))
	return string(out)
}

func repoFixturePath(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join("..", "..", rel)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

func initGitTestRepo(t *testing.T, extraFiles map[string][]byte) string {
	t.Helper()
	work := t.TempDir()
	for _, rel := range []string{
		"profiles/claude.json",
		"profiles/codex.json",
		"profiles/claude-code.json",
		"profiles/codex-code.json",
		"images/sources.json",
		"images/build.sh",
		"images/check.sh",
	} {
		data := mustRead(t, repoFixturePath(t, rel))
		if rel == "images/sources.json" {
			data = withoutDesktopPins(t, data)
		}
		dst := filepath.Join(work, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0755))
		mode := os.FileMode(0644)
		if filepath.Ext(rel) == ".sh" {
			mode = 0755
		}
		require.NoError(t, os.WriteFile(dst, data, mode))
	}
	for rel, data := range extraFiles {
		dst := filepath.Join(work, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0755))
		require.NoError(t, os.WriteFile(dst, data, 0644))
	}
	runGit(t, work, "init", "-b", "main")
	runGit(t, work, "config", "user.name", "Test User")
	runGit(t, work, "config", "user.email", "test@example.invalid")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "initial commit")
	return work
}

// withoutDesktopPins leaves the Linux entries only. Tests of the desktop pins
// add the real manifest back.
func withoutDesktopPins(t *testing.T, raw []byte) []byte {
	t.Helper()
	var sources map[string]sourceEntry
	require.NoError(t, tether.StrictDecode(raw, &sources))
	for _, profile := range []string{"claude", "codex"} {
		for _, platform := range desktopPlatforms(sources, profile) {
			delete(sources, profile+"@"+platform)
		}
	}
	out, err := encodeJSON(sources)
	require.NoError(t, err)
	return out
}

func buildTestArchive(t *testing.T, dir, member string, binContent []byte) (archivePath, archiveSHA512, binSHA256 string) {
	t.Helper()
	archivePath = filepath.Join(dir, "cli.tgz")
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     member,
		Typeflag: tar.TypeReg,
		Mode:     0755,
		Size:     int64(len(binContent)),
	}))
	_, err = tw.Write(binContent)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	raw := mustRead(t, archivePath)
	sum512 := sha512.Sum512(raw)
	archiveSHA512 = base64.StdEncoding.EncodeToString(sum512[:])
	binSHA256 = fmt.Sprintf("%x", sha256.Sum256(binContent))
	return archivePath, archiveSHA512, binSHA256
}

func defaultFullRunner(t *testing.T, profile, version string, onCall func(call recordedCmd) (string, error, bool)) *fakeRunner {
	t.Helper()
	return &fakeRunner{
		fn: func(ctx context.Context, call recordedCmd) (string, error) {
			if onCall != nil {
				if out, err, handled := onCall(call); handled {
					return out, err
				}
			}
			switch call.name {
			case "bash":
				if hasArg(call.args, "detect-arch") {
					return "arm64\n", nil
				}
				if len(call.args) >= 2 && strings.HasSuffix(call.args[0], "images/build.sh") {
					archive := flagValue(call.args, "--archive-file")
					require.NotEmpty(t, archive, "images/build.sh must receive the verified archive")
					_, statErr := os.Stat(archive)
					require.NoError(t, statErr, "the archive must exist during build")
					return "sha256:" + strings.Repeat("d", 64) + "\n", nil
				}
				if len(call.args) >= 2 && strings.HasSuffix(call.args[0], "images/check.sh") {
					return "", nil
				}
			case "go":
				if len(call.args) > 0 && call.args[0] == "run" {
					outPath := flagValue(call.args, "--out")
					model := flagValue(call.args, "--model")
					saveSession := flagValue(call.args, "--save-session")
					require.NotEmpty(t, outPath)
					require.NoError(t, os.MkdirAll(filepath.Dir(outPath), 0755))
					fix := map[string]any{
						"profile": profile,
						"version": version,
						"codec":   profile,
						"models":  map[string]any{},
					}
					if existing, err := os.ReadFile(outPath); err == nil {
						require.NoError(t, json.Unmarshal(existing, &fix))
					}
					models, _ := fix["models"].(map[string]any)
					if models == nil {
						models = map[string]any{}
					}
					models[model] = map[string]any{"reminder": "reminder-" + model}
					fix["models"] = models
					b, err := json.MarshalIndent(fix, "", "  ")
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(outPath, append(b, '\n'), 0644))
					if saveSession != "" {
						require.NoError(t, os.WriteFile(saveSession, []byte(`{"saved":true}`+"\n"), 0600))
					}
					return outPath + "\n", nil
				}
				if len(call.args) > 0 && call.args[0] == "test" {
					return "ok\n", nil
				}
			case "make":
				return "ok\n", nil
			}
			return "", fmt.Errorf("unexpected command: %s %v", call.name, call.args)
		},
	}
}

func flagValue(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

func hasArg(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}

func TestValidateArchiveURLAndSHA512(t *testing.T) {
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
		{name: "control_char", url: "https://registry.npmjs.org/claude.tgz\n"},
		{name: "not_a_url", url: "not-a-url"},
	}

	for _, tc := range badURLs {
		t.Run("reject_url_"+tc.name, func(t *testing.T) {
			err := validateArchiveURL(tc.url)
			require.Error(t, err)
			if tc.secret != "" {
				require.NotContains(t, err.Error(), tc.secret, "error must not leak credentials")
			}
		})
	}

	for _, goodURL := range []string{
		"https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-2.2.0.tgz",
		"https://registry.npmjs.org:443/claude.tgz",
		"https://[::1]:8443/claude.tgz",
		"https://127.0.0.1:8443/claude.tgz",
	} {
		require.NoError(t, validateArchiveURL(goodURL), "expected valid URL: %s", goodURL)
	}

	for _, badSHA := range []string{"", "YWJj", "not!valid!base64", " " + base64.StdEncoding.EncodeToString(make([]byte, 64))} {
		require.Error(t, validateArchiveSHA512(badSHA), "expected invalid sha512: %q", badSHA)
	}
	require.NoError(t, validateArchiveSHA512(base64.StdEncoding.EncodeToString(make([]byte, 64))))
}

func TestUpgradeCLIRejectsInvalidFlagsAndUnsafeVersions(t *testing.T) {
	work := initGitTestRepo(t, nil)
	archiveDir := t.TempDir()
	archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho ok\n"))

	// Removed --recover flag must be rejected.
	var out bytes.Buffer
	err := runCLI(t.Context(), []string{"--recover", "/tmp/some-dir"}, work, nil, nil, &out)
	require.Error(t, err)

	// Missing required flags.
	err = runCLI(t.Context(), []string{"--profile", "claude", "--version", "2.2.0", "--archive-file", archivePath, "--pin-only"}, work, nil, nil, &out)
	require.Error(t, err)

	// Unsupported profile and runtime.
	err = runCLI(t.Context(), []string{"--profile", "other", "--version", "2.2.0", "--archive-file", archivePath, "--archive-sha512", archiveSHA512, "--archive-file-amd64", archivePath, "--archive-sha512-amd64", archiveSHA512, "--pin-only"}, work, nil, nil, &out)
	require.Error(t, err)
	err = runCLI(t.Context(), []string{"--profile", "claude", "--version", "2.2.0", "--runtime", "bad", "--archive-file", archivePath, "--archive-sha512", archiveSHA512, "--archive-file-amd64", archivePath, "--archive-sha512-amd64", archiveSHA512, "--pin-only"}, work, nil, nil, &out)
	require.Error(t, err)

	// Unsafe version components.
	origPolicy := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
	for _, badVer := range []string{"../escape", "../../escape", "1.0/../../evil", `1.0\evil`, "..", ".", "1..2", "1.0 bad"} {
		err = runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", badVer,
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err, "must reject unsafe version %q", badVer)
		require.Equal(t, origPolicy, mustRead(t, filepath.Join(work, "profiles", "claude.json")))
	}
}

func TestUpgradeCLIRequiresCleanGitWorkingTree(t *testing.T) {
	archiveDir := t.TempDir()
	archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho ok\n"))

	t.Run("not_a_git_repo", func(t *testing.T) {
		nonGit := t.TempDir()
		for _, rel := range []string{"profiles/claude.json", "images/sources.json"} {
			dst := filepath.Join(nonGit, rel)
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0755))
			require.NoError(t, os.WriteFile(dst, mustRead(t, repoFixturePath(t, rel)), 0644))
		}
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, nonGit, nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "git")
	})

	t.Run("subdirectory_of_git_repo_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, filepath.Join(work, "profiles"), nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "top-level")
	})

	t.Run("unborn_head_rejected", func(t *testing.T) {
		work := t.TempDir()
		runGit(t, work, "init", "-b", "main")
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
	})

	t.Run("dirty_tracked_file_rejected_untouched", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		dirty := []byte("dirty local change\n")
		dirtyPath := filepath.Join(work, "profiles", "codex.json")
		require.NoError(t, os.WriteFile(dirtyPath, dirty, 0644))

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "clean")
		require.Equal(t, dirty, mustRead(t, dirtyPath), "dirty file must remain untouched")
	})

	t.Run("gitignored_owned_fixture_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, map[string][]byte{
			".gitignore": []byte("profiles/fixtures/*.json\n"),
		})
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, defaultFullRunner(t, "claude", "2.2.0", nil).Run, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "ignored")
	})

	t.Run("ambient_git_env_ignored", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		// Poison GIT_DIR / GIT_WORK_TREE with a bogus path; upgrade-cli must strip them.
		t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "nonexistent.git"))
		t.Setenv("GIT_WORK_TREE", t.TempDir())

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.NoError(t, err)
	})

	t.Run("unrelated_dirty_file_allowed_and_preserved_while_dirty_fixture_dir_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		notes := filepath.Join(work, "notes.txt")
		require.NoError(t, os.WriteFile(notes, []byte("keep me\n"), 0644))

		// Dirty file inside owned profiles/fixtures must be rejected.
		dirtyFix := filepath.Join(work, "profiles", "fixtures", "dirty.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(dirtyFix), 0755))
		require.NoError(t, os.WriteFile(dirtyFix, []byte("{}\n"), 0644))
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "clean")
		require.Equal(t, []byte("{}\n"), mustRead(t, dirtyFix))

		// Removing the dirty owned fixture lets upgrade-cli run even with unrelated notes.txt present;
		// recording writes directly in place and failure restores owned paths without touching notes.txt.
		require.NoError(t, os.RemoveAll(filepath.Join(work, "profiles", "fixtures")))
		var sawOutPath string
		runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
			if call.name == "go" && len(call.args) > 0 && call.args[0] == "run" {
				sawOutPath = flagValue(call.args, "--out")
				return "", nil, false
			}
			if call.name == "make" {
				// Stage an owned file mid-run to verify git restore --source=HEAD --staged --worktree resets both index and worktree.
				runGit(t, work, "add", "profiles/claude.json")
				return "fail", errors.New("injected unit fail"), true
			}
			return "", nil, false
		})
		err = runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, runner.Run, nil, &out)
		require.Error(t, err)
		realWork, err := filepath.EvalSymlinks(work)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(realWork, "profiles", "fixtures", "claude-2.2.0.json"), sawOutPath, "upgrade-cli must record directly in place")
		require.Equal(t, []byte("keep me\n"), mustRead(t, notes), "unrelated file outside owned paths must survive rollback")
		require.Empty(t, runGit(t, work, "status", "--porcelain", "--", "images/sources.json", "profiles/claude.json", "profiles/codex.json", "profiles/fixtures"))
	})
}

func TestUpgradeCLIPinOnlyAndDigestChecks(t *testing.T) {
	work := initGitTestRepo(t, nil)
	origPolicy := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
	origSources := mustRead(t, filepath.Join(work, "images", "sources.json"))

	archiveDir := t.TempDir()
	archivePath, archiveSHA512, binSHA256 := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho synthetic-claude-2.2.0\n"))

	// Wrong SHA-512 must fail without modifying any repo file.
	var out bytes.Buffer
	err := runCLI(t.Context(), []string{
		"--profile", "claude",
		"--version", "2.2.0",
		"--archive-file", archivePath,
		"--archive-file-amd64", archivePath,
		"--archive-sha512", base64.StdEncoding.EncodeToString(make([]byte, sha512.Size)),
		"--archive-sha512-amd64", base64.StdEncoding.EncodeToString(make([]byte, sha512.Size)),
		"--pin-only",
	}, work, nil, nil, &out)
	require.Error(t, err)
	require.Equal(t, origPolicy, mustRead(t, filepath.Join(work, "profiles", "claude.json")))
	require.Equal(t, origSources, mustRead(t, filepath.Join(work, "images", "sources.json")))
	require.Empty(t, runGit(t, work, "status", "--porcelain"))

	// Archive with symlink tar member must be rejected before mutating repo.
	symArchive := filepath.Join(archiveDir, "sym.tgz")
	f, err := os.Create(symArchive)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "package/claude",
		Typeflag: tar.TypeSymlink,
		Linkname: "/etc/passwd",
		Mode:     0777,
	}))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())
	symSum := sha512.Sum512(mustRead(t, symArchive))
	err = runCLI(t.Context(), []string{
		"--profile", "claude",
		"--version", "2.2.0",
		"--archive-file", symArchive,
		"--archive-file-amd64", symArchive,
		"--archive-sha512", base64.StdEncoding.EncodeToString(symSum[:]),
		"--archive-sha512-amd64", base64.StdEncoding.EncodeToString(symSum[:]),
		"--pin-only",
	}, work, nil, nil, &out)
	require.Error(t, err)
	require.Empty(t, runGit(t, work, "status", "--porcelain"))

	// Matching SHA-512 updates both profiles/claude.json and images/sources.json in place.
	out.Reset()
	err = runCLI(t.Context(), []string{
		"--profile", "claude",
		"--version", "2.2.0",
		"--archive-file", archivePath,
		"--archive-file-amd64", archivePath,
		"--archive-sha512", archiveSHA512,
		"--archive-sha512-amd64", archiveSHA512,
		"--archive-url", "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-2.2.0.tgz",
		"--pin-only",
	}, work, nil, nil, &out)
	require.NoError(t, err)

	var reg tether.Registry
	require.NoError(t, reg.RegisterDir(filepath.Join(work, "profiles")))
	p, _, err := reg.Load("claude")
	require.NoError(t, err)
	require.Equal(t, "2.2.0", p.Version)
	require.Equal(t, binSHA256, p.SHA256)

	var sources map[string]sourceEntry
	require.NoError(t, tether.StrictDecode(mustRead(t, filepath.Join(work, "images", "sources.json")), &sources))
	require.Equal(t, "2.2.0", sources["claude"].Version)
	require.Equal(t, archiveSHA512, sources["claude"].SHA512)
}

func TestUpgradeCLIDownloadRejectsHTTPDowngradeAndCredentialRedirect(t *testing.T) {
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plaintext"))
	}))
	defer httpTarget.Close()

	// Redirect from HTTPS to HTTP must be rejected.
	tlsDowngrade := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpTarget.URL+"/archive.tgz", http.StatusFound)
	}))
	defer tlsDowngrade.Close()

	err := downloadArchive(t.Context(), tlsDowngrade.Client(), tlsDowngrade.URL+"/claude.tgz", filepath.Join(t.TempDir(), "out.tgz"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "https")

	// Redirect carrying embedded credentials must be rejected without leaking secret.
	tlsCred := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://bot:topsecretredir@example.invalid/archive.tgz")
		w.WriteHeader(http.StatusFound)
	}))
	defer tlsCred.Close()

	err = downloadArchive(t.Context(), tlsCred.Client(), tlsCred.URL+"/claude.tgz", filepath.Join(t.TempDir(), "out2.tgz"))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "topsecretredir")
}

func TestUpgradeCLIFullPipelineAndGitRollbackOnAnyFailure(t *testing.T) {
	archiveDir := t.TempDir()
	archivePath, archiveSHA512, binSHA256 := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho synthetic-claude-2.2.0\n"))

	failSteps := []struct {
		name  string
		match func(call recordedCmd, seen map[string]int) bool
	}{
		{
			name: "build",
			match: func(call recordedCmd, _ map[string]int) bool {
				return call.name == "bash" && len(call.args) > 0 && strings.HasSuffix(call.args[0], "images/build.sh")
			},
		},
		{
			name: "check",
			match: func(call recordedCmd, _ map[string]int) bool {
				return call.name == "bash" && len(call.args) > 0 && strings.HasSuffix(call.args[0], "images/check.sh")
			},
		},
		{
			name: "record_default",
			match: func(call recordedCmd, seen map[string]int) bool {
				if call.name == "go" && len(call.args) > 0 && call.args[0] == "run" {
					seen["record"]++
					return seen["record"] == 1
				}
				return false
			},
		},
		{
			name: "record_alternate",
			match: func(call recordedCmd, seen map[string]int) bool {
				if call.name == "go" && len(call.args) > 0 && call.args[0] == "run" {
					seen["record"]++
					return seen["record"] == 2
				}
				return false
			},
		},
		{
			name: "unit_tests",
			match: func(call recordedCmd, _ map[string]int) bool {
				return call.name == "make"
			},
		},
		{
			name: "conformance_default",
			match: func(call recordedCmd, seen map[string]int) bool {
				if call.name == "go" && len(call.args) > 0 && call.args[0] == "test" {
					seen["test"]++
					return seen["test"] == 1
				}
				return false
			},
		},
		{
			name: "conformance_alternate",
			match: func(call recordedCmd, seen map[string]int) bool {
				if call.name == "go" && len(call.args) > 0 && call.args[0] == "test" {
					seen["test"]++
					return seen["test"] == 2
				}
				return false
			},
		},
	}

	for _, tc := range failSteps {
		t.Run("failure_in_"+tc.name+"_restores_with_git", func(t *testing.T) {
			unrelated := []byte("keep unrelated tracked file\n")
			work := initGitTestRepo(t, map[string][]byte{
				"unrelated.txt": unrelated,
			})
			origPolicy := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
			origSources := mustRead(t, filepath.Join(work, "images", "sources.json"))

			seen := map[string]int{}
			runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
				if tc.match(call, seen) {
					return "step failed", errors.New("injected failure in " + tc.name), true
				}
				return "", nil, false
			})

			var out bytes.Buffer
			err := runCLI(t.Context(), []string{
				"--profile", "claude",
				"--version", "2.2.0",
				"--archive-file", archivePath,
				"--archive-file-amd64", archivePath,
				"--archive-sha512", archiveSHA512,
				"--archive-sha512-amd64", archiveSHA512,
				"--model", "claude-opus-4-6",
			}, work, runner.Run, nil, &out)
			require.Error(t, err)
			require.Contains(t, err.Error(), "injected failure in "+tc.name)

			require.Equal(t, origPolicy, mustRead(t, filepath.Join(work, "profiles", "claude.json")))
			require.Equal(t, origSources, mustRead(t, filepath.Join(work, "images", "sources.json")))
			require.Equal(t, unrelated, mustRead(t, filepath.Join(work, "unrelated.txt")))
			_, statErr := os.Stat(filepath.Join(work, "profiles", "fixtures", "claude-2.2.0.json"))
			require.ErrorIs(t, statErr, os.ErrNotExist, "newly created fixture must be cleaned on failure")
			require.Empty(t, runGit(t, work, "status", "--porcelain"), "git working tree must be clean after rollback")

			// Must never create recovery journals or leftover temp artifacts.
			entries, err := os.ReadDir(work)
			require.NoError(t, err)
			for _, e := range entries {
				require.False(t, strings.HasPrefix(e.Name(), ".upgrade-"), "must keep no recovery journal: %s", e.Name())
			}
		})
	}

	t.Run("failure_restores_preexisting_tracked_fixture_without_deleting", func(t *testing.T) {
		origFixture := []byte(`{"profile":"claude","version":"2.2.0","codec":"claude","models":{"existing":{"reminder":"orig"}}}` + "\n")
		work := initGitTestRepo(t, map[string][]byte{
			"profiles/fixtures/claude-2.2.0.json": origFixture,
		})
		origPolicy := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
		origSources := mustRead(t, filepath.Join(work, "images", "sources.json"))

		runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
			if call.name == "go" && len(call.args) > 0 && call.args[0] == "test" {
				return "conformance fail", errors.New("conformance failed"), true
			}
			return "", nil, false
		})
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, runner.Run, nil, &out)
		require.Error(t, err)
		require.Equal(t, origPolicy, mustRead(t, filepath.Join(work, "profiles", "claude.json")))
		require.Equal(t, origSources, mustRead(t, filepath.Join(work, "images", "sources.json")))
		require.Equal(t, origFixture, mustRead(t, filepath.Join(work, "profiles", "fixtures", "claude-2.2.0.json")))
		require.Empty(t, runGit(t, work, "status", "--porcelain"))
	})

	t.Run("failure_never_deletes_sibling_fixtures_or_unrelated_files", func(t *testing.T) {
		siblingFixture := []byte(`{"profile":"claude","version":"2.1.0","codec":"claude"}` + "\n")
		work := initGitTestRepo(t, map[string][]byte{
			"profiles/fixtures/claude-2.1.0.json": siblingFixture,
		})
		unrelatedCreated := filepath.Join(work, "unrelated-created-mid-run.txt")
		unrelatedBytes := []byte("do-not-delete-outside-owned-paths\n")

		runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
			if call.name == "make" {
				require.NoError(t, os.WriteFile(unrelatedCreated, unrelatedBytes, 0644))
				return "make fail", errors.New("injected unit failure"), true
			}
			return "", nil, false
		})
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, runner.Run, nil, &out)
		require.Error(t, err)
		// Newly created owned fixture is removed, while sibling fixture and unrelated file are untouched.
		_, statErr := os.Stat(filepath.Join(work, "profiles", "fixtures", "claude-2.2.0.json"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
		require.Equal(t, siblingFixture, mustRead(t, filepath.Join(work, "profiles", "fixtures", "claude-2.1.0.json")))
		require.Equal(t, unrelatedBytes, mustRead(t, unrelatedCreated))
	})

	t.Run("success_updates_owned_paths_in_place_with_default_and_alternate_models", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		runner := defaultFullRunner(t, "claude", "2.2.0", nil)

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--model", "claude-opus-4-6",
		}, work, runner.Run, nil, &out)
		require.NoError(t, err)

		// Verify record calls: default first with --save-session outside repo, alternate second with --verify-session.
		var recordCalls, testCalls []recordedCmd
		for _, c := range runner.calls {
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "run" {
				recordCalls = append(recordCalls, c)
			}
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "test" {
				testCalls = append(testCalls, c)
			}
		}
		require.Len(t, recordCalls, 2)
		require.Equal(t, tether.DefaultRecordModel("claude"), flagValue(recordCalls[0].args, "--model"))
		firstSaved := flagValue(recordCalls[0].args, "--save-session")
		require.NotEmpty(t, firstSaved)
		require.Empty(t, flagValue(recordCalls[0].args, "--verify-session"))
		require.False(t, strings.HasPrefix(firstSaved, work+string(filepath.Separator)), "session must live outside repo")

		require.Equal(t, "claude-opus-4-6", flagValue(recordCalls[1].args, "--model"))
		secondSaved := flagValue(recordCalls[1].args, "--save-session")
		require.NotEmpty(t, secondSaved)
		require.NotEqual(t, firstSaved, secondSaved)
		require.Equal(t, firstSaved, flagValue(recordCalls[1].args, "--verify-session"))

		require.Len(t, testCalls, 2)
		require.Equal(t, tether.DefaultRecordModel("claude"), testCalls[0].env["TETHER_MODEL"])
		require.Equal(t, tether.DefaultRecordModel("claude"), testCalls[0].env["TETHER_MODEL_claude"])
		require.Equal(t, "claude-opus-4-6", testCalls[1].env["TETHER_MODEL"])
		require.Equal(t, "claude-opus-4-6", testCalls[1].env["TETHER_MODEL_claude"])

		// Verify updated files in place.
		var reg tether.Registry
		require.NoError(t, reg.RegisterDir(filepath.Join(work, "profiles")))
		p, _, err := reg.Load("claude")
		require.NoError(t, err)
		require.Equal(t, "2.2.0", p.Version)
		require.Equal(t, binSHA256, p.SHA256)

		fix, err := tether.LoadFixtureFile(filepath.Join(work, "profiles", "fixtures", "claude-2.2.0.json"))
		require.NoError(t, err)
		require.Contains(t, fix.Models, tether.DefaultRecordModel("claude"))
		require.Contains(t, fix.Models, "claude-opus-4-6")

		// Only the owned paths of the profile may appear in git status.
		status := strings.TrimSpace(runGit(t, work, "status", "--porcelain"))
		lines := strings.Split(status, "\n")
		require.Len(t, lines, 4, "unexpected files in git status:\n%s", status)
	})
}

func TestUpgradeCLIPropagatesModelNeutralForCodex(t *testing.T) {
	var sources map[string]sourceEntry
	require.NoError(t, tether.StrictDecode(mustRead(t, repoFixturePath(t, "images/sources.json")), &sources))

	archiveDir := t.TempDir()
	archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, sources["codex"].Member, []byte("#!/bin/sh\necho codex\n"))
	amd64Path, amd64SHA512, _ := buildTestArchive(t, t.TempDir(), sources["codex@amd64"].Member, []byte("#!/bin/sh\necho codex-amd64\n"))

	t.Run("model_neutral_enabled", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		runner := defaultFullRunner(t, "codex", "0.160.0", nil)
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "codex",
			"--version", "0.160.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", amd64Path,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", amd64SHA512,
			"--model", "o4-mini",
			"--model-neutral",
		}, work, runner.Run, nil, &out)
		require.NoError(t, err)

		var recordCalls, testCalls []recordedCmd
		for _, c := range runner.calls {
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "run" {
				recordCalls = append(recordCalls, c)
			}
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "test" {
				testCalls = append(testCalls, c)
			}
		}
		require.Len(t, recordCalls, 2)
		require.Equal(t, tether.DefaultRecordModel("codex"), flagValue(recordCalls[0].args, "--model"))
		require.False(t, hasArg(recordCalls[0].args, "--model-neutral"))
		require.Equal(t, "o4-mini", flagValue(recordCalls[1].args, "--model"))
		require.True(t, hasArg(recordCalls[1].args, "--model-neutral"))

		require.Len(t, testCalls, 2)
		_, hasNeutral0 := testCalls[0].env["TETHER_MODEL_NEUTRAL"]
		_, hasProfileNeutral0 := testCalls[0].env["TETHER_MODEL_NEUTRAL_codex"]
		require.False(t, hasNeutral0)
		require.False(t, hasProfileNeutral0)
		require.Equal(t, "1", testCalls[1].env["TETHER_MODEL_NEUTRAL"])
		require.Equal(t, "1", testCalls[1].env["TETHER_MODEL_NEUTRAL_codex"])
	})

	t.Run("clears_ambient_neutral_env_when_flag_unset", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		t.Setenv("TETHER_MODEL_NEUTRAL", "1")
		t.Setenv("TETHER_MODEL_NEUTRAL_codex", "1")

		runner := defaultFullRunner(t, "codex", "0.160.0", nil)
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "codex",
			"--version", "0.160.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", amd64Path,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", amd64SHA512,
			"--model", "o4-mini",
		}, work, runner.Run, nil, &out)
		require.NoError(t, err)

		for _, c := range runner.calls {
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "test" {
				_, hasNeutral := c.env["TETHER_MODEL_NEUTRAL"]
				_, hasProfileNeutral := c.env["TETHER_MODEL_NEUTRAL_codex"]
				require.False(t, hasNeutral, "ambient TETHER_MODEL_NEUTRAL must be cleared")
				require.False(t, hasProfileNeutral, "ambient TETHER_MODEL_NEUTRAL_codex must be cleared")
			}
		}
	})
}

func TestUpgradeCLINeverFollowsSymlinksOutOfRepo(t *testing.T) {
	archiveDir := t.TempDir()
	archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho synthetic\n"))

	t.Run("symlinked_policy_target_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		outside := filepath.Join(t.TempDir(), "outside-claude.json")
		orig := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
		require.NoError(t, os.WriteFile(outside, orig, 0644))
		require.NoError(t, os.Remove(filepath.Join(work, "profiles", "claude.json")))
		require.NoError(t, os.Symlink(outside, filepath.Join(work, "profiles", "claude.json")))
		runGit(t, work, "add", "profiles/claude.json")
		runGit(t, work, "commit", "-m", "symlink policy")

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Equal(t, orig, mustRead(t, outside), "outside symlink target must never be mutated")
	})

	t.Run("symlinked_sources_target_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		outside := filepath.Join(t.TempDir(), "outside-sources.json")
		orig := mustRead(t, filepath.Join(work, "images", "sources.json"))
		require.NoError(t, os.WriteFile(outside, orig, 0644))
		require.NoError(t, os.Remove(filepath.Join(work, "images", "sources.json")))
		require.NoError(t, os.Symlink(outside, filepath.Join(work, "images", "sources.json")))
		runGit(t, work, "add", "images/sources.json")
		runGit(t, work, "commit", "-m", "symlink sources")

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Equal(t, orig, mustRead(t, outside))
	})

	t.Run("symlinked_fixtures_directory_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		outsideDir := t.TempDir()
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(work, "profiles", "fixtures")))
		runGit(t, work, "add", "profiles/fixtures")
		runGit(t, work, "commit", "-m", "symlink fixtures dir")

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, defaultFullRunner(t, "claude", "2.2.0", nil).Run, nil, &out)
		require.Error(t, err)
		_, statErr := os.Stat(filepath.Join(outsideDir, "claude-2.2.0.json"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("symlinked_parent_profiles_dir_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		outsideProfiles := t.TempDir()
		orig := mustRead(t, filepath.Join(work, "profiles", "claude.json"))
		require.NoError(t, os.WriteFile(filepath.Join(outsideProfiles, "claude.json"), orig, 0644))
		require.NoError(t, os.RemoveAll(filepath.Join(work, "profiles")))
		require.NoError(t, os.Symlink(outsideProfiles, filepath.Join(work, "profiles")))
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "symlink profiles parent dir")

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "symlink")
		require.Equal(t, orig, mustRead(t, filepath.Join(outsideProfiles, "claude.json")))
	})

	t.Run("symlinked_tmpdir_resolves_session_paths_canonically", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		realTmp := t.TempDir()
		realTmpCanon, err := filepath.EvalSymlinks(realTmp)
		require.NoError(t, err)
		linkTmp := filepath.Join(t.TempDir(), "tmp-link")
		require.NoError(t, os.Symlink(realTmp, linkTmp))
		t.Setenv("TMPDIR", linkTmp)

		runner := defaultFullRunner(t, "claude", "2.2.0", nil)
		var out bytes.Buffer
		err = runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--model", "claude-opus-4-6",
		}, work, runner.Run, nil, &out)
		require.NoError(t, err)

		var sawSave bool
		for _, c := range runner.calls {
			if c.name == "go" && len(c.args) > 0 && c.args[0] == "run" {
				save := flagValue(c.args, "--save-session")
				require.NotEmpty(t, save)
				require.True(t, strings.HasPrefix(save, realTmpCanon+string(filepath.Separator)), "save-session path %q must resolve past symlinked TMPDIR to %q", save, realTmpCanon)
				sawSave = true
			}
		}
		require.True(t, sawSave)
	})

	t.Run("case_differing_repo_dir_matches_git_toplevel_on_case_insensitive_fs", func(t *testing.T) {
		parent := t.TempDir()
		repo := filepath.Join(parent, "MixedCaseRepo")
		require.NoError(t, os.MkdirAll(repo, 0755))
		lowerRepo := filepath.Join(parent, "mixedcaserepo")
		fiOrig, err := os.Stat(repo)
		require.NoError(t, err)
		fiLower, err := os.Stat(lowerRepo)
		if err != nil || !os.SameFile(fiOrig, fiLower) {
			t.Skip("filesystem is case-sensitive")
		}
		// Copy a minimal clean git repo into repo.
		seed := initGitTestRepo(t, nil)
		for _, rel := range []string{"images/sources.json", "profiles/claude.json", "profiles/codex.json"} {
			dst := filepath.Join(repo, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0755))
			require.NoError(t, os.WriteFile(dst, mustRead(t, filepath.Join(seed, filepath.FromSlash(rel))), 0644))
		}
		runGit(t, repo, "init", "-q")
		runGit(t, repo, "config", "user.email", "test@example.com")
		runGit(t, repo, "config", "user.name", "Test")
		runGit(t, repo, "add", "-A")
		runGit(t, repo, "commit", "-q", "-m", "initial")

		gotRepo, err := verifyRepo(t.Context(), lowerRepo, "profiles/fixtures/claude-2.2.0.json")
		require.NoError(t, err)
		fiGot, err := os.Stat(gotRepo)
		require.NoError(t, err)
		require.True(t, os.SameFile(fiOrig, fiGot))
	})
}

func TestUpgradeCLIRejectsHardLinkedDestinations(t *testing.T) {
	archiveDir := t.TempDir()
	archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho synthetic\n"))

	t.Run("hardlinked_policy_target_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		policyPath := filepath.Join(work, "profiles", "claude.json")
		sourcesPath := filepath.Join(work, "images", "sources.json")
		origPolicy := mustRead(t, policyPath)
		origSources := mustRead(t, sourcesPath)

		outside := filepath.Join(t.TempDir(), "outside-claude.json")
		require.NoError(t, os.Link(policyPath, outside))

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Equal(t, origPolicy, mustRead(t, outside), "external hard-linked policy file must never be mutated")
		require.Equal(t, origPolicy, mustRead(t, policyPath))
		require.Equal(t, origSources, mustRead(t, sourcesPath))
	})

	t.Run("hardlinked_sources_target_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		policyPath := filepath.Join(work, "profiles", "claude.json")
		sourcesPath := filepath.Join(work, "images", "sources.json")
		origPolicy := mustRead(t, policyPath)
		origSources := mustRead(t, sourcesPath)

		outside := filepath.Join(t.TempDir(), "outside-sources.json")
		require.NoError(t, os.Link(sourcesPath, outside))

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Equal(t, origSources, mustRead(t, outside), "external hard-linked sources file must never be mutated")
		require.Equal(t, origPolicy, mustRead(t, policyPath))
		require.Equal(t, origSources, mustRead(t, sourcesPath))
	})

	t.Run("hardlinked_existing_fixture_target_rejected_before_mutations", func(t *testing.T) {
		origFixture := []byte(`{"profile":"claude","version":"2.2.0","codec":"claude"}` + "\n")
		work := initGitTestRepo(t, map[string][]byte{
			"profiles/fixtures/claude-2.2.0.json": origFixture,
		})
		policyPath := filepath.Join(work, "profiles", "claude.json")
		sourcesPath := filepath.Join(work, "images", "sources.json")
		fixturePath := filepath.Join(work, "profiles", "fixtures", "claude-2.2.0.json")
		origPolicy := mustRead(t, policyPath)
		origSources := mustRead(t, sourcesPath)

		outside := filepath.Join(t.TempDir(), "outside-fixture.json")
		require.NoError(t, os.Link(fixturePath, outside))

		runner := defaultFullRunner(t, "claude", "2.2.0", nil)
		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
		}, work, runner.Run, nil, &out)
		require.Error(t, err)
		require.Empty(t, runner.calls, "hard-linked fixture destination must be rejected before running pipeline commands")
		require.Equal(t, origFixture, mustRead(t, outside), "external hard-linked fixture must never be mutated")
		require.Equal(t, origPolicy, mustRead(t, policyPath))
		require.Equal(t, origSources, mustRead(t, sourcesPath))
	})

	t.Run("hardlinked_other_owned_policy_rejected", func(t *testing.T) {
		work := initGitTestRepo(t, nil)
		codexPolicy := filepath.Join(work, "profiles", "codex.json")
		origCodex := mustRead(t, codexPolicy)
		outside := filepath.Join(t.TempDir(), "outside-codex.json")
		require.NoError(t, os.Link(codexPolicy, outside))

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "hard-linked")
		require.Equal(t, origCodex, mustRead(t, outside))
	})

	t.Run("writeRegularFileNoHardLinks_enforces_single_link_and_no_symlinks", func(t *testing.T) {
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.txt")
		orig := []byte("long-original-content-must-not-be-truncated-or-mutated\n")
		require.NoError(t, os.WriteFile(outside, orig, 0600))

		// Hard-linked existing file is rejected without truncating or mutating either link.
		hl := filepath.Join(dir, "hardlink.txt")
		require.NoError(t, os.Link(outside, hl))
		err := writeRegularFileNoHardLinks(hl, []byte("new\n"), 0644)
		require.Error(t, err)
		require.Contains(t, err.Error(), "hard-linked")
		require.Equal(t, orig, mustRead(t, outside))
		require.Equal(t, orig, mustRead(t, hl))

		// Symlink to existing file and dangling symlink are rejected without mutating or creating targets.
		sym := filepath.Join(dir, "sym.txt")
		require.NoError(t, os.Symlink(outside, sym))
		require.Error(t, writeRegularFileNoHardLinks(sym, []byte("new\n"), 0644))
		require.Equal(t, orig, mustRead(t, outside))

		danglingTarget := filepath.Join(dir, "dangling-target.txt")
		danglingSym := filepath.Join(dir, "dangling.txt")
		require.NoError(t, os.Symlink(danglingTarget, danglingSym))
		require.Error(t, writeRegularFileNoHardLinks(danglingSym, []byte("new\n"), 0644))
		_, statErr := os.Lstat(danglingTarget)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		// Directory destination is rejected.
		sub := filepath.Join(dir, "subdir")
		require.NoError(t, os.Mkdir(sub, 0755))
		require.Error(t, writeRegularFileNoHardLinks(sub, []byte("new\n"), 0644))

		// Single-link existing file updates in place cleanly (including shrinking).
		require.NoError(t, os.Remove(outside))
		require.NoError(t, writeRegularFileNoHardLinks(hl, []byte("short\n"), 0644))
		require.Equal(t, []byte("short\n"), mustRead(t, hl))

		// Brand-new file is created cleanly.
		fresh := filepath.Join(dir, "fresh.txt")
		require.NoError(t, writeRegularFileNoHardLinks(fresh, []byte("created\n"), 0644))
		require.Equal(t, []byte("created\n"), mustRead(t, fresh))
	})
}

func TestWriteRegularFileAtomicRenamePreservesExisting(t *testing.T) {
	t.Run("atomic_rename_replaces_inode_without_truncating_previous_file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "policy.json")
		orig := []byte("original-policy-content-must-not-be-truncated-in-place\n")
		updated := []byte("updated-policy\n")
		require.NoError(t, os.WriteFile(target, orig, 0600))

		beforeFI, err := os.Lstat(target)
		require.NoError(t, err)
		oldF, err := os.Open(target)
		require.NoError(t, err)
		defer oldF.Close()

		require.NoError(t, writeRegularFileNoHardLinks(target, updated, 0644))

		gotOld, err := io.ReadAll(oldF)
		require.NoError(t, err)
		require.Equal(t, orig, gotOld, "previous inode must remain intact rather than being truncated in place")
		require.Equal(t, updated, mustRead(t, target))

		afterFI, err := os.Lstat(target)
		require.NoError(t, err)
		require.False(t, os.SameFile(beforeFI, afterFI), "write must atomically rename a new same-directory temp file")
		require.Equal(t, os.FileMode(0600), afterFI.Mode().Perm(), "existing file permissions must be preserved")

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "no temporary files may remain after atomic rename")
	})

	t.Run("failed_write_preserves_existing_file_and_cleans_temp", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "sources.json")
		orig := []byte("original-sources-json-payload-longer\n")
		require.NoError(t, os.WriteFile(target, orig, 0644))

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		simErr := errors.New("simulated ENOSPC mid-write")
		writeFilePayload = func(f *os.File, data []byte) error {
			_, _ = f.Write(data[:min(len(data), 6)])
			return simErr
		}

		err := writeRegularFileNoHardLinks(target, []byte("updated\n"), 0644)
		require.ErrorIs(t, err, simErr)
		require.Equal(t, orig, mustRead(t, target), "failed write must leave existing file intact")

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "no temporary files may remain after failed write")
	})

	t.Run("runCLI_failed_sources_write_restores_repo_and_leaves_no_temp_files", func(t *testing.T) {
		archiveDir := t.TempDir()
		archivePath, archiveSHA512, _ := buildTestArchive(t, archiveDir, "package/claude", []byte("#!/bin/sh\necho synthetic\n"))
		work := initGitTestRepo(t, nil)
		policyPath := filepath.Join(work, "profiles", "claude.json")
		sourcesPath := filepath.Join(work, "images", "sources.json")
		origPolicy := mustRead(t, policyPath)
		origSources := mustRead(t, sourcesPath)

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		simErr := errors.New("simulated sources write failure")
		writes := 0
		writeFilePayload = func(f *os.File, data []byte) error {
			writes++
			if writes == 2 {
				_, _ = f.Write(data[:min(len(data), 8)])
				return simErr
			}
			return prevWrite(f, data)
		}

		var out bytes.Buffer
		err := runCLI(t.Context(), []string{
			"--profile", "claude",
			"--version", "2.2.0",
			"--archive-file", archivePath,
			"--archive-file-amd64", archivePath,
			"--archive-sha512", archiveSHA512,
			"--archive-sha512-amd64", archiveSHA512,
			"--pin-only",
		}, work, nil, nil, &out)
		require.ErrorIs(t, err, simErr)
		require.Equal(t, origPolicy, mustRead(t, policyPath))
		require.Equal(t, origSources, mustRead(t, sourcesPath))

		// Neither profiles/ nor images/ may retain untracked temporary files.
		status, _, stErr := gitExec(t.Context(), work, "status", "--porcelain=v1", "--untracked-files=all")
		require.NoError(t, stErr)
		require.Empty(t, strings.TrimSpace(status))
	})

	t.Run("destination_changed_or_hardlinked_mid_write_rejected_before_rename", func(t *testing.T) {
		orig := []byte("original-content\n")
		updated := []byte("updated-content\n")

		// 1. Hard link added mid-write.
		d1 := t.TempDir()
		target1 := filepath.Join(d1, "policy.json")
		outside1 := filepath.Join(t.TempDir(), "outside.json")
		require.NoError(t, os.WriteFile(target1, orig, 0644))

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		writeFilePayload = func(f *os.File, data []byte) error {
			if err := prevWrite(f, data); err != nil {
				return err
			}
			return os.Link(target1, outside1)
		}
		err := writeRegularFileNoHardLinks(target1, updated, 0644)
		require.Error(t, err)
		require.Contains(t, err.Error(), "hard-linked")
		require.Equal(t, orig, mustRead(t, target1))
		require.Equal(t, orig, mustRead(t, outside1))
		entries, err := os.ReadDir(d1)
		require.NoError(t, err)
		require.Len(t, entries, 1)

		// 2. Symlink swapped mid-write.
		d2 := t.TempDir()
		target2 := filepath.Join(d2, "policy.json")
		outside2 := filepath.Join(t.TempDir(), "outside2.json")
		require.NoError(t, os.WriteFile(target2, orig, 0644))
		require.NoError(t, os.WriteFile(outside2, orig, 0644))
		writeFilePayload = func(f *os.File, data []byte) error {
			if err := prevWrite(f, data); err != nil {
				return err
			}
			if err := os.Remove(target2); err != nil {
				return err
			}
			return os.Symlink(outside2, target2)
		}
		err = writeRegularFileNoHardLinks(target2, updated, 0644)
		require.Error(t, err)
		fi2, statErr := os.Lstat(target2)
		require.NoError(t, statErr)
		require.NotZero(t, fi2.Mode()&os.ModeSymlink)
		require.Equal(t, orig, mustRead(t, outside2))
		entries, err = os.ReadDir(d2)
		require.NoError(t, err)
		require.Len(t, entries, 1)

		// 3. Previously absent destination created mid-write.
		d3 := t.TempDir()
		target3 := filepath.Join(d3, "fresh.json")
		writeFilePayload = func(f *os.File, data []byte) error {
			if err := prevWrite(f, data); err != nil {
				return err
			}
			return os.WriteFile(target3, orig, 0644)
		}
		err = writeRegularFileNoHardLinks(target3, updated, 0644)
		require.Error(t, err)
		require.Equal(t, orig, mustRead(t, target3))
		entries, err = os.ReadDir(d3)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})
}

func TestUpgradeCLIMovesEveryPinOfTheProfile(t *testing.T) {
	realSources := mustRead(t, repoFixturePath(t, "images/sources.json"))
	var before map[string]sourceEntry
	require.NoError(t, tether.StrictDecode(realSources, &before))
	platforms := desktopPlatforms(before, "claude")
	require.NotEmpty(t, platforms)

	dirs := t.TempDir()
	archive := func(name, member string) (string, string, string) {
		dir := filepath.Join(dirs, name)
		require.NoError(t, os.MkdirAll(dir, 0755))
		return buildTestArchive(t, dir, member, []byte("cli for "+name))
	}
	arm64Path, arm64SHA512, arm64Bin := archive("arm64", before["claude"].Member)
	amd64Path, amd64SHA512, amd64Bin := archive("amd64", before["claude@amd64"].Member)
	args := []string{
		"--profile", "claude", "--version", "2.2.0", "--pin-only",
		"--archive-file", arm64Path, "--archive-sha512", arm64SHA512,
		"--archive-file-amd64", amd64Path, "--archive-sha512-amd64", amd64SHA512,
	}
	newRepo := func() string { return initGitTestRepo(t, map[string][]byte{"images/sources.json": realSources}) }

	// A desktop pin cannot be left behind, misspelled or given twice.
	work := newRepo()
	require.ErrorContains(t, runCLI(t.Context(), args, work, nil, nil, io.Discard), "--desktop-sha512 "+platforms[0])
	full := append([]string(nil), args...)
	wantBin := map[string]string{}
	for _, platform := range platforms {
		path, digest, bin := archive(platform, before["claude@"+platform].Member)
		full = append(full, "--desktop-file", platform+"="+path, "--desktop-sha512", platform+"="+digest)
		wantBin[platform] = bin
	}
	require.ErrorContains(t, runCLI(t.Context(), append(full, "--desktop-sha512", "plan9-arm="+arm64SHA512), work, nil, nil, io.Discard), "no claude@plan9-arm entry")
	require.Error(t, runCLI(t.Context(), append(full, "--desktop-sha512", platforms[0]+"="+arm64SHA512), work, nil, nil, io.Discard))
	require.Empty(t, runGit(t, work, "status", "--porcelain"))

	require.NoError(t, runCLI(t.Context(), full, work, nil, nil, io.Discard))
	var after map[string]sourceEntry
	require.NoError(t, tether.StrictDecode(mustRead(t, filepath.Join(work, "images", "sources.json")), &after))
	require.Len(t, after, len(before))
	for key, entry := range after {
		if !strings.HasPrefix(key, "claude") {
			require.Equal(t, before[key], entry, key)
			continue
		}
		require.Equal(t, "2.2.0", entry.Version, key)
		require.Contains(t, entry.URL, "2.2.0", key)
		require.NotContains(t, entry.URL, before[key].Version, key)
		require.Equal(t, wantBin[strings.TrimPrefix(key, "claude@")], entry.SHA256, key)
	}

	var base, code tether.Policy
	require.NoError(t, tether.StrictDecode(mustRead(t, filepath.Join(work, "profiles", "claude.json")), &base))
	require.NoError(t, tether.StrictDecode(mustRead(t, filepath.Join(work, "profiles", "claude-code.json")), &code))
	require.Equal(t, map[string]string{"arm64": arm64Bin, "amd64": amd64Bin}, base.SHA256ByArch)
	require.Equal(t, "2.2.0", code.Version)
	require.Equal(t, arm64Bin, code.SHA256)
	require.Empty(t, code.SHA256ByArch, "an upgrade does not add an architecture to a code-mode profile")
	require.NotEmpty(t, code.LocalTools)
}

func TestRepinCodePolicyKeepsItsArchitectures(t *testing.T) {
	raw := mustRead(t, repoFixturePath(t, "profiles/codex-code.json"))
	var obj map[string]any
	require.NoError(t, json.Unmarshal(raw, &obj))
	old, arm64, amd64 := strings.Repeat("0", 64), strings.Repeat("1", 64), strings.Repeat("2", 64)
	obj["sha256_by_arch"] = map[string]string{"arm64": old, "amd64": old}
	raw, err := json.Marshal(obj)
	require.NoError(t, err)

	out, err := repinCodePolicy(raw, "codex-code", "9.9.9", map[string]string{"arm64": arm64, "amd64": amd64})
	require.NoError(t, err)
	var pol tether.Policy
	require.NoError(t, tether.StrictDecode(out, &pol))
	require.Equal(t, map[string]string{"arm64": arm64, "amd64": amd64}, pol.SHA256ByArch)

	_, err = repinCodePolicy(raw, "codex-code", "9.9.9", map[string]string{"arm64": arm64})
	require.Error(t, err)
	_, err = repinCodePolicy(raw, "claude-code", "9.9.9", map[string]string{"arm64": arm64, "amd64": amd64})
	require.Error(t, err)
}

func TestUpgradeCLIBuildsFromTheHostArchitecturesArchive(t *testing.T) {
	arm64Dir, amd64Dir := t.TempDir(), t.TempDir()
	arm64Path, arm64SHA512, _ := buildTestArchive(t, arm64Dir, "package/claude", []byte("arm64"))
	amd64Path, amd64SHA512, _ := buildTestArchive(t, amd64Dir, "package/claude", []byte("amd64"))
	run := func(hostArch string) (build recordedCmd, err error) {
		work := initGitTestRepo(t, nil)
		runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
			if hasArg(call.args, "detect-arch") {
				return hostArch + "\n", nil, true
			}
			if len(call.args) > 0 && strings.HasSuffix(call.args[0], "images/build.sh") {
				build = call
			}
			return "", nil, false
		})
		err = runCLI(t.Context(), []string{
			"--profile", "claude", "--version", "2.2.0",
			"--archive-file", arm64Path, "--archive-sha512", arm64SHA512,
			"--archive-file-amd64", amd64Path, "--archive-sha512-amd64", amd64SHA512,
		}, work, runner.Run, nil, io.Discard)
		return build, err
	}
	for arch, path := range map[string]string{"arm64": arm64Path, "amd64": amd64Path} {
		build, err := run(arch)
		require.NoError(t, err)
		require.Equal(t, []string{"claude", "", arch, "--archive-file", path}, build.args[1:])
	}
	build, err := run("riscv64")
	require.ErrorContains(t, err, "riscv64")
	require.Empty(t, build.args)
}

func TestUpgradeCLIRollsBackACancelledRun(t *testing.T) {
	work := initGitTestRepo(t, nil)
	archivePath, digest, _ := buildTestArchive(t, t.TempDir(), "package/claude", []byte("cli"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := defaultFullRunner(t, "claude", "2.2.0", func(call recordedCmd) (string, error, bool) {
		if call.name != "make" {
			return "", nil, false
		}
		require.NotEmpty(t, runGit(t, work, "status", "--porcelain"))
		cancel()
		return "", ctx.Err(), true
	})
	err := runCLI(ctx, []string{
		"--profile", "claude", "--version", "2.2.0",
		"--archive-file", archivePath, "--archive-sha512", digest,
		"--archive-file-amd64", archivePath, "--archive-sha512-amd64", digest,
	}, work, runner.Run, nil, io.Discard)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, runGit(t, work, "status", "--porcelain"))
}

func TestExecRunEndsTheCommandsChildrenOnCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("The pipeline needs a Unix shell.")
	}
	dir := t.TempDir()
	started, late := filepath.Join(dir, "started"), filepath.Join(dir, "late")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(started); err == nil {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	// The child ignores SIGTERM: only the kill of the whole group ends it.
	begin := time.Now()
	_, err := execRun(ctx, dir, os.Environ(), "bash", "-c",
		`(trap "" TERM; touch started; for i in 1 2 3; do sleep 1; done; touch late) >/dev/null 2>&1 & wait`)
	require.Error(t, err)
	require.Less(t, time.Since(begin), 2500*time.Millisecond)
	time.Sleep(4 * time.Second)
	require.NoFileExists(t, late)
}

func TestReadArchiveIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(path, []byte("12345"), 0600))
	raw, err := readArchive(path, 5)
	require.NoError(t, err)
	require.Equal(t, "12345", string(raw))
	_, err = readArchive(path, 4)
	require.ErrorContains(t, err, "larger than 4 bytes")

	// The pipeline applies the limit to a local archive before it reads it all.
	require.NoError(t, os.Truncate(path, maxArchiveBytes+1))
	_, err = verifyArchiveAndHashMember(path, "", "package/claude")
	require.ErrorContains(t, err, "larger than")
}
