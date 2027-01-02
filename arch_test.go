package agenttether

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

func TestPolicyBinarySHA256ByArch(t *testing.T) {
	for _, id := range []string{"claude", "codex"} {
		t.Run(id, func(t *testing.T) {
			p, _, err := LoadPolicy(id)
			require.NoError(t, err)

			armDigest, err := p.BinarySHA256("arm64")
			require.NoError(t, err)
			require.Equal(t, p.SHA256, armDigest)
			require.Regexp(t, pinnedImage, "sha256:"+armDigest)

			amdDigest, err := p.BinarySHA256("amd64")
			require.NoError(t, err)
			require.Regexp(t, pinnedImage, "sha256:"+amdDigest)
			require.NotEqual(t, armDigest, amdDigest)

			_, err = p.BinarySHA256("riscv64")
			require.ErrorIs(t, err, ErrConfig)
		})
	}
}

func TestPolicyDigestBoundToArchitecture(t *testing.T) {
	imgDigest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: imgDigest, Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second}

	for _, id := range []string{"claude", "codex"} {
		t.Run(id, func(t *testing.T) {
			_, armPolicyDigest, err := LoadPolicyForArch(id, "arm64")
			require.NoError(t, err)
			require.Regexp(t, pinnedImage, armPolicyDigest)

			_, amdPolicyDigest, err := LoadPolicyForArch(id, "amd64")
			require.NoError(t, err)
			require.Regexp(t, pinnedImage, amdPolicyDigest)
			require.NotEqual(t, armPolicyDigest, amdPolicyDigest, "policy digest must bind to target architecture")

			_, hostPolicyDigest, err := LoadPolicy(id)
			require.NoError(t, err)
			_, wantHostDigest, err := LoadPolicyForArch(id, runtime.GOARCH)
			require.NoError(t, err)
			require.Equal(t, wantHostDigest, hostPolicyDigest)

			_, _, err = LoadPolicyForArch(id, "riscv64")
			require.ErrorIs(t, err, ErrConfig)

			armProf, err := BuiltinForArch(id, runcForTest, "claude-sonnet-4-6", "arm64", cfg)
			require.NoError(t, err)
			require.Equal(t, armPolicyDigest, armProf.Policy)

			amdProf, err := BuiltinForArch(id, runcForTest, "claude-sonnet-4-6", "amd64", cfg)
			require.NoError(t, err)
			require.Equal(t, amdPolicyDigest, amdProf.Policy)
			require.NotEqual(t, armProf.Policy, amdProf.Policy)
		})
	}
}

func TestCrossArchitecturePolicyRejected(t *testing.T) {
	for _, id := range []string{"claude", "codex"} {
		t.Run(id, func(t *testing.T) {
			_, armDigest, err := LoadPolicyForArch(id, "arm64")
			require.NoError(t, err)
			_, amdDigest, err := LoadPolicyForArch(id, "amd64")
			require.NoError(t, err)

			// Same-arch digests are accepted.
			_, err = VerifyPolicyForArch(id, "arm64", armDigest)
			require.NoError(t, err)
			_, err = VerifyPolicyForArch(id, "amd64", amdDigest)
			require.NoError(t, err)

			// Cross-arch digests are rejected.
			_, err = VerifyPolicyForArch(id, "amd64", armDigest)
			require.ErrorIs(t, err, ErrStart)
			_, err = VerifyPolicyForArch(id, "arm64", amdDigest)
			require.ErrorIs(t, err, ErrStart)
		})
	}

	// End-to-end check on runDevLoop: sending the opposite architecture's policy digest fails start.
	otherArch := "amd64"
	if runtime.GOARCH == "amd64" {
		otherArch = "arm64"
	}
	_, otherDigest, err := LoadPolicyForArch("claude", otherArch)
	require.NoError(t, err)

	startFrame := Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     "claude",
		Policy:      otherDigest,
		Runtime:     RuntimeInsecureDev,
		Memory:      1 << 30,
		Input:       sample(),
		LeaseMillis: 5000,
	}
	rawStart, err := json.Marshal(startFrame)
	require.NoError(t, err)
	rawStart = append(rawStart, '\n')

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	runDevLoop(ctx, bytes.NewReader(rawStart), &out, t.TempDir(), Isolation{
		Runtime:  insecureDevForTest,
		Image:    "sha256:" + strings.Repeat("a", 64),
		Lease:    5 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	}, InsecureDevOptions{ConfirmInsecureDev: true, Executable: "/nonexistent"})

	var ev Event
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(out.Bytes()), &ev))
	require.Equal(t, "failure", ev.Kind)
	require.Equal(t, "start", ev.Reason)
}

func TestRunnerCrossCompileArches(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "runner-"+arch)
			cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, "./cmd/agent-tether-runner")
			cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "build linux/%s runner failed: %s", arch, string(output))
		})
	}
}

func TestOuterSeccompCoversARM64AndAMD64(t *testing.T) {
	var profile struct {
		ArchMap []struct {
			Architecture string `json:"architecture"`
		} `json:"archMap"`
		Syscalls []struct {
			Names    []string `json:"names"`
			Action   string   `json:"action"`
			ErrnoRet *int     `json:"errnoRet"`
			Includes struct {
				Arches []string `json:"arches"`
			} `json:"includes"`
		} `json:"syscalls"`
	}
	require.NoError(t, json.Unmarshal(filter, &profile))

	arches := map[string]bool{}
	for _, entry := range profile.ArchMap {
		arches[entry.Architecture] = true
	}
	require.True(t, arches["SCMP_ARCH_AARCH64"], "seccomp profile must cover arm64")
	require.True(t, arches["SCMP_ARCH_X86_64"], "seccomp profile must cover amd64")

	var hasArchPrctl, hasSentinel bool
	for _, rule := range profile.Syscalls {
		for _, name := range rule.Names {
			if name == "arch_prctl" && rule.Action == "SCMP_ACT_ALLOW" {
				hasArchPrctl = true
			}
			if name == "getsid" && rule.Action == "SCMP_ACT_ERRNO" && rule.ErrnoRet != nil && *rule.ErrnoRet == 42 {
				hasSentinel = true
			}
		}
	}
	require.True(t, hasArchPrctl, "seccomp profile must allow arch_prctl for amd64")
	require.True(t, hasSentinel, "seccomp profile must keep the getsid ENOMSG sentinel")
}

func TestBuildScriptsDeriveDefaultArch(t *testing.T) {
	ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell build script test uses bash")
	}
	binDir := t.TempDir()
	urlLog := filepath.Join(t.TempDir(), "curl-url.txt")
	fakeCurl := filepath.Join(binDir, "curl")
	require.NoError(t, os.WriteFile(fakeCurl, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" > \""+urlLog+"\"\nexit 99\n"), 0700))

	dummyRunner := filepath.Join(t.TempDir(), "runner")
	require.NoError(t, os.WriteFile(dummyRunner, []byte("stub"), 0700))

	runBuild := func(env []string, extraArgs ...string) string {
		t.Helper()
		_ = os.Remove(urlLog)
		args := append([]string{"images/build.sh", "claude", dummyRunner}, extraArgs...)
		cmd := exec.Command("bash", args...)
		cmd.Env = append([]string{"PATH=" + binDir + ":" + os.Getenv("PATH")}, env...)
		_ = cmd.Run()
		raw, err := os.ReadFile(urlLog)
		require.NoError(t, err, "expected curl invocation for build.sh")
		return string(raw)
	}

	// Default derives from GOARCH build target instead of hardcoding arm64.
	require.Contains(t, runBuild([]string{"GOARCH=amd64"}), "claude-code-linux-x64", "default arch should derive amd64 from GOARCH")
	require.Contains(t, runBuild([]string{"GOARCH=arm64"}), "claude-code-linux-arm64", "default arch should derive arm64 from GOARCH")
	// Explicit ARCH override wins over GOARCH.
	require.Contains(t, runBuild([]string{"GOARCH=amd64", "ARCH=arm64"}), "claude-code-linux-arm64")
	require.Contains(t, runBuild([]string{"GOARCH=arm64", "ARCH=amd64"}), "claude-code-linux-x64")
	// Positional 3rd arg override wins over GOARCH.
	require.Contains(t, runBuild([]string{"GOARCH=arm64"}, "amd64"), "claude-code-linux-x64")

	// Makefile `make image PROFILE=claude` also derives default arch from GOARCH without forcing arm64.
	_ = os.Remove(urlLog)
	makeCmd := exec.Command("make", "image", "PROFILE=claude", "RUNNER="+dummyRunner)
	makeCmd.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH"), "GOARCH=amd64"}
	_ = makeCmd.Run()
	raw, err := os.ReadFile(urlLog)
	require.NoError(t, err)
	require.Contains(t, string(raw), "claude-code-linux-x64")

	// Sibling: scripts/build-runner.sh derives default arch from GOARCH and builds the
	// static Linux runner directly with GOOS=linux and the derived GOARCH.
	goLog := filepath.Join(t.TempDir(), "go-env.txt")
	fakeGo := filepath.Join(binDir, "go")
	require.NoError(t, os.WriteFile(fakeGo, []byte("#!/bin/sh\nif [ \"$1\" = \"env\" ] && [ \"$2\" = \"GOARCH\" ]; then echo \"${GOARCH:-amd64}\"; exit 0; fi\nprintf 'GOOS=%s GOARCH=%s ARGS=%s\\n' \"${GOOS:-}\" \"${GOARCH:-}\" \"$*\" > \""+goLog+"\"\nexit 99\n"), 0700))
	runnerCmd := exec.Command("bash", "scripts/build-runner.sh")
	runnerCmd.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH"), "GOOS=linux", "GOARCH=amd64"}
	_ = runnerCmd.Run()
	goRaw, err := os.ReadFile(goLog)
	require.NoError(t, err)
	require.Contains(t, string(goRaw), "GOOS=linux GOARCH=amd64")
	require.Contains(t, string(goRaw), "./cmd/agent-tether-runner")
	require.Contains(t, string(goRaw), "agent-tether-runner-linux-amd64")
}

func TestSharedArchDetectionHelper(t *testing.T) {
	ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell helper test uses bash")
	}
	for _, script := range []string{"images/build.sh", "scripts/build-runner.sh"} {
		raw, err := os.ReadFile(script)
		require.NoError(t, err)
		text := string(raw)
		require.NotContains(t, text, "detect_arch()", "%s must use shared detect_arch from scripts/common.sh", script)
		require.NotContains(t, text, "go env GOARCH", "%s must not duplicate go env GOARCH fallback", script)
		require.Contains(t, text, "scripts/common.sh", "%s must source scripts/common.sh", script)
	}

	// Exercise GOARCH, go env GOARCH, and uname -m fallbacks in scripts/common.sh.
	binDir := t.TempDir()
	fakeGo := filepath.Join(binDir, "go")
	require.NoError(t, os.WriteFile(fakeGo, []byte("#!/bin/sh\nif [ \"$1\" = \"env\" ] && [ \"$2\" = \"GOARCH\" ]; then echo amd64; exit 0; fi\nexit 1\n"), 0o700))

	runDetect := func(env []string) string {
		t.Helper()
		cmd := exec.Command("bash", "-c", `source scripts/common.sh && detect_arch`)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "detect_arch failed: %s", string(out))
		return strings.TrimSpace(string(out))
	}

	// A docker stand-in that cannot reach a daemon, so a real docker on
	// /usr/bin never decides the fallback cases below.
	noDaemon := []byte("#!/bin/sh\nexit 1\n")
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), noDaemon, 0o700))

	require.Equal(t, "arm64", runDetect([]string{"PATH=" + binDir + ":/usr/bin:/bin", "GOARCH=arm64"}))
	require.Equal(t, "amd64", runDetect([]string{"PATH=" + binDir + ":/usr/bin:/bin", "GOARCH=amd64"}))
	require.Equal(t, "amd64", runDetect([]string{"PATH=" + binDir + ":/usr/bin:/bin"}))

	// G7 (ROADMAP.md, D6 developer mode): on macOS and Windows the runner runs
	// in the Docker Desktop Linux VM, so the daemon's native architecture wins
	// over the host Go toolchain's; a Windows-container daemon is ignored.
	daemonDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(daemonDir, "go"), []byte("#!/bin/sh\necho amd64\n"), 0o700))
	for platform, want := range map[string]string{"linux/arm64": "arm64", "linux/amd64": "amd64", "windows/amd64": "amd64"} {
		fakeDocker := "#!/bin/sh\n[ \"$1\" = version ] || exit 1\necho " + platform + "\n"
		require.NoError(t, os.WriteFile(filepath.Join(daemonDir, "docker"), []byte(fakeDocker), 0o700))
		require.Equal(t, want, runDetect([]string{"PATH=" + daemonDir + ":/usr/bin:/bin"}), platform)
	}
	require.Equal(t, "amd64", runDetect([]string{"PATH=" + daemonDir + ":/usr/bin:/bin", "GOARCH=amd64"}), "explicit GOARCH still wins")

	// A stalled Docker daemon must not hang detect_arch indefinitely; once the
	// probe timeout expires, detect_arch falls back to go env GOARCH.
	stalledDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(stalledDir, "go"), []byte("#!/bin/sh\necho amd64\n"), 0o700))
	testbin.BuildSource(t, filepath.Join(stalledDir, "docker"), "package main\nimport (\"os\"; \"time\")\nfunc main() { if len(os.Args) < 2 { return }; time.Sleep(30 * time.Second) }\n")
	stalledCtx, cancelStalled := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelStalled()
	stalledCmd := exec.CommandContext(stalledCtx, "bash", "-c", `set -euo pipefail; source scripts/common.sh && detect_arch`)
	stalledCmd.WaitDelay = 500 * time.Millisecond
	stalledCmd.Env = []string{
		"PATH=" + stalledDir + ":/usr/bin:/bin",
		"TMPDIR=" + stalledDir,
		"TETHER_DOCKER_PROBE_TIMEOUT=0.2",
	}
	stalledOut, stalledErr := stalledCmd.CombinedOutput()
	require.NoError(t, stalledErr, "detect_arch must time out stalled daemon and fall back: %s", string(stalledOut))
	require.Equal(t, "amd64", strings.TrimSpace(string(stalledOut)))

	// Without go on PATH, falls back to uname -m mapping. Some systems have go
	// in /usr/bin, so PATH holds only the tools detect_arch itself needs.
	unameDir := t.TempDir()
	for _, tool := range []string{"timeout", "mktemp", "sleep", "cat", "rm"} {
		if path, err := exec.LookPath(tool); err == nil {
			require.NoError(t, os.Symlink(path, filepath.Join(unameDir, tool)))
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(unameDir, "docker"), noDaemon, 0o700))
	for rawMachine, wantArch := range map[string]string{
		"x86_64":  "amd64",
		"aarch64": "arm64",
		"arm64":   "arm64",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(unameDir, "uname"), []byte("#!/bin/sh\necho "+rawMachine+"\n"), 0o700))
		require.Equal(t, wantArch, runDetect([]string{"PATH=" + unameDir}))
	}
}

func TestBuildScriptsResolveRelativePaths(t *testing.T) {
	ClearBuildEnv(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell build script test uses bash")
	}
	repoRoot, err := filepath.Abs(".")
	require.NoError(t, err)

	binDir := t.TempDir()
	// Create a minimal valid OCI 1.0 layout tarball for the stubbed docker buildx export
	// so images/build.sh canonicalizes it and writes to the caller-relative OCI_OUT path.
	sampleOCI := filepath.Join(t.TempDir(), "sample.oci.tar")
	{
		layer := []byte("layer")
		layerSum := fmt.Sprintf("%x", sha256.Sum256(layer))
		cfg := []byte(`{"architecture":"amd64","os":"linux"}`)
		cfgSum := fmt.Sprintf("%x", sha256.Sum256(cfg))
		manifest, merr := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cfgSum, "size": len(cfg)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "sha256:" + layerSum, "size": len(layer)}},
		})
		require.NoError(t, merr)
		manifestSum := fmt.Sprintf("%x", sha256.Sum256(manifest))
		index, ierr := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"manifests":     []map[string]any{{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + manifestSum, "size": len(manifest)}},
		})
		require.NoError(t, ierr)
		f, cerr := os.Create(sampleOCI)
		require.NoError(t, cerr)
		tw := tar.NewWriter(f)
		add := func(name string, body []byte) {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}))
			_, werr := tw.Write(body)
			require.NoError(t, werr)
		}
		add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
		add("index.json", index)
		add("blobs/sha256/"+manifestSum, manifest)
		add("blobs/sha256/"+cfgSum, cfg)
		add("blobs/sha256/"+layerSum, layer)
		require.NoError(t, tw.Close())
		require.NoError(t, f.Close())
	}

	// Stub curl/openssl/tar/docker to exercise images/build.sh OCI_OUT path resolution end-to-end.
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\nout=''\nwhile [ $# -gt 0 ]; do if [ \"$1\" = \"-o\" ]; then out=$2; shift 2; else shift; fi; done\nprintf 'stub-archive' > \"$out\"\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "openssl"), []byte("#!/bin/sh\nif [ \"$1\" = \"dgst\" ]; then printf 'Q6rFxBhRL4snF1iEsAVkDXGYQbSEDjgkbDmmtCBhFHYt1N3v0k7AB0R6MZFbqkUBvRclX5RD9lDNfYMqrPrM8w=='; else cat; fi\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "tar"), []byte("#!/bin/sh\nmkdir -p package\nprintf 'claude-bin' > package/claude\n"), 0700))
	dockerStub := fmt.Sprintf(`#!/bin/sh
set -eu
dest=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    spec=$2
    case "$spec" in
      type=registry*) echo "unexpected registry push: $spec" >&2; exit 41 ;;
    esac
    dest=$(printf '%%s' "$spec" | sed -n 's/.*dest=\([^,]*\).*/\1/p')
    shift 2
  else
    shift
  fi
done
[ -n "$dest" ] || exit 42
cp %q "$dest"
`, sampleOCI)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerStub), 0700))

	// Ambient push/arch variables must not leak into local OCI_OUT build tests.
	t.Setenv("OCI_PUSH_REF", "registry.example.com/team/agent-tether/agent-tether-claude")
	t.Setenv("OCI_PUSH_BY_DIGEST", "1")
	t.Setenv("ARCH", "arm64")

	callerDir := t.TempDir()
	runnerFile := filepath.Join(callerDir, "local-runner")
	require.NoError(t, os.WriteFile(runnerFile, []byte("runner-bytes"), 0700))

	cmd := exec.Command("bash", filepath.Join(repoRoot, "images", "build.sh"), "claude", "local-runner", "amd64")
	cmd.Dir = callerDir
	var buildEnv []string
	for _, entry := range os.Environ() {
		if k, _, ok := strings.Cut(entry, "="); ok {
			switch k {
			case "OCI_PUSH_REF", "OCI_PUSH_BY_DIGEST", "OCI_OUT", "OCI_METADATA_FILE", "ARCH", "SOURCE_DATE_EPOCH":
				continue
			}
		}
		buildEnv = append(buildEnv, entry)
	}
	cmd.Env = append(buildEnv,
		"PATH="+binDir+":"+os.Getenv("PATH"),
		"OCI_OUT=nested/claude-amd64.oci.tar",
		"SOURCE_DATE_EPOCH=1766200000",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "images/build.sh failed: %s", string(out))

	ociPath := filepath.Join(callerDir, "nested", "claude-amd64.oci.tar")
	info, err := os.Stat(ociPath)
	require.NoError(t, err, "relative OCI_OUT must survive temp build dir cleanup at caller path")
	require.Positive(t, info.Size())

	// Sibling: scripts/build-runner.sh invoked from outside repo root with a relative output path.
	goStub := `#!/bin/sh
set -eu
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-out" ] || [ "$1" = "-o" ]; then out=$2; shift 2; else shift; fi
done
[ -n "$out" ] || exit 43
printf 'runner-out' > "$out"
`
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "go"), []byte(goStub), 0700))
	cmd2 := exec.Command("bash", filepath.Join(repoRoot, "scripts", "build-runner.sh"), "amd64", "rel/runner-amd64")
	cmd2.Dir = callerDir
	cmd2.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH")}
	out2, err := cmd2.CombinedOutput()
	require.NoError(t, err, "scripts/build-runner.sh failed: %s", string(out2))

	builtPath := filepath.Join(callerDir, "rel", "runner-amd64")
	data2, err := os.ReadFile(builtPath)
	require.NoError(t, err, "relative build-runner output must resolve against caller PWD before cd")
	require.Equal(t, "runner-out", string(data2))
}

func TestVerifyWorkflowCoversDesktopAndRealAdapters(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "verify.yml"))
	require.NoError(t, err)
	wf := string(raw)
	require.Contains(t, wf, "macos-15", "verify workflow must run macOS desktop suite")
	require.NotContains(t, wf, "DockerAPI", "verify workflow must not reference deferred DockerAPI starter")
	require.NotContains(t, strings.ToLower(wf), "docker-api", "verify workflow must not reference deferred DockerAPI starter")
	require.NotContains(t, wf, "TETHER_NERDCTL", "verify workflow must not run deferred nerdctl conformance")
	require.NotContains(t, strings.ToLower(wf), "nerdctl", "verify workflow must not reference deferred nerdctl starter")

	_, err = os.Stat("starter_docker_api.go")
	require.ErrorIs(t, err, os.ErrNotExist, "deferred DockerAPI starter file must be removed")

	for _, docPath := range []string{"docs/production-gvisor.md", "PROTOCOL.md"} {
		docRaw, err := os.ReadFile(docPath)
		require.NoError(t, err)
		doc := string(docRaw)
		require.Contains(t, doc, "D3 (starters beyond the Docker CLI", "%s must document D3 as deferred", docPath)
		require.Contains(t, doc, "is deferred", "%s must document D3 as deferred", docPath)
		require.NotContains(t, doc, "DockerAPI", "%s must not advertise deferred DockerAPI starter", docPath)
	}
}

func TestPolicyDigestConstructionMatchesProtocolSpec(t *testing.T) {
	for _, id := range []string{"claude", "codex"} {
		rawJSON, err := os.ReadFile(filepath.Join("profiles", id+".json"))
		require.NoError(t, err)
		bareHex := fmt.Sprintf("%x", sha256.Sum256(rawJSON))
		bareDigest := "sha256:" + bareHex
		gotFileHex, err := PolicyFileSHA256(id)
		require.NoError(t, err)
		require.Equal(t, bareHex, gotFileHex)

		for _, arch := range []string{"arm64", "amd64"} {
			p, got, err := LoadPolicyForArch(id, arch)
			require.NoError(t, err)
			binSHA, err := p.BinarySHA256(arch)
			require.NoError(t, err)

			h := sha256.New()
			h.Write([]byte("arch:" + arch + "\nbin:" + binSHA + "\n"))
			h.Write(rawJSON)
			want := fmt.Sprintf("sha256:%x", h.Sum(nil))
			require.Equal(t, want, got)
			require.NotEqual(t, bareDigest, got, "policy digest must bind architecture and binary digest, not bare JSON")
		}
	}

	protoRaw, err := os.ReadFile("PROTOCOL.md")
	require.NoError(t, err)
	proto := string(protoRaw)
	require.NotContains(t, proto, "SHA-256 digest of the exact embedded JSON bytes", "PROTOCOL.md must not contradict architecture-bound policy digest construction")
	require.Contains(t, proto, `arch:<arch>\nbin:<binary_sha256>\n`, "PROTOCOL.md must document the exact digest preimage")
}

// D1: a profile started with the Docker starter is bound to the architecture
// of the Docker daemon, not the host's, at every entry point: the built-in
// and registry resolvers and the fixture recorder. See PROTOCOL.md.
func TestDockerProfileBindsThePolicyToTheDaemonArchitecture(t *testing.T) {
	other := "amd64"
	if runtime.GOARCH == "amd64" {
		other = "arm64"
	}
	prev := dockerTargetArch
	t.Cleanup(func() { dockerTargetArch = prev })
	dockerTargetArch = func(context.Context) (string, error) { return other, nil }

	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
	_, want, err := LoadPolicyForArch("claude", other)
	require.NoError(t, err)
	prof, err := BuiltinForDocker(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	require.Equal(t, want, prof.Policy)
	prof, err = NewRegistry().DockerProfile(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	require.Equal(t, want, prof.Policy)

	// An unavailable daemon is an unavailable sandbox, and the recorder asks
	// the daemon too when it records through Docker.
	unavailable := fmt.Errorf("no daemon: %w", ErrSandbox)
	dockerTargetArch = func(context.Context) (string, error) { return "", unavailable }
	_, err = BuiltinForDocker(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.ErrorIs(t, err, ErrSandbox)
	_, _, err = RecordFixture(t.Context(), RecordOptions{Profile: "claude", Runtime: runcForTest, Config: cfg})
	require.ErrorIs(t, err, unavailable)
}

// ClearBuildEnv drops what images/build.sh reads or refuses from the caller's
// environment, so that a test sees only the settings it passes.
func ClearBuildEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"SOURCES_FILE", "DOCKERFILE", "POLICY_FILE", "ARCHIVE_FILE", "ARCH"} {
		t.Setenv(name, "")
	}
}
