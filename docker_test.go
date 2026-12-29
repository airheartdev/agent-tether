package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDockerClientProxyIsolation(t *testing.T) {
	// Use a short base directory so Unix domain socket paths stay under macOS's 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("", "at-sock-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	localSock := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", localSock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	localSock, err = filepath.EvalSymlinks(localSock)
	require.NoError(t, err)

	// Configure a caller DOCKER_CONFIG that contains BOTH a valid local Unix socket context
	// and credential-bearing client proxy settings (which Docker CLI would otherwise inject into
	// containers as HTTP_PROXY/HTTPS_PROXY/etc., violating G1).
	callerConfDir := t.TempDir()
	writeDockerContextMeta(t, callerConfDir, "local-ctx", "unix://"+localSock)
	callerConfigJSON := `{
  "currentContext": "local-ctx",
  "proxies": {
    "default": {
      "httpProxy": "http://cfguser:cfghttpsecret@proxy.internal:8080",
      "httpsProxy": "https://cfguser:cfghttpssecret@proxy.internal:8443",
      "ftpProxy": "http://cfguser:cfgftpsecret@proxy.internal:21",
      "noProxy": "localhost,127.0.0.1",
      "allProxy": "socks5://cfguser:cfgsockssecret@proxy.internal:1080"
    }
  }
}
`
	require.NoError(t, os.WriteFile(filepath.Join(callerConfDir, "config.json"), []byte(callerConfigJSON), 0600))

	image := "sha256:" + strings.Repeat("a", 64)

	runVariant := func(t *testing.T, starter Docker) {
		t.Helper()
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "docker-proxy-audit.jsonl")

		// Fake docker records its args, --config flag, DOCKER_CONFIG, proxy env vars, and
		// the exact contents of config.json inside the active --config directory.
		fakeDocker := fmt.Sprintf(`#!/bin/sh
cfg_arg=""
host_arg=""
sub=""
until_seen=""
cname=""
for a in "$@"; do
  case "$a" in
    --config=*) cfg_arg="${a#--config=}" ;;
    --host=*) host_arg="${a#--host=}" ;;
    --until) until_seen=1 ;;
    container=*) cname="${a#container=}" ;;
    run|inspect|rm|events|version|image|info)
      if [ -z "$sub" ]; then sub="$a"; fi
      ;;
  esac
done
python3 - %q "$sub" "$host_arg" "$cfg_arg" "$@" <<'PY'
import json, os, sys
log_path, sub, host_arg, cfg_arg = sys.argv[1:5]
argv = sys.argv[5:]
cfg_content = None
if cfg_arg:
    cfg_file = os.path.join(cfg_arg, "config.json")
    if os.path.exists(cfg_file):
        with open(cfg_file, "r", encoding="utf-8") as f:
            cfg_content = f.read()
proxy_env = {k: v for k, v in os.environ.items() if "proxy" in k.lower()}
docker_env = {k: v for k, v in os.environ.items() if k.upper().startswith("DOCKER_")}
rec = {
    "sub": sub,
    "host_arg": host_arg,
    "cfg_arg": cfg_arg,
    "cfg_content": cfg_content,
    "proxy_env": proxy_env,
    "docker_env": docker_env,
    "argv": argv,
}
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
PY
case "$sub" in
  version|image)
    echo "linux/%s"
    exit 0
    ;;
  run)
    cat >/dev/null
    exit 1
    ;;
  inspect)
    echo "true runc %s"
    exit 0
    ;;
  events)
    # The bounded termination query (--until) reports the container's die
    # event; the startup subscription reports its start.
    if [ -n "$until_seen" ]; then echo "$cname die 1"; else echo start; fi
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
`, logFile, runtime.GOARCH, image)
		require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0755))

		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_CONTEXT", "")
		t.Setenv("DOCKER_CONFIG", callerConfDir)
		t.Setenv("DOCKER_TLS_VERIFY", "1")
		t.Setenv("DOCKER_CERT_PATH", "/tmp/caller-certs")
		t.Setenv("HTTP_PROXY", "http://envuser:envhttpsecret@proxy.internal:8080")
		t.Setenv("http_proxy", "http://envuser:envhttpsecret@proxy.internal:8080")
		t.Setenv("HTTPS_PROXY", "https://envuser:envhttpssecret@proxy.internal:8443")
		t.Setenv("https_proxy", "https://envuser:envhttpssecret@proxy.internal:8443")
		t.Setenv("FTP_PROXY", "http://envuser:envftpsecret@proxy.internal:21")
		t.Setenv("ftp_proxy", "http://envuser:envftpsecret@proxy.internal:21")
		t.Setenv("NO_PROXY", "internal.corp")
		t.Setenv("no_proxy", "internal.corp")
		t.Setenv("ALL_PROXY", "socks5://envuser:envsockssecret@proxy.internal:1080")
		t.Setenv("all_proxy", "socks5://envuser:envsockssecret@proxy.internal:1080")

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		inst, err := starter.Start(ctx, Isolation{
			Runtime:  runcForTest,
			Image:    image,
			Lease:    2 * time.Second,
			Grace:    500 * time.Millisecond,
			Deadline: time.Now().Add(5 * time.Second),
		})
		require.NoError(t, err)

		// Exercise Close() first, then OOMKilled() after Close() (matching Host.Run's post-supervise order).
		_ = inst.Close()
		_, _, err = inst.OOMKilled(ctx)
		require.NoError(t, err)

		rawLog, err := os.ReadFile(logFile)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
		seen := map[string]bool{}
		cfgDirs := map[string]bool{}
		for _, line := range lines {
			var rec struct {
				Sub        string            `json:"sub"`
				HostArg    string            `json:"host_arg"`
				CfgArg     string            `json:"cfg_arg"`
				CfgContent *string           `json:"cfg_content"`
				ProxyEnv   map[string]string `json:"proxy_env"`
				DockerEnv  map[string]string `json:"docker_env"`
				Argv       []string          `json:"argv"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &rec))
			seen[rec.Sub] = true

			// Socket must be pinned to the resolved local Unix socket.
			require.Equal(t, "unix://"+localSock, rec.HostArg, "docker %s must pin --host", rec.Sub)
			require.Equal(t, "unix://"+localSock, rec.DockerEnv["DOCKER_HOST"], "docker %s must pin DOCKER_HOST", rec.Sub)

			// Client config must be isolated away from callerConfDir.
			require.NotEmpty(t, rec.CfgArg, "docker %s must pass --config", rec.Sub)
			require.NotEqual(t, callerConfDir, rec.CfgArg, "docker %s must not reuse caller DOCKER_CONFIG", rec.Sub)
			require.Equal(t, rec.CfgArg, rec.DockerEnv["DOCKER_CONFIG"], "docker %s DOCKER_CONFIG must match --config", rec.Sub)
			require.NotNil(t, rec.CfgContent, "docker %s isolated config.json must exist", rec.Sub)
			require.Equal(t, "{}\n", *rec.CfgContent, "docker %s isolated config.json must be empty JSON object", rec.Sub)
			cfgDirs[rec.CfgArg] = true

			// Ambient Docker context/TLS overrides and all proxy env vars must be stripped.
			require.Empty(t, rec.DockerEnv["DOCKER_CONTEXT"], "docker %s must strip DOCKER_CONTEXT", rec.Sub)
			require.Empty(t, rec.DockerEnv["DOCKER_TLS_VERIFY"], "docker %s must strip DOCKER_TLS_VERIFY", rec.Sub)
			require.Empty(t, rec.DockerEnv["DOCKER_CERT_PATH"], "docker %s must strip DOCKER_CERT_PATH", rec.Sub)
			require.Empty(t, rec.ProxyEnv, "docker %s must strip all proxy environment variables", rec.Sub)

			for _, secret := range []string{
				"cfghttpsecret", "cfghttpssecret", "cfgftpsecret", "cfgsockssecret",
				"envhttpsecret", "envhttpssecret", "envftpsecret", "envsockssecret",
				callerConfDir,
			} {
				require.NotContains(t, line, secret, "docker %s leaked %q", rec.Sub, secret)
			}
		}

		for _, op := range []string{"run", "inspect", "rm", "events"} {
			require.True(t, seen[op], "expected docker %s invocation; log:\n%s", op, string(rawLog))
		}
		// Isolated config directories must be cleaned up after Close() and OOMKilled().
		for dir := range cfgDirs {
			_, statErr := os.Stat(dir)
			require.ErrorIs(t, statErr, os.ErrNotExist, "isolated docker config dir %s was not cleaned up", dir)
		}
	}

	t.Run("default_docker_starter", func(t *testing.T) {
		runVariant(t, Docker{RequireRuntime: RuntimeRunc})
	})

	t.Run("local_only_docker_starter", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_CONTEXT", "")
		t.Setenv("DOCKER_CONFIG", callerConfDir)
		local, err := (Docker{RequireRuntime: RuntimeRunc}).resolveLocal()
		require.NoError(t, err)
		runVariant(t, local)
	})

	t.Run("home_dot_docker_config_fallback_isolated", func(t *testing.T) {
		fakeHome := t.TempDir()
		dotDocker := filepath.Join(fakeHome, ".docker")
		require.NoError(t, os.MkdirAll(dotDocker, 0700))
		writeDockerContextMeta(t, dotDocker, "local-ctx", "unix://"+localSock)
		require.NoError(t, os.WriteFile(filepath.Join(dotDocker, "config.json"), []byte(callerConfigJSON), 0600))

		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "home-fallback.jsonl")
		fakeDocker := fmt.Sprintf(`#!/bin/sh
cfg_arg=""
host_arg=""
sub=""
until_seen=""
cname=""
for a in "$@"; do
  case "$a" in
    --config=*) cfg_arg="${a#--config=}" ;;
    --host=*) host_arg="${a#--host=}" ;;
    --until) until_seen=1 ;;
    container=*) cname="${a#container=}" ;;
    run|inspect|rm|events|version|image|info)
      if [ -z "$sub" ]; then sub="$a"; fi
      ;;
  esac
done
python3 - %q "$sub" "$host_arg" "$cfg_arg" <<'PY'
import json, os, sys
log_path, sub, host_arg, cfg_arg = sys.argv[1:5]
cfg_content = open(os.path.join(cfg_arg, "config.json"), "r", encoding="utf-8").read() if cfg_arg else None
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps({"sub": sub, "host_arg": host_arg, "cfg_arg": cfg_arg, "cfg_content": cfg_content, "docker_config": os.environ.get("DOCKER_CONFIG", "")}) + "\n")
PY
case "$sub" in
  version|image) echo "linux/%s"; exit 0 ;;
  run) cat >/dev/null; exit 1 ;;
  inspect) echo "true runc %s"; exit 0 ;;
  events) echo start; exit 0 ;;
  *) exit 0 ;;
esac
`, logFile, runtime.GOARCH, image)
		require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0755))

		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("HOME", fakeHome)
		t.Setenv("DOCKER_CONFIG", "")
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_CONTEXT", "")

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		inst, err := (Docker{RequireRuntime: RuntimeRunc}).Start(ctx, Isolation{
			Runtime:  runcForTest,
			Image:    image,
			Lease:    2 * time.Second,
			Grace:    500 * time.Millisecond,
			Deadline: time.Now().Add(5 * time.Second),
		})
		require.NoError(t, err)
		_ = inst.Close()

		raw, err := os.ReadFile(logFile)
		require.NoError(t, err)
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var rec struct {
				Sub          string  `json:"sub"`
				HostArg      string  `json:"host_arg"`
				CfgArg       string  `json:"cfg_arg"`
				CfgContent   *string `json:"cfg_content"`
				DockerConfig string  `json:"docker_config"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &rec))
			require.Equal(t, "unix://"+localSock, rec.HostArg)
			require.NotEmpty(t, rec.CfgArg)
			require.NotEqual(t, dotDocker, rec.CfgArg)
			require.Equal(t, rec.CfgArg, rec.DockerConfig)
			require.NotNil(t, rec.CfgContent)
			require.Equal(t, "{}\n", *rec.CfgContent)
			require.NotContains(t, line, "cfghttpsecret")
		}
	})
}
