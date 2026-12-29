package agenttether_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func thirdPartyPolicyJSON(id, digest string) []byte {
	return []byte(fmt.Sprintf(`{
  "id": %q,
  "version": "1.0.0",
  "sha256": %q,
  "sha256_by_arch": {"arm64": %q, "amd64": %q},
  "executable": "/opt/custom-cli",
  "path": "/v1/messages",
  "query": "",
  "credential": "Authorization",
  "value": "Bearer placeholder",
  "args": ["--batch"],
  "env": ["CUSTOM_OFFLINE=1"],
  "disabled": [],
  "discard": [],
  "prefix": "mcp__tools__"
}`, id, digest, digest, digest))
}

// archPolicyDigest mirrors the architecture-bound registry digest for the host
// architecture.
func archPolicyDigest(raw []byte, binHash string) string {
	h := sha256.New()
	h.Write([]byte("arch:" + runtime.GOARCH + "\nbin:" + binHash + "\n"))
	h.Write(raw)
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

func TestRegistryBuiltinsAndUnknown(t *testing.T) {
	reg := tether.NewRegistry()
	require.Equal(t, []string{"claude", "claude-code", "codex", "codex-code"}, reg.IDs())
	for _, id := range []string{"claude", "claude-code", "codex", "codex-code"} {
		wantPolicy, wantDigest, err := tether.LoadPolicyForArch(id, "arm64")
		require.NoError(t, err)
		gotPolicy, gotDigest, err := reg.LoadForArch(id, "arm64")
		require.NoError(t, err)
		require.Equal(t, wantPolicy, gotPolicy)
		require.Equal(t, wantDigest, gotDigest)
	}
	_, _, err := reg.Load("unknown-profile")
	require.ErrorIs(t, err, tether.ErrConfig)
	_, _, err = tether.LoadPolicy("unknown-profile")
	require.ErrorIs(t, err, tether.ErrConfig)
}

func TestRegistryRegisterFS(t *testing.T) {
	binHash := strings.Repeat("a", 64)
	raw := thirdPartyPolicyJSON("custom-fs", binHash)
	fsys := fstest.MapFS{
		"custom-fs.json": &fstest.MapFile{Data: raw},
	}
	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterFS(fsys))
	p, digest, err := reg.Load("custom-fs")
	require.NoError(t, err)
	require.Equal(t, "custom-fs", p.ID)
	require.Equal(t, "1.0.0", p.Version)
	require.Equal(t, binHash, p.SHA256)
	require.Equal(t, archPolicyDigest(raw, binHash), digest)
	require.Equal(t, []string{"claude", "claude-code", "codex", "codex-code", "custom-fs"}, reg.IDs())

	// Returned policy slices are cloned.
	p.Args[0] = "mutated"
	p2, _, err := reg.Load("custom-fs")
	require.NoError(t, err)
	require.Equal(t, []string{"--batch"}, p2.Args)
}

func TestRegistryRegisterDir(t *testing.T) {
	dir := t.TempDir()
	binHash := strings.Repeat("b", 64)
	raw := thirdPartyPolicyJSON("custom-dir", binHash)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom-dir.json"), raw, 0600))

	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterDir(dir))
	p, digest, err := reg.Load("custom-dir")
	require.NoError(t, err)
	require.Equal(t, "custom-dir", p.ID)
	require.Equal(t, archPolicyDigest(raw, binHash), digest)

	// Missing directory fails with ErrConfig.
	require.ErrorIs(t, reg.RegisterDir(filepath.Join(dir, "missing")), tether.ErrConfig)
}

func TestRegistryRegisterPolicyValue(t *testing.T) {
	var reg tether.Registry // zero-value empty registry
	require.Empty(t, reg.IDs())
	p := tether.Policy{
		ID:           "custom-mem",
		Version:      "2.3.4",
		SHA256:       strings.Repeat("c", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("c", 64)},
		Executable:   "/opt/mem-cli",
		Path:         "/v1/chat",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Args:         []string{"--run"},
	}
	require.NoError(t, reg.RegisterPolicy(p))
	p.Args[0] = "caller-mutated"

	got, digest, err := reg.Load("custom-mem")
	require.NoError(t, err)
	require.Equal(t, "custom-mem", got.ID)
	require.Equal(t, []string{"--run"}, got.Args)
	require.Regexp(t, `^sha256:[a-f0-9]{64}$`, digest)
	// Built-ins are not present in a zero-value registry.
	_, _, err = reg.Load("claude")
	require.ErrorIs(t, err, tether.ErrConfig)
}

func TestRegistryRejectsInvalidAndAtomicBatch(t *testing.T) {
	validHash := strings.Repeat("d", 64)

	t.Run("unknown_json_field", func(t *testing.T) {
		reg := tether.NewRegistry()
		fsys := fstest.MapFS{
			"bad.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"id":"bad","sha256":%q,"extra":true}`, validHash))},
		}
		require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrUnknown)
	})

	t.Run("duplicate_json_key", func(t *testing.T) {
		reg := tether.NewRegistry()
		fsys := fstest.MapFS{
			"bad.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"id":"bad","id":"bad","sha256":%q}`, validHash))},
		}
		require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrDuplicate)
	})

	t.Run("unpinned_digest", func(t *testing.T) {
		reg := tether.NewRegistry()
		require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{ID: "bad", SHA256: "not-a-sha256"}), tether.ErrConfig)
	})

	t.Run("id_filename_mismatch", func(t *testing.T) {
		reg := tether.NewRegistry()
		fsys := fstest.MapFS{
			"wrong.json": &fstest.MapFile{Data: thirdPartyPolicyJSON("right", validHash)},
		}
		require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrConfig)
	})

	t.Run("duplicate_id_and_atomic_batch", func(t *testing.T) {
		reg := tether.NewRegistry()
		fsys := fstest.MapFS{
			"good.json":   &fstest.MapFile{Data: thirdPartyPolicyJSON("good", validHash)},
			"claude.json": &fstest.MapFile{Data: thirdPartyPolicyJSON("claude", validHash)},
		}
		require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrConfig)
		// "good" must not have been registered because the batch failed atomically.
		_, _, err := reg.Load("good")
		require.ErrorIs(t, err, tether.ErrConfig)
	})

	t.Run("invalid_id_characters", func(t *testing.T) {
		reg := tether.NewRegistry()
		require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{ID: "../escape", SHA256: validHash}), tether.ErrConfig)
		require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{ID: "a..b", SHA256: validHash}), tether.ErrConfig)
		require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{ID: "", SHA256: validHash}), tether.ErrConfig)
	})

	t.Run("invalid_version_characters", func(t *testing.T) {
		reg := tether.NewRegistry()
		for _, badVer := range []string{"../escape", "1.0/../../evil", `1.0\..\..\evil`, "..", ".", "1..2", "1.0 evil"} {
			require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{ID: "ver-test", Version: badVer, SHA256: validHash}), tether.ErrConfig, "RegisterPolicy should reject version %q", badVer)
			require.ErrorIs(t, reg.RegisterFixture(tether.Fixture{Profile: "ver-test", Version: badVer}), tether.ErrConfig, "RegisterFixture should reject version %q", badVer)
			require.ErrorIs(t, reg.SetFixture(tether.Fixture{Profile: "ver-test", Version: badVer}), tether.ErrConfig, "SetFixture should reject version %q", badVer)
			_, err := reg.LoadFixture("ver-test", badVer)
			require.ErrorIs(t, err, tether.ErrConfig, "LoadFixture should reject version %q", badVer)
			require.ErrorIs(t, reg.RegisterModelFixture("ver-test", badVer, "m", tether.ModelFixture{}), tether.ErrConfig, "RegisterModelFixture should reject version %q", badVer)
		}
		fsys := fstest.MapFS{
			"badver.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"id":"badver","version":"../escape","sha256":%q}`, validHash))},
		}
		require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrConfig)
	})

	t.Run("empty_fs_or_nil", func(t *testing.T) {
		reg := tether.NewRegistry()
		require.ErrorIs(t, reg.RegisterFS(nil), tether.ErrConfig)
		require.ErrorIs(t, reg.RegisterFS(fstest.MapFS{}), tether.ErrConfig)
	})

	t.Run("unsupported_or_empty_credential_header", func(t *testing.T) {
		reg := tether.NewRegistry()
		for _, badHeader := range []string{"", "X-Custom-Key", "Proxy-Authorization", "authorization", "x-api-key", "Api-Key"} {
			require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{
				ID:           "bad-cred",
				SHA256:       validHash,
				SHA256ByArch: map[string]string{"amd64": validHash},
				Credential:   badHeader,
				Value:        "placeholder",
			}), tether.ErrConfig, "RegisterPolicy should reject credential header %q", badHeader)
			fsys := fstest.MapFS{
				"bad-cred.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"id":"bad-cred","sha256":%q,"credential":%q,"value":"placeholder"}`, validHash, badHeader))},
			}
			require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrConfig, "RegisterFS should reject credential header %q", badHeader)
		}
		for _, badVal := range []string{"", "   ", "bad\r\nvalue", "bad\x00value"} {
			require.ErrorIs(t, reg.RegisterPolicy(tether.Policy{
				ID:           "bad-val",
				SHA256:       validHash,
				SHA256ByArch: map[string]string{"amd64": validHash},
				Credential:   "X-Api-Key",
				Value:        badVal,
			}), tether.ErrConfig, "RegisterPolicy should reject credential value %q", badVal)
			valJSON, err := json.Marshal(badVal)
			require.NoError(t, err)
			fsys := fstest.MapFS{
				"bad-val.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"id":"bad-val","sha256":%q,"credential":"Authorization","value":%s}`, validHash, valJSON))},
			}
			require.ErrorIs(t, reg.RegisterFS(fsys), tether.ErrConfig, "RegisterFS should reject credential value %q", badVal)
		}
		require.True(t, tether.ValidCredentialHeader("Authorization"))
		require.True(t, tether.ValidCredentialHeader("X-Api-Key"))
		require.False(t, tether.ValidCredentialHeader("Proxy-Authorization"))
		require.False(t, tether.ValidCredentialHeader("X-Custom-Key"))
		require.False(t, tether.ValidCredentialHeader("authorization"))
	})
}
