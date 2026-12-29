package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestRecordSubcommandValidation(t *testing.T) {
	var out bytes.Buffer
	// Missing profile and image must fail with ErrConfig.
	err := execute(t.Context(), []string{"record"}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)

	// Unknown profile must fail with ErrConfig.
	err = execute(t.Context(), []string{
		"record",
		"--profile", "nonexistent",
		"--image", "sha256:" + strings.Repeat("a", 64),
		"--out", filepath.Join(t.TempDir(), "out.json"),
	}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)

	// Invalid image digest must fail with ErrConfig.
	err = execute(t.Context(), []string{
		"record",
		"--profile", "claude",
		"--image", "not-a-digest",
		"--out", filepath.Join(t.TempDir(), "out.json"),
	}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)

	// Ensure --out file was not created on error.
	missing := filepath.Join(t.TempDir(), "should-not-exist.json")
	_ = execute(t.Context(), []string{"record", "--profile", "claude", "--image", "bad", "--out", missing}, strings.NewReader(""), &out)
	_, statErr := os.Stat(missing)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Remote Docker daemon configuration must be refused before launching a container.
	t.Setenv("DOCKER_HOST", "tcp://10.0.0.5:2376")
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	err = execute(t.Context(), []string{
		"record",
		"--profile", "claude",
		"--image", "sha256:" + strings.Repeat("a", 64),
		"--out", filepath.Join(t.TempDir(), "remote-out.json"),
	}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)
}

func TestRecordRejectsSymlinkDestAndParent(t *testing.T) {
	work := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.json")
	orig := []byte(`{"profile":"claude","version":"2.8.0","codec":"claude"}` + "\n")
	require.NoError(t, os.WriteFile(outsideFile, orig, 0600))

	symlinkFile := filepath.Join(work, "claude-2.8.0.json")
	require.NoError(t, os.Symlink(outsideFile, symlinkFile))

	symlinkDir := filepath.Join(work, "fixtures-link")
	require.NoError(t, os.Symlink(outsideDir, symlinkDir))

	fix := tether.Fixture{Profile: "claude", Version: "2.8.0", Codec: "claude", SDKIdentity: "updated"}
	formatted, err := tether.FormatFixture(fix)
	require.NoError(t, err)

	var out bytes.Buffer
	err = publishRecordOutputs(symlinkFile, "", fix, formatted, nil, &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	got, readErr := os.ReadFile(outsideFile)
	require.NoError(t, readErr)
	require.Equal(t, orig, got, "symlinked destination target must remain untouched")

	out.Reset()
	err = publishRecordOutputs(filepath.Join(symlinkDir, "new.json"), "", fix, formatted, nil, &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	_, statErr := os.Stat(filepath.Join(outsideDir, "new.json"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "symlinked parent directory must not receive output")

	// Intermediate symlink in an absolute path with an existing real subdirectory beneath it must also be rejected.
	nestedReal := filepath.Join(outsideDir, "nested")
	require.NoError(t, os.MkdirAll(nestedReal, 0755))
	out.Reset()
	err = publishRecordOutputs(filepath.Join(symlinkDir, "nested", "new.json"), "", fix, formatted, nil, &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	_, statErr = os.Stat(filepath.Join(nestedReal, "new.json"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "intermediate symlink in absolute path must not receive output")
}

func TestRecordLoadsBaseFixtureFromFixturesDirOverEmbedded(t *testing.T) {
	p, _, err := tether.LoadPolicy("claude")
	require.NoError(t, err)
	embedded, err := tether.LoadFixture("claude", p.Version)
	require.NoError(t, err)

	// Write a modified copy of the embedded fixture into a separate --fixtures-dir.
	dir := t.TempDir()
	custom := embedded
	custom.Models = map[string]tether.ModelFixture{
		"claude-custom-disk": {Reminder: "<system-reminder>disk-base</system-reminder>"},
	}
	formatted, err := tether.FormatFixture(custom)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, p.ID+"-"+p.Version+".json"), formatted, 0600))

	reg := tether.NewRegistry()
	base, err := loadRecordBase(reg, dir, "", p.ID, p.Version)
	require.NoError(t, err)
	require.NotNil(t, base)
	require.Equal(t, "<system-reminder>disk-base</system-reminder>", base.Models["claude-custom-disk"].Reminder)

	// Missing fixture file for a new version in a valid --fixtures-dir returns nil base without error.
	emptyBase, err := loadRecordBase(reg, dir, "", p.ID, "9.9.9")
	require.NoError(t, err)
	require.Nil(t, emptyBase)

	// Non-existent --fixtures-dir returns ErrConfig.
	_, err = loadRecordBase(reg, filepath.Join(dir, "missing"), "", p.ID, p.Version)
	require.ErrorIs(t, err, tether.ErrConfig)

	// Existing destination file on disk is loaded as base when --fixtures-dir is omitted.
	destFile := filepath.Join(dir, p.ID+"-"+p.Version+".json")
	baseFromDest, err := loadRecordBase(reg, "", destFile, p.ID, p.Version)
	require.NoError(t, err)
	require.NotNil(t, baseFromDest)
	require.Equal(t, "<system-reminder>disk-base</system-reminder>", baseFromDest.Models["claude-custom-disk"].Reminder)

	// --profiles-dir containing a built-in profile ID loads cleanly without colliding with embedded built-ins.
	profDir := t.TempDir()
	profJSON := `{"id":"claude","version":"2.9.9","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude.json"), []byte(profJSON), 0600))
	_, loadedP, err := loadRecordRegistry(profDir, "claude")
	require.NoError(t, err)
	require.Equal(t, "2.9.9", loadedP.Version)
}

func TestRecordRejectsUnsafeVersionComponents(t *testing.T) {
	// Place a valid fixture JSON at a parent traversal target outside fixturesDir.
	parent := t.TempDir()
	fixturesDir := filepath.Join(parent, "fixtures")
	require.NoError(t, os.MkdirAll(fixturesDir, 0755))

	traversalVersion := "../../escape"
	targetPath := filepath.Join(fixturesDir, "claude-"+traversalVersion+".json")
	require.NoError(t, os.MkdirAll(filepath.Dir(targetPath), 0755))
	require.NoError(t, os.WriteFile(targetPath, []byte(`{"profile":"claude","version":"../../escape","codec":"claude"}`), 0600))

	reg := tether.NewRegistry()
	for _, badVer := range []string{"", ".", "..", "../escape", "../../escape", `1.0\..\..\evil`, "1..2", "1.0 bad"} {
		_, err := loadRecordBase(reg, fixturesDir, "", "claude", badVer)
		require.ErrorIs(t, err, tether.ErrConfig, "loadRecordBase must reject unsafe version %q", badVer)
	}
	for _, badProfile := range []string{"", ".", "..", "../escape", "a..b"} {
		_, err := loadRecordBase(reg, fixturesDir, "", badProfile, "1.0.0")
		require.ErrorIs(t, err, tether.ErrConfig, "loadRecordBase must reject unsafe profile %q", badProfile)
	}

	// executeRecord must reject a profile with an unsafe or empty version before constructing dest.
	for _, ver := range []string{"", "../escape", "1.0/../../evil"} {
		profDir := t.TempDir()
		profJSON := `{"id":"custom","version":"` + ver + `","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
		require.NoError(t, os.WriteFile(filepath.Join(profDir, "custom.json"), []byte(profJSON), 0600))
		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"record",
			"--profile", "custom",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("a", 64),
		}, strings.NewReader(""), &out)
		require.ErrorIs(t, err, tether.ErrConfig, "executeRecord must reject unsafe version %q", ver)
	}
}

func TestRecordPrintDefaultModel(t *testing.T) {
	for _, profile := range []string{"claude", "codex"} {
		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"record",
			"--profile", profile,
			"--print-default-model",
		}, strings.NewReader(""), &out)
		require.NoError(t, err)
		require.Equal(t, tether.DefaultRecordModel(profile)+"\n", out.String())
	}

	// Custom profile resolves through its codec name.
	profDir := t.TempDir()
	profJSON := `{"id":"custom-codex","version":"0.200.0","codec":"codex","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/codex","path":"/v1/responses","query":"","credential":"Authorization","value":"Bearer placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":""}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "custom-codex.json"), []byte(profJSON), 0600))
	var customOut bytes.Buffer
	err := execute(t.Context(), []string{
		"record",
		"--profile", "custom-codex",
		"--profiles-dir", profDir,
		"--print-default-model",
	}, strings.NewReader(""), &customOut)
	require.NoError(t, err)
	require.Equal(t, tether.DefaultRecordModel("codex")+"\n", customOut.String())

	// Unknown profile must fail closed.
	var badOut bytes.Buffer
	err = execute(t.Context(), []string{
		"record",
		"--profile", "nonexistent",
		"--print-default-model",
	}, strings.NewReader(""), &badOut)
	require.ErrorIs(t, err, tether.ErrConfig)
	require.Empty(t, badOut.String())
}

func TestRecordRejectsFixtureIdentityCollision(t *testing.T) {
	// Both (a-b, c) and (a, b-c) are valid profile/version pairs sharing a-b-c.json.
	require.True(t, tether.ValidProfileID("a-b"))
	require.True(t, tether.ValidVersion("c"))
	require.True(t, tether.ValidProfileID("a"))
	require.True(t, tether.ValidVersion("b-c"))

	abFix := tether.Fixture{
		Profile: "a-b",
		Version: "c",
		Codec:   "claude",
	}
	abBytes, err := tether.FormatFixture(abFix)
	require.NoError(t, err)

	dir := t.TempDir()
	collidingDest := filepath.Join(dir, "a-b-c.json")
	require.NoError(t, os.WriteFile(collidingDest, abBytes, 0600))

	reg := tether.NewRegistry()

	// 1. loadRecordBase must reject a mismatched destination fixture when --fixtures-dir is omitted.
	_, err = loadRecordBase(reg, "", collidingDest, "a", "b-c")
	require.ErrorIs(t, err, tether.ErrConfig)

	// 2. loadRecordBase must STILL reject a mismatched destination fixture even when --fixtures-dir is provided.
	emptyFixturesDir := t.TempDir()
	_, err = loadRecordBase(reg, emptyFixturesDir, collidingDest, "a", "b-c")
	require.ErrorIs(t, err, tether.ErrConfig)

	// 3. loadRecordBase must reject a mismatched base file inside --fixtures-dir.
	_, err = loadRecordBase(reg, dir, "", "a", "b-c")
	require.ErrorIs(t, err, tether.ErrConfig)

	// 4. executeRecord must reject a mismatched --out destination before launching a container and leave it untouched.
	profDir := t.TempDir()
	profA := `{"id":"a","version":"b-c","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "a.json"), []byte(profA), 0600))

	var out bytes.Buffer
	err = execute(t.Context(), []string{
		"record",
		"--profile", "a",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--out", collidingDest,
	}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	gotDest, err := os.ReadFile(collidingDest)
	require.NoError(t, err)
	require.Equal(t, abBytes, gotDest, "colliding destination fixture must remain untouched")

	// 5. Default destination path profiles/fixtures/a-b-c.json must also reject collision without overwriting.
	workDir := t.TempDir()
	defaultDest := filepath.Join(workDir, "profiles", "fixtures", "a-b-c.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(defaultDest), 0755))
	require.NoError(t, os.WriteFile(defaultDest, abBytes, 0600))
	t.Chdir(workDir)
	out.Reset()
	err = execute(t.Context(), []string{
		"record",
		"--profile", "a",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
	}, strings.NewReader(""), &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	gotDefault, err := os.ReadFile(defaultDest)
	require.NoError(t, err)
	require.Equal(t, abBytes, gotDefault, "default colliding fixture path must remain untouched")

	// 6. Replacement guard (publishRecordOutputs) must reject identity mismatch right before os.Rename and clean up temps.
	abcFix := tether.Fixture{
		Profile: "a",
		Version: "b-c",
		Codec:   "claude",
	}
	abcBytes, err := tether.FormatFixture(abcFix)
	require.NoError(t, err)
	out.Reset()
	err = publishRecordOutputs(collidingDest, "", abcFix, abcBytes, nil, &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	require.Empty(t, out.String(), "publishRecordOutputs must not write output on rejection")
	gotDest, err = os.ReadFile(collidingDest)
	require.NoError(t, err)
	require.Equal(t, abBytes, gotDest, "publishRecordOutputs must not overwrite mismatched destination fixture")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "publishRecordOutputs must not leave temporary files behind on rejection")

	// 7. publishRecordOutputs must allow replacing a fixture whose identity matches.
	abUpdated := abFix
	abUpdated.SDKIdentity = "updated-sdk"
	abUpdatedBytes, err := tether.FormatFixture(abUpdated)
	require.NoError(t, err)
	out.Reset()
	require.NoError(t, publishRecordOutputs(collidingDest, "", abUpdated, abUpdatedBytes, nil, &out))
	require.Equal(t, collidingDest+"\n", out.String())
	gotDest, err = os.ReadFile(collidingDest)
	require.NoError(t, err)
	require.Equal(t, abUpdatedBytes, gotDest)
}

type recordTestPipeInstance struct{ net.Conn }

func (recordTestPipeInstance) Name() string                                 { return "record-cli-test" }
func (recordTestPipeInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type recordTestStarterFunc func(context.Context, tether.Isolation) (tether.Instance, error)

func (f recordTestStarterFunc) Start(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
	return f(ctx, iso)
}

func makeClaudeRecordCLIStarter(t *testing.T, billing, sdk, env, reminder, counter, date string) tether.Starter {
	t.Helper()
	return recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			dec := json.NewDecoder(b)
			var start tether.Start
			if err := dec.Decode(&start); err != nil {
				return
			}
			makeBody := func(withHistory bool) json.RawMessage {
				tools := []map[string]any{{
					"name":         "mcp__tools__lookup",
					"description":  start.Input.Tools[0].Description,
					"input_schema": json.RawMessage(start.Input.Tools[0].Schema),
				}}
				msgs := []map[string]any{{
					"role": "user",
					"content": []map[string]any{
						{"type": "text", "text": env},
						{"type": "text", "text": reminder},
						{"type": "text", "text": counter},
						{"type": "text", "text": date},
						{"type": "text", "text": start.Input.Parts[0]},
					},
				}}
				if withHistory {
					msgs = append(msgs,
						map[string]any{"role": "assistant", "content": []map[string]any{
							{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": map[string]any{"query": "test"}},
						}},
						map[string]any{"role": "user", "content": []map[string]any{
							{"type": "tool_result", "tool_use_id": "call_1", "content": []map[string]any{
								{"type": "text", "text": "synthetic-result\n"},
								{"type": "text", "text": counter},
							}},
						}},
					)
				}
				rawBody, _ := json.Marshal(map[string]any{
					"model":      start.Input.Model,
					"max_tokens": 8192,
					"stream":     true,
					"thinking":   map[string]any{"type": "disabled"},
					"system": []map[string]any{
						{"type": "text", "text": billing},
						{"type": "text", "text": sdk},
						{"type": "text", "text": start.Input.Instructions},
					},
					"tools":    tools,
					"messages": msgs,
				})
				return rawBody
			}
			f1, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/messages", Query: "beta", Body: makeBody(false)})
			_, _ = fmt.Fprintln(b, string(f1))
			var resp1 tether.Response
			if err := dec.Decode(&resp1); err != nil || resp1.Kind != "reply" {
				return
			}
			f2, _ := json.Marshal(tether.Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"query":"test"}`)})
			_, _ = fmt.Fprintln(b, string(f2))
			var resp2 tether.Response
			if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
				return
			}
			f3, _ := json.Marshal(tether.Event{Kind: "infer", ID: 3, Route: "/v1/messages", Query: "beta", Body: makeBody(true)})
			_, _ = fmt.Fprintln(b, string(f3))
			var resp3 tether.Response
			if err := dec.Decode(&resp3); err != nil || resp3.Kind != "reply" {
				return
			}
			code := 0
			sent := false
			exitF, _ := json.Marshal(tether.Event{Kind: "exited", Reason: "cli_exit", Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
			_, _ = fmt.Fprintln(b, string(exitF))
		}()
		return recordTestPipeInstance{a}, nil
	})
}

func TestRecordCLISavesAndReverifiesPriorSessionAcrossInvocations(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-cli","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-cli.json"), []byte(profJSON), 0600))

	work := t.TempDir()
	dest := filepath.Join(work, "claude-cli-2.8.0.json")
	sess1Path := filepath.Join(work, "session-default.json")
	sess2Path := filepath.Join(work, "session-alt.json")

	billing1 := "x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;"
	billing2 := "x-anthropic-billing-header: cc_version=2.8.0.bbb222; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env1 := "OS Version: Linux 6.14.0\nEnv: shared"
	env2 := "OS Version: Linux 6.15.0\nEnv: opus-specific"
	rem1 := "<system-reminder>Sonnet 4.6.</system-reminder>"
	rem2 := "<system-reminder>Opus 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"

	// 1. First CLI invocation records default model and saves its capture session.
	var out1 bytes.Buffer
	app1 := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing1, sdk, env1, rem1, counter, date)}
	err := executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-cli",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", dest,
		"--save-session", sess1Path,
	}, strings.NewReader(""), &out1, app1)
	require.NoError(t, err)

	sess1, err := tether.LoadRecordedSessionFile(sess1Path)
	require.NoError(t, err)
	require.Equal(t, "claude-cli", sess1.Profile)
	require.Equal(t, "2.8.0", sess1.Version)
	require.Len(t, sess1.Captures, 2)

	// 2. Second CLI invocation merges alternate model, reverifies saved session 1, and saves session 2.
	var out2 bytes.Buffer
	app2 := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing2, sdk, env2, rem2, counter, date)}
	err = executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-cli",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-opus-4-6",
		"--out", dest,
		"--verify-session", sess1Path,
		"--save-session", sess2Path,
	}, strings.NewReader(""), &out2, app2)
	require.NoError(t, err)

	sess2, err := tether.LoadRecordedSessionFile(sess2Path)
	require.NoError(t, err)
	require.Equal(t, "claude-opus-4-6", sess2.Model)
	require.Len(t, sess2.Captures, 2)

	merged, err := tether.LoadFixtureFile(dest)
	require.NoError(t, err)
	require.Equal(t, rem1, merged.Models["claude-sonnet-4-6"].Reminder)
	require.Equal(t, rem2, merged.Models["claude-opus-4-6"].Reminder)

	reg, pol, err := loadRecordRegistry(profDir, "claude-cli")
	require.NoError(t, err)
	_ = reg
	require.NoError(t, tether.VerifyFixtureSessions(pol, merged, []tether.RecordedSession{sess1, sess2}))

	// 3. If a prior saved session fails reverification against the new merge, CLI fails closed without overwriting dest or writing --save-session.
	badPrior := sess1
	badPrior.Captures = append([]tether.RecordedRequest(nil), sess1.Captures...)
	badPrior.Captures[0].Body = json.RawMessage(strings.ReplaceAll(string(sess1.Captures[0].Body), "Sonnet 4.6.", "Tampered prior reminder."))
	require.NotEqual(t, string(sess1.Captures[0].Body), string(badPrior.Captures[0].Body))
	badPriorBytes, err := tether.FormatRecordedSession(badPrior)
	require.NoError(t, err)
	badPriorPath := filepath.Join(work, "bad-prior.json")
	require.NoError(t, os.WriteFile(badPriorPath, badPriorBytes, 0600))

	beforeDest, err := os.ReadFile(dest)
	require.NoError(t, err)
	badSavePath := filepath.Join(work, "should-not-write-session.json")
	var out3 bytes.Buffer
	app3 := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing2, sdk, env2, "<system-reminder>Opus updated.</system-reminder>", counter, date)}
	err = executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-cli",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-opus-4-6",
		"--out", dest,
		"--verify-session", badPriorPath,
		"--save-session", badSavePath,
	}, strings.NewReader(""), &out3, app3)
	require.Error(t, err)
	afterDest, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, beforeDest, afterDest, "failed prior-session reverification must not overwrite destination fixture")
	_, statErr := os.Stat(badSavePath)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// 4. Reject invalid --save-session / --verify-session configurations before launching a container.
	wrongProfileSess := sess1
	wrongProfileSess.Profile = "other-profile"
	wrongBytes, err := tether.FormatRecordedSession(wrongProfileSess)
	require.NoError(t, err)
	wrongPath := filepath.Join(work, "wrong-profile.json")
	require.NoError(t, os.WriteFile(wrongPath, wrongBytes, 0600))

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"save_stdout", []string{"--out", dest, "--save-session", "-"}},
		{"out_stdout_with_save_session", []string{"--out", "-", "--save-session", filepath.Join(work, "stdout-session.json")}},
		{"save_same_as_out", []string{"--out", dest, "--save-session", dest}},
		{"verify_missing", []string{"--out", dest, "--verify-session", filepath.Join(work, "does-not-exist.json")}},
		{"verify_wrong_profile", []string{"--out", dest, "--verify-session", wrongPath}},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			called := false
			app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
				called = true
				return nil, tether.ErrSandbox
			})}
			args := append([]string{
				"record",
				"--profile", "claude-cli",
				"--profiles-dir", profDir,
				"--image", "sha256:" + strings.Repeat("b", 64),
			}, tc.args...)
			var out bytes.Buffer
			err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
			require.Error(t, err)
			require.False(t, called, "invalid session flag must fail before starting sandbox")
		})
	}
}

func TestRecordRejectsOutputAliasesAndStagesBothOutputs(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-alias","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-alias.json"), []byte(profJSON), 0600))

	work := t.TempDir()
	t.Chdir(work)

	realDir := filepath.Join(work, "real")
	require.NoError(t, os.MkdirAll(realDir, 0755))
	linkDir := filepath.Join(work, "link")
	require.NoError(t, os.Symlink(realDir, linkDir))
	danglingDir := filepath.Join(work, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(work, "future"), danglingDir))

	existingDest := filepath.Join(realDir, "existing.json")
	existingFix := tether.Fixture{Profile: "claude-alias", Version: "2.8.0", Codec: "claude"}
	existingBytes, err := tether.FormatFixture(existingFix)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(existingDest, existingBytes, 0600))

	symlinkToExisting := filepath.Join(work, "symlink-to-existing.json")
	require.NoError(t, os.Symlink(existingDest, symlinkToExisting))

	hardlinkBase := filepath.Join(realDir, "existing-hardlink-base.json")
	require.NoError(t, os.WriteFile(hardlinkBase, existingBytes, 0600))
	hardlinkToExisting := filepath.Join(work, "hardlink-to-existing.json")
	require.NoError(t, os.Link(hardlinkBase, hardlinkToExisting))

	danglingFileLink := filepath.Join(work, "dangling-file.json")
	futureFile := filepath.Join(realDir, "not-yet-created.json")
	require.NoError(t, os.Symlink(futureFile, danglingFileLink))

	aliasCases := []struct {
		name string
		out  string
		save string
	}{
		{"relative_and_absolute", filepath.Join("real", "existing.json"), existingDest},
		{"absolute_and_relative", existingDest, filepath.Join("real", "existing.json")},
		{"default_out_and_absolute", "", filepath.Join(work, "profiles", "fixtures", "claude-alias-2.8.0.json")},
		{"symlink_dir_existing", existingDest, filepath.Join(linkDir, "existing.json")},
		{"symlink_dir_new_file", filepath.Join(realDir, "new.json"), filepath.Join(linkDir, "new.json")},
		{"symlink_dir_missing_subdir", filepath.Join(realDir, "sub", "new.json"), filepath.Join(linkDir, "sub", "new.json")},
		{"dangling_symlink_dir", filepath.Join(work, "future", "new.json"), filepath.Join(danglingDir, "new.json")},
		{"file_symlink_alias", existingDest, symlinkToExisting},
		{"file_hardlink_alias", hardlinkBase, hardlinkToExisting},
		{"dangling_file_symlink_alias", futureFile, danglingFileLink},
	}

	for _, tc := range aliasCases {
		t.Run("alias_"+tc.name, func(t *testing.T) {
			called := false
			app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
				called = true
				return nil, tether.ErrSandbox
			})}
			args := []string{
				"record",
				"--profile", "claude-alias",
				"--profiles-dir", profDir,
				"--image", "sha256:" + strings.Repeat("b", 64),
				"--save-session", tc.save,
			}
			if tc.out != "" {
				args = append(args, "--out", tc.out)
			}
			var out bytes.Buffer
			err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.False(t, called, "aliased output paths must fail before starting sandbox")
			// Existing fixture must remain untouched.
			got, readErr := os.ReadFile(existingDest)
			require.NoError(t, readErr)
			require.Equal(t, existingBytes, got)
		})
	}

	billing := "x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: shared"
	rem := "<system-reminder>Sonnet 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"

	// Staging failure on --save-session (parent is a regular file) must not publish --out.
	t.Run("save_session_staging_failure_leaves_fixture_untouched", func(t *testing.T) {
		blockerFile := filepath.Join(work, "not-a-dir")
		require.NoError(t, os.WriteFile(blockerFile, []byte("file"), 0600))
		badSession := filepath.Join(blockerFile, "session.json")
		dest := filepath.Join(work, "staging-fail-fixture.json")

		app := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, rem, counter, date)}
		var out bytes.Buffer
		err := executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-alias",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", dest,
			"--save-session", badSession,
		}, strings.NewReader(""), &out, app)
		require.Error(t, err)
		_, statErr := os.Stat(dest)
		require.ErrorIs(t, statErr, os.ErrNotExist, "fixture must not be published when session staging fails")
	})

	// Combining stdout fixture publication (--out -) with --save-session is rejected pre-flight and in publishRecordOutputs
	// so a failed session commit can never leave irreversible partial fixture bytes on stdout.
	t.Run("reject_combined_stdout_and_save_session", func(t *testing.T) {
		sessPath := filepath.Join(work, "combined-stdout-session.json")
		called := false
		app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			called = true
			return nil, tether.ErrSandbox
		})}
		var out bytes.Buffer
		err := executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-alias",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", "-",
			"--save-session", sessPath,
		}, strings.NewReader(""), &out, app)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, called, "combined --out - and --save-session must fail before launching sandbox")
		require.Empty(t, out.String())
		_, statErr := os.Stat(sessPath)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		// Direct publishRecordOutputs call must also reject combined stdout + session publication.
		out.Reset()
		err = publishRecordOutputs("-", sessPath, existingFix, existingBytes, []byte(`{}`), &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.Empty(t, out.String())
		_, statErr = os.Stat(sessPath)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		// Stdout mode without --save-session still emits the verified fixture JSON verbatim.
		out.Reset()
		appStdoutOnly := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, rem, counter, date)}
		err = executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-alias",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", "-",
		}, strings.NewReader(""), &out, appStdoutOnly)
		require.NoError(t, err)
		var decoded tether.Fixture
		require.NoError(t, tether.StrictDecode(out.Bytes(), &decoded))
		require.Equal(t, "claude-alias", decoded.Profile)
		require.Equal(t, "2.8.0", decoded.Version)
	})
}

func TestRecordValidatesSerializedOutputsBeforeReplacement(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "claude-val-2.8.0.json")
	origFix := tether.Fixture{Profile: "claude-val", Version: "2.8.0", Codec: "claude", SDKIdentity: "orig"}
	origBytes, err := tether.FormatFixture(origFix)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dest, origBytes, 0600))

	// publishRecordOutputs must reject oversized fixture bytes before replacing dest.
	oversizedFixBytes := []byte(`{"profile":"claude-val","version":"2.8.0","sdk_identity":"` + strings.Repeat("x", tether.MaxFrame) + `"}` + "\n")
	var out bytes.Buffer
	err = publishRecordOutputs(dest, "", origFix, oversizedFixBytes, nil, &out)
	require.ErrorIs(t, err, tether.ErrSize)
	require.Empty(t, out.String())
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, origBytes, got, "publishRecordOutputs must not replace dest with unloadable bytes")

	// publishRecordOutputs must also reject oversized or mismatched fixture bytes before writing to stdout.
	out.Reset()
	err = publishRecordOutputs("-", "", origFix, oversizedFixBytes, nil, &out)
	require.ErrorIs(t, err, tether.ErrSize)
	require.Empty(t, out.String(), "publishRecordOutputs must not write oversized fixture bytes to stdout")

	// publishRecordOutputs must reject invalid fixture profile/version before creating output directories.
	uncreatedParent := filepath.Join(dir, "should-not-create")
	out.Reset()
	err = publishRecordOutputs(filepath.Join(uncreatedParent, "fix.json"), "", tether.Fixture{Profile: "../bad", Version: "1.0.0"}, origBytes, nil, &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	_, statDirErr := os.Stat(uncreatedParent)
	require.ErrorIs(t, statDirErr, os.ErrNotExist)

	// publishRecordOutputs must reject unloadable session bytes before replacing either fixture or session.
	updatedFix := origFix
	updatedFix.SDKIdentity = "updated"
	updatedBytes, err := tether.FormatFixture(updatedFix)
	require.NoError(t, err)
	sessPath := filepath.Join(dir, "session.json")
	out.Reset()
	err = publishRecordOutputs(dest, sessPath, updatedFix, updatedBytes, []byte(`{"profile":"claude-val","version":"2.8.0","captures":[]}`), &out)
	require.Error(t, err)
	got, err = os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, origBytes, got, "publishRecordOutputs must not replace fixture when staged session fails loader validation")
	_, statErr := os.Stat(sessPath)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Confirm no temp files remain.
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.False(t, strings.HasPrefix(e.Name(), ".fixture-"), "leftover temp file: %s", e.Name())
		require.False(t, strings.HasPrefix(e.Name(), ".session-"), "leftover temp file: %s", e.Name())
	}
}

func TestRecordMergesFixturesDirAndDestOrRejectsConflicts(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-merge","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-merge.json"), []byte(profJSON), 0600))

	billing := "x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: shared"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"

	// Record a seed fixture containing claude-sonnet-4-6 so top-level fields are valid.
	seedWork := t.TempDir()
	seedPath := filepath.Join(seedWork, "claude-merge-2.8.0.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, "<system-reminder>Sonnet 4.6.</system-reminder>", counter, date)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-merge",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", seedPath,
	}, strings.NewReader(""), &seedOut, seedApp))

	seedFix, err := tether.LoadFixtureFile(seedPath)
	require.NoError(t, err)
	reg, _, err := loadRecordRegistry(profDir, "claude-merge")
	require.NoError(t, err)

	t.Run("empty_fixtures_dir_preserves_existing_dest_models", func(t *testing.T) {
		emptyDir := t.TempDir()
		dest := filepath.Join(t.TempDir(), "claude-merge-2.8.0.json")
		seedBytes, err := tether.FormatFixture(seedFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dest, seedBytes, 0600))

		base, err := loadRecordBase(reg, emptyDir, dest, "claude-merge", "2.8.0")
		require.NoError(t, err)
		require.NotNil(t, base)
		require.Contains(t, base.Models, "claude-sonnet-4-6")

		var out bytes.Buffer
		app := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, "<system-reminder>Opus 4.6.</system-reminder>", counter, date)}
		require.NoError(t, executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-merge",
			"--profiles-dir", profDir,
			"--fixtures-dir", emptyDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--model", "claude-opus-4-6",
			"--out", dest,
		}, strings.NewReader(""), &out, app))

		got, err := tether.LoadFixtureFile(dest)
		require.NoError(t, err)
		require.Equal(t, "<system-reminder>Sonnet 4.6.</system-reminder>", got.Models["claude-sonnet-4-6"].Reminder)
		require.Equal(t, "<system-reminder>Opus 4.6.</system-reminder>", got.Models["claude-opus-4-6"].Reminder)
	})

	t.Run("stale_fixtures_dir_merges_complementary_models_with_dest", func(t *testing.T) {
		fixDir := t.TempDir()
		dirFix := seedFix
		dirFix.Models = map[string]tether.ModelFixture{
			"claude-haiku-4-5": {Reminder: "<system-reminder>Haiku 4.5.</system-reminder>"},
		}
		dirBytes, err := tether.FormatFixture(dirFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(fixDir, "claude-merge-2.8.0.json"), dirBytes, 0600))

		dest := filepath.Join(t.TempDir(), "claude-merge-2.8.0.json")
		destBytes, err := tether.FormatFixture(seedFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dest, destBytes, 0600))

		base, err := loadRecordBase(reg, fixDir, dest, "claude-merge", "2.8.0")
		require.NoError(t, err)
		require.NotNil(t, base)
		require.Equal(t, "<system-reminder>Haiku 4.5.</system-reminder>", base.Models["claude-haiku-4-5"].Reminder)
		require.Equal(t, "<system-reminder>Sonnet 4.6.</system-reminder>", base.Models["claude-sonnet-4-6"].Reminder)

		var out bytes.Buffer
		app := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, "<system-reminder>Opus 4.6.</system-reminder>", counter, date)}
		require.NoError(t, executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-merge",
			"--profiles-dir", profDir,
			"--fixtures-dir", fixDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--model", "claude-opus-4-6",
			"--out", dest,
		}, strings.NewReader(""), &out, app))

		got, err := tether.LoadFixtureFile(dest)
		require.NoError(t, err)
		require.Equal(t, "<system-reminder>Haiku 4.5.</system-reminder>", got.Models["claude-haiku-4-5"].Reminder)
		require.Equal(t, "<system-reminder>Sonnet 4.6.</system-reminder>", got.Models["claude-sonnet-4-6"].Reminder)
		require.Equal(t, "<system-reminder>Opus 4.6.</system-reminder>", got.Models["claude-opus-4-6"].Reminder)
	})

	t.Run("conflicting_model_or_shared_fields_between_fixtures_dir_and_dest_rejected", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "claude-merge-2.8.0.json")
		destBytes, err := tether.FormatFixture(seedFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dest, destBytes, 0600))

		// Case 1: Same model has different reminder between fixtures-dir and dest.
		modelConflictDir := t.TempDir()
		conflictModelFix := seedFix
		conflictModelFix.Models = map[string]tether.ModelFixture{
			"claude-sonnet-4-6": {Reminder: "<system-reminder>Stale Sonnet.</system-reminder>"},
		}
		b1, err := tether.FormatFixture(conflictModelFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(modelConflictDir, "claude-merge-2.8.0.json"), b1, 0600))

		_, err = loadRecordBase(reg, modelConflictDir, dest, "claude-merge", "2.8.0")
		require.ErrorIs(t, err, tether.ErrConfig)

		// Case 2: Shared top-level invariant (SDKIdentity) differs between fixtures-dir and dest.
		sharedConflictDir := t.TempDir()
		conflictSharedFix := seedFix
		conflictSharedFix.SDKIdentity = "Different SDK identity"
		conflictSharedFix.Models = map[string]tether.ModelFixture{
			"claude-haiku-4-5": {Reminder: "<system-reminder>Haiku 4.5.</system-reminder>"},
		}
		b2, err := tether.FormatFixture(conflictSharedFix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(sharedConflictDir, "claude-merge-2.8.0.json"), b2, 0600))

		_, err = loadRecordBase(reg, sharedConflictDir, dest, "claude-merge", "2.8.0")
		require.ErrorIs(t, err, tether.ErrConfig)

		// Case 3: Codex Pinned mismatch when both fixtures are populated.
		codexDest := filepath.Join(t.TempDir(), "codex-merge-0.200.0.json")
		codexBase := tether.Fixture{
			Profile:         "codex-merge",
			Version:         "0.200.0",
			Codec:           "codex",
			WireModel:       "gpt-4.1",
			SkillsHash:      "sha256:" + strings.Repeat("1", 64),
			PermissionsHash: "sha256:" + strings.Repeat("2", 64),
			EnvironmentHash: "sha256:" + strings.Repeat("3", 64),
			Pinned:          &tether.ModelFixture{SkillsHash: "sha256:" + strings.Repeat("9", 64)},
		}
		cb1, err := tether.FormatFixture(codexBase)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(codexDest, cb1, 0600))

		codexDir := t.TempDir()
		codexNoPinned := codexBase
		codexNoPinned.Pinned = nil
		cb2, err := tether.FormatFixture(codexNoPinned)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(codexDir, "codex-merge-0.200.0.json"), cb2, 0600))

		_, err = loadRecordBase(reg, codexDir, codexDest, "codex-merge", "0.200.0")
		require.ErrorIs(t, err, tether.ErrConfig)

		// executeRecord must fail before starting the sandbox and leave dest untouched.
		called := false
		app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			called = true
			return nil, tether.ErrSandbox
		})}
		var out bytes.Buffer
		err = executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-merge",
			"--profiles-dir", profDir,
			"--fixtures-dir", modelConflictDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--model", "claude-opus-4-6",
			"--out", dest,
		}, strings.NewReader(""), &out, app)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, called, "conflicting base sources must fail before launching sandbox")
		gotDest, err := os.ReadFile(dest)
		require.NoError(t, err)
		require.Equal(t, destBytes, gotDest)
	})
}

func TestRecordSaveSessionRequiresFreshDestinationAndRejectsVerifyAliases(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-sess","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-sess.json"), []byte(profJSON), 0600))

	billing := "x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: shared"
	rem := "<system-reminder>Sonnet 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"

	// Record once to get a valid fixture and a valid prior verification session.
	work := t.TempDir()
	dest := filepath.Join(work, "claude-sess-2.8.0.json")
	priorSess := filepath.Join(work, "prior-session.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(t, billing, sdk, env, rem, counter, date)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-sess",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", dest,
		"--save-session", priorSess,
	}, strings.NewReader(""), &seedOut, seedApp))

	origFixBytes, err := os.ReadFile(dest)
	require.NoError(t, err)
	origPriorSessBytes, err := os.ReadFile(priorSess)
	require.NoError(t, err)
	fix, err := tether.LoadFixtureFile(dest)
	require.NoError(t, err)

	t.Run("rejects_existing_unrelated_file_before_sandbox_and_at_publish", func(t *testing.T) {
		unrelated := filepath.Join(work, "unrelated.txt")
		unrelatedBytes := []byte("important unrelated content\n")
		require.NoError(t, os.WriteFile(unrelated, unrelatedBytes, 0600))

		called := false
		app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			called = true
			return nil, tether.ErrSandbox
		})}
		var out bytes.Buffer
		err := executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-sess",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", dest,
			"--save-session", unrelated,
		}, strings.NewReader(""), &out, app)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, called, "existing --save-session target must fail before starting sandbox")
		got, readErr := os.ReadFile(unrelated)
		require.NoError(t, readErr)
		require.Equal(t, unrelatedBytes, got, "unrelated file must remain untouched")

		// Direct publishRecordOutputs must also refuse overwriting an existing session path.
		out.Reset()
		err = publishRecordOutputs(dest, unrelated, fix, origFixBytes, origPriorSessBytes, &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.Empty(t, out.String())
		got, readErr = os.ReadFile(unrelated)
		require.NoError(t, readErr)
		require.Equal(t, unrelatedBytes, got)
	})

	t.Run("rejects_overwriting_existing_prior_session_with_or_without_verify_flag", func(t *testing.T) {
		symlinkToPrior := filepath.Join(work, "symlink-to-prior.json")
		require.NoError(t, os.Symlink(priorSess, symlinkToPrior))
		hardlinkToPrior := filepath.Join(work, "hardlink-to-prior.json")
		require.NoError(t, os.Link(priorSess, hardlinkToPrior))

		cases := []struct {
			name string
			args []string
		}{
			{"reuse_prior_without_verify", []string{"--out", dest, "--save-session", priorSess}},
			{"reuse_prior_with_verify", []string{"--out", dest, "--verify-session", priorSess, "--save-session", priorSess}},
			{"symlink_to_prior_with_verify", []string{"--out", dest, "--verify-session", priorSess, "--save-session", symlinkToPrior}},
			{"hardlink_to_prior_with_verify", []string{"--out", dest, "--verify-session", priorSess, "--save-session", hardlinkToPrior}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
					called = true
					return nil, tether.ErrSandbox
				})}
				args := append([]string{
					"record",
					"--profile", "claude-sess",
					"--profiles-dir", profDir,
					"--image", "sha256:" + strings.Repeat("b", 64),
				}, tc.args...)
				var out bytes.Buffer
				err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
				require.ErrorIs(t, err, tether.ErrConfig)
				require.False(t, called)
				gotPrior, readErr := os.ReadFile(priorSess)
				require.NoError(t, readErr)
				require.Equal(t, origPriorSessBytes, gotPrior, "prior verification session must remain untouched")
			})
		}
	})

	t.Run("rejects_dangling_symlink_at_save_session", func(t *testing.T) {
		missingTarget := filepath.Join(work, "dangling-target.json")
		danglingLink := filepath.Join(work, "dangling-session-link.json")
		require.NoError(t, os.Symlink(missingTarget, danglingLink))

		called := false
		app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			called = true
			return nil, tether.ErrSandbox
		})}
		var out bytes.Buffer
		err := executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-sess",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", dest,
			"--save-session", danglingLink,
		}, strings.NewReader(""), &out, app)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, called)
		_, statErr := os.Stat(missingTarget)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})
}

func TestRecordValidatesOriginalComponentsWithoutPreClean(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-path","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-path.json"), []byte(profJSON), 0600))

	work := t.TempDir()
	t.Chdir(work)

	realDir := filepath.Join(work, "real")
	subDir := filepath.Join(realDir, "sub")
	nestedDir := filepath.Join(subDir, "nested")
	require.NoError(t, os.MkdirAll(nestedDir, 0755))

	linkToSub := filepath.Join(work, "link-to-sub")
	require.NoError(t, os.Symlink(subDir, linkToSub))

	// Seed a valid formatted fixture and recorded session once so publishRecordOutputs tests exercise path validation rather than payload validation.
	seedWork := t.TempDir()
	seedDest := filepath.Join(seedWork, "seed-fix.json")
	seedSess := filepath.Join(seedWork, "seed-sess.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(
		t,
		"x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;",
		"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		"OS Version: Linux 6.14.0\nEnv: shared",
		"<system-reminder>Sonnet 4.6.</system-reminder>",
		"<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>",
		"<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n",
	)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-path",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", seedDest,
		"--save-session", seedSess,
	}, strings.NewReader(""), &seedOut, seedApp))
	fix, err := tether.LoadFixtureFile(seedDest)
	require.NoError(t, err)
	formattedFix, err := os.ReadFile(seedDest)
	require.NoError(t, err)
	formattedSess, err := os.ReadFile(seedSess)
	require.NoError(t, err)

	sep := string(filepath.Separator)

	// 1. Two initially absent outputs where one uses symlink/.. must never resolve to the same file or overwrite the saved session.
	rejectPairs := []struct {
		name string
		out  string
		save string
	}{
		{"abs_save_symlink_dotdot_alias", filepath.Join(realDir, "out-a.json"), linkToSub + sep + ".." + sep + "out-a.json"},
		{"abs_out_symlink_dotdot_alias", linkToSub + sep + ".." + sep + "out-b.json", filepath.Join(realDir, "out-b.json")},
		{"rel_save_symlink_dotdot_alias", filepath.Join("real", "out-c.json"), "link-to-sub/../out-c.json"},
		{"rel_out_symlink_dotdot_alias", "link-to-sub/../out-d.json", filepath.Join("real", "out-d.json")},
		{"abs_intermediate_symlink_in_save", filepath.Join(realDir, "out-e.json"), filepath.Join(linkToSub, "nested", "sess-e.json")},
		{"abs_intermediate_symlink_in_out", filepath.Join(linkToSub, "nested", "out-e2.json"), ""},
		{"abs_missing_dir_dotdot_out", filepath.Join(work, "missing-dir") + sep + ".." + sep + "out-f.json", ""},
		{"rel_missing_dir_dotdot_out", "missing-dir/../out-g.json", ""},
		{"rel_missing_dir_dot_out", "missing-dir/./out-h.json", ""},
		{"real_dir_dotdot_alias_absent", filepath.Join(realDir, "out-i.json"), subDir + sep + ".." + sep + "out-i.json"},
		{"overlap_save_is_parent_of_out", filepath.Join(work, "overlap-a", "fix.json"), filepath.Join(work, "overlap-a")},
		{"overlap_out_is_parent_of_save", filepath.Join(work, "overlap-b"), filepath.Join(work, "overlap-b", "sess.json")},
	}
	if realWork, evalErr := filepath.EvalSymlinks(work); evalErr == nil && realWork != work {
		rejectPairs = append(rejectPairs, struct {
			name string
			out  string
			save string
		}{
			name: "system_symlink_prefix_alias_absent",
			out:  filepath.Join(work, "sys-alias.json"),
			save: filepath.Join(realWork, "sys-alias.json"),
		})
	}

	for _, tc := range rejectPairs {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			called := false
			app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
				called = true
				return nil, tether.ErrSandbox
			})}
			args := []string{
				"record",
				"--profile", "claude-path",
				"--profiles-dir", profDir,
				"--image", "sha256:" + strings.Repeat("b", 64),
				"--out", tc.out,
			}
			if tc.save != "" {
				args = append(args, "--save-session", tc.save)
			}
			var out bytes.Buffer
			err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.False(t, called, "invalid path must fail before launching sandbox")

			out.Reset()
			err = publishRecordOutputs(tc.out, tc.save, fix, formattedFix, formattedSess, &out)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.Empty(t, out.String())
		})
	}

	// Verify none of the rejected targets were created.
	for _, name := range []string{"out-a.json", "out-b.json", "out-c.json", "out-d.json", "out-e.json", "out-i.json"} {
		_, statErr := os.Stat(filepath.Join(realDir, name))
		require.ErrorIs(t, statErr, os.ErrNotExist, "rejected target %s must not be created", name)
	}

	// 2. --verify-session using symlink/.. aliasing an absent --out or --save-session, or invalid paths, must be rejected.
	t.Run("reject_verify_session_symlink_dotdot_alias", func(t *testing.T) {
		absentTarget := filepath.Join(realDir, "future-verify.json")
		verifyViaLink := linkToSub + sep + ".." + sep + "future-verify.json"

		blockerFile := filepath.Join(realDir, "blocker-file")
		require.NoError(t, os.WriteFile(blockerFile, []byte("x"), 0600))
		loopA := filepath.Join(work, "loop-a")
		loopB := filepath.Join(work, "loop-b")
		require.NoError(t, os.Symlink(loopB, loopA))
		require.NoError(t, os.Symlink(loopA, loopB))

		for _, tc := range []struct {
			name string
			args []string
		}{
			{"aliases_out", []string{"--out", absentTarget, "--verify-session", verifyViaLink}},
			{"aliases_save_session", []string{"--out", filepath.Join(realDir, "distinct-fix.json"), "--save-session", absentTarget, "--verify-session", verifyViaLink}},
			{"parent_not_dir_dotdot", []string{"--out", filepath.Join(realDir, "distinct-fix.json"), "--verify-session", blockerFile + sep + ".." + sep + "seed-sess.json"}},
			{"trailing_slash", []string{"--out", filepath.Join(realDir, "distinct-fix.json"), "--verify-session", seedSess + sep}},
			{"symlink_loop", []string{"--out", filepath.Join(realDir, "distinct-fix.json"), "--verify-session", loopA}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
					called = true
					return nil, tether.ErrSandbox
				})}
				args := append([]string{
					"record",
					"--profile", "claude-path",
					"--profiles-dir", profDir,
					"--image", "sha256:" + strings.Repeat("b", 64),
				}, tc.args...)
				var out bytes.Buffer
				err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
				require.ErrorIs(t, err, tether.ErrConfig)
				require.False(t, called)
			})
		}
	})

	if runtime.GOOS == "darwin" {
		t.Run("darwin_system_root_symlink_canonicalizes_and_detects_alias", func(t *testing.T) {
			_, _, _, err := validateOutputPaths(
				"/tmp/agent-tether-nonexistent-darwin-alias-test.json",
				"/private/tmp/agent-tether-nonexistent-darwin-alias-test.json",
				nil,
			)
			require.ErrorIs(t, err, tether.ErrConfig)

			validOut, _, _, err := validateOutputPaths("/tmp/agent-tether-nonexistent-darwin-ok.json", "", nil)
			require.NoError(t, err)
			require.Equal(t, "/private/tmp/agent-tether-nonexistent-darwin-ok.json", validOut)
		})
	}

	// 3. Valid distinct paths using .. through an existing real directory succeed and write to the validated paths consistently.
	t.Run("accept_real_dir_dotdot_writes_validated_paths", func(t *testing.T) {
		dest := subDir + sep + ".." + sep + "real-dotdot-fix.json"
		save := subDir + sep + ".." + sep + "real-dotdot-sess.json"

		var out bytes.Buffer
		require.NoError(t, publishRecordOutputs(dest, save, fix, formattedFix, formattedSess, &out))

		gotFix, err := os.ReadFile(filepath.Join(realDir, "real-dotdot-fix.json"))
		require.NoError(t, err)
		require.Equal(t, formattedFix, gotFix)

		gotSess, err := os.ReadFile(filepath.Join(realDir, "real-dotdot-sess.json"))
		require.NoError(t, err)
		require.Equal(t, formattedSess, gotSess)
	})
}

func fsTreatsNamesEquivalent(t *testing.T, dir, nameA, nameB string) bool {
	t.Helper()
	pathA := filepath.Join(dir, nameA)
	pathB := filepath.Join(dir, nameB)
	require.NoError(t, os.WriteFile(pathA, []byte("probe"), 0600))
	defer os.Remove(pathA)
	fiA, err := os.Lstat(pathA)
	require.NoError(t, err)
	fiB, err := os.Lstat(pathB)
	if err != nil {
		return false
	}
	return os.SameFile(fiA, fiB)
}

func TestRecordRejectsFilesystemEquivalentDestinations(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-equiv","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-equiv.json"), []byte(profJSON), 0600))

	// Seed valid formatted fixture and recorded session payloads.
	seedWork := t.TempDir()
	seedDest := filepath.Join(seedWork, "seed-fix.json")
	seedSess := filepath.Join(seedWork, "seed-sess.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(
		t,
		"x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;",
		"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		"OS Version: Linux 6.14.0\nEnv: shared",
		"<system-reminder>Sonnet 4.6.</system-reminder>",
		"<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>",
		"<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n",
	)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-equiv",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", seedDest,
		"--save-session", seedSess,
	}, strings.NewReader(""), &seedOut, seedApp))
	fix, err := tether.LoadFixtureFile(seedDest)
	require.NoError(t, err)
	formattedFix, err := os.ReadFile(seedDest)
	require.NoError(t, err)
	formattedSess, err := os.ReadFile(seedSess)
	require.NoError(t, err)

	work := t.TempDir()
	existingSub := filepath.Join(work, "ExistingSub")
	require.NoError(t, os.MkdirAll(existingSub, 0755))

	// 1. Absent case-folded output aliases and overlaps are rejected pre-flight and before publication on every OS.
	preflightCases := []struct {
		name string
		out  string
		save string
	}{
		{"absent_case_same_dir", filepath.Join(work, "out.json"), filepath.Join(work, "OUT.json")},
		{"absent_case_nested_absent_dir", filepath.Join(work, "NewDir", "out.json"), filepath.Join(work, "newdir", "OUT.json")},
		{"absent_case_overlap_save_parent_of_out", filepath.Join(work, "OverlapA", "fix.json"), filepath.Join(work, "overlapa")},
		{"absent_case_overlap_out_parent_of_save", filepath.Join(work, "OverlapB"), filepath.Join(work, "overlapb", "sess.json")},
	}
	if fsTreatsNamesEquivalent(t, work, "case-probe.txt", "CASE-PROBE.TXT") {
		preflightCases = append(preflightCases,
			struct {
				name string
				out  string
				save string
			}{"existing_parent_different_case_same_file", filepath.Join(work, "ExistingSub", "out.json"), filepath.Join(work, "existingsub", "out.json")},
			struct {
				name string
				out  string
				save string
			}{"existing_parent_different_case_diff_file_case", filepath.Join(work, "ExistingSub", "out2.json"), filepath.Join(work, "existingsub", "OUT2.json")},
		)
	}

	for _, tc := range preflightCases {
		t.Run("preflight_"+tc.name, func(t *testing.T) {
			called := false
			app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
				called = true
				return nil, tether.ErrSandbox
			})}
			var out bytes.Buffer
			err := executeWithOptions(t.Context(), []string{
				"record",
				"--profile", "claude-equiv",
				"--profiles-dir", profDir,
				"--image", "sha256:" + strings.Repeat("b", 64),
				"--out", tc.out,
				"--save-session", tc.save,
			}, strings.NewReader(""), &out, app)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.False(t, called, "case-equivalent output paths must fail before launching sandbox")

			out.Reset()
			err = publishRecordOutputs(tc.out, tc.save, fix, formattedFix, formattedSess, &out)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.Empty(t, out.String())

			_, statOut := os.Lstat(tc.out)
			require.ErrorIs(t, statOut, os.ErrNotExist)
			_, statSave := os.Lstat(tc.save)
			require.ErrorIs(t, statSave, os.ErrNotExist)
		})
	}

	// 2. Absent --verify-session case-folded aliases against --out or --save-session are rejected pre-flight.
	t.Run("preflight_verify_session_case_alias", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"aliases_out", []string{"--out", filepath.Join(work, "ver-out.json"), "--verify-session", filepath.Join(work, "VER-OUT.json")}},
			{"aliases_save", []string{"--out", filepath.Join(work, "ver-distinct.json"), "--save-session", filepath.Join(work, "ver-sess.json"), "--verify-session", filepath.Join(work, "VER-SESS.json")}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
					called = true
					return nil, tether.ErrSandbox
				})}
				args := append([]string{
					"record",
					"--profile", "claude-equiv",
					"--profiles-dir", profDir,
					"--image", "sha256:" + strings.Repeat("b", 64),
				}, tc.args...)
				var out bytes.Buffer
				err := executeWithOptions(t.Context(), args, strings.NewReader(""), &out, app)
				require.ErrorIs(t, err, tether.ErrConfig)
				require.False(t, called)
			})
		}
	})

	// 3. Filesystem-specific equivalences beyond simple case folding (such as APFS NFC/NFD normalization and full casefold ß/SS)
	// must be caught during publication before fixture writes can overwrite the saved session, leaving no partial files or dirs.
	t.Run("publish_rejects_fs_equivalence_without_overwriting_session", func(t *testing.T) {
		var fsCases []struct {
			name string
			out  string
			save string
		}
		if fsTreatsNamesEquivalent(t, work, "caf\u00e9-probe.txt", "cafe\u0301-probe.txt") {
			fsCases = append(fsCases,
				struct{ name, out, save string }{"nfc_nfd_same_dir", filepath.Join(work, "caf\u00e9.json"), filepath.Join(work, "cafe\u0301.json")},
				struct{ name, out, save string }{"nfc_nfd_nested_dir", filepath.Join(work, "caf\u00e9-dir", "out.json"), filepath.Join(work, "cafe\u0301-dir", "out.json")},
				struct{ name, out, save string }{"nfc_nfd_save_is_parent_of_out", filepath.Join(work, "caf\u00e9-ov1", "out.json"), filepath.Join(work, "cafe\u0301-ov1")},
				struct{ name, out, save string }{"nfc_nfd_out_is_parent_of_save", filepath.Join(work, "caf\u00e9-ov2"), filepath.Join(work, "cafe\u0301-ov2", "sess.json")},
			)
		}
		if fsTreatsNamesEquivalent(t, work, "stra\u00dfe-probe.txt", "STRASSE-PROBE.TXT") {
			fsCases = append(fsCases,
				struct{ name, out, save string }{"full_casefold_eszett", filepath.Join(work, "stra\u00dfe.json"), filepath.Join(work, "STRASSE.json")},
			)
		}
		if len(fsCases) == 0 {
			t.Skip("filesystem does not perform Unicode normalization or full case-folding equivalence")
		}
		for _, tc := range fsCases {
			t.Run(tc.name, func(t *testing.T) {
				var out bytes.Buffer
				err := publishRecordOutputs(tc.out, tc.save, fix, formattedFix, formattedSess, &out)
				require.ErrorIs(t, err, tether.ErrConfig)
				require.Empty(t, out.String())
				_, statOut := os.Lstat(tc.out)
				require.ErrorIs(t, statOut, os.ErrNotExist)
				_, statSave := os.Lstat(tc.save)
				require.ErrorIs(t, statSave, os.ErrNotExist)
				if filepath.Dir(tc.save) != work {
					_, statSaveDir := os.Lstat(filepath.Dir(tc.save))
					require.ErrorIs(t, statSaveDir, os.ErrNotExist, "rollback must clean up newly created empty session parent directory")
				}
			})
		}
	})

	if runtime.GOOS == "darwin" {
		t.Run("darwin_private_case_alias_rejected", func(t *testing.T) {
			if fi1, err1 := os.Stat("/private/tmp"); err1 == nil {
				if fi2, err2 := os.Stat("/Private/tmp"); err2 == nil && os.SameFile(fi1, fi2) {
					_, _, _, err := validateOutputPaths(
						"/private/tmp/agent-tether-nonexistent-darwin-case-alias.json",
						"/Private/tmp/agent-tether-nonexistent-darwin-case-alias.json",
						nil,
					)
					require.ErrorIs(t, err, tether.ErrConfig)
				}
			}
		})
	}

	// 4. Distinct filenames under case-differing absent parent directories still publish cleanly without aliasing.
	t.Run("accept_distinct_files_under_case_differing_absent_parent", func(t *testing.T) {
		dest := filepath.Join(work, "SharedDir", "fixture.json")
		save := filepath.Join(work, "shareddir", "session.json")
		var out bytes.Buffer
		require.NoError(t, publishRecordOutputs(dest, save, fix, formattedFix, formattedSess, &out))

		gotFix, err := os.ReadFile(dest)
		require.NoError(t, err)
		require.Equal(t, formattedFix, gotFix)

		gotSess, err := os.ReadFile(save)
		require.NoError(t, err)
		require.Equal(t, formattedSess, gotSess)
	})
}

func TestRecordRejectsHardLinkedDest(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-hl","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-hl.json"), []byte(profJSON), 0600))

	// Seed valid formatted fixture and recorded session payloads.
	seedWork := t.TempDir()
	seedDest := filepath.Join(seedWork, "seed-fix.json")
	seedSess := filepath.Join(seedWork, "seed-sess.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(
		t,
		"x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;",
		"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		"OS Version: Linux 6.14.0\nEnv: shared",
		"<system-reminder>Sonnet 4.6.</system-reminder>",
		"<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>",
		"<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n",
	)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-hl",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", seedDest,
		"--save-session", seedSess,
	}, strings.NewReader(""), &seedOut, seedApp))
	fix, err := tether.LoadFixtureFile(seedDest)
	require.NoError(t, err)
	formattedFix, err := os.ReadFile(seedDest)
	require.NoError(t, err)
	formattedSess, err := os.ReadFile(seedSess)
	require.NoError(t, err)

	origFix := fix
	origFix.SDKIdentity = "original-external-content-that-is-longer-than-updated-content"
	origBytes, err := tether.FormatFixture(origFix)
	require.NoError(t, err)

	work := t.TempDir()
	outsideDir := t.TempDir()
	subDir := filepath.Join(work, "sub")
	require.NoError(t, os.MkdirAll(subDir, 0755))

	dest := filepath.Join(work, "claude-hl-2.8.0.json")
	outside := filepath.Join(outsideDir, "outside-hardlink.json")
	require.NoError(t, os.WriteFile(outside, origBytes, 0600))
	require.NoError(t, os.Link(outside, dest))

	// 1. Pre-flight rejects hard-linked --out before launching container or creating --save-session.
	t.Run("preflight_rejects_hardlinked_out", func(t *testing.T) {
		saveSess := filepath.Join(work, "preflight-sess.json")
		called := false
		app := runOptions{recordStarter: recordTestStarterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			called = true
			return nil, tether.ErrSandbox
		})}
		var out bytes.Buffer
		err := executeWithOptions(t.Context(), []string{
			"record",
			"--profile", "claude-hl",
			"--profiles-dir", profDir,
			"--image", "sha256:" + strings.Repeat("b", 64),
			"--out", dest,
			"--save-session", saveSess,
		}, strings.NewReader(""), &out, app)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, called, "hard-linked destination must fail before launching sandbox")
		gotOutside, readErr := os.ReadFile(outside)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOutside, "external hard-linked file must remain untouched")
		_, statErr := os.Lstat(saveSess)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	// 2. Direct publishRecordOutputs rejects hard-linked --out (with and without --save-session) without truncating or mutating.
	t.Run("publish_rejects_hardlinked_out", func(t *testing.T) {
		saveSess := filepath.Join(work, "publish-sess.json")
		var out bytes.Buffer
		err := publishRecordOutputs(dest, saveSess, fix, formattedFix, formattedSess, &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.Empty(t, out.String())
		gotOutside, readErr := os.ReadFile(outside)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOutside, "external hard-linked file must remain untouched")
		_, statErr := os.Lstat(saveSess)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		out.Reset()
		err = publishRecordOutputs(dest, "", fix, formattedFix, nil, &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.Empty(t, out.String())
		gotOutside, readErr = os.ReadFile(outside)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOutside, "external hard-linked file must remain untouched")
	})

	// 3. Relative path traversing .. into a hard-linked file is also rejected.
	t.Run("relative_dotdot_hardlinked_out_rejected", func(t *testing.T) {
		t.Chdir(work)
		relDest := filepath.Join("sub", "..", "claude-hl-2.8.0.json")
		var out bytes.Buffer
		err := publishRecordOutputs(relDest, "", fix, formattedFix, nil, &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		gotOutside, readErr := os.ReadFile(outside)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOutside)
	})

	// 4. Once the extra hard link is removed (nlink == 1), publication succeeds and cleanly updates/truncates in place.
	t.Run("single_link_dest_succeeds_after_unlink", func(t *testing.T) {
		require.NoError(t, os.Remove(outside))
		var out bytes.Buffer
		require.NoError(t, publishRecordOutputs(dest, "", fix, formattedFix, nil, &out))
		gotDest, readErr := os.ReadFile(dest)
		require.NoError(t, readErr)
		require.Equal(t, formattedFix, gotDest)
	})

	// 5. Direct writeRegularFileNoHardLinks rejects hard-linked files, symlinks, dangling symlinks, and directories without truncating or mutating.
	t.Run("writeRegularFileNoHardLinks_direct_guards", func(t *testing.T) {
		d := t.TempDir()
		ext := filepath.Join(t.TempDir(), "ext.json")
		initial := []byte("original-payload-longer-than-replacement\n")
		require.NoError(t, os.WriteFile(ext, initial, 0600))

		hl := filepath.Join(d, "hl.json")
		require.NoError(t, os.Link(ext, hl))
		err := writeRegularFileNoHardLinks(hl, []byte("short\n"), 0644)
		require.ErrorIs(t, err, tether.ErrConfig)
		gotExt, readErr := os.ReadFile(ext)
		require.NoError(t, readErr)
		require.Equal(t, initial, gotExt)

		sym := filepath.Join(d, "sym.json")
		require.NoError(t, os.Symlink(ext, sym))
		require.ErrorIs(t, writeRegularFileNoHardLinks(sym, []byte("short\n"), 0644), tether.ErrConfig)
		gotExt, readErr = os.ReadFile(ext)
		require.NoError(t, readErr)
		require.Equal(t, initial, gotExt)

		danglingTarget := filepath.Join(d, "missing.json")
		danglingSym := filepath.Join(d, "dangling.json")
		require.NoError(t, os.Symlink(danglingTarget, danglingSym))
		require.ErrorIs(t, writeRegularFileNoHardLinks(danglingSym, []byte("short\n"), 0644), tether.ErrConfig)
		_, statErr := os.Lstat(danglingTarget)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		sub := filepath.Join(d, "sub")
		require.NoError(t, os.Mkdir(sub, 0755))
		require.ErrorIs(t, writeRegularFileNoHardLinks(sub, []byte("short\n"), 0644), tether.ErrConfig)

		require.NoError(t, os.Remove(ext))
		require.NoError(t, writeRegularFileNoHardLinks(hl, []byte("short\n"), 0644))
		gotHL, readErr := os.ReadFile(hl)
		require.NoError(t, readErr)
		require.Equal(t, []byte("short\n"), gotHL)

		fresh := filepath.Join(d, "fresh.json")
		require.NoError(t, writeRegularFileNoHardLinks(fresh, []byte("new\n"), 0644))
		gotFresh, readErr := os.ReadFile(fresh)
		require.NoError(t, readErr)
		require.Equal(t, []byte("new\n"), gotFresh)
	})
}

func TestRecordAtomicPublicationPreservesExisting(t *testing.T) {
	profDir := t.TempDir()
	profJSON := `{"id":"claude-atomic","version":"2.8.0","codec":"claude","sha256":"` + strings.Repeat("a", 64) + `","sha256_by_arch":{"amd64":"` + strings.Repeat("a", 64) + `"},"executable":"/opt/claude","path":"/v1/messages","query":"beta=true","credential":"X-Api-Key","value":"placeholder","args":[],"env":[],"disabled":[],"discard":[],"prefix":"mcp__tools__"}`
	require.NoError(t, os.WriteFile(filepath.Join(profDir, "claude-atomic.json"), []byte(profJSON), 0600))

	seedWork := t.TempDir()
	seedDest := filepath.Join(seedWork, "seed-fix.json")
	seedSess := filepath.Join(seedWork, "seed-sess.json")
	var seedOut bytes.Buffer
	seedApp := runOptions{recordStarter: makeClaudeRecordCLIStarter(
		t,
		"x-anthropic-billing-header: cc_version=2.8.0.aaa111; cc_entrypoint=sdk-cli;",
		"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		"OS Version: Linux 6.14.0\nEnv: shared",
		"<system-reminder>Sonnet 4.6.</system-reminder>",
		"<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>",
		"<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n",
	)}
	require.NoError(t, executeWithOptions(t.Context(), []string{
		"record",
		"--profile", "claude-atomic",
		"--profiles-dir", profDir,
		"--image", "sha256:" + strings.Repeat("b", 64),
		"--model", "claude-sonnet-4-6",
		"--out", seedDest,
		"--save-session", seedSess,
	}, strings.NewReader(""), &seedOut, seedApp))
	origFix, err := tether.LoadFixtureFile(seedDest)
	require.NoError(t, err)
	origBytes, err := os.ReadFile(seedDest)
	require.NoError(t, err)
	validSessBytes, err := os.ReadFile(seedSess)
	require.NoError(t, err)

	dir := t.TempDir()
	dest := filepath.Join(dir, "claude-atomic-2.8.0.json")
	require.NoError(t, os.WriteFile(dest, origBytes, 0600))

	updatedFix := origFix
	updatedFix.SDKIdentity = "merged-recording"
	updatedBytes, err := tether.FormatFixture(updatedFix)
	require.NoError(t, err)

	t.Run("atomic_rename_replaces_inode_without_truncating_previous_file", func(t *testing.T) {
		beforeFI, err := os.Lstat(dest)
		require.NoError(t, err)
		oldF, err := os.Open(dest)
		require.NoError(t, err)
		defer oldF.Close()

		var out bytes.Buffer
		require.NoError(t, publishRecordOutputs(dest, "", updatedFix, updatedBytes, nil, &out))

		// The previously open inode must never have been truncated or overwritten in place.
		gotOld, err := io.ReadAll(oldF)
		require.NoError(t, err)
		require.Equal(t, origBytes, gotOld, "previous fixture inode must remain intact rather than being truncated in place")

		gotNew, err := os.ReadFile(dest)
		require.NoError(t, err)
		require.Equal(t, updatedBytes, gotNew)

		afterFI, err := os.Lstat(dest)
		require.NoError(t, err)
		require.False(t, os.SameFile(beforeFI, afterFI), "publication must atomically rename a new same-directory temp file")
		require.Equal(t, os.FileMode(0600), afterFI.Mode().Perm(), "existing fixture permissions must be preserved")

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "no temporary files may remain after atomic rename")
	})

	t.Run("failed_write_preserves_uncommitted_fixture_during_model_merge", func(t *testing.T) {
		mergeDir := t.TempDir()
		mergeDest := filepath.Join(mergeDir, "claude-atomic-2.8.0.json")
		require.NoError(t, os.WriteFile(mergeDest, origBytes, 0600))
		sessPath := filepath.Join(mergeDir, "merge-session.json")

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		simErr := errors.New("simulated ENOSPC mid-write")
		writeFilePayload = func(f *os.File, data []byte) error {
			// Write a truncated prefix to the temporary file before failing.
			_, _ = f.Write(data[:min(len(data), 8)])
			return simErr
		}

		var out bytes.Buffer
		err := publishRecordOutputs(mergeDest, sessPath, updatedFix, updatedBytes, validSessBytes, &out)
		require.ErrorIs(t, err, simErr)
		require.Empty(t, out.String())

		// Uncommitted prior fixture must remain byte-for-byte intact.
		got, err := os.ReadFile(mergeDest)
		require.NoError(t, err)
		require.Equal(t, origBytes, got, "failed write must never truncate or destroy previous fixture")

		// Paired session file must be rolled back and no temp files may remain.
		_, statErr := os.Lstat(sessPath)
		require.ErrorIs(t, statErr, os.ErrNotExist)
		entries, err := os.ReadDir(mergeDir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "no temporary or session files may remain after failed write")
	})

	t.Run("failed_write_on_new_destination_cleans_temp_and_created_dirs", func(t *testing.T) {
		newRoot := t.TempDir()
		newParent := filepath.Join(newRoot, "nested")
		newDest := filepath.Join(newParent, "claude-atomic-2.8.0.json")

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		simErr := errors.New("simulated write failure")
		writeFilePayload = func(f *os.File, data []byte) error {
			_, _ = f.Write(data[:min(len(data), 4)])
			return simErr
		}

		var out bytes.Buffer
		err := publishRecordOutputs(newDest, "", updatedFix, updatedBytes, nil, &out)
		require.ErrorIs(t, err, simErr)
		_, statErr := os.Lstat(newParent)
		require.ErrorIs(t, statErr, os.ErrNotExist, "newly created parent directory must be removed after temp file cleanup")
	})

	t.Run("destination_changed_or_hardlinked_mid_write_rejected_before_rename", func(t *testing.T) {
		// 1. Hard link added to destination mid-write.
		d1 := t.TempDir()
		target1 := filepath.Join(d1, "fix.json")
		outside1 := filepath.Join(t.TempDir(), "outside.json")
		require.NoError(t, os.WriteFile(target1, origBytes, 0600))

		prevWrite := writeFilePayload
		t.Cleanup(func() { writeFilePayload = prevWrite })
		writeFilePayload = func(f *os.File, data []byte) error {
			if err := prevWrite(f, data); err != nil {
				return err
			}
			return os.Link(target1, outside1)
		}
		err := writeRegularFileNoHardLinks(target1, updatedBytes, 0644)
		require.ErrorIs(t, err, tether.ErrConfig)
		got1, readErr := os.ReadFile(target1)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, got1)
		gotOut1, readErr := os.ReadFile(outside1)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOut1)
		entries, err := os.ReadDir(d1)
		require.NoError(t, err)
		require.Len(t, entries, 1)

		// 2. Destination replaced with symlink mid-write.
		d2 := t.TempDir()
		target2 := filepath.Join(d2, "fix.json")
		outside2 := filepath.Join(t.TempDir(), "outside2.json")
		require.NoError(t, os.WriteFile(target2, origBytes, 0600))
		require.NoError(t, os.WriteFile(outside2, origBytes, 0600))
		writeFilePayload = func(f *os.File, data []byte) error {
			if err := prevWrite(f, data); err != nil {
				return err
			}
			if err := os.Remove(target2); err != nil {
				return err
			}
			return os.Symlink(outside2, target2)
		}
		err = writeRegularFileNoHardLinks(target2, updatedBytes, 0644)
		require.ErrorIs(t, err, tether.ErrConfig)
		fi2, statErr := os.Lstat(target2)
		require.NoError(t, statErr)
		require.NotZero(t, fi2.Mode()&os.ModeSymlink, "symlink must not be overwritten")
		gotOut2, readErr := os.ReadFile(outside2)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, gotOut2)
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
			return os.WriteFile(target3, origBytes, 0600)
		}
		err = writeRegularFileNoHardLinks(target3, updatedBytes, 0644)
		require.ErrorIs(t, err, tether.ErrConfig)
		got3, readErr := os.ReadFile(target3)
		require.NoError(t, readErr)
		require.Equal(t, origBytes, got3)
		entries, err = os.ReadDir(d3)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})
}
