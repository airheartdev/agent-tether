package agenttether

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func codeSession(t *testing.T, in Input, policyLocalTools []string, cm *CodeMode, model Model, tool Tool, g *grant) (net.Conn, *json.Decoder, <-chan completion) {
	t.Helper()
	peer := make(chan net.Conn, 1)
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:         "fixture",
			Policy:     digest,
			Runtime:    runcForTest,
			LocalTools: policyLocalTools,
			Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter:    syntheticStarter{peer},
			Codec:      syntheticCodec{},
		},
		CodeMode:  cm,
		Model:     model,
		Tool:      tool,
		Authority: g,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	results := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, in); results <- completion{r, e} }()
	select {
	case conn := <-peer:
		t.Cleanup(func() { conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)
		// The host states the sandbox-local tools the attempt runs: the
		// approved set in code mode, nothing otherwise, whatever the policy
		// allows and whatever the tools are called.
		if cm == nil {
			require.Empty(t, start.LocalTools)
		} else {
			approved, resolveErr := cm.resolveLocalTools(policyLocalTools)
			require.NoError(t, resolveErr)
			var want []string
			for name, ok := range approved {
				if ok {
					want = append(want, name)
				}
			}
			require.ElementsMatch(t, want, start.LocalTools)
		}
		return conn, dec, results
	case r := <-results:
		t.Fatalf("Unexpected startup result: %v", r.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil, nil, nil
}

// nextReply returns the host's next frame that is not a heartbeat, and answers
// the heartbeats before it. The host may send one between any two replies.
func nextReply(t *testing.T, conn net.Conn, dec *json.Decoder) Response {
	t.Helper()
	for {
		var r Response
		require.NoError(t, dec.Decode(&r))
		if r.Kind != "heartbeat" {
			return r
		}
		ack, _ := json.Marshal(Event{Kind: "ack", ID: r.ID})
		send(t, conn, string(ack))
	}
}

// E1. Policy-approved local tools execute inside the sandbox and emit audit frames
// that reach both the audit hook and the event stream.
func TestLocalToolApprovedAndAudited(t *testing.T) {
	in := Input{
		Instructions: "Use scratch space.",
		Parts:        []string{"Write and finish"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolWriteScratch, Description: "Write a scratch file.", Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`)},
		},
	}

	var audits []LocalToolAudit
	var events []CodeEvent
	cm := &CodeMode{
		LocalTools: []string{LocalToolWriteScratch},
		OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
		OnEvent:    func(e CodeEvent) { events = append(events, e) },
	}

	scratch := NewScratchStore(t.TempDir(), 1<<20)

	var writeResultText string
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{
				ID:        "call_write_1",
				Name:      LocalToolWriteScratch,
				Arguments: json.RawMessage(`{"path":"notes.txt","content":"hello scratch"}`),
			}}, CallbackError{}
		}
		writeResultText = c.History[0].Result.Text
		return Answer{Text: "done"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolWriteScratch}, cm, model, nil, &grant{})

	// Turn 1: model requests write_scratch.
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	require.Equal(t, "reply", r1.Kind)
	require.False(t, r1.Final)

	// Runner requests local tool execution.
	send(t, conn, `{"kind":"tool","id":2,"name":"write_scratch","body":{"path":"notes.txt","content":"hello scratch"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)
	require.Equal(t, 2, r2.ID)
	require.True(t, r2.Local)

	// Execute locally in scratch store and send local_audit frame.
	out, err := scratch.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"notes.txt","content":"hello scratch"}`))
	require.NoError(t, err)
	auditBody, err := json.Marshal(LocalAuditPayload{Status: "ok", Output: out, DurationMS: 5})
	require.NoError(t, err)
	auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolWriteScratch, Body: auditBody})
	require.NoError(t, err)
	send(t, conn, string(auditFrame))

	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.Equal(t, 3, r3.ID)
	require.False(t, r3.Local)

	// Turn 2: model returns final text.
	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.True(t, r4.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "done", res.result.Text)
	require.Equal(t, "wrote 13 bytes to notes.txt", writeResultText)

	// Verify audit hook received the local tool use.
	require.Len(t, audits, 1)
	require.Equal(t, "call_write_1", audits[0].CallID)
	require.Equal(t, LocalToolWriteScratch, audits[0].Tool)
	require.True(t, audits[0].Approved)
	require.Equal(t, "ok", audits[0].Status)
	require.Equal(t, "wrote 13 bytes to notes.txt", audits[0].Output)
	require.EqualValues(t, 5, audits[0].DurationMS)

	// Verify event stream received start and finish events.
	require.Len(t, events, 2)
	require.Equal(t, CodeEventLocalToolStarted, events[0].Kind)
	require.Equal(t, LocalToolWriteScratch, events[0].Tool)
	require.Equal(t, CodeEventLocalToolFinished, events[1].Kind)
	require.Equal(t, LocalToolWriteScratch, events[1].Tool)
	require.Equal(t, "ok", events[1].Status)
}

// E1. An unlisted local tool is refused by policy and cannot execute.
func TestUnlistedLocalToolRefused(t *testing.T) {
	in := Input{
		Instructions: "Try unlisted local tool.",
		Parts:        []string{"Run"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolWriteScratch, Description: "Write.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	var audits []LocalToolAudit
	var events []CodeEvent
	cm := &CodeMode{
		// Policy only allows read_scratch, NOT write_scratch.
		LocalTools: []string{LocalToolReadScratch},
		OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
		OnEvent:    func(e CodeEvent) { events = append(events, e) },
	}

	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{
			ID:        "call_bad",
			Name:      LocalToolWriteScratch,
			Arguments: json.RawMessage(`{"path":"x.txt","content":"bad"}`),
		}}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolReadScratch}, cm, model, noTool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	send(t, conn, `{"kind":"tool","id":2,"name":"write_scratch","body":{"path":"x.txt","content":"bad"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "refuse", r2.Kind)
	require.Equal(t, "tool", r2.Category)

	send(t, conn, `{"kind":"failure","reason":"refused"}`)
	res := <-done
	require.ErrorIs(t, res.err, ErrLocalTool)
	require.ErrorIs(t, res.err, ErrTool)

	require.Len(t, audits, 1)
	require.False(t, audits[0].Approved)
	require.Equal(t, "refused", audits[0].Status)
	require.Len(t, events, 1)
	require.Equal(t, CodeEventLocalToolRefused, events[0].Kind)
}

// E1. Host config cannot widen policy LocalTools.
func TestCodeModeCannotWidenPolicy(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:         "fixture",
			Policy:     digest,
			Runtime:    runcForTest,
			LocalTools: []string{LocalToolReadScratch},
			Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter:    syntheticStarter{make(chan net.Conn, 1)},
			Codec:      syntheticCodec{},
		},
		CodeMode:  &CodeMode{LocalTools: []string{LocalToolExecPython}},
		Model:     finalModel,
		Tool:      noTool,
		Authority: &grant{},
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := h.Run(ctx, sample())
	require.ErrorIs(t, err, ErrConfig)
}

// E1. Unsolicited local_audit frame outside localPending is rejected as a protocol error.
func TestUnsolicitedLocalAuditRejected(t *testing.T) {
	cm := &CodeMode{LocalTools: []string{LocalToolReadScratch}}
	conn, dec, done := codeSession(t, sample(), []string{LocalToolReadScratch}, cm, finalModel, noTool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"local_audit","id":2,"name":"read_scratch","body":{"status":"ok","output":"x","duration_ms":1}}`)
	res := <-done
	require.ErrorIs(t, res.err, ErrFrame)
}

// E1. ScratchStore enforces path containment and prevents traversal.
func TestScratchStoreContainment(t *testing.T) {
	s := NewScratchStore(t.TempDir(), 1024)
	out, err := s.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/a.txt","content":"abc"}`))
	require.NoError(t, err)
	require.Contains(t, out, "3 bytes")

	read, err := s.Execute(LocalToolReadScratch, json.RawMessage(`{"path":"sub/a.txt"}`))
	require.NoError(t, err)
	require.Equal(t, "abc", read)

	list, err := s.Execute(LocalToolListScratch, json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Contains(t, list, "sub/a.txt")

	for _, bad := range []string{"../escape", "/etc/passwd", "sub/../../escape", "a\x00b"} {
		args, _ := json.Marshal(map[string]string{"path": bad})
		_, err := s.Execute(LocalToolReadScratch, args)
		require.Error(t, err, bad)
	}

	_, err = s.Execute(LocalToolDeleteScratch, json.RawMessage(`{"path":"sub/a.txt"}`))
	require.NoError(t, err)
	_, err = s.Execute(LocalToolReadScratch, json.RawMessage(`{"path":"sub/a.txt"}`))
	require.Error(t, err)

	// Sibling boundary: list_scratch distinguishes absent arguments (nil/empty)
	// from whitespace-only, null, or non-object supplied arguments.
	for name, raw := range map[string]json.RawMessage{
		"whitespace_space": json.RawMessage(" "),
		"whitespace_tabs":  json.RawMessage("\t\n "),
		"null_literal":     json.RawMessage("null"),
		"array":            json.RawMessage("[]"),
	} {
		t.Run("list_scratch_rejects_"+name, func(t *testing.T) {
			_, err := s.Execute(LocalToolListScratch, raw)
			require.Error(t, err)
		})
	}
	for name, raw := range map[string]json.RawMessage{
		"nil":        nil,
		"empty":      json.RawMessage{},
		"empty_obj":  json.RawMessage(`{}`),
		"padded_obj": json.RawMessage("  {}  "),
	} {
		t.Run("list_scratch_accepts_"+name, func(t *testing.T) {
			_, err := s.Execute(LocalToolListScratch, raw)
			require.NoError(t, err)
		})
	}
}

// E1. Shipped opt-in code-mode policies permit local tools without changing default profiles.
func TestPinnedCodeModePolicies(t *testing.T) {
	wantLocal := []string{
		LocalToolReadScratch,
		LocalToolWriteScratch,
		LocalToolListScratch,
		LocalToolDeleteScratch,
		LocalToolExecPython,
	}

	for _, pair := range []struct {
		base, code, model string
	}{
		{"claude", "claude-code", "claude-sonnet-4-6"},
		{"codex", "codex-code", "gpt-4.1"},
	} {
		t.Run(pair.code, func(t *testing.T) {
			basePol, baseDigest, err := LoadPolicyForArch(pair.base, "arm64")
			require.NoError(t, err)
			require.Empty(t, basePol.LocalTools, "default profile must not permit local tools")

			// The code-mode profiles pin arm64 only.
			codePol, codeDigest, err := LoadPolicyForArch(pair.code, "arm64")
			require.NoError(t, err)
			require.NotEqual(t, baseDigest, codeDigest)
			require.Equal(t, pair.code, codePol.ID)
			require.Equal(t, basePol.Version, codePol.Version)
			require.Equal(t, basePol.SHA256, codePol.SHA256)
			require.Equal(t, basePol.Executable, codePol.Executable)
			require.Equal(t, basePol.Prefix, codePol.Prefix)
			require.Equal(t, wantLocal, codePol.LocalTools)

			digest := "sha256:" + strings.Repeat("b", 64)
			cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

			// Builtin constructs a runnable profile with code-mode local tools and matching codec.
			prof, err := BuiltinForArch(pair.code, runcForTest, pair.model, "arm64", cfg)
			require.NoError(t, err)
			require.Equal(t, pair.code, prof.ID)
			require.Equal(t, codeDigest, prof.Policy)
			require.Equal(t, wantLocal, prof.LocalTools)
			require.Equal(t, basePol.Prefix+"read_scratch", prof.Codec.ToolName("read_scratch"))

			// Default profile rejects CodeMode because its policy permits no local tools.
			baseProf, err := Builtin(pair.base, runcForTest, pair.model, cfg)
			require.NoError(t, err)
			baseProf.Starter = syntheticStarter{make(chan net.Conn, 1)}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			in := sample()
			in.Model = pair.model
			_, err = (Host{
				Profile:   baseProf,
				CodeMode:  &CodeMode{},
				Model:     finalModel,
				Tool:      noTool,
				Authority: &grant{},
			}).Run(ctx, in)
			require.ErrorIs(t, err, ErrConfig)
		})
	}

	// Sibling check: codex-code enforces codex single-part input constraint just like codex.
	digest := "sha256:" + strings.Repeat("c", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}
	codexCode, err := BuiltinForArch("codex-code", runcForTest, "gpt-4.1", "arm64", cfg)
	require.NoError(t, err)
	codexCode.Starter = syntheticStarter{make(chan net.Conn, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	in := sample()
	in.Model = "gpt-4.1"
	in.Parts = []string{"one", "two"}
	_, err = (Host{
		Profile:   codexCode,
		CodeMode:  &CodeMode{LocalTools: []string{LocalToolReadScratch}},
		Model:     finalModel,
		Tool:      noTool,
		Authority: &grant{},
	}).Run(ctx, in)
	require.ErrorIs(t, err, ErrInput)
}

// E1. ScratchStore must block dangling and escaping symlinks on write, read, and list.
func TestScratchStoreRejectsSymlinkEscapeAndDanglingSymlink(t *testing.T) {
	scratchDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "pwned.txt")
	outsideExisting := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(outsideExisting, []byte("top-secret"), 0600))

	// Dangling symlink pointing outside scratch root.
	require.NoError(t, os.Symlink(outsideTarget, filepath.Join(scratchDir, "dangling.txt")))
	// Existing file symlink pointing outside scratch root.
	require.NoError(t, os.Symlink(outsideExisting, filepath.Join(scratchDir, "leak.txt")))
	// Directory symlink pointing outside scratch root.
	require.NoError(t, os.Symlink(outsideDir, filepath.Join(scratchDir, "out_dir")))
	// Dangling directory symlink pointing outside scratch root.
	require.NoError(t, os.Symlink(filepath.Join(outsideDir, "newsub"), filepath.Join(scratchDir, "dangling_dir")))

	s := NewScratchStore(scratchDir, 1<<20)

	// Writing through dangling symlink must fail and must NOT create outsideTarget.
	_, err := s.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"dangling.txt","content":"escaped"}`))
	require.Error(t, err)
	_, statErr := os.Stat(outsideTarget)
	require.ErrorIs(t, statErr, os.ErrNotExist, "dangling symlink write escaped scratch root")

	// Writing through directory symlink must fail.
	_, err = s.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"out_dir/escaped.txt","content":"escaped"}`))
	require.Error(t, err)
	_, statErr = os.Stat(filepath.Join(outsideDir, "escaped.txt"))
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Writing through dangling directory symlink must fail.
	_, err = s.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"dangling_dir/escaped.txt","content":"escaped"}`))
	require.Error(t, err)
	_, statErr = os.Stat(filepath.Join(outsideDir, "newsub"))
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Reading through escaping symlink must fail.
	_, err = s.Execute(LocalToolReadScratch, json.RawMessage(`{"path":"leak.txt"}`))
	require.Error(t, err)

	// Listing through escaping directory symlink must fail.
	_, err = s.Execute(LocalToolListScratch, json.RawMessage(`{"dir":"out_dir"}`))
	require.Error(t, err)
}

// E1/E5. Scratch reads and listings larger than MaxFrame must stream in bounded
// chunks so wire frames stay <= MaxFrame and the attempt succeeds cleanly.
func TestScratchStoreReadAndListStreamedUnderMaxFrame(t *testing.T) {
	t.Run("large_read_scratch_exceeding_MaxFrame", func(t *testing.T) {
		dir := t.TempDir()
		bigContent := strings.Repeat("0123456789abcdef", 32<<10) // 512 KiB (> 2 * MaxFrame)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "big.txt"), []byte(bigContent), 0600))

		in := Input{
			Instructions: "Read scratch.",
			Parts:        []string{"Read big file"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolReadScratch, Description: "Read.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var sinkBytes int
		var modelSeen string
		cm := &CodeMode{
			LocalTools: []string{LocalToolReadScratch},
			Output: OutputConfig{
				MaxModelBytes: 1024,
				MaxAuditBytes: 4 << 20,
				OutputSink: func(ch OutputChunk) {
					sinkBytes += len(ch.Data)
				},
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c_read", Name: LocalToolReadScratch, Arguments: json.RawMessage(`{"path":"big.txt"}`)}}, CallbackError{}
			}
			modelSeen = c.History[0].Result.Text
			return Answer{Text: "read-ok"}, CallbackError{}
		}

		conn, dec, done := codeSession(t, in, []string{LocalToolReadScratch}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"read_scratch","body":{"path":"big.txt"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)

		seq := 0
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 4<<20, func(stream, encoding, data string) error {
			seq++
			raw, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: seq, Stream: stream, Encoding: encoding, Data: data})
			require.NoError(t, err)
			require.LessOrEqual(t, len(raw), MaxFrame)
			send(t, conn, string(raw))
			return nil
		})
		store := NewScratchStore(dir, 4<<20)
		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"big.txt"}`), 4<<20, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.EqualValues(t, len(bigContent), total)
		require.EqualValues(t, 0, dropped)

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: total, DroppedBytes: dropped, DurationMS: 3})
		auditRaw, err := encodeFrame(Event{Kind: "local_audit", ID: 3, Name: LocalToolReadScratch, Body: auditBody})
		require.NoError(t, err)
		require.LessOrEqual(t, len(auditRaw), MaxFrame)
		send(t, conn, string(auditRaw))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "reply", r3.Kind)

		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "read-ok", res.result.Text)
		require.LessOrEqual(t, len(modelSeen), 1024)
		require.Contains(t, modelSeen, "truncated")
		require.Equal(t, len(bigContent), sinkBytes)
	})

	t.Run("large_list_scratch_exceeding_MaxFrame", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "long_directory_name_for_listing_test")
		require.NoError(t, os.MkdirAll(sub, 0700))
		// Create 6000 entries -> ~360 KiB JSON array (> MaxFrame).
		for i := 0; i < 6000; i++ {
			name := filepath.Join(sub, fmt.Sprintf("entry_%05d_padding_name.txt", i))
			require.NoError(t, os.WriteFile(name, nil, 0600))
		}
		var maxWire int
		var emitted int
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 4<<20, func(stream, encoding, data string) error {
			emitted += len(data)
			raw, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: stream, Encoding: encoding, Data: data})
			require.NoError(t, err)
			if len(raw) > maxWire {
				maxWire = len(raw)
			}
			return nil
		})
		store := NewScratchStore(dir, 4<<20)
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 4<<20, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.Greater(t, total, int64(MaxFrame))
		require.EqualValues(t, 0, dropped)
		require.EqualValues(t, total, emitted)
		require.LessOrEqual(t, maxWire, MaxFrame)
	})

	t.Run("read_scratch_over_audit_budget_accounts_dropped_bytes", func(t *testing.T) {
		dir := t.TempDir()
		bigContent := strings.Repeat("X", 256<<10)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "huge.txt"), []byte(bigContent), 0600))

		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 64<<10, func(_, _, _ string) error { return nil })
		store := NewScratchStore(dir, 4<<20)
		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"huge.txt"}`), 64<<10, w)
		require.NoError(t, err)
		_ = w.Flush()
		require.EqualValues(t, len(bigContent), total)
		require.EqualValues(t, len(bigContent)-(64<<10), dropped)
	})
}

func TestListScratchBoundedIncrementalTraversal(t *testing.T) {
	t.Run("execute_enforces_store_byte_limit", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 40; i++ {
			name := filepath.Join(dir, fmt.Sprintf("file_%03d_long_name.txt", i))
			require.NoError(t, os.WriteFile(name, nil, 0600))
		}
		store := NewScratchStore(dir, 128)
		_, err := store.Execute(LocalToolListScratch, json.RawMessage(`{}`))
		require.ErrorIs(t, err, ErrSize)
	})

	t.Run("execute_stream_stops_emission_at_budget_and_counts_full_tree", func(t *testing.T) {
		dir := t.TempDir()
		var expectedTotal int64 = 2 // "[" and "]"
		nEntries := 0
		for d := 0; d < 20; d++ {
			sub := filepath.Join(dir, fmt.Sprintf("dir_%02d", d))
			require.NoError(t, os.MkdirAll(sub, 0700))
			for f := 0; f < 50; f++ {
				rel := fmt.Sprintf("dir_%02d/item_%03d_padding.txt", d, f)
				require.NoError(t, os.WriteFile(filepath.Join(dir, rel), nil, 0600))
				enc, err := json.Marshal(rel)
				require.NoError(t, err)
				expectedTotal += int64(len(enc))
				if nEntries > 0 {
					expectedTotal++
				}
				nEntries++
			}
		}
		var emitted int
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 200, func(_, _, data string) error {
			emitted += len(data)
			return nil
		})
		store := NewScratchStore(dir, 4<<20)
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 200, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.LessOrEqual(t, emitted, 200)
		// Streaming emission stops at the 200-byte budget while bounded batched
		// counting covers every remaining entry so audit totals are complete.
		require.Equal(t, expectedTotal, total)
		require.Equal(t, expectedTotal-int64(emitted), dropped)
	})

	t.Run("empty_dir_returns_json_array_in_both_modes", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1024)
		out, err := store.Execute(LocalToolListScratch, json.RawMessage(`{}`))
		require.NoError(t, err)
		require.Equal(t, "[]", out)

		var streamed strings.Builder
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 1024, func(_, _, data string) error {
			streamed.WriteString(data)
			return nil
		})
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 1024, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.Equal(t, "[]", streamed.String())
		require.EqualValues(t, 2, total)
		require.EqualValues(t, 0, dropped)
	})
}

// E1. Every started local tool execution must emit exactly one terminal
// LocalToolAudit and one CodeEventLocalToolFinished across teardown, nested
// refusal/stop, transport write failure, and malformed local_audit completion.
func TestActiveLocalExecutionAlwaysEmitsTerminalAuditAndEvent(t *testing.T) {
	baseInput := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	assertSingleLocalTerminal := func(t *testing.T, audits []LocalToolAudit, events []CodeEvent, wantStatus string) LocalToolAudit {
		t.Helper()
		var localAudits []LocalToolAudit
		for _, a := range audits {
			if a.Tool == LocalToolExecPython && a.Provenance == nil {
				localAudits = append(localAudits, a)
			}
		}
		require.Len(t, localAudits, 1, "expected exactly one terminal audit for active exec_python")
		require.Equal(t, "c1", localAudits[0].CallID)
		require.True(t, localAudits[0].Approved)
		require.Equal(t, wantStatus, localAudits[0].Status)

		var started, finished []CodeEvent
		for _, e := range events {
			if e.Tool != LocalToolExecPython || e.Provenance != nil {
				continue
			}
			switch e.Kind {
			case CodeEventLocalToolStarted:
				started = append(started, e)
			case CodeEventLocalToolFinished:
				finished = append(finished, e)
			}
		}
		require.Len(t, started, 1, "expected exactly one started event for exec_python")
		require.Len(t, finished, 1, "expected exactly one finished event for exec_python")
		require.Equal(t, "c1", finished[0].CallID)
		require.Equal(t, wantStatus, finished[0].Status)
		return localAudits[0]
	}

	t.Run("teardown_on_runner_failure_and_partial_output", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)
		send(t, conn, `{"kind":"local_output","id":2,"seq":1,"stream":"stdout","data":"partial-log"}`)
		send(t, conn, `{"kind":"failure","reason":"sandbox"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrSandbox)
		a := assertSingleLocalTerminal(t, audits, events, "error")
		require.Equal(t, "partial-log", a.Stdout)
		require.Equal(t, "partial-log", a.Output)
		require.EqualValues(t, len("partial-log"), a.TotalBytes)
		require.NotEmpty(t, a.Error)
	})

	t.Run("teardown_on_authority_revoke", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		g := &grant{}
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, noTool, g)
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)

		g.lost.Store(true)
		res := <-done
		require.ErrorIs(t, res.err, ErrLease)
		assertSingleLocalTerminal(t, audits, events, "canceled")
	})

	t.Run("malformed_local_audit_json", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		send(t, conn, `{"kind":"local_audit","id":3,"name":"exec_python","body":{"unknown_field":1}}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
		a := assertSingleLocalTerminal(t, audits, events, "error")
		require.NotEmpty(t, a.Error)
	})

	t.Run("invalid_local_audit_payload_values", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		send(t, conn, `{"kind":"local_audit","id":3,"name":"exec_python","body":{"status":"bogus","duration_ms":-1}}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
		assertSingleLocalTerminal(t, audits, events, "error")
	})

	t.Run("nested_grant_refusal", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		assertSingleLocalTerminal(t, audits, events, "error")
	})

	t.Run("nested_question_stop", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: true}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Stop)
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)
		assertSingleLocalTerminal(t, audits, events, "stopped")
	})

	t.Run("nested_stop_racing_with_local_audit", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
			return ToolResult{Stop: true}, CallbackError{}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		<-entered

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "done", DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(20 * time.Millisecond)
		close(release)

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Stop)
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)
		assertSingleLocalTerminal(t, audits, events, "stopped")
	})

	t.Run("nested_fault_racing_with_local_audit", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
			return ToolResult{}, CallbackError{Independent: fmt.Errorf("db failed")}
		}
		conn, dec, done := codeSession(t, baseInput, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		<-entered

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "done", DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(20 * time.Millisecond)
		close(release)

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		assertSingleLocalTerminal(t, audits, events, "error")
	})

	t.Run("transport_write_failure_on_local_reply", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		failAfter := 2 // start frame (1) + infer reply (2); fail on local reply (3)
		wrapped := &failWriteInstance{Conn: a, failAtWrite: failAfter}
		digest := "sha256:" + strings.Repeat("a", 64)
		h := Host{
			Profile: Profile{
				ID:         "fixture",
				Policy:     digest,
				Runtime:    runcForTest,
				LocalTools: []string{LocalToolExecPython},
				Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter:    fixedStarter{inst: wrapped},
				Codec:      syntheticCodec{},
			},
			CodeMode:  cm,
			Model:     model,
			Tool:      noTool,
			Authority: &grant{},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, baseInput); done <- completion{r, e} }()

		dec := json.NewDecoder(b)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, b, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, b, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		// Wait briefly for host to hit write error and enter draining, then close peer.
		time.Sleep(30 * time.Millisecond)
		_ = b.Close()

		res := <-done
		require.Error(t, res.err)
		assertSingleLocalTerminal(t, audits, events, "error")
	})
}

type fixedStarter struct{ inst Instance }

func (s fixedStarter) Start(context.Context, Isolation) (Instance, error) { return s.inst, nil }

type failWriteInstance struct {
	net.Conn
	writes      int
	failAtWrite int
}

func (f *failWriteInstance) Write(p []byte) (int, error) {
	f.writes++
	if f.writes > f.failAtWrite {
		return 0, fmt.Errorf("injected pipe write failure")
	}
	return f.Conn.Write(p)
}
func (*failWriteInstance) Name() string                                 { return "fixture" }
func (*failWriteInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

// E1/E5. Both scratch capacity accounting (write_scratch) and listing
// (list_scratch) must use bounded traversal state (depth bound and batched
// directory reads) rather than materializing entire directories with fs.WalkDir.
func TestScratchBoundedBatchedTraversal(t *testing.T) {
	t.Run("depth_bound_enforced_for_list_and_write", func(t *testing.T) {
		dir := t.TempDir()
		cur := dir
		for i := 0; i < 135; i++ {
			cur = filepath.Join(cur, "d")
			require.NoError(t, os.Mkdir(cur, 0700))
		}
		require.NoError(t, os.WriteFile(filepath.Join(cur, "leaf.txt"), []byte("x"), 0600))

		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolListScratch, json.RawMessage(`{}`))
		require.ErrorIs(t, err, ErrSize, "list_scratch must enforce bounded traversal depth")

		_, err = store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"top.txt","content":"hi"}`))
		require.ErrorIs(t, err, ErrSize, "write_scratch capacity accounting must enforce bounded traversal depth")
	})

	t.Run("flat_large_directory_stream_stops_within_budget_and_counts_all_entries", func(t *testing.T) {
		dir := t.TempDir()
		var expectedTotal int64 = 2 // "[" and "]"
		for i := 0; i < 1000; i++ {
			base := fmt.Sprintf("flat_%04d_entry.txt", i)
			require.NoError(t, os.WriteFile(filepath.Join(dir, base), []byte("a"), 0600))
			enc, err := json.Marshal(base)
			require.NoError(t, err)
			expectedTotal += int64(len(enc))
			if i > 0 {
				expectedTotal++ // ","
			}
		}
		var emitted int
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 200, func(_, _, data string) error {
			emitted += len(data)
			return nil
		})
		store := NewScratchStore(dir, 4<<20)
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 200, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.LessOrEqual(t, emitted, 200)
		require.Equal(t, expectedTotal, total, "audit total must include every entry beyond the stream budget")
		require.Equal(t, expectedTotal-int64(emitted), dropped)
	})

	t.Run("tiny_budget_counts_all_entries_even_when_bracket_fills_budget", func(t *testing.T) {
		dir := t.TempDir()
		names := []string{"one.txt", "two.txt", "three.txt"}
		var expectedTotal int64 = 2 // "[" and "]"
		for i, name := range names {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600))
			enc, err := json.Marshal(name)
			require.NoError(t, err)
			expectedTotal += int64(len(enc))
			if i > 0 {
				expectedTotal++
			}
		}
		var out bytes.Buffer
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 1024, func(_, _, data string) error {
			out.WriteString(data)
			return nil
		})
		store := NewScratchStore(dir, 1<<20)
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 1, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.Equal(t, "[", out.String())
		require.Equal(t, expectedTotal, total)
		require.Equal(t, expectedTotal-1, dropped)
	})

	t.Run("write_capacity_accounting_with_subdirs_and_symlinks", func(t *testing.T) {
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "big.bin")
		require.NoError(t, os.WriteFile(outside, []byte(strings.Repeat("Z", 4096)), 0600))
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link.bin")))

		store := NewScratchStore(dir, 100)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/a.txt","content":"`+strings.Repeat("a", 60)+`"}`))
		require.NoError(t, err)
		// Overwriting sub/a.txt with 80 bytes fits in 100-byte cap (symlinks ignored).
		_, err = store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/a.txt","content":"`+strings.Repeat("b", 80)+`"}`))
		require.NoError(t, err)
		// Adding 21 more bytes exceeds 100-byte cap.
		_, err = store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/b.txt","content":"`+strings.Repeat("c", 21)+`"}`))
		require.ErrorIs(t, err, ErrSize)
		// Adding 20 bytes hits exact 100-byte cap.
		_, err = store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/b.txt","content":"`+strings.Repeat("c", 20)+`"}`))
		require.NoError(t, err)
	})

	t.Run("batched_walker_bounds_per_call_entries_and_stops_on_first_batch", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 500; i++ {
			name := filepath.Join(dir, fmt.Sprintf("entry_%04d.txt", i))
			require.NoError(t, os.WriteFile(name, nil, 0600))
		}
		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		defer root.Close()

		stopErr := errors.New("stop walk")
		var batches []int
		var visited int
		err = walkScratchBatchedWithHooks(root, ".", scratchReadDirBatchSize, scratchWalkHooks{
			onBatch: func(n int) { batches = append(batches, n) },
		}, func(_ string, _ os.DirEntry) error {
			visited++
			if visited >= 5 {
				return stopErr
			}
			return nil
		})
		require.ErrorIs(t, err, stopErr)
		require.Len(t, batches, 1, "early stop after 5 entries must read only a single batch")
		require.LessOrEqual(t, batches[0], scratchReadDirBatchSize)
	})
}

// E5. Invalid UTF-8 (mid-file or trailing at EOF) and read failures during
// ExecuteStream(read_scratch) must preserve file size, emitted bytes, and
// dropped bytes rather than discarding totals after partial streaming.
func TestScratchReadStreamPreservesAccountingOnErrors(t *testing.T) {
	t.Run("mid_file_invalid_utf8_after_partial_stream", func(t *testing.T) {
		dir := t.TempDir()
		prefix := bytes.Repeat([]byte("a"), DefaultOutputChunkBytes)
		tail := append([]byte{0xff, 0xfe}, bytes.Repeat([]byte("z"), 500)...)
		content := append(append([]byte(nil), prefix...), tail...)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.txt"), content, 0600))

		var streamed bytes.Buffer
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, int64(len(content)*2), func(_, _, data string) error {
			streamed.WriteString(data)
			return nil
		})
		store := NewScratchStore(dir, int64(len(content)*2))
		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"bad.txt"}`), int64(len(content)*2), w)
		require.ErrorIs(t, err, ErrUnicode)
		require.NoError(t, w.Flush())
		require.EqualValues(t, len(prefix), streamed.Len())
		require.EqualValues(t, len(prefix), w.TotalBytes())
		require.EqualValues(t, len(content), total)
		require.EqualValues(t, len(content)-len(prefix), dropped)
	})

	t.Run("eof_incomplete_utf8_carry_after_partial_stream", func(t *testing.T) {
		dir := t.TempDir()
		prefix := bytes.Repeat([]byte("b"), DefaultOutputChunkBytes-1)
		// Last byte of the first chunk is a 2-byte UTF-8 lead byte (0xc3) held in carry until EOF.
		content := append(append([]byte(nil), prefix...), 0xc3)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "trunc.txt"), content, 0600))

		var streamed bytes.Buffer
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, int64(len(content)*2), func(_, _, data string) error {
			streamed.WriteString(data)
			return nil
		})
		store := NewScratchStore(dir, int64(len(content)*2))
		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"trunc.txt"}`), int64(len(content)*2), w)
		require.ErrorIs(t, err, ErrUnicode)
		require.NoError(t, w.Flush())
		require.EqualValues(t, len(prefix), streamed.Len())
		require.EqualValues(t, len(prefix), w.TotalBytes())
		require.EqualValues(t, len(content), total)
		require.EqualValues(t, 1, dropped)
	})

	t.Run("read_error_after_partial_stream_preserves_file_size_and_dropped_bytes", func(t *testing.T) {
		const fileSize = 100000
		firstChunk := bytes.Repeat([]byte("c"), 4096)
		reader := &failingScratchReader{
			data: firstChunk,
			err:  syscall.EIO,
		}
		var streamed bytes.Buffer
		w := NewOutputChunkWriter("stdout", 1024, fileSize*2, func(_, _, data string) error {
			streamed.WriteString(data)
			return nil
		})
		total, dropped, err := streamScratchFile(reader, fileSize, fileSize*2, w)
		require.ErrorIs(t, err, syscall.EIO)
		require.NoError(t, w.Flush())
		require.EqualValues(t, len(firstChunk), streamed.Len())
		require.EqualValues(t, len(firstChunk), w.TotalBytes())
		require.EqualValues(t, fileSize, total)
		require.EqualValues(t, fileSize-len(firstChunk), dropped)
	})

	t.Run("list_scratch_write_error_preserves_counted_bytes", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "alpha.txt"), []byte("a"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "beta.txt"), []byte("b"), 0600))

		writeBoom := errors.New("stream sink broken")
		store := NewScratchStore(dir, 1<<20)
		total, dropped, err := store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 1<<20, failingScratchWriter{err: writeBoom})
		require.ErrorIs(t, err, writeBoom)
		require.EqualValues(t, len(`["alpha.txt","beta.txt"]`), total)
		require.EqualValues(t, total, dropped)
	})
}

type failingScratchReader struct {
	data []byte
	sent bool
	err  error
}

func (r *failingScratchReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.data)
		return n, nil
	}
	return 0, r.err
}

type failingScratchWriter struct {
	err error
}

func (w failingScratchWriter) Write([]byte) (int, error) {
	return 0, w.err
}

// E1. write_scratch must write to an exclusive temporary file and atomically
// rename after close instead of truncating the target in place, and must reject
// non-regular existing targets (such as Unix sockets) with ErrInput.
func TestScratchWriteAtomicReplacementAndTargetTypeCheck(t *testing.T) {
	t.Run("atomic_replace_preserves_original_inode_and_leaves_no_temp_files", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)

		for _, rel := range []string{"note.txt", "nested/dir/note.txt"} {
			t.Run(rel, func(t *testing.T) {
				initialArgs, err := json.Marshal(map[string]string{"path": rel, "content": "original-payload"})
				require.NoError(t, err)
				_, err = store.Execute(LocalToolWriteScratch, initialArgs)
				require.NoError(t, err)

				fullPath := filepath.Join(dir, filepath.FromSlash(rel))
				beforeInfo, err := os.Lstat(fullPath)
				require.NoError(t, err)
				oldFD, err := os.Open(fullPath)
				require.NoError(t, err)
				defer oldFD.Close()

				replaceArgs, err := json.Marshal(map[string]string{"path": rel, "content": "replaced-payload-v2"})
				require.NoError(t, err)
				out, err := store.Execute(LocalToolWriteScratch, replaceArgs)
				require.NoError(t, err)
				require.Contains(t, out, fmt.Sprintf("%d bytes", len("replaced-payload-v2")))

				afterInfo, err := os.Lstat(fullPath)
				require.NoError(t, err)
				require.False(t, os.SameFile(beforeInfo, afterInfo), "write_scratch must atomically replace via a new inode rather than truncating in place")
				require.Equal(t, os.FileMode(0600), afterInfo.Mode().Perm())

				oldBytes, err := io.ReadAll(oldFD)
				require.NoError(t, err)
				require.Equal(t, "original-payload", string(oldBytes), "open reader on previous version must still see intact original bytes")

				newBytes, err := os.ReadFile(fullPath)
				require.NoError(t, err)
				require.Equal(t, "replaced-payload-v2", string(newBytes))

				entries, err := os.ReadDir(filepath.Dir(fullPath))
				require.NoError(t, err)
				for _, entry := range entries {
					require.False(t, strings.HasPrefix(entry.Name(), ".tether_write_"), "leftover temp file found: %s", entry.Name())
				}
			})
		}
	})

	t.Run("rejects_non_regular_fifo_target_with_ErrInput", func(t *testing.T) {
		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "pipe.fifo")
		if err := mkfifo(fifoPath); errors.Is(err, errors.ErrUnsupported) {
			t.Skip("this platform has no FIFOs")
		} else {
			require.NoError(t, err)
		}

		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"pipe.fifo","content":"overwrite"}`))
		require.ErrorIs(t, err, ErrInput, "write_scratch must reject non-regular targets with ErrInput")

		fi, err := os.Lstat(fifoPath)
		require.NoError(t, err)
		require.NotZero(t, fi.Mode()&os.ModeNamedPipe, "FIFO must remain untouched")

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			require.False(t, strings.HasPrefix(entry.Name(), scratchTempPrefix), "leftover temp file found: %s", entry.Name())
		}
	})

	t.Run("atomic_empty_overwrite_replaces_without_truncating_old_inode", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"clear.txt","content":"keep-me"}`))
		require.NoError(t, err)

		fullPath := filepath.Join(dir, "clear.txt")
		beforeInfo, err := os.Lstat(fullPath)
		require.NoError(t, err)
		oldFD, err := os.Open(fullPath)
		require.NoError(t, err)
		defer oldFD.Close()

		_, err = store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"clear.txt","content":""}`))
		require.NoError(t, err)

		afterInfo, err := os.Lstat(fullPath)
		require.NoError(t, err)
		require.False(t, os.SameFile(beforeInfo, afterInfo))
		require.EqualValues(t, 0, afterInfo.Size())

		oldBytes, err := io.ReadAll(oldFD)
		require.NoError(t, err)
		require.Equal(t, "keep-me", string(oldBytes))
	})
}

type failingScratchWriteFile struct {
	real       *os.File
	writeLimit int
	writeErr   error
	shortWrite bool
	closeErr   error
	onWrite    func()
	onClose    func()
}

func (f *failingScratchWriteFile) Write(p []byte) (int, error) {
	if f.onWrite != nil {
		f.onWrite()
	}
	if f.writeErr != nil {
		if f.real != nil && f.writeLimit > 0 {
			limit := f.writeLimit
			if limit > len(p) {
				limit = len(p)
			}
			n, _ := f.real.Write(p[:limit])
			return n, f.writeErr
		}
		return 0, f.writeErr
	}
	if f.shortWrite {
		limit := len(p) / 2
		if limit == 0 && len(p) > 0 {
			limit = 1
		}
		if f.real != nil && limit > 0 {
			n, err := f.real.Write(p[:limit])
			if err != nil {
				return n, err
			}
			if n == len(p) {
				n--
			}
			return n, nil
		}
		return 0, nil
	}
	if f.real != nil {
		return f.real.Write(p)
	}
	return len(p), nil
}

func (f *failingScratchWriteFile) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	var realErr error
	if f.real != nil {
		realErr = f.real.Close()
	}
	if f.closeErr != nil {
		return f.closeErr
	}
	return realErr
}

// E1. write_scratch must preserve existing file contents and clean up temporary
// files whenever create, write, close, or rename fails (including tmpfs ENOSPC
// and EDQUOT after passing logical-byte accounting), and must rename strictly
// after Close succeeds.
func TestScratchWriteAtomicPreservesExistingOnFailures(t *testing.T) {
	const original = "important-existing-content-must-survive"
	const replacement = "replacement-payload-that-triggers-storage-failure"

	assertNoTempFiles := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			require.False(t, strings.HasPrefix(entry.Name(), scratchTempPrefix), "leftover temp file found: %s", entry.Name())
		}
	}

	t.Run("failure_modes_preserve_existing_file_and_clean_temp", func(t *testing.T) {
		cases := []struct {
			name           string
			wantErr        error
			wantExhausted  bool
			expectNoRename bool
			configureOps   func(renameCalled *bool) scratchWriteOps
		}{
			{
				name:           "create_temp_enospc",
				wantErr:        syscall.ENOSPC,
				wantExhausted:  true,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(*os.Root, string) (scratchWriteFile, error) {
							return nil, syscall.ENOSPC
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "create_temp_edquot",
				wantErr:        syscall.EDQUOT,
				wantExhausted:  true,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(*os.Root, string) (scratchWriteFile, error) {
							return nil, syscall.EDQUOT
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "write_enospc_after_partial_write",
				wantErr:        syscall.ENOSPC,
				wantExhausted:  true,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
							real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
							if err != nil {
								return nil, err
							}
							return &failingScratchWriteFile{real: real, writeLimit: 12, writeErr: syscall.ENOSPC}, nil
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "write_edquot",
				wantErr:        syscall.EDQUOT,
				wantExhausted:  true,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
							real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
							if err != nil {
								return nil, err
							}
							return &failingScratchWriteFile{real: real, writeLimit: 8, writeErr: syscall.EDQUOT}, nil
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "write_short_write",
				wantErr:        io.ErrShortWrite,
				wantExhausted:  false,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
							real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
							if err != nil {
								return nil, err
							}
							return &failingScratchWriteFile{real: real, shortWrite: true}, nil
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "close_enospc",
				wantErr:        syscall.ENOSPC,
				wantExhausted:  true,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
							real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
							if err != nil {
								return nil, err
							}
							return &failingScratchWriteFile{real: real, closeErr: syscall.ENOSPC}, nil
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "close_eio",
				wantErr:        syscall.EIO,
				wantExhausted:  false,
				expectNoRename: true,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
							real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
							if err != nil {
								return nil, err
							}
							return &failingScratchWriteFile{real: real, closeErr: syscall.EIO}, nil
						},
						rename: func(r *os.Root, oldRel, newRel string) error {
							*renameCalled = true
							return r.Rename(oldRel, newRel)
						},
					}
				},
			},
			{
				name:           "rename_enospc",
				wantErr:        syscall.ENOSPC,
				wantExhausted:  true,
				expectNoRename: false,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						rename: func(*os.Root, string, string) error {
							*renameCalled = true
							return syscall.ENOSPC
						},
					}
				},
			},
			{
				name:           "rename_eacces",
				wantErr:        syscall.EACCES,
				wantExhausted:  false,
				expectNoRename: false,
				configureOps: func(renameCalled *bool) scratchWriteOps {
					return scratchWriteOps{
						rename: func(*os.Root, string, string) error {
							*renameCalled = true
							return syscall.EACCES
						},
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				targetRel := "sub/data.txt"
				targetFull := filepath.Join(dir, "sub", "data.txt")
				require.NoError(t, os.MkdirAll(filepath.Dir(targetFull), 0700))
				require.NoError(t, os.WriteFile(targetFull, []byte(original), 0600))
				beforeInfo, err := os.Lstat(targetFull)
				require.NoError(t, err)

				var renameCalled bool
				store := NewScratchStore(dir, 1<<20)
				store.writeOps = tc.configureOps(&renameCalled)

				args, err := json.Marshal(map[string]string{"path": targetRel, "content": replacement})
				require.NoError(t, err)
				_, err = store.Execute(LocalToolWriteScratch, args)
				require.ErrorIs(t, err, tc.wantErr)
				if tc.wantExhausted {
					require.ErrorIs(t, err, ErrScratchExhausted)
					require.ErrorIs(t, err, ErrSize)
					require.True(t, IsStorageExhausted(err))
				} else {
					require.NotErrorIs(t, err, ErrScratchExhausted)
					require.False(t, IsStorageExhausted(err))
				}
				if tc.expectNoRename {
					require.False(t, renameCalled, "rename must not run when create/write/close fails")
				}

				got, err := os.ReadFile(targetFull)
				require.NoError(t, err)
				require.Equal(t, original, string(got), "original file contents must remain intact after failed write")
				afterInfo, err := os.Lstat(targetFull)
				require.NoError(t, err)
				require.True(t, os.SameFile(beforeInfo, afterInfo), "original file inode must remain untouched")
				assertNoTempFiles(t, filepath.Dir(targetFull))
			})
		}
	})

	t.Run("rename_occurs_strictly_after_successful_close", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		var order []string
		store.writeOps = scratchWriteOps{
			createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
				order = append(order, "create")
				real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
				if err != nil {
					return nil, err
				}
				return &failingScratchWriteFile{
					real:    real,
					onWrite: func() { order = append(order, "write") },
					onClose: func() { order = append(order, "close") },
				}, nil
			},
			rename: func(r *os.Root, oldRel, newRel string) error {
				order = append(order, "rename")
				return r.Rename(oldRel, newRel)
			},
		}

		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"ordered.txt","content":"abc"}`))
		require.NoError(t, err)
		require.Equal(t, []string{"create", "write", "close", "rename"}, order)
		got, err := os.ReadFile(filepath.Join(dir, "ordered.txt"))
		require.NoError(t, err)
		require.Equal(t, "abc", string(got))
	})

	t.Run("temp_name_collision_retries_exclusively", func(t *testing.T) {
		dir := t.TempDir()
		collidingRnd := bytes.Repeat([]byte{0xab}, 16)
		freshRnd := bytes.Repeat([]byte{0xcd}, 16)
		collidingName := scratchTempPrefix + hex.EncodeToString(collidingRnd) + scratchTempSuffix
		collidingPath := filepath.Join(dir, collidingName)
		require.NoError(t, os.WriteFile(collidingPath, []byte("preexisting-do-not-clobber"), 0600))

		calls := 0
		store := NewScratchStore(dir, 1<<20)
		store.writeOps = scratchWriteOps{
			randRead: func(b []byte) (int, error) {
				calls++
				if calls == 1 {
					return copy(b, collidingRnd), nil
				}
				return copy(b, freshRnd), nil
			},
		}

		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"target.txt","content":"fresh"}`))
		require.NoError(t, err)
		require.Equal(t, 2, calls, "expected O_EXCL collision to trigger retry with fresh random name")

		gotTarget, err := os.ReadFile(filepath.Join(dir, "target.txt"))
		require.NoError(t, err)
		require.Equal(t, "fresh", string(gotTarget))

		gotColliding, err := os.ReadFile(collidingPath)
		require.NoError(t, err)
		require.Equal(t, "preexisting-do-not-clobber", string(gotColliding), "O_EXCL must prevent clobbering pre-existing colliding file")
	})

	t.Run("new_file_enospc_leaves_no_partial_target_or_temp", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		store.writeOps = scratchWriteOps{
			createTemp: func(r *os.Root, rel string) (scratchWriteFile, error) {
				real, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
				if err != nil {
					return nil, err
				}
				return &failingScratchWriteFile{real: real, writeLimit: 4, writeErr: syscall.ENOSPC}, nil
			},
		}

		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"brand_new.txt","content":"partial-data"}`))
		require.ErrorIs(t, err, syscall.ENOSPC)
		require.ErrorIs(t, err, ErrScratchExhausted)
		_, statErr := os.Lstat(filepath.Join(dir, "brand_new.txt"))
		require.ErrorIs(t, statErr, os.ErrNotExist, "failed new-file write must not leave partial target behind")
		assertNoTempFiles(t, dir)
	})
}

// E1. Missing, null, non-string, non-object, unknown, or duplicate local-tool
// arguments must be rejected before execution without modifying existing files.
func TestScratchStoreRejectsMalformedArgumentsAndPreservesExistingFiles(t *testing.T) {
	t.Run("write_scratch_malformed_args_preserve_existing_file", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"keep.txt","content":"preserve-me"}`))
		require.NoError(t, err)
		targetPath := filepath.Join(dir, "keep.txt")
		beforeInfo, err := os.Lstat(targetPath)
		require.NoError(t, err)

		malformed := []struct {
			name    string
			raw     json.RawMessage
			wantErr error
		}{
			{"missing_content", json.RawMessage(`{"path":"keep.txt"}`), ErrInput},
			{"null_content", json.RawMessage(`{"path":"keep.txt","content":null}`), ErrInput},
			{"padded_null_content", json.RawMessage(`{"path":"keep.txt","content": null }`), ErrInput},
			{"number_content", json.RawMessage(`{"path":"keep.txt","content":123}`), ErrInput},
			{"bool_content", json.RawMessage(`{"path":"keep.txt","content":true}`), ErrInput},
			{"array_content", json.RawMessage(`{"path":"keep.txt","content":[]}`), ErrInput},
			{"object_content", json.RawMessage(`{"path":"keep.txt","content":{}}`), ErrInput},
			{"missing_path", json.RawMessage(`{"content":"overwrite"}`), ErrInput},
			{"null_path", json.RawMessage(`{"path":null,"content":"overwrite"}`), ErrInput},
			{"number_path", json.RawMessage(`{"path":123,"content":"overwrite"}`), ErrInput},
			{"empty_object", json.RawMessage(`{}`), ErrInput},
			{"top_level_null", json.RawMessage(`null`), ErrInput},
			{"padded_null", json.RawMessage(`  null  `), ErrInput},
			{"top_level_array", json.RawMessage(`[]`), nil},
			{"top_level_string", json.RawMessage(`"keep.txt"`), nil},
			{"empty_bytes", json.RawMessage{}, nil},
			{"whitespace_only", json.RawMessage(" \t\n "), nil},
			{"unknown_field", json.RawMessage(`{"path":"keep.txt","content":"overwrite","extra":1}`), ErrUnknown},
			{"wrong_case_content", json.RawMessage(`{"path":"keep.txt","Content":"overwrite"}`), ErrUnknown},
			{"wrong_case_path", json.RawMessage(`{"Path":"keep.txt","content":"overwrite"}`), ErrUnknown},
			{"duplicate_content", json.RawMessage(`{"path":"keep.txt","content":"a","content":"b"}`), ErrDuplicate},
			{"trailing_tokens", json.RawMessage(`{"path":"keep.txt","content":"overwrite"} {}`), ErrTrailing},
		}

		for _, tc := range malformed {
			t.Run(tc.name, func(t *testing.T) {
				_, execErr := store.Execute(LocalToolWriteScratch, tc.raw)
				require.Error(t, execErr, "Execute must reject %s", tc.name)
				if tc.wantErr != nil {
					require.ErrorIs(t, execErr, tc.wantErr, "Execute error kind for %s", tc.name)
				}

				var buf bytes.Buffer
				total, dropped, streamErr := store.ExecuteStream(LocalToolWriteScratch, tc.raw, 1024, &buf)
				require.Error(t, streamErr, "ExecuteStream must reject %s", tc.name)
				if tc.wantErr != nil {
					require.ErrorIs(t, streamErr, tc.wantErr, "ExecuteStream error kind for %s", tc.name)
				}
				require.Zero(t, total)
				require.Zero(t, dropped)
				require.Empty(t, buf.Bytes())

				got, readErr := os.ReadFile(targetPath)
				require.NoError(t, readErr)
				require.Equal(t, "preserve-me", string(got), "existing file must remain intact after %s", tc.name)
				afterInfo, statErr := os.Lstat(targetPath)
				require.NoError(t, statErr)
				require.True(t, os.SameFile(beforeInfo, afterInfo), "existing file inode must remain untouched after %s", tc.name)
				entries, readDirErr := os.ReadDir(dir)
				require.NoError(t, readDirErr)
				for _, entry := range entries {
					require.False(t, strings.HasPrefix(entry.Name(), scratchTempPrefix), "unexpected temp file %s after %s", entry.Name(), tc.name)
				}
			})
		}

		// Explicit empty string content remains valid and clears the file intentionally.
		out, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"keep.txt","content":""}`))
		require.NoError(t, err)
		require.Equal(t, "wrote 0 bytes to keep.txt", out)
		got, err := os.ReadFile(targetPath)
		require.NoError(t, err)
		require.Empty(t, got)
	})

	t.Run("read_and_delete_scratch_reject_malformed_args", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"keep.txt","content":"preserve-me"}`))
		require.NoError(t, err)
		targetPath := filepath.Join(dir, "keep.txt")

		malformed := []struct {
			name    string
			raw     json.RawMessage
			wantErr error
		}{
			{"nil", nil, nil},
			{"empty_bytes", json.RawMessage{}, nil},
			{"whitespace_only", json.RawMessage(" \n "), nil},
			{"top_level_null", json.RawMessage(`null`), ErrInput},
			{"empty_object", json.RawMessage(`{}`), ErrInput},
			{"null_path", json.RawMessage(`{"path":null}`), ErrInput},
			{"number_path", json.RawMessage(`{"path":123}`), ErrInput},
			{"bool_path", json.RawMessage(`{"path":false}`), ErrInput},
			{"array_path", json.RawMessage(`{"path":[]}`), ErrInput},
			{"object_path", json.RawMessage(`{"path":{}}`), ErrInput},
			{"empty_path", json.RawMessage(`{"path":""}`), ErrInput},
			{"wrong_case_path", json.RawMessage(`{"Path":"keep.txt"}`), ErrUnknown},
			{"unknown_field", json.RawMessage(`{"path":"keep.txt","extra":1}`), ErrUnknown},
			{"duplicate_path", json.RawMessage(`{"path":"keep.txt","path":"keep.txt"}`), ErrDuplicate},
		}

		for _, tc := range malformed {
			t.Run("read_"+tc.name, func(t *testing.T) {
				_, err := store.Execute(LocalToolReadScratch, tc.raw)
				require.Error(t, err)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				var buf bytes.Buffer
				total, dropped, err := store.ExecuteStream(LocalToolReadScratch, tc.raw, 1024, &buf)
				require.Error(t, err)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				require.Zero(t, total)
				require.Zero(t, dropped)
				require.Empty(t, buf.Bytes())
			})
			t.Run("delete_"+tc.name, func(t *testing.T) {
				_, err := store.Execute(LocalToolDeleteScratch, tc.raw)
				require.Error(t, err)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				got, readErr := os.ReadFile(targetPath)
				require.NoError(t, readErr)
				require.Equal(t, "preserve-me", string(got))
			})
		}
	})

	t.Run("list_scratch_rejects_null_and_malformed_dir", func(t *testing.T) {
		dir := t.TempDir()
		store := NewScratchStore(dir, 1<<20)
		_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"sub/a.txt","content":"hi"}`))
		require.NoError(t, err)

		malformed := []struct {
			name    string
			raw     json.RawMessage
			wantErr error
		}{
			{"null_dir", json.RawMessage(`{"dir":null}`), ErrInput},
			{"padded_null_dir", json.RawMessage(`{"dir": null }`), ErrInput},
			{"number_dir", json.RawMessage(`{"dir":123}`), ErrInput},
			{"bool_dir", json.RawMessage(`{"dir":true}`), ErrInput},
			{"array_dir", json.RawMessage(`{"dir":[]}`), ErrInput},
			{"object_dir", json.RawMessage(`{"dir":{}}`), ErrInput},
			{"wrong_case_dir", json.RawMessage(`{"Dir":"sub"}`), ErrUnknown},
			{"unknown_field", json.RawMessage(`{"dir":"sub","extra":1}`), ErrUnknown},
			{"only_unknown_field", json.RawMessage(`{"extra":1}`), ErrUnknown},
			{"duplicate_dir", json.RawMessage(`{"dir":"sub","dir":"."}`), ErrDuplicate},
			{"whitespace_only", json.RawMessage(" \t\n "), nil},
			{"top_level_null", json.RawMessage(`null`), ErrInput},
			{"top_level_array", json.RawMessage(`[]`), nil},
			{"top_level_string", json.RawMessage(`"sub"`), nil},
		}

		for _, tc := range malformed {
			t.Run("reject_"+tc.name, func(t *testing.T) {
				_, err := store.Execute(LocalToolListScratch, tc.raw)
				require.Error(t, err)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				var buf bytes.Buffer
				total, dropped, err := store.ExecuteStream(LocalToolListScratch, tc.raw, 1024, &buf)
				require.Error(t, err)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				require.Zero(t, total)
				require.Zero(t, dropped)
				require.Empty(t, buf.Bytes())
			})
		}

		for name, raw := range map[string]json.RawMessage{
			"nil":       nil,
			"empty":     json.RawMessage{},
			"empty_obj": json.RawMessage(`{}`),
			"dot_dir":   json.RawMessage(`{"dir":"."}`),
			"empty_dir": json.RawMessage(`{"dir":""}`),
			"sub_dir":   json.RawMessage(`{"dir":"sub"}`),
		} {
			t.Run("accept_"+name, func(t *testing.T) {
				out, err := store.Execute(LocalToolListScratch, raw)
				require.NoError(t, err)
				require.Contains(t, out, "sub/a.txt")
			})
		}
	})
}

// E2. exec_python argument decoding must reject missing, null, non-string,
// non-object, unknown, duplicate, and trailing arguments before launching Python.
func TestDecodeExecPythonArgsRejectsMissingNullAndMalformedArguments(t *testing.T) {
	malformed := []struct {
		name    string
		raw     json.RawMessage
		wantErr error
	}{
		{"nil", nil, nil},
		{"empty_bytes", json.RawMessage{}, nil},
		{"whitespace_only", json.RawMessage(" \t\n "), nil},
		{"top_level_null", json.RawMessage(`null`), ErrInput},
		{"padded_null", json.RawMessage(`  null  `), ErrInput},
		{"top_level_array", json.RawMessage(`[]`), nil},
		{"top_level_string", json.RawMessage(`"print(1)"`), nil},
		{"top_level_number", json.RawMessage(`123`), nil},
		{"empty_object", json.RawMessage(`{}`), ErrInput},
		{"null_code", json.RawMessage(`{"code":null}`), ErrInput},
		{"padded_null_code", json.RawMessage(`{"code": null }`), ErrInput},
		{"number_code", json.RawMessage(`{"code":123}`), ErrInput},
		{"bool_code", json.RawMessage(`{"code":true}`), ErrInput},
		{"array_code", json.RawMessage(`{"code":[]}`), ErrInput},
		{"object_code", json.RawMessage(`{"code":{}}`), ErrInput},
		{"wrong_case_code", json.RawMessage(`{"Code":"print(1)"}`), ErrUnknown},
		{"unknown_field", json.RawMessage(`{"code":"print(1)","extra":1}`), ErrUnknown},
		{"duplicate_code", json.RawMessage(`{"code":"a","code":"b"}`), ErrDuplicate},
		{"trailing_tokens", json.RawMessage(`{"code":"print(1)"} {}`), ErrTrailing},
	}

	for _, tc := range malformed {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			code, err := DecodeExecPythonArgs(tc.raw)
			require.Error(t, err)
			require.Empty(t, code)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}
		})
	}

	valid := []struct {
		name string
		raw  json.RawMessage
		want string
	}{
		{"simple", json.RawMessage(`{"code":"print(1)"}`), "print(1)"},
		{"explicit_empty_string", json.RawMessage(`{"code":""}`), ""},
		{"padded_object", json.RawMessage("  {\"code\":\"x = 1\\nprint(x)\"}  "), "x = 1\nprint(x)"},
	}
	for _, tc := range valid {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			got, err := DecodeExecPythonArgs(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// A write or delete confirmation longer than the output budget is a truncated
// success: the emitted bytes stay inside the budget and the rest is counted
// as dropped, as for file and listing output.
func TestScratchConfirmationIsHeldToTheOutputBudget(t *testing.T) {
	store := NewScratchStore(t.TempDir(), 1<<20)
	path := strings.Repeat("a", 100) + "/" + strings.Repeat("b", 100) + ".txt"
	for _, tool := range []string{LocalToolWriteScratch, LocalToolDeleteScratch} {
		fields := map[string]string{"path": path}
		if tool == LocalToolWriteScratch {
			fields["content"] = "x"
		}
		args, err := json.Marshal(fields)
		require.NoError(t, err)
		var out bytes.Buffer
		total, dropped, err := store.ExecuteStream(tool, args, 64, &out)
		require.NoError(t, err, tool)
		require.Greater(t, total, int64(64), tool)
		require.LessOrEqual(t, out.Len(), 64, tool)
		require.Equal(t, total-int64(out.Len()), dropped, tool)
	}
}

// A dispatch that ended only because the run tore it down is clean. A
// callback that failed on its own account is not, even when its error also
// carries the teardown.
func TestCleanTeardownExcludesIndependentCallbackFailures(t *testing.T) {
	require.True(t, cleanTeardown(ErrTeardown))
	require.True(t, cleanTeardown(&AttemptError{Cause: ErrTeardown}))
	own := errors.New("tool failed on its own")
	require.False(t, cleanTeardown(&AttemptError{Cause: ErrTool, Callback: errors.Join(ErrTeardown, own)}))
	require.False(t, cleanTeardown(own))
	require.False(t, cleanTeardown(nil))
}

// Code mode supports linux/arm64 only. A code-mode policy is refused for any
// other architecture with its own error, also when it pins a binary for it.
func TestCodeModePoliciesRefuseOtherArchitectures(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}
	for id, model := range map[string]string{"claude-code": "claude-sonnet-4-6", "codex-code": "gpt-4.1"} {
		_, err := BuiltinForArch(id, runcForTest, model, "amd64", cfg)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrCodeModeArch)
		require.ErrorContains(t, err, id)
		require.ErrorContains(t, err, "linux/arm64 only")
	}
	_, err := BuiltinForArch("claude", runcForTest, "claude-sonnet-4-6", "amd64", cfg)
	require.NoError(t, err, "attempt profiles still run on amd64")

	policy, _, err := LoadPolicyForArch("claude-code", "arm64")
	require.NoError(t, err)
	policy.ID = "custom-code"
	policy.Codec = "claude"
	policy.SHA256ByArch = map[string]string{"amd64": strings.Repeat("a", 64)}
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(policy))
	_, _, err = reg.LoadForArch("custom-code", "arm64")
	require.NoError(t, err)
	_, _, err = reg.LoadForArch("custom-code", "amd64")
	require.ErrorIs(t, err, ErrCodeModeArch)
}
