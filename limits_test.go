package agenttether

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLimitsValidationAndHardCeilings(t *testing.T) {
	require.NoError(t, (Limits{}).Validate())
	require.NoError(t, (Limits{
		MaxFrame:        4 << 20,
		MaxConcurrency:  8,
		MaxLifetime:     2 * time.Hour,
		MaxModelCalls:   500,
		MaxOutputTokens: 32768,
		MemoryBytes:     2 << 30,
		TmpfsBytes:      128 << 20,
		MaxPIDs:         256,
		CPUs:            2,
	}).Validate())

	bad := []struct {
		name   string
		limits Limits
	}{
		{"negative_frame", Limits{MaxFrame: -1}},
		{"tiny_frame", Limits{MaxFrame: 512}},
		{"over_frame_ceiling", Limits{MaxFrame: HardMaxFrame + 1}},
		{"negative_concurrency", Limits{MaxConcurrency: -1}},
		{"over_concurrency_ceiling", Limits{MaxConcurrency: HardMaxConcurrency + 1}},
		{"negative_lifetime", Limits{MaxLifetime: -time.Second}},
		{"over_lifetime_ceiling", Limits{MaxLifetime: HardMaxLifetime + time.Second}},
		{"negative_model_calls", Limits{MaxModelCalls: -1}},
		{"over_model_calls_ceiling", Limits{MaxModelCalls: HardMaxModelCalls + 1}},
		{"negative_output_tokens", Limits{MaxOutputTokens: -1}},
		{"over_output_tokens_ceiling", Limits{MaxOutputTokens: HardMaxOutputTokens + 1}},
		{"below_min_memory", Limits{MemoryBytes: HardMinMemory - (1 << 20)}},
		{"over_memory_ceiling", Limits{MemoryBytes: HardMaxMemory + (1 << 20)}},
		{"unaligned_memory", Limits{MemoryBytes: HardMinMemory + 1}},
		{"below_min_tmpfs", Limits{TmpfsBytes: HardMinTmpfs - (1 << 20)}},
		{"over_tmpfs_ceiling", Limits{TmpfsBytes: HardMaxTmpfs + (1 << 20)}},
		{"unaligned_tmpfs", Limits{TmpfsBytes: HardMinTmpfs + 1}},
		{"below_min_pids", Limits{MaxPIDs: HardMinPIDs - 1}},
		{"over_pids_ceiling", Limits{MaxPIDs: HardMaxPIDs + 1}},
		{"negative_cpus", Limits{CPUs: -1}},
		{"over_cpus_ceiling", Limits{CPUs: HardMaxCPUs + 1}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, tc.limits.Validate(), ErrConfig)
		})
	}
}

func TestLimitsConfigurableLaunchFlags(t *testing.T) {
	s := Isolation{
		Runtime:  runcForTest,
		Image:    "image",
		Deadline: time.UnixMilli(9000),
		Lease:    2 * time.Second,
		Limits: Limits{
			MaxFrame:    2 << 20,
			MemoryBytes: 2 << 30,
			TmpfsBytes:  128 << 20,
			MaxPIDs:     256,
			CPUs:        2,
		},
	}
	cmd := workerCommand(t.Context(), s, "fixture", "policy")
	require.Equal(t, []string{
		"docker", "run", "--rm", "--interactive", "--pull=never", "--name=fixture",
		"--network=none", "--read-only",
		"--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
		"--runtime=runc", "--cgroupns=private", "--cap-drop=ALL",
		"--security-opt=no-new-privileges", "--security-opt=seccomp=policy",
		"--pids-limit=256", "--memory=2048m", "--memory-swap=2048m", "--cpus=2",
		"--log-driver=none", "--user=1000:1000", "--entrypoint=/agent-tether-runner",
		"image", "guard", "9000", "2000", "2097152",
	}, cmd.Args)
}

func TestLimitsFrameBoundEnforced(t *testing.T) {
	big := strings.Repeat("a", MaxFrame+1024)
	raw, err := json.Marshal(map[string]string{"text": big})
	require.NoError(t, err)

	// Default StrictDecode keeps 256 KiB bound unchanged.
	var dst map[string]string
	require.ErrorIs(t, StrictDecode(raw, &dst), ErrSize)

	// Raised limit under HardMaxFrame admits the payload.
	require.NoError(t, StrictDecodeWithLimit(raw, &dst, 1<<20))
	require.Equal(t, big, dst["text"])

	// Above configured limit still fails with ErrSize.
	require.ErrorIs(t, StrictDecodeWithLimit(raw, &dst, len(raw)-1), ErrSize)

	// Limit above HardMaxFrame fails with ErrConfig.
	require.ErrorIs(t, StrictDecodeWithLimit(raw, &dst, HardMaxFrame+1), ErrConfig)
}

func TestAttemptModeRejectsConcurrencyAboveOneAndHonorsMaxFrame(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	peer := make(chan net.Conn, 1)
	badHost := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image: digest, Heartbeat: 100 * time.Millisecond, Lease: time.Second, Grace: 200 * time.Millisecond,
				Limits: Limits{MaxConcurrency: 2},
			},
			Starter: syntheticStarter{peer},
			Codec:   syntheticCodec{},
		},
		Model: finalModel, Tool: noTool, Authority: &grant{},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err := badHost.Run(ctx, sample())
	require.ErrorIs(t, err, ErrConfig)

	// Configured MaxFrame allows a larger attempt reply while keeping attempt semantics.
	bigText := strings.Repeat("z", MaxFrame+1024)
	peer2 := make(chan net.Conn, 1)
	okHost := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image: digest, Heartbeat: 100 * time.Millisecond, Lease: 2 * time.Second, Grace: 500 * time.Millisecond,
				Limits: Limits{MaxFrame: 1 << 20, MemoryBytes: 2 << 30, MaxLifetime: 5 * time.Second},
			},
			Starter: syntheticStarter{peer2},
			Codec:   syntheticCodec{},
		},
		Model: func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Text: bigText}, CallbackError{}
		},
		Tool: noTool, Authority: &grant{},
	}
	ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()
	done := make(chan completion, 1)
	go func() {
		r, e := okHost.Run(ctx2, sample())
		done <- completion{r, e}
	}()
	conn := <-peer2
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	require.EqualValues(t, 2<<30, start.Memory)
	require.Equal(t, 1<<20, start.MaxFrame)
	send(t, conn, inferFrame)
	// The host may send heartbeats while the large reply is encoded.
	var reply Response
	for {
		reply = Response{}
		require.NoError(t, dec.Decode(&reply))
		if reply.Kind != "heartbeat" {
			break
		}
	}
	require.True(t, reply.Final)
	send(t, conn, exitFrame)
	got := <-done
	require.NoError(t, got.err)
	require.Equal(t, bigText, got.result.Text)
}

// D2: Attempt mode enforces resolved MaxModelCalls and MaxOutputTokens in
// validation and dispatch while preserving the default 32-turn / 65536-token bounds.
func TestAttemptModeEnforcesConfiguredMaxModelCallsAndMaxOutputTokens(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	// Default bounds preserve 32-turn and 65536-output-token limits.
	inDefault := sample()
	inDefault.MaxTurns = MaxTurns + 1
	require.ErrorIs(t, inDefault.Validate(), ErrInput)
	inDefault = sample()
	inDefault.MaxTokens = DefaultMaxOutputTokens + 1
	require.ErrorIs(t, inDefault.Validate(), ErrInput)

	// Lowered MaxModelCalls rejects higher Input.MaxTurns.
	t.Run("lowered_max_model_calls", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image: digest, Heartbeat: 100 * time.Millisecond, Lease: time.Second, Grace: 200 * time.Millisecond,
					Limits: Limits{MaxModelCalls: 2},
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: finalModel, Tool: noTool, Authority: &grant{},
		}
		in := sample()
		in.MaxTurns = 3
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err := h.Run(ctx, in)
		require.ErrorIs(t, err, ErrInput)
	})

	// Lowered MaxOutputTokens rejects higher Input.MaxTokens.
	t.Run("lowered_max_output_tokens", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image: digest, Heartbeat: 100 * time.Millisecond, Lease: time.Second, Grace: 200 * time.Millisecond,
					Limits: Limits{MaxOutputTokens: 1024},
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: finalModel, Tool: noTool, Authority: &grant{},
		}
		in := sample()
		in.MaxTokens = 2048
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err := h.Run(ctx, in)
		require.ErrorIs(t, err, ErrInput)
	})

	// Raised MaxModelCalls (> 32) and MaxOutputTokens (> 65536) allow an attempt
	// to validate and dispatch past the default 32-turn ceiling.
	t.Run("raised_limits_dispatch_past_32_turns", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		var callCount int
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image: digest, Heartbeat: 200 * time.Millisecond, Lease: 2 * time.Second, Grace: 500 * time.Millisecond,
					Limits: Limits{MaxModelCalls: 40, MaxOutputTokens: 100000},
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
				callCount++
				if callCount <= 33 {
					return Answer{Call: &Call{
						ID:        "c" + string(mustJSON(t, callCount)),
						Name:      "lookup",
						Arguments: json.RawMessage(`{"q":"step"}`),
					}}, CallbackError{}
				}
				return Answer{Text: "finished-turn-34"}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				return ToolResult{Text: "ok"}, CallbackError{}
			},
			Authority: &grant{},
		}
		in := sample()
		in.MaxTurns = 34
		in.MaxTokens = 100000
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() {
			r, e := h.Run(ctx, in)
			done <- completion{r, e}
		}()
		conn := <-peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, 40, start.MaxModelCalls)
		require.Equal(t, 100000, start.MaxOutputTokens)

		seq := 0
		for turn := 1; turn <= 34; turn++ {
			seq++
			send(t, conn, `{"kind":"infer","id":`+string(mustJSON(t, seq))+`,"route":"inference","query":"none","body":{"valid":true}}`)
			var reply Response
			require.NoError(t, dec.Decode(&reply))
			require.Equal(t, "reply", reply.Kind)
			if turn < 34 {
				require.False(t, reply.Final)
				seq++
				send(t, conn, `{"kind":"tool","id":`+string(mustJSON(t, seq))+`,"name":"lookup","body":{"q":"step"}}`)
				var toolReply Response
				require.NoError(t, dec.Decode(&toolReply))
				require.Equal(t, "reply", toolReply.Kind)
			} else {
				require.True(t, reply.Final)
			}
		}
		send(t, conn, exitFrame)
		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "finished-turn-34", got.result.Text)
		require.Equal(t, 34, got.result.ModelCalls)
	})
}

// D2: Resolved frame limit propagates through verification, schema matching,
// and exact JSON equality checks for >256 KiB requests, schemas, and tool args.
func TestRaisedFrameLimitPropagatesThroughVerificationAndComparison(t *testing.T) {
	const bigLimit = 1 << 20
	bigVal := strings.Repeat("x", MaxFrame+4096)
	bigArgsA := mustJSON(t, map[string]any{"payload": bigVal, "n": json.Number("1.0")})
	bigArgsB := mustJSON(t, map[string]any{"n": json.Number("1"), "payload": bigVal})

	t.Run("EquivalentWithLimit", func(t *testing.T) {
		require.False(t, Equivalent(bigArgsA, bigArgsB), "default Equivalent keeps 256 KiB bound")
		require.True(t, EquivalentWithLimit(bigArgsA, bigArgsB, bigLimit))
		require.False(t, EquivalentWithLimit(bigArgsA, bigArgsB, len(bigArgsA)-1))
	})

	t.Run("attempt_mode_large_tool_arguments_and_wireCodec_schema", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		// Test wireCodec (codex has OmittedSchemaKeywords so matchesSchema decodes canonical schema).
		p, err := Builtin("codex", runcForTest, "gpt-4.1", Config{
			Image:     digest,
			Heartbeat: 100 * time.Millisecond,
			Lease:     2 * time.Second,
			Grace:     200 * time.Millisecond,
			Limits:    Limits{MaxFrame: bigLimit},
		})
		require.NoError(t, err)

		// Large schema (>256 KiB) with an omitted keyword ("minLength").
		bigSchema := mustJSON(t, map[string]any{
			"type":        "object",
			"description": bigVal,
			"properties": map[string]any{
				"q": map[string]any{"type": "string", "minLength": 1},
			},
		})
		projectedSchema := mustJSON(t, map[string]any{
			"type":        "object",
			"description": bigVal,
			"properties": map[string]any{
				"q": map[string]any{"type": "string"},
			},
		})
		wc := boundCodec(p.Codec, bigLimit).(*wireCodec)
		require.True(t, wc.matchesSchema(projectedSchema, bigSchema))

		// Attempt-mode wireCodec Verify on a >256 KiB Claude request body.
		cp, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
			Image:     digest,
			Heartbeat: 100 * time.Millisecond,
			Lease:     2 * time.Second,
			Grace:     200 * time.Millisecond,
			Limits:    Limits{MaxFrame: bigLimit},
		})
		require.NoError(t, err)
		bigIn := Input{
			Instructions: bigVal,
			Parts:        []string{"hi"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
			Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
		}
		require.NoError(t, bigIn.ValidateWithLimits(Limits{MaxFrame: bigLimit}))

		// Attempt-mode exchangeLoop.invoke with >256 KiB tool arguments.
		var sawToolArgs json.RawMessage
		loop, err := newLoopWithLimits(sample(),
			func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: bigArgsA}}, CallbackError{}
			},
			func(_ context.Context, call Call) (ToolResult, CallbackError) {
				sawToolArgs = call.Arguments
				return ToolResult{Text: "ok"}, CallbackError{}
			},
			syntheticCodec{},
			Limits{MaxFrame: bigLimit},
		)
		require.NoError(t, err)
		_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)
		res, err := loop.invokeWithHook(t.Context(), "lookup", bigArgsB, nil)
		require.NoError(t, err)
		require.Equal(t, "ok", res.Text)
		require.Equal(t, string(bigArgsA), string(sawToolArgs))

		// Verify wireCodec.Verify accepts >256 KiB body under Builtin's raised MaxFrame.
		// (We expect a RequestFault on reminders rather than ErrSize from StrictDecode.)
		bigBody := mustJSON(t, map[string]any{
			"model":      "claude-sonnet-4-6",
			"max_tokens": 1024,
			"stream":     true,
			"thinking":   map[string]any{"type": "disabled"},
			"system":     []any{map[string]any{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli;"}, map[string]any{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}, map[string]any{"type": "text", "text": bigVal}},
			"tools":      []any{map[string]any{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": map[string]any{"type": "object"}}},
			"messages":   []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "a"}, map[string]any{"type": "text", "text": "b"}, map[string]any{"type": "text", "text": "c"}, map[string]any{"type": "text", "text": "d"}, map[string]any{"type": "text", "text": "hi"}}}},
		})
		require.Greater(t, len(bigBody), MaxFrame)
		err = cp.Codec.Verify("/v1/messages", "beta", bigBody, Conversation{Input: bigIn})
		var rf *RequestFault
		require.ErrorAs(t, err, &rf)
		require.Equal(t, "reminders", rf.Category, "must decode >256 KiB body and match >256 KiB instructions, failing only on synthetic reminders")
	})

	t.Run("session_mode_large_tool_arguments_and_verify_limit", func(t *testing.T) {
		var sawToolArgs json.RawMessage
		sess, conn, dec := startTestSession(t,
			func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "c-big", Name: "lookup", Arguments: bigArgsA}},
				}, SessionCallbackError{}
			},
			func(_ context.Context, call Call) (ToolResult, SessionCallbackError) {
				sawToolArgs = call.Arguments
				return ToolResult{Text: "big-ok"}, SessionCallbackError{}
			},
			nil, &grant{},
			func(cfg *Config) { cfg.Limits.MaxFrame = bigLimit },
		)

		readNextNonHeartbeat := func(dec *json.Decoder) Response {
			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "heartbeat" {
					continue
				}
				return f
			}
		}

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		r1 := readNextNonHeartbeat(dec)
		require.Equal(t, "reply", r1.Kind)

		// Send >256 KiB tool arguments matching c-big via equivalent JSON.
		toolFrame := mustJSON(t, Event{Kind: "tool", ID: 2, Name: "lookup", Body: bigArgsB})
		require.Greater(t, len(toolFrame), MaxFrame)
		send(t, conn, string(toolFrame))

		r2 := readNextNonHeartbeat(dec)
		require.Equal(t, "reply", r2.Kind)
		require.Equal(t, 2, r2.ID)
		require.Equal(t, string(bigArgsA), string(sawToolArgs))

		go func() { _, _ = sess.Shutdown(t.Context(), ShutdownCompleted) }()
		shut := readNextNonHeartbeat(dec)
		require.Equal(t, "shutdown", shut.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)

		// SessionCodec respects configured frame limit: rejects >256 KiB under default limit.
		defaultClaude, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
			Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
		})
		require.NoError(t, err)
		bigSessReq := mustJSON(t, map[string]any{
			"model":      "claude-sonnet-4-6",
			"max_tokens": 512,
			"messages":   []any{map[string]any{"role": "user", "content": bigVal}},
		})
		_, err = defaultClaude.Codec.(SessionCodec).VerifySession("/v1/messages", "beta", bigSessReq, SessionInput{
			Instructions:  "Help.",
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		})
		require.ErrorIs(t, err, ErrSize)
	})
}

// D2: the start frame states a configured /tmp size, so the runner checks its
// mount against the size the starter provisioned; the default is left out,
// which keeps the default start frame unchanged.
func TestStartFrameStatesAConfiguredTmpfsSize(t *testing.T) {
	limits, err := Limits{TmpfsBytes: 128 << 20}.Resolve(false)
	require.NoError(t, err)
	require.Equal(t, int64(128<<20), startFrame(Profile{}, limits).TmpfsBytes)
	limits, err = Limits{}.Resolve(false)
	require.NoError(t, err)
	require.Zero(t, startFrame(Profile{}, limits).TmpfsBytes)
}

// A start frame that names a sandbox-local tool twice, or gives a name no
// tool can have, is refused when it is decoded. Whether the policy allows a
// named tool is the runner's check (localToolNeeds).
func TestStartFrameLocalToolsAreValidated(t *testing.T) {
	frame := func(local string) []byte {
		return []byte(`{"kind":"start","protocol":1,"profile":"p","policy":"d","runtime":"runc","memory":1,"input":{},"lease_ms":1000,"local_tools":` + local + `}`)
	}
	start, _, err := DecodeStart(frame(`["write_scratch","exec_python"]`))
	require.NoError(t, err)
	require.Equal(t, []string{LocalToolWriteScratch, LocalToolExecPython}, start.LocalTools)
	for _, bad := range []string{`["write_scratch","write_scratch"]`, `["not a tool"]`, `[""]`} {
		_, _, err := DecodeStart(frame(bad))
		require.ErrorIs(t, err, ErrFrame, bad)
	}
}

// A session needs a policy that declares a session launch. The code-mode
// profiles declare none, so they run attempts only: launched as a session
// they would start the attempt command line and speak the wrong protocol.
func TestOnlyProfilesWithASessionLaunchSupportSessions(t *testing.T) {
	reg := NewRegistry()
	for id, want := range map[string]bool{"claude": true, "codex": true, "claude-code": false, "codex-code": false} {
		var p Policy
		var err error
		for _, arch := range []string{"arm64", "amd64"} {
			if p, _, err = reg.LoadForArch(id, arch); err == nil {
				break
			}
		}
		require.NoError(t, err, id)
		require.Equal(t, want, p.SupportsSessions(), id)
	}
}
