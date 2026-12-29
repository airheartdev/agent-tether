package agenttether_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/conformance"
	"github.com/stretchr/testify/require"
)

type containerGrant struct{}

func (containerGrant) Check(ctx context.Context) error      { return ctx.Err() }
func (containerGrant) CheckLease(ctx context.Context) error { return ctx.Err() }

// E1/E2/E5. Pinned-image container E2E test verifying opt-in claude-code and
// codex-code profiles, dedicated /scratch tmpfs isolation, scratch tool execution
// through the shipped runner, and audit/event reporting.
func TestCodeModeContainerScratchE2E(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_IMAGE_claude_code / TETHER_IMAGE_codex_code to run pinned-image code-mode container tests.")
	}
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		t.Run(tc.profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, admitTestRuntime(t, runtime), tc.model, cfg)
			require.NoError(t, err)

			// Verify live container mounts /scratch separately from noexec /tmp.
			iso := tether.Isolation{
				Runtime:  admitTestRuntime(t, runtime),
				Image:    image,
				Lease:    cfg.Lease,
				Grace:    cfg.Grace,
				Deadline: deadline,
				CodeMode: &tether.IsolationCodeMode{ScratchBytes: tether.DefaultScratchBytes, ExecPython: false},
			}
			inst, err := p.Starter.Start(ctx, iso)
			if runtime == tether.RuntimeRunsc {
				// Code mode never runs under gVisor. See SECURITY.md,
				// "Fail-closed code-mode confinement".
				require.ErrorIs(t, err, tether.ErrProgramConfinement)
				return
			}
			require.NoError(t, err)
			func() {
				defer inst.Close()
				conformance.Docker(t, ctx, inst.Name(), iso)
			}()

			in := tether.Input{
				Instructions: "Use scratch tools.",
				Parts:        []string{"Write, read, list, and delete a scratch file."},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     5,
				Tools: []tether.Definition{
					{Name: tether.LocalToolWriteScratch, Description: "Write scratch.", Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`)},
					{Name: tether.LocalToolReadScratch, Description: "Read scratch.", Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
					{Name: tether.LocalToolListScratch, Description: "List scratch.", Schema: json.RawMessage(`{"type":"object","properties":{"dir":{"type":"string"}}}`)},
					{Name: tether.LocalToolDeleteScratch, Description: "Delete scratch.", Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
				},
			}

			var audits []tether.LocalToolAudit
			var events []tether.CodeEvent
			var readResult, listResult tether.ToolResult
			cm := &tether.CodeMode{
				LocalTools: []string{
					tether.LocalToolWriteScratch,
					tether.LocalToolReadScratch,
					tether.LocalToolListScratch,
					tether.LocalToolDeleteScratch,
				},
				OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
				OnEvent: func(e tether.CodeEvent) { events = append(events, e) },
			}

			h := tether.Host{
				Profile:   p,
				CodeMode:  cm,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					switch len(c.History) {
					case 0:
						return tether.Answer{Call: &tether.Call{
							ID:        "c_write",
							Name:      tether.LocalToolWriteScratch,
							Arguments: json.RawMessage(`{"path":"note.txt","content":"container-scratch-ok"}`),
						}}, tether.CallbackError{}
					case 1:
						return tether.Answer{Call: &tether.Call{
							ID:        "c_read",
							Name:      tether.LocalToolReadScratch,
							Arguments: json.RawMessage(`{"path":"note.txt"}`),
						}}, tether.CallbackError{}
					case 2:
						readResult = c.History[1].Result
						return tether.Answer{Call: &tether.Call{
							ID:        "c_list",
							Name:      tether.LocalToolListScratch,
							Arguments: json.RawMessage(`{}`),
						}}, tether.CallbackError{}
					case 3:
						listResult = c.History[2].Result
						return tether.Answer{Call: &tether.Call{
							ID:        "c_del",
							Name:      tether.LocalToolDeleteScratch,
							Arguments: json.RawMessage(`{"path":"note.txt"}`),
						}}, tether.CallbackError{}
					default:
						return tether.Answer{Text: "scratch-e2e-complete"}, tether.CallbackError{}
					}
				},
			}

			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, "scratch-e2e-complete", res.Text)
			require.Equal(t, "container-scratch-ok", readResult.Text)
			require.Contains(t, listResult.Text, "note.txt")
			require.Len(t, audits, 4)
			require.Len(t, events, 8)
		})
	}
}

// E2. Stock Docker CLI provides no writable cgroup v2 delegation and runsc lacks
// equivalent filesystem confinement, so exec_python fails closed with pinned images
// on both claude-code and codex-code profiles.
func TestCodeModeContainerExecPythonFailClosed(t *testing.T) {
	runtimeName := os.Getenv("TETHER_RUNTIME")
	if runtimeName == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_IMAGE_claude_code / TETHER_IMAGE_codex_code to verify fail-closed exec_python launch.")
	}
	var ran bool
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		ran = true
		t.Run(tc.profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 10 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, admitTestRuntime(t, runtimeName), tc.model, cfg)
			require.NoError(t, err)

			in := tether.Input{
				Instructions: "Run python.",
				Parts:        []string{"Compute"},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools: []tether.Definition{
					{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
				},
			}
			h := tether.Host{
				Profile:   p,
				CodeMode:  &tether.CodeMode{LocalTools: []string{tether.LocalToolExecPython}, Runtime: tether.RuntimePython},
				Authority: containerGrant{},
				Model: func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "unreachable"}, tether.CallbackError{}
				},
			}
			_, err = h.Run(ctx, in)
			require.ErrorIs(t, err, tether.ErrSandbox)
			if runtimeName == "runsc" {
				require.ErrorIs(t, err, tether.ErrProgramConfinement)
			} else {
				require.ErrorIs(t, err, tether.ErrCgroupUnavailable)
			}
		})
	}
	if !ran {
		t.Skip("Set TETHER_IMAGE_claude_code and/or TETHER_IMAGE_codex_code to verify fail-closed exec_python launch.")
	}
}

func requireDelegatedRuncPrereqs(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("DelegatedRunc container E2E requires Linux with runc and cgroup v2.")
	}
	if os.Getenv("TETHER_RUNTIME") != "" && os.Getenv("TETHER_RUNTIME") != "runc" {
		t.Skip("DelegatedRunc container E2E runs under runc.")
	}
	if _, err := exec.LookPath("runc"); err != nil {
		t.Skipf("runc not found: %v", err)
	}
	if os.Geteuid() != 0 {
		t.Skip("DelegatedRunc container E2E requires root privileges for runc cgroup v2 delegation.")
	}
}

// E2/E6. Real container confinement, child-cgroup OOM recovery, separated attempt
// OOM accounting, and same-attempt retry E2E test using DelegatedRunc across both
// claude-code and codex-code pinned images.
func TestCodeModeContainerPythonConfinementAndOOMRecovery(t *testing.T) {
	requireDelegatedRuncPrereqs(t)

	var ran bool
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		ran = true
		t.Run(tc.profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 20 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, tether.RuncForTest, tc.model, cfg)
			require.NoError(t, err)
			p.Starter = tether.DelegatedRunc{}

			in := tether.Input{
				Instructions: "Exercise confinement, recover from OOM, and retry in the same attempt.",
				Parts:        []string{"Run confinement and OOM checks"},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     5,
				Tools: []tether.Definition{
					{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
				},
			}

			// Turn 1: probe Landlock file-open denial (/etc/passwd, /tmp/cli,
			// /tmp/relay, /tmp/relay/config, /tmp), actual AF_UNIX connection denial
			// (no /tmp/tools.sock or other /tmp Unix relay socket), and actual
			// loopback TCP socket/socketpair denial even with listening ports in
			// /proc/self/net/tcp.
			probeCode := strings.Join([]string{
				"import os, socket",
				"for path in ('/etc/passwd', '/tmp/cli', '/tmp/relay', '/tmp/relay/config', '/tmp'):",
				"    try:",
				"        open(path)",
				"        raise SystemExit('LANDLOCK_BREACH:' + path)",
				"    except PermissionError:",
				"        pass",
				"with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:",
				"    try:",
				"        s.connect('/tmp/tools.sock')",
				"        raise SystemExit('LEGACY_RELAY_UNIX_BREACH')",
				"    except OSError:",
				"        pass",
				"own_sock = os.environ.get('TETHER_TOOL_SOCKET', '')",
				"with open('/proc/self/net/unix') as f:",
				"    for line in f.readlines()[1:]:",
				"        fields = line.split()",
				"        if len(fields) >= 8:",
				"            sock_path = fields[7]",
				"            if sock_path.startswith('/tmp/'):",
				"                raise SystemExit('UNEXPECTED_TMP_UNIX_SOCKET:' + sock_path)",
				"            if sock_path.startswith('/') and sock_path != own_sock:",
				"                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:",
				"                    try:",
				"                        s.connect(sock_path)",
				"                        raise SystemExit('FOREIGN_UNIX_CONNECT_BREACH:' + sock_path)",
				"                    except OSError:",
				"                        pass",
				"listen_ports = []",
				"with open('/proc/self/net/tcp') as f:",
				"    for line in f.readlines()[1:]:",
				"        fields = line.split()",
				"        if len(fields) >= 4 and fields[3] == '0A':",
				"            ip_hex, port_hex = fields[1].split(':')",
				"            if ip_hex == '0100007F':",
				"                listen_ports.append(int(port_hex, 16))",
				"if len(listen_ports) < 2:",
				"    raise SystemExit('EXPECTED_HTTP_AND_RELAY_LOOPBACK_LISTENERS')",
				"for family in (socket.AF_INET, socket.AF_INET6):",
				"    try:",
				"        s = socket.socket(family, socket.SOCK_STREAM)",
				"        try:",
				"            s.connect(('127.0.0.1', listen_ports[0]))",
				"        finally:",
				"            s.close()",
				"        raise SystemExit('TCP_CONNECT_BREACH:' + str(family))",
				"    except PermissionError:",
				"        pass",
				"try:",
				"    a, b = socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)",
				"    a.close()",
				"    b.close()",
				"    raise SystemExit('SOCKETPAIR_BREACH')",
				"except PermissionError:",
				"    pass",
				"try:",
				"    os.kill(os.getpid(), 0)",
				"    raise SystemExit('SYS_KILL_BREACH')",
				"except PermissionError:",
				"    pass",
				"print('CONFINEMENT_VERIFIED')",
			}, "\n")
			probeArgs, _ := json.Marshal(map[string]string{"code": probeCode})

			// Turn 2: allocate far past the 32 MiB child cgroup limit to trigger a real child OOM kill.
			oomArgs, _ := json.Marshal(map[string]string{"code": "x = bytearray(256 * 1024 * 1024)\nprint(len(x))\n"})

			// Turn 3: retry in the same attempt after OOM recovery.
			retryArgs, _ := json.Marshal(map[string]string{"code": "print('RETRY_SUCCEEDED')\n"})

			var audits []tether.LocalToolAudit
			var probeResult, oomResult, retryResult tether.ToolResult
			cm := &tether.CodeMode{
				LocalTools: []string{tether.LocalToolExecPython},
				Runtime:    tether.RuntimePython,
				Limits: tether.ProgramLimits{
					CPUMillis:   500,
					MemoryBytes: 32 << 20,
					MaxPIDs:     16,
					Timeout:     5 * time.Second,
				},
				OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
			}

			h := tether.Host{
				Profile:   p,
				CodeMode:  cm,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					switch len(c.History) {
					case 0:
						return tether.Answer{Call: &tether.Call{ID: "p1", Name: tether.LocalToolExecPython, Arguments: probeArgs}}, tether.CallbackError{}
					case 1:
						probeResult = c.History[0].Result
						return tether.Answer{Call: &tether.Call{ID: "p2", Name: tether.LocalToolExecPython, Arguments: oomArgs}}, tether.CallbackError{}
					case 2:
						oomResult = c.History[1].Result
						return tether.Answer{Call: &tether.Call{ID: "p3", Name: tether.LocalToolExecPython, Arguments: retryArgs}}, tether.CallbackError{}
					default:
						retryResult = c.History[2].Result
						return tether.Answer{Text: "oom-recovered-in-container"}, tether.CallbackError{}
					}
				},
			}

			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, "oom-recovered-in-container", res.Text)
			require.Contains(t, probeResult.Text, "CONFINEMENT_VERIFIED")
			require.True(t, oomResult.IsError)
			pe, ok := tether.ParseProgramToolError(oomResult)
			require.True(t, ok)
			require.Equal(t, tether.ProgramFailureOOM, pe.Reason)
			require.False(t, retryResult.IsError)
			require.Contains(t, retryResult.Text, "RETRY_SUCCEEDED")
			require.NotEqual(t, "oom", res.Reason, "recoverable child Python OOM must not pollute attempt OOM evidence")
			if res.Evidence != nil && res.Evidence.Before != nil && res.Evidence.After != nil {
				require.Equal(t, *res.Evidence.Before, *res.Evidence.After, "attempt local OOM counter must exclude recoverable child Python OOMs")
			}
			require.Len(t, audits, 3)
			require.Equal(t, string(tether.ProgramFailureOOM), audits[1].FailureKind)
			require.Equal(t, "ok", audits[2].Status)
		})
	}
	if !ran {
		t.Skip("Set TETHER_IMAGE_claude_code and/or TETHER_IMAGE_codex_code on Linux with root/runc cgroup v2 delegation to run real container OOM recovery and confinement E2E.")
	}
}

// E3/E4/E6. Real container E2E test verifying program-to-host grant enforcement
// (allowed tool with provenance + out-of-grant refusal) and in-flight callback
// cancellation/recovery races across both claude-code and codex-code images.
func TestCodeModeContainerProgramGrantsAndCallbackRaces(t *testing.T) {
	requireDelegatedRuncPrereqs(t)

	var ran bool
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		ran = true

		t.Run(tc.profile+"/grant_allowed_and_out_of_grant_refused", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 20 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, tether.RuncForTest, tc.model, cfg)
			require.NoError(t, err)
			p.Starter = tether.DelegatedRunc{}

			in := tether.Input{
				Instructions: "Call granted host tools from Python.",
				Parts:        []string{"Exercise grant enforcement"},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     4,
				Tools: []tether.Definition{
					{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
					{Name: "lookup", Description: "Look up topic.", Schema: json.RawMessage(`{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"],"additionalProperties":false}`)},
					{Name: "forbidden", Description: "Ungranted host tool.", Schema: json.RawMessage(`{"type":"object","properties":{"target":{"oneOf":[{"type":"object","properties":{"kind":{"type":"string","const":"a"},"names":{"type":"array","minItems":1,"maxItems":5,"items":{"type":"object","additionalProperties":{"type":"string","maxLength":20}}}},"required":["kind"],"additionalProperties":false},{"type":"object"}]}}}`)},
				},
			}

			allowedArgs, _ := json.Marshal(map[string]string{
				"code": "import tether_tools\nprint('GOT=' + tether_tools.call('lookup', {'topic': 'France'}))\n",
			})
			refusedArgs, _ := json.Marshal(map[string]string{
				"code": "import tether_tools\ntether_tools.call('forbidden', {})\n",
			})

			var audits []tether.LocalToolAudit
			var events []tether.CodeEvent
			var sawProv tether.ToolProvenance
			var hasProv bool
			var forbiddenCalled bool
			var allowedResult tether.ToolResult

			cm := &tether.CodeMode{
				LocalTools: []string{tether.LocalToolExecPython},
				Runtime:    tether.RuntimePython,
				Limits: tether.ProgramLimits{
					CPUMillis:   500,
					MemoryBytes: 64 << 20,
					MaxPIDs:     16,
					Timeout:     5 * time.Second,
				},
				Grant: &tether.ProgramGrant{
					Tools: map[string]json.RawMessage{
						"lookup": json.RawMessage(`{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"],"additionalProperties":false}`),
					},
					MaxCalls: 1,
					Timeout:  4 * time.Second,
				},
				OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
				OnEvent: func(e tether.CodeEvent) { events = append(events, e) },
			}

			h := tether.Host{
				Profile:   p,
				CodeMode:  cm,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					switch len(c.History) {
					case 0:
						return tether.Answer{Call: &tether.Call{ID: "g1", Name: tether.LocalToolExecPython, Arguments: allowedArgs}}, tether.CallbackError{}
					default:
						allowedResult = c.History[0].Result
						return tether.Answer{Call: &tether.Call{ID: "g2", Name: tether.LocalToolExecPython, Arguments: refusedArgs}}, tether.CallbackError{}
					}
				},
				Tool: func(tctx context.Context, k tether.Call) (tether.ToolResult, tether.CallbackError) {
					if k.Name == "forbidden" {
						forbiddenCalled = true
						return tether.ToolResult{Text: "breach"}, tether.CallbackError{}
					}
					sawProv, hasProv = tether.ToolProvenanceFromContext(tctx)
					return tether.ToolResult{Text: "Paris"}, tether.CallbackError{}
				},
			}

			_, err = h.Run(ctx, in)
			require.ErrorIs(t, err, tether.ErrGrant)
			require.Contains(t, allowedResult.Text, "GOT=Paris")
			require.False(t, forbiddenCalled, "out-of-grant host tool must never be invoked")
			require.True(t, hasProv)
			require.Equal(t, "g1", sawProv.ModelCallID)
			require.NotEmpty(t, sawProv.ProgramID)

			var sawLookupAudit, sawRefusedAudit, sawRefusedEvent bool
			for _, a := range audits {
				if a.Tool == "lookup" && a.Provenance != nil && a.Status == "ok" {
					sawLookupAudit = true
				}
				if a.Tool == "forbidden" && a.Provenance != nil && a.Status == "refused" {
					sawRefusedAudit = true
				}
			}
			for _, e := range events {
				if e.Kind == tether.CodeEventProgramToolRefused && e.Tool == "forbidden" && e.Provenance != nil {
					sawRefusedEvent = true
				}
			}
			require.True(t, sawLookupAudit)
			require.True(t, sawRefusedAudit)
			require.True(t, sawRefusedEvent)
		})

		t.Run(tc.profile+"/program_exit_cancels_in_flight_callback_and_recovers", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 20 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, tether.RuncForTest, tc.model, cfg)
			require.NoError(t, err)
			p.Starter = tether.DelegatedRunc{}

			in := tether.Input{
				Instructions: "Run a program whose exit races an in-flight host callback, then recover.",
				Parts:        []string{"Exercise callback cancellation race"},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     4,
				Tools: []tether.Definition{
					{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
					{Name: "slow_tool", Description: "Blocks until canceled.", Schema: json.RawMessage(`{"type":"object"}`)},
				},
			}

			// Start an in-flight tether_tools.call and abruptly exit the Python
			// interpreter while Host.Tool is still blocked.
			raceArgs, _ := json.Marshal(map[string]string{
				"code": "import os, threading, tether_tools\nthreading.Timer(0.15, os._exit, [0]).start()\ntether_tools.call('slow_tool', {})\n",
			})
			recoverArgs, _ := json.Marshal(map[string]string{
				"code": "print('CALLBACK_RACE_RECOVERED')\n",
			})

			var audits []tether.LocalToolAudit
			var events []tether.CodeEvent
			var toolCanceled bool
			var recoveredResult tether.ToolResult

			cm := &tether.CodeMode{
				LocalTools: []string{tether.LocalToolExecPython},
				Runtime:    tether.RuntimePython,
				Limits: tether.ProgramLimits{
					CPUMillis:   500,
					MemoryBytes: 64 << 20,
					MaxPIDs:     16,
					Timeout:     5 * time.Second,
				},
				Grant: &tether.ProgramGrant{
					Tools:    map[string]json.RawMessage{"slow_tool": nil},
					MaxCalls: 1,
					Timeout:  4 * time.Second,
				},
				OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
				OnEvent: func(e tether.CodeEvent) { events = append(events, e) },
			}

			h := tether.Host{
				Profile:   p,
				CodeMode:  cm,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					switch len(c.History) {
					case 0:
						return tether.Answer{Call: &tether.Call{ID: "r1", Name: tether.LocalToolExecPython, Arguments: raceArgs}}, tether.CallbackError{}
					case 1:
						return tether.Answer{Call: &tether.Call{ID: "r2", Name: tether.LocalToolExecPython, Arguments: recoverArgs}}, tether.CallbackError{}
					default:
						recoveredResult = c.History[1].Result
						return tether.Answer{Text: "callback-race-complete"}, tether.CallbackError{}
					}
				},
				Tool: func(tctx context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					<-tctx.Done()
					toolCanceled = true
					return tether.ToolResult{}, tether.CallbackError{Interrupted: true}
				},
			}

			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, "callback-race-complete", res.Text)
			require.Contains(t, recoveredResult.Text, "CALLBACK_RACE_RECOVERED")
			require.True(t, toolCanceled, "in-flight host callback must be canceled when program exits")

			var sawCanceledAudit, sawCanceledEvent bool
			for _, a := range audits {
				if a.Tool == "slow_tool" && a.Provenance != nil && a.Status == "canceled" {
					sawCanceledAudit = true
				}
			}
			for _, e := range events {
				if e.Kind == tether.CodeEventProgramToolFinished && e.Tool == "slow_tool" && e.Provenance != nil && e.Status == "canceled" {
					sawCanceledEvent = true
				}
			}
			require.True(t, sawCanceledAudit)
			require.True(t, sawCanceledEvent)
		})
	}
	if !ran {
		t.Skip("Set TETHER_IMAGE_claude_code and/or TETHER_IMAGE_codex_code on Linux with root/runc cgroup v2 delegation to run real container grant and callback race E2E.")
	}
}

type containerFailureRecoveryCase struct {
	name         string
	failCode     string
	retryMarker  string
	timeout      time.Duration
	outputCfg    tether.OutputConfig
	wantReason   tether.ProgramFailureKind
	wantExitCode *int
	wantSignal   *int
	wantStdout   string
	wantStderr   string
	wantDropped  bool
}

func containerFailureRecoveryCases() []containerFailureRecoveryCase {
	return []containerFailureRecoveryCase{
		{
			name:         "nonzero_exit_and_retry",
			failCode:     "import sys\nprint('BEFORE_EXIT')\nprint('ERR_DETAIL', file=sys.stderr)\nsys.exit(7)\n",
			retryMarker:  "RETRY_AFTER_EXIT_OK",
			timeout:      5 * time.Second,
			wantReason:   tether.ProgramFailureExit,
			wantExitCode: intPtr(7),
			wantStdout:   "BEFORE_EXIT",
			wantStderr:   "ERR_DETAIL",
		},
		{
			name:        "timeout_and_retry",
			failCode:    "import time\nprint('BEFORE_TIMEOUT', flush=True)\ntime.sleep(10)\n",
			retryMarker: "RETRY_AFTER_TIMEOUT_OK",
			timeout:     time.Second,
			wantReason:  tether.ProgramFailureTimeout,
		},
		{
			name:        "fatal_signal_and_retry",
			failCode:    "import signal\nprint('BEFORE_SIGNAL', flush=True)\nsignal.raise_signal(signal.SIGTERM)\n",
			retryMarker: "RETRY_AFTER_SIGNAL_OK",
			timeout:     5 * time.Second,
			wantReason:  tether.ProgramFailureSignal,
			wantSignal:  intPtr(int(syscall.SIGTERM)),
			wantStdout:  "BEFORE_SIGNAL",
		},
		{
			name:        "output_limit_and_retry",
			failCode:    "import sys\nsys.stdout.write('A' * (128 * 1024))\nsys.stdout.flush()\n",
			retryMarker: "RETRY_AFTER_OUTPUT_LIMIT_OK",
			timeout:     5 * time.Second,
			outputCfg: tether.OutputConfig{
				MaxModelBytes: 1024,
				MaxAuditBytes: 16 << 10,
			},
			wantReason:  tether.ProgramFailureLimit,
			wantDropped: true,
		},
	}
}

// Verifies the real-container failure-recovery Python snippets are compatible
// with runner seccomp confinement (SYS_KILL is denied with EPERM while self
// SYS_TGKILL via signal.raise_signal is permitted) and that the fatal-signal
// snippet actually terminates with SIGTERM.
func TestCodeModeContainerFailureRecoveryCasesCompatibleWithSeccomp(t *testing.T) {
	cases := containerFailureRecoveryCases()
	var sawSignalCase bool
	for _, fc := range cases {
		require.NotContains(t, fc.failCode, "os.kill(", "case %s must not call os.kill, which runner seccomp denies with EPERM", fc.name)
		if fc.name != "fatal_signal_and_retry" {
			continue
		}
		sawSignalCase = true
		require.Contains(t, fc.failCode, "signal.raise_signal(signal.SIGTERM)")
		py, err := exec.LookPath("python3")
		if err != nil {
			t.Skipf("python3 not found: %v", err)
		}
		execer, err := tether.NewProgramExecutor(tether.ProgramSpec{
			Runtime:    tether.RuntimePython,
			PythonPath: py,
			ScratchDir: t.TempDir(),
			Limits: tether.ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 64 << 20,
				MaxPIDs:     16,
				Timeout:     fc.timeout,
			},
		})
		require.NoError(t, err)
		out := execer.Run(t.Context(), fc.failCode)
		require.False(t, out.OK)
		require.False(t, out.ConfinementFailed)
		require.Equal(t, string(tether.ProgramFailureSignal), out.FailureKind)
		require.Nil(t, out.ExitCode)
		require.NotNil(t, out.Signal)
		require.Equal(t, int(syscall.SIGTERM), *out.Signal)
		require.Contains(t, out.Stdout, "BEFORE_SIGNAL")
	}
	require.True(t, sawSignalCase)
}

// E2/E5/E6. Real container E2E test verifying structured recovery and
// same-attempt retry for nonzero exit, timeout, fatal signal, and output-limit
// termination across both claude-code and codex-code pinned images.
func TestCodeModeContainerPythonFailureRecoveryModes(t *testing.T) {
	requireDelegatedRuncPrereqs(t)

	var ran bool
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		ran = true

		cases := containerFailureRecoveryCases()

		for _, fc := range cases {
			t.Run(tc.profile+"/"+fc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
				defer cancel()

				cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 20 * time.Second, Grace: 2 * time.Second}
				p, err := tether.Builtin(tc.profile, tether.RuncForTest, tc.model, cfg)
				require.NoError(t, err)
				p.Starter = tether.DelegatedRunc{}

				in := tether.Input{
					Instructions: "Recover from a Python failure and retry in the same attempt.",
					Parts:        []string{"Exercise " + fc.name},
					Model:        tc.model,
					MaxTokens:    8192,
					MaxTurns:     4,
					Tools: []tether.Definition{
						{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
					},
				}

				failArgs, err := json.Marshal(map[string]string{"code": fc.failCode})
				require.NoError(t, err)
				retryArgs, err := json.Marshal(map[string]string{"code": "print('" + fc.retryMarker + "')\nprint('x' * 14000)\n"})
				require.NoError(t, err)

				var audits []tether.LocalToolAudit
				var failResult, retryResult tether.ToolResult

				cm := &tether.CodeMode{
					LocalTools: []string{tether.LocalToolExecPython},
					Runtime:    tether.RuntimePython,
					Limits: tether.ProgramLimits{
						CPUMillis:   500,
						MemoryBytes: 64 << 20,
						MaxPIDs:     16,
						Timeout:     fc.timeout,
					},
					Output:  fc.outputCfg,
					OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
				}

				h := tether.Host{
					Profile:   p,
					CodeMode:  cm,
					Authority: containerGrant{},
					Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
						switch len(c.History) {
						case 0:
							return tether.Answer{Call: &tether.Call{ID: "f1", Name: tether.LocalToolExecPython, Arguments: failArgs}}, tether.CallbackError{}
						case 1:
							failResult = c.History[0].Result
							return tether.Answer{Call: &tether.Call{ID: "f2", Name: tether.LocalToolExecPython, Arguments: retryArgs}}, tether.CallbackError{}
						default:
							retryResult = c.History[1].Result
							return tether.Answer{Text: "recovered-" + fc.name}, tether.CallbackError{}
						}
					},
				}

				res, err := h.Run(ctx, in)
				require.NoError(t, err)
				require.Equal(t, "recovered-"+fc.name, res.Text)
				require.NotEqual(t, "oom", res.Reason)

				require.True(t, failResult.IsError)
				pe, ok := tether.ParseProgramToolError(failResult)
				require.True(t, ok)
				require.Equal(t, fc.wantReason, pe.Reason)
				if fc.wantExitCode != nil {
					require.NotNil(t, pe.ExitCode)
					require.Equal(t, *fc.wantExitCode, *pe.ExitCode)
					require.Nil(t, pe.Signal)
				} else if fc.wantReason != tether.ProgramFailureLimit {
					require.Nil(t, pe.ExitCode)
				}
				if fc.wantSignal != nil {
					require.NotNil(t, pe.Signal)
					require.Equal(t, *fc.wantSignal, *pe.Signal)
				}
				if fc.wantStdout != "" {
					require.Contains(t, pe.Stdout, fc.wantStdout)
				}
				if fc.wantStderr != "" {
					require.Contains(t, pe.Stderr, fc.wantStderr)
				}
				if fc.wantDropped {
					require.Greater(t, pe.DroppedBytes, int64(0))
				}

				require.False(t, retryResult.IsError)
				require.Contains(t, retryResult.Text, fc.retryMarker)

				require.Len(t, audits, 2)
				require.Equal(t, "error", audits[0].Status)
				require.Equal(t, string(fc.wantReason), audits[0].FailureKind)
				if fc.wantExitCode != nil {
					require.NotNil(t, audits[0].ExitCode)
					require.Equal(t, *fc.wantExitCode, *audits[0].ExitCode)
				}
				if fc.wantSignal != nil {
					require.NotNil(t, audits[0].Signal)
					require.Equal(t, *fc.wantSignal, *audits[0].Signal)
				}
				if fc.wantDropped {
					require.Greater(t, audits[0].DroppedBytes, int64(0))
				}
				require.Equal(t, "ok", audits[1].Status)
			})
		}
	}
	if !ran {
		t.Skip("Set TETHER_IMAGE_claude_code and/or TETHER_IMAGE_codex_code on Linux with root/runc cgroup v2 delegation to run real container failure recovery E2E.")
	}
}

// E2. Real container E2E test verifying that the lowest accepted MaxPIDs
// ceiling (MinProgramMaxPIDs) successfully boots the Go confinement wrapper
// under atomic child-cgroup attachment (UseCgroupFD), strips wrapper-only Go
// runtime env vars before execve into Python, and enforces the PID limit on
// confined programs without failing the enclosing attempt.
func TestCodeModeContainerMinimumProgramMaxPIDs(t *testing.T) {
	requireDelegatedRuncPrereqs(t)

	var ran bool
	for _, tc := range []struct {
		profile, envVar, model string
	}{
		{"claude-code", "TETHER_IMAGE_claude_code", "claude-sonnet-4-6"},
		{"codex-code", "TETHER_IMAGE_codex_code", "gpt-4.1"},
	} {
		image := os.Getenv(tc.envVar)
		if image == "" {
			continue
		}
		ran = true
		t.Run(tc.profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 20 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(tc.profile, tether.RuncForTest, tc.model, cfg)
			require.NoError(t, err)
			p.Starter = tether.DelegatedRunc{}

			in := tether.Input{
				Instructions: "Run confined Python at the minimum accepted MaxPIDs limit.",
				Parts:        []string{"Exercise minimum MaxPIDs"},
				Model:        tc.model,
				MaxTokens:    8192,
				MaxTurns:     3,
				Tools: []tether.Definition{
					{Name: tether.LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
				},
			}

			minPIDsCode := strings.Join([]string{
				"import os, threading",
				"assert 'GOMAXPROCS' not in os.environ, os.environ.get('GOMAXPROCS')",
				"assert 'GODEBUG' not in os.environ, os.environ.get('GODEBUG')",
				"stop = threading.Event()",
				"threads = []",
				"hit_limit = False",
				"try:",
				"    for _ in range(32):",
				"        th = threading.Thread(target=stop.wait, args=(5.0,))",
				"        th.start()",
				"        threads.append(th)",
				"except (RuntimeError, OSError):",
				"    hit_limit = True",
				"finally:",
				"    stop.set()",
				"    for th in threads:",
				"        th.join(timeout=2.0)",
				"assert hit_limit, f'expected pids.max cap before 32 threads, started {len(threads)}'",
				"print(f'MIN_PIDS_VERIFIED:{len(threads)}')",
			}, "\n")
			minPIDsArgs, err := json.Marshal(map[string]string{"code": minPIDsCode})
			require.NoError(t, err)

			var audits []tether.LocalToolAudit
			var result tether.ToolResult
			cm := &tether.CodeMode{
				LocalTools: []string{tether.LocalToolExecPython},
				Runtime:    tether.RuntimePython,
				Limits: tether.ProgramLimits{
					CPUMillis:   500,
					MemoryBytes: 64 << 20,
					MaxPIDs:     tether.MinProgramMaxPIDs,
					Timeout:     5 * time.Second,
				},
				OnAudit: func(a tether.LocalToolAudit) { audits = append(audits, a) },
			}

			h := tether.Host{
				Profile:   p,
				CodeMode:  cm,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					if len(c.History) == 0 {
						return tether.Answer{Call: &tether.Call{ID: "minpid1", Name: tether.LocalToolExecPython, Arguments: minPIDsArgs}}, tether.CallbackError{}
					}
					result = c.History[0].Result
					return tether.Answer{Text: "min-pids-complete"}, tether.CallbackError{}
				},
			}

			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, "min-pids-complete", res.Text)
			require.False(t, result.IsError, result.Text)
			require.Contains(t, result.Text, "MIN_PIDS_VERIFIED:")
			require.Len(t, audits, 1)
			require.True(t, audits[0].Approved)
			require.Equal(t, "ok", audits[0].Status)
		})
	}
	if !ran {
		t.Skip("Set TETHER_IMAGE_claude_code and/or TETHER_IMAGE_codex_code on Linux with root/runc cgroup v2 delegation to run real container minimum MaxPIDs E2E.")
	}
}

func intPtr(n int) *int { return &n }
