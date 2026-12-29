"""End-to-end conformance suite running through the Python C1 client."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]
PYTHON_CLIENT_DIR = Path(__file__).resolve().parents[1]
if str(PYTHON_CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_CLIENT_DIR))

from agent_tether.client import _abort_connection  # noqa: E402
from agent_tether import (  # noqa: E402
    Answer,
    AttemptInput,
    Call,
    CallbackError,
    Client,
    Definition,
    IdleEvent,
    Limits,
    SeedMessage,
    SeedToolCall,
    SeedToolResult,
    SessionInput,
    SessionModelRequest,
    SessionModelResponse,
    TetherError,
    ToolResult,
    Usage,
)

DIGEST = "sha256:" + ("a" * 64)
LOOKUP_TOOL = Definition(
    name="lookup",
    description="Look up a value.",
    schema={
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    },
)


class PythonClientConformanceTest(unittest.TestCase):
    _tmpdir: str
    _sock: str
    _proc: subprocess.Popen[str]
    _built_bin: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.mkdtemp(prefix="at-py-", dir="/tmp")
        cls._sock = os.path.join(cls._tmpdir, "s.sock")

        harness_bin = os.environ.get("TETHER_C1_HARNESS")
        if not harness_bin:
            harness_bin = os.path.join(cls._tmpdir, "c1harness")
            cls._built_bin = harness_bin
            subprocess.run(
                ["go", "build", "-o", harness_bin, "./internal/c1harness"],
                cwd=str(ROOT_DIR),
                check=True,
            )

        cls._proc = subprocess.Popen(
            [harness_bin, "-socket", cls._sock],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert cls._proc.stdout is not None
        ready = cls._proc.stdout.readline().strip()
        if ready != "READY":
            stderr_out = cls._proc.stderr.read() if cls._proc.stderr else ""
            cls._proc.kill()
            raise RuntimeError(f"c1harness failed to start (stdout={ready!r}, stderr={stderr_out!r})")

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_proc"):
            if cls._proc.poll() is None:
                cls._proc.terminate()
                try:
                    cls._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cls._proc.kill()
            if cls._proc.stdout:
                cls._proc.stdout.close()
            if cls._proc.stderr:
                cls._proc.stderr.close()
        if hasattr(cls, "_tmpdir"):
            shutil.rmtree(cls._tmpdir, ignore_errors=True)

    def setUp(self) -> None:
        self.client = Client(self._sock, timeout=15.0)

    def test_session_response_sends_every_field_set(self) -> None:
        # Every part goes out inside session_response, its one place. A raw
        # body set together with an answer or calls goes out whole, so the
        # service refuses the pair; the client never drops one half.
        raw_only = SessionModelResponse(raw_body={"id": "msg_raw"}, usage=Usage(input_tokens=1)).to_callback_payload()
        self.assertEqual(list(raw_only), ["session_response"])
        self.assertEqual(raw_only["session_response"]["RawBody"], {"id": "msg_raw"})
        self.assertIn("Usage", raw_only["session_response"])
        both = SessionModelResponse(raw_body={"id": "msg_raw"}, answer=Answer(text="structured")).to_callback_payload()
        self.assertEqual(list(both), ["session_response"])
        self.assertEqual(both["session_response"]["RawBody"], {"id": "msg_raw"})
        self.assertEqual(both["session_response"]["Answer"]["Text"], "structured")
        with_calls = SessionModelResponse(
            raw_body={"id": "msg_raw"}, calls=[Call(id="c1", name="lookup", arguments={})]
        ).to_callback_payload()
        self.assertIn("RawBody", with_calls["session_response"])
        self.assertEqual(len(with_calls["session_response"]["Calls"]), 1)
        structured = SessionModelResponse(answer=Answer(text="only")).to_callback_payload()
        self.assertNotIn("RawBody", structured["session_response"])

    def test_request_bodies_are_utf8_and_refuse_non_finite_numbers(self) -> None:
        # Text goes out as UTF-8, so a body is no larger than its content and
        # fits the same service limits as the TypeScript client's body.
        from agent_tether.client import _encode_body

        body = _encode_body({"parts": ["\U0001F600" * 4]})
        self.assertEqual(body, '{"parts": ["\U0001F600\U0001F600\U0001F600\U0001F600"]}'.encode("utf-8"))
        self.assertNotIn(b"\\u", body)
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                _encode_body({"timeout_ms": bad})

    def test_health(self) -> None:
        h = self.client.health()
        self.assertEqual(h["status"], "ok")
        self.assertEqual(h["protocol"], 1)

    def test_attempt_tool_exchange_and_cache_usage(self) -> None:
        turns: list[dict] = []
        tool_calls: list[Call] = []

        def model_fn(conv: dict) -> Answer:
            turns.append(conv)
            if len(conv.get("History") or []) == 0:
                return Answer(
                    call=Call(id="call_py_1", name="lookup", arguments={"query": "alpha"}),
                    usage=Usage(
                        input_tokens=100,
                        output_tokens=20,
                        cache_read_tokens=60,
                        cache_write_tokens=40,
                        model="claude-sonnet-4-6",
                    ),
                )
            return Answer(
                text="done-from-python",
                usage=Usage(
                    input_tokens=150,
                    output_tokens=30,
                    cache_read_tokens=90,
                    model="claude-sonnet-4-6",
                ),
            )

        def tool_fn(call: Call) -> ToolResult:
            tool_calls.append(call)
            return ToolResult(text="synthetic-result")

        res = self.client.run_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Do research.",
                parts=["Research"],
                model="claude-sonnet-4-6",
                max_tokens=4096,
                max_turns=3,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=tool_fn,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )

        self.assertEqual(res.text, "done-from-python")
        self.assertEqual(res.model_calls, 2)
        self.assertEqual(res.calls, 3)
        self.assertEqual(len(tool_calls), 1)
        self.assertEqual(tool_calls[0].name, "lookup")
        self.assertEqual(tool_calls[0].arguments, {"query": "alpha"})
        self.assertEqual(len(turns), 2)
        # C5 totals equal sum of per-call figures; unreported thinking stays None.
        self.assertEqual(res.usage.input_tokens, 250)
        self.assertEqual(res.usage.output_tokens, 50)
        self.assertEqual(res.usage.cache_read_tokens, 150)
        self.assertEqual(res.usage.cache_write_tokens, 40)
        self.assertIsNone(res.usage.thinking_tokens)
        self.assertEqual(len(res.call_usage), 2)
        self.assertEqual(res.call_usage[0].usage.model, "claude-sonnet-4-6")

    def test_tool_error_flag_reaches_the_service(self) -> None:
        seen: list[dict] = []

        def model_fn(conv: dict) -> Answer:
            history = conv.get("History") or []
            if len(history) == 0:
                return Answer(call=Call(id="call_py_err", name="lookup", arguments={"query": "alpha"}))
            seen.append(history[0]["Result"])
            return Answer(text="handled")

        res = self.client.run_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Do research.",
                parts=["Research"],
                model="claude-sonnet-4-6",
                max_tokens=4096,
                max_turns=3,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=lambda call: ToolResult(text="lookup failed", is_error=True),
        )
        self.assertEqual(res.text, "handled")
        self.assertEqual(seen[0]["Text"], "lookup failed")
        self.assertTrue(seen[0]["IsError"])
        self.assertEqual(ToolResult(text="ok").to_dict(), {"Text": "ok", "Stop": False})

    def test_attempt_question_stop(self) -> None:
        res = self.client.run_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Ask user.",
                parts=["Need info"],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=lambda _: Answer(
                call=Call(id="call_q1", name="lookup", arguments={"query": "ask"})
            ),
            tool_fn=lambda _: ToolResult(text="question-posted", stop=True),
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        self.assertTrue(res.stopped)
        self.assertEqual(res.model_calls, 1)

    def test_attempt_b1_seed_valid_and_truncated_refusal(self) -> None:
        # Truncated seed (tool call without matching tool result) fails before launch with C7 "config" + not_sent=True.
        with self.assertRaises(TetherError) as ctx:
            self.client.run_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Next"],
                    seed=[
                        SeedMessage(role="user", text="Hi"),
                        SeedMessage(
                            role="assistant",
                            tool_calls=[SeedToolCall(id="s1", name="lookup", arguments={"query": "x"})],
                        ),
                    ],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=lambda _: Answer(text="unreachable"),
                tool_fn=lambda _: ToolResult(text="unreachable"),
            )
        self.assertEqual(ctx.exception.code, "config")
        self.assertTrue(ctx.exception.not_sent)

        # Valid forked seed succeeds and passes structured seed to model callback.
        seen_seed: list = []

        def model_fn(conv: dict) -> Answer:
            seen_seed.extend(conv["Input"].get("seed") or [])
            return Answer(text="continued-from-fork")

        res = self.client.run_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Help.",
                parts=["Continue"],
                seed=[
                    SeedMessage(role="user", text="Prior question"),
                    SeedMessage(
                        role="assistant",
                        tool_calls=[SeedToolCall(id="s1", name="lookup", arguments={"query": "x"})],
                    ),
                    SeedMessage(
                        role="tool",
                        tool_results=[SeedToolResult(call_id="s1", content={"v": 1})],
                    ),
                    SeedMessage(role="assistant", text="Prior answer"),
                ],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=lambda _: ToolResult(text="never"),
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        self.assertEqual(res.text, "continued-from-fork")
        self.assertEqual(len(seen_seed), 4)

    def test_attempt_b1_seeded_tool_never_reexecutes(self) -> None:
        tool_runs = 0

        def tool_fn(_: Call) -> ToolResult:
            nonlocal tool_runs
            tool_runs += 1
            return ToolResult(text="should-not-run")

        with self.assertRaises(TetherError) as ctx:
            self.client.run_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="ATTEMPT_REPLAY_SEEDED_TOOL",
                    parts=["Continue"],
                    seed=[
                        SeedMessage(role="user", text="Prior"),
                        SeedMessage(
                            role="assistant",
                            tool_calls=[SeedToolCall(id="s1", name="lookup", arguments={"query": "x"})],
                        ),
                        SeedMessage(
                            role="tool",
                            tool_results=[SeedToolResult(call_id="s1", text="already-done")],
                        ),
                    ],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=lambda _: Answer(text="ok"),
                tool_fn=tool_fn,
                heartbeat_ms=100,
                lease_ms=3000,
                grace_ms=300,
            )
        self.assertEqual(tool_runs, 0)
        self.assertIn(ctx.exception.code, ("tool_refused", "check_failed"))

    def test_attempt_revoke_from_python(self) -> None:
        model_entered = threading.Event()
        release_model = threading.Event()
        tool_runs = 0

        def model_fn(_: dict) -> Answer:
            model_entered.set()
            release_model.wait(timeout=5.0)
            return Answer(call=Call(id="c_rev", name="lookup", arguments={"query": "late"}))

        def tool_fn(_: Call) -> ToolResult:
            nonlocal tool_runs
            tool_runs += 1
            return ToolResult(text="must-not-run")

        handle = self.client.start_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Wait for revoke.",
                parts=["Start"],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=tool_fn,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        self.assertTrue(model_entered.wait(timeout=5.0))
        handle.revoke()
        release_model.set()
        with self.assertRaises(TetherError) as ctx:
            handle.wait(timeout=5.0)
        self.assertEqual(ctx.exception.code, "revoked")
        self.assertEqual(tool_runs, 0)

    def test_lost_event_stream_revokes_the_run(self) -> None:
        # A handle whose event stream breaks can no longer answer callbacks, so
        # it revokes the run instead of leaving it to hold its sandbox.
        model_entered = threading.Event()
        release_model = threading.Event()

        def model_fn(_: dict) -> Answer:
            model_entered.set()
            release_model.wait(timeout=30.0)
            return Answer(text="late")

        handle = self.client.start_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Wait for revoke.",
                parts=["Start"],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
            ),
            model_fn=model_fn,
            timeout_ms=30000,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        try:
            self.assertTrue(model_entered.wait(timeout=5.0))
            # Break the event stream under the client, as a lost connection would.
            _abort_connection(handle._stream_conn)
            with self.assertRaises(TetherError) as ctx:
                handle.wait(timeout=5.0)
            self.assertNotEqual(ctx.exception.code, "timeout")
            deadline = time.monotonic() + 3.0
            status = handle.status()
            while status.get("status") == "running" and time.monotonic() < deadline:
                time.sleep(0.02)
                status = handle.status()
            self.assertNotEqual(status.get("status"), "running", "the run must not outlive its lost stream")
        finally:
            release_model.set()

    def test_session_multi_turn_tool_pause_resume_and_terminate(self) -> None:
        idles: queue.Queue[IdleEvent] = queue.Queue()
        tool_calls: list[Call] = []
        attributions: list[str] = []
        turn_seq = 0
        seq_lock = threading.Lock()

        def model_fn(req: SessionModelRequest) -> SessionModelResponse:
            attributions.append(f"{req.attribution.role}:{req.attribution.positive}")
            with seq_lock:
                nonlocal turn_seq
                turn_seq += 1
                n = turn_seq
            if n == 1:
                return SessionModelResponse(
                    calls=[Call(id="call_s1", name="lookup", arguments={"query": "turn-one"})],
                    usage=Usage(
                        input_tokens=80,
                        output_tokens=15,
                        cache_read_tokens=40,
                        cache_write_tokens=20,
                        model="claude-sonnet-4-6",
                    ),
                )
            if n == 2:
                return SessionModelResponse(
                    answer=Answer(
                        text="turn-one-complete",
                        usage=Usage(input_tokens=90, output_tokens=25, cache_read_tokens=60, model="claude-sonnet-4-6"),
                    )
                )
            return SessionModelResponse(
                answer=Answer(
                    text="turn-two-complete",
                    usage=Usage(input_tokens=110, output_tokens=30, cache_read_tokens=80, model="claude-sonnet-4-6"),
                )
            )

        def tool_fn(call: Call) -> ToolResult:
            tool_calls.append(call)
            return ToolResult(text="session-tool-ok")

        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Assist across turns.",
                parts=["First turn"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=2048,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=tool_fn,
            on_idle=idles.put,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )

        # Verify no cancel endpoint exists.
        self.assertFalse(hasattr(sess, "cancel"))

        ev1 = idles.get(timeout=5.0)
        self.assertEqual(ev1.last_message_id, 0)
        self.assertEqual(ev1.status, "completed")

        # S5 host-only pause -> send_message queues while paused -> resume drains -> Turn 2 completes!
        sess.pause()
        msg_id_box: list[int] = []

        def _send() -> None:
            msg_id_box.append(sess.send_message(["Second turn follow-up"], clean_turn_boundary=True))

        sender = threading.Thread(target=_send)
        sender.start()
        time.sleep(0.08)
        self.assertEqual(len(msg_id_box), 0, "message must stay queued while paused")

        sess.resume()
        sender.join(timeout=5.0)
        self.assertEqual(msg_id_box, [1])

        ev2 = idles.get(timeout=5.0)
        self.assertEqual(ev2.last_message_id, 1)
        self.assertEqual(ev2.status, "completed")

        # Clean terminate (shutdown -> exited).
        res = sess.terminate(reason="completed")
        self.assertEqual(res.shutdown_reason, "completed")
        self.assertEqual(res.model_calls, 3)
        self.assertEqual(res.tool_calls, 1)
        self.assertEqual(res.messages_sent, 1)
        self.assertEqual(len(tool_calls), 1)
        self.assertEqual(attributions, ["main:True", "main:True", "main:True"])
        self.assertEqual(res.usage.input_tokens, 280)
        self.assertEqual(res.usage.output_tokens, 70)
        self.assertEqual(res.usage.cache_read_tokens, 180)
        self.assertEqual(res.usage.cache_write_tokens, 20)
        self.assertIsNone(res.usage.thinking_tokens)

    def test_session_revoke_from_python(self) -> None:
        idles: queue.Queue[IdleEvent] = queue.Queue()
        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Assist.",
                parts=[],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
            ),
            model_fn=lambda _: SessionModelResponse(answer=Answer(text="ok")),
            on_idle=idles.put,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        ev = idles.get(timeout=5.0)
        self.assertEqual(ev.status, "ready")
        sess.revoke()
        with self.assertRaises(TetherError) as ctx:
            sess.wait(timeout=5.0)
        self.assertEqual(ctx.exception.code, "revoked")
        self.assertTrue(ctx.exception.not_sent)

    def test_session_b1_seed_blocks_replay(self) -> None:
        tool_runs = 0

        def tool_fn(_: Call) -> ToolResult:
            nonlocal tool_runs
            tool_runs += 1
            return ToolResult(text="never")

        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="SESSION_REPLAY_SEEDED_TOOL",
                parts=["Continue"],
                seed=[
                    SeedMessage(role="user", text="Prior"),
                    SeedMessage(
                        role="assistant",
                        tool_calls=[SeedToolCall(id="seed_s1", name="lookup", arguments={"query": "alpha"})],
                    ),
                    SeedMessage(
                        role="tool",
                        tool_results=[SeedToolResult(call_id="seed_s1", text="already-done")],
                    ),
                ],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=lambda _: SessionModelResponse(answer=Answer(text="ok")),
            tool_fn=tool_fn,
            heartbeat_ms=100,
            lease_ms=3000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx:
            sess.wait(timeout=5.0)
        self.assertEqual(ctx.exception.code, "tool_refused")
        self.assertEqual(tool_runs, 0)

    def test_callback_exception_stays_host_side_and_sends_sanitized_code(self) -> None:
        sent_callback_bodies: list[dict] = []
        orig_request = self.client._request

        def spy_request(method: str, path: str, body: dict | bytes | None = None) -> dict:
            if "/callbacks/" in path and body is not None:
                sent_callback_bodies.append(json.loads(body) if isinstance(body, bytes) else body)
            return orig_request(method, path, body)

        self.client._request = spy_request  # type: ignore[method-assign]
        try:
            # 1. Attempt model arbitrary exception containing credentials.
            secret_model = "Bearer sk-py-model-secret-12345"

            def failing_model(_: dict) -> Answer:
                raise RuntimeError(f"provider auth error: {secret_model}")

            with self.assertRaises(TetherError) as ctx:
                self.client.run_attempt(
                    profile="claude",
                    image=DIGEST,
                    input=AttemptInput(
                        instructions="Help.",
                        parts=["Hi"],
                        model="claude-sonnet-4-6",
                        max_tokens=1024,
                        max_turns=2,
                    ),
                    model_fn=failing_model,
                    heartbeat_ms=100,
                    lease_ms=3000,
                    grace_ms=300,
                )
            self.assertEqual(ctx.exception.code, "model_error")
            self.assertIsInstance(ctx.exception.__cause__, RuntimeError)
            self.assertIn(secret_model, str(ctx.exception.__cause__))

            # 2. Attempt tool arbitrary exception containing credentials.
            secret_tool = "sk-py-tool-secret-67890"

            def tool_trigger_model(_: dict) -> Answer:
                return Answer(call=Call(id="c_err_tool", name="lookup", arguments={"query": "x"}))

            def failing_tool(_: Call) -> ToolResult:
                raise ValueError(f"tool failed with key {secret_tool}")

            with self.assertRaises(TetherError) as ctx2:
                self.client.run_attempt(
                    profile="claude",
                    image=DIGEST,
                    input=AttemptInput(
                        instructions="Help.",
                        parts=["Hi"],
                        model="claude-sonnet-4-6",
                        max_tokens=1024,
                        max_turns=2,
                        tools=[LOOKUP_TOOL],
                    ),
                    model_fn=tool_trigger_model,
                    tool_fn=failing_tool,
                    heartbeat_ms=100,
                    lease_ms=3000,
                    grace_ms=300,
                )
            self.assertEqual(ctx2.exception.code, "tool_refused")
            self.assertIsInstance(ctx2.exception.__cause__, ValueError)
            self.assertIn(secret_tool, str(ctx2.exception.__cause__))

            # 3. Session CallbackError with secret message & not_sent=True keeps message host-side.
            secret_cb = "sk-py-cb-secret-abcde"

            def session_failing_model(_: SessionModelRequest) -> SessionModelResponse:
                raise CallbackError(message=f"secret {secret_cb}", not_sent=True)

            sess = self.client.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                ),
                model_fn=session_failing_model,
                heartbeat_ms=100,
                lease_ms=3000,
                grace_ms=300,
            )
            with self.assertRaises(TetherError) as ctx3:
                sess.wait(timeout=5.0)
            self.assertEqual(ctx3.exception.code, "model_error")
            self.assertTrue(ctx3.exception.not_sent)
            self.assertIsInstance(ctx3.exception.__cause__, CallbackError)
            self.assertIn(secret_cb, str(ctx3.exception.__cause__))

            # 4. Session tool arbitrary exception containing credentials.
            secret_stool = "sk-py-stool-secret-fghij"

            def session_tool_model(_: SessionModelRequest) -> SessionModelResponse:
                return SessionModelResponse(
                    calls=[Call(id="c_serr_tool", name="lookup", arguments={"query": "x"})]
                )

            def session_failing_tool(_: Call) -> ToolResult:
                raise RuntimeError(f"session tool leak {secret_stool}")

            sess2 = self.client.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=session_tool_model,
                tool_fn=session_failing_tool,
                heartbeat_ms=100,
                lease_ms=3000,
                grace_ms=300,
            )
            with self.assertRaises(TetherError) as ctx4:
                sess2.wait(timeout=5.0)
            self.assertEqual(ctx4.exception.code, "tool_refused")
            self.assertIsInstance(ctx4.exception.__cause__, RuntimeError)
            self.assertIn(secret_stool, str(ctx4.exception.__cause__))
        finally:
            self.client._request = orig_request  # type: ignore[method-assign]

        # Inspect every error payload sent over the wire: zero secrets, zero message fields, only sanitized codes!
        error_payloads = [b["error"] for b in sent_callback_bodies if "error" in b]
        self.assertEqual(len(error_payloads), 4)
        for err_payload in error_payloads:
            serialized = str(err_payload)
            self.assertNotIn("secret", serialized)
            self.assertNotIn("Bearer", serialized)
            self.assertNotIn("message", err_payload)
            self.assertIn(err_payload.get("code"), ("model_error", "tool_refused"))

    def test_callback_raising_outside_exception_still_answers_the_claim(self) -> None:
        """A granted claim is always answered, even when the handler raises
        asyncio.CancelledError, which is not an Exception."""

        def cancelled_model(_: dict) -> Answer:
            raise asyncio.CancelledError()

        with self.assertRaises(TetherError) as ctx:
            self.client.run_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=cancelled_model,
                heartbeat_ms=100,
                lease_ms=3000,
                grace_ms=300,
            )
        self.assertEqual(ctx.exception.code, "model_error")
        self.assertIsInstance(ctx.exception.__cause__, asyncio.CancelledError)

    def test_callback_answer_that_cannot_be_encoded_is_a_handler_failure(self) -> None:
        """An answer that cannot be encoded is reported to the service as a
        handler failure instead of leaving the granted claim unanswered."""

        def unencodable_model(_: dict) -> Answer:
            return Answer(text=object())  # type: ignore[arg-type]

        with self.assertRaises(TetherError) as ctx:
            self.client.run_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=unencodable_model,
                heartbeat_ms=100,
                lease_ms=3000,
                grace_ms=300,
            )
        self.assertEqual(ctx.exception.code, "model_error")
        self.assertIsInstance(ctx.exception.__cause__, TypeError)

    def test_service_owns_callback_submission_outcomes(self) -> None:
        # 1. The service fails a rejected attempt model submission itself; the client does not revoke.
        t0 = time.monotonic()
        handle = self.client.start_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
            ),
            model_fn=lambda _: (_ for _ in ()).throw(CallbackError(code="bogus_code")),
            timeout_ms=60000,
            heartbeat_ms=100,
            lease_ms=30000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx:
            handle.wait(timeout=3.0)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(ctx.exception.code, "model_error")
        self.assertIsInstance(ctx.exception.__cause__, CallbackError)
        self.assertEqual(handle.status()["status"], "failed")

        # 2. Attempt tool callback rejected by server (400 config) must revoke immediately and propagate error.
        t0 = time.monotonic()
        handle2 = self.client.start_attempt(
            profile="claude",
            image=DIGEST,
            input=AttemptInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                max_tokens=1024,
                max_turns=2,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=lambda _: Answer(call=Call(id="c_sub_tool", name="lookup", arguments={"query": "x"})),
            tool_fn=lambda _: (_ for _ in ()).throw(CallbackError(code="bogus_tool_code")),
            timeout_ms=60000,
            heartbeat_ms=100,
            lease_ms=30000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx2:
            handle2.wait(timeout=3.0)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(ctx2.exception.code, "tool_refused")
        self.assertIsInstance(ctx2.exception.__cause__, CallbackError)
        self.assertEqual(handle2.status()["status"], "failed")

        # 3. Session model callback rejected by server (400 config) must revoke immediately and propagate error.
        t0 = time.monotonic()
        sess1 = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
            ),
            model_fn=lambda _: (_ for _ in ()).throw(CallbackError(code="bogus_sess_model")),
            timeout_ms=60000,
            heartbeat_ms=100,
            lease_ms=30000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx3:
            sess1.wait(timeout=3.0)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(ctx3.exception.code, "model_error")
        self.assertIsInstance(ctx3.exception.__cause__, CallbackError)
        self.assertEqual(sess1.status()["status"], "failed")

        # 4. Session tool callback rejected by server (400 config) must revoke immediately and propagate error.
        t0 = time.monotonic()
        sess2 = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=lambda _: SessionModelResponse(
                calls=[Call(id="c_sub_stool", name="lookup", arguments={"query": "x"})]
            ),
            tool_fn=lambda _: (_ for _ in ()).throw(CallbackError(code="bogus_sess_tool")),
            timeout_ms=60000,
            heartbeat_ms=100,
            lease_ms=30000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx4:
            sess2.wait(timeout=3.0)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(ctx4.exception.code, "tool_refused")
        self.assertIsInstance(ctx4.exception.__cause__, CallbackError)
        self.assertEqual(sess2.status()["status"], "failed")

        # 5. A callback request the service never answered revokes the run and keeps the cause.
        orig_request = self.client._request
        revoke_paths: list[str] = []

        def flaky_request(method: str, path: str, body: dict | None = None) -> dict:
            if "/callbacks/" in path:
                raise ConnectionResetError("socket reset during callback")
            if path.endswith("/revoke"):
                revoke_paths.append(path)
            return orig_request(method, path, body)

        self.client._request = flaky_request  # type: ignore[method-assign]
        try:
            handle3 = self.client.start_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=lambda _: Answer(text="ok"),
                timeout_ms=60000,
                heartbeat_ms=100,
                lease_ms=30000,
                grace_ms=300,
            )
            with self.assertRaises(TetherError) as ctx5:
                handle3.wait(timeout=3.0)
            self.assertEqual(ctx5.exception.code, "revoked")
            self.assertIsInstance(ctx5.exception.__cause__, ConnectionResetError)
            self.assertEqual(len(revoke_paths), 1)
            self.assertTrue(revoke_paths[0].endswith(f"/attempts/{handle3.id}/revoke"))
        finally:
            self.client._request = orig_request  # type: ignore[method-assign]

        # 6. Late callback after clean terminate must NOT revoke or fail the terminal result.
        model_entered = threading.Event()
        release_model = threading.Event()
        terminate_revokes: list[str] = []

        def spy_revoke(method: str, path: str, body: dict | None = None) -> dict:
            if path.endswith("/revoke"):
                terminate_revokes.append(path)
            return orig_request(method, path, body)

        self.client._request = spy_revoke  # type: ignore[method-assign]
        try:
            def slow_model(_: SessionModelRequest) -> SessionModelResponse:
                model_entered.set()
                release_model.wait(timeout=5.0)
                return SessionModelResponse(answer=Answer(text="late"))

            sess3 = self.client.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                ),
                model_fn=slow_model,
                timeout_ms=60000,
                heartbeat_ms=100,
                lease_ms=30000,
                grace_ms=300,
            )
            self.assertTrue(model_entered.wait(timeout=3.0))
            res = sess3.terminate(reason="completed")
            release_model.set()
            time.sleep(0.05)
            self.assertEqual(res.shutdown_reason, "completed")
            wait_res = sess3.wait(timeout=3.0)
            self.assertEqual(wait_res.shutdown_reason, "completed")
            self.assertEqual(terminate_revokes, [])
        finally:
            self.client._request = orig_request  # type: ignore[method-assign]

        # 7. When the callback request and the fallback revoke both fail, wait() still unblocks.
        h4_id = ""

        def double_fail(method: str, path: str, body: dict | None = None) -> dict:
            if "/callbacks/" in path:
                raise ConnectionResetError("socket reset during callback")
            if path.endswith("/revoke"):
                raise TetherError("internal", False, "revoke transport down")
            return orig_request(method, path, body)

        self.client._request = double_fail  # type: ignore[method-assign]
        try:
            handle4 = self.client.start_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=lambda _: Answer(text="ok"),
                timeout_ms=60000,
                heartbeat_ms=100,
                lease_ms=30000,
                grace_ms=300,
            )
            h4_id = handle4.id
            with self.assertRaises(TetherError) as ctx7:
                handle4.wait(timeout=3.0)
            self.assertEqual(ctx7.exception.code, "internal")
            self.assertIsInstance(ctx7.exception.__cause__, ConnectionResetError)
        finally:
            self.client._request = orig_request  # type: ignore[method-assign]
            if h4_id:
                try:
                    orig_request("POST", f"/v1/attempts/{h4_id}/revoke")
                except Exception:
                    pass

    def test_truncation_indicator_propagated_across_all_result_paths(self) -> None:
        harness_bin = os.environ.get("TETHER_C1_HARNESS") or self._built_bin
        assert harness_bin is not None
        trunc_sock = os.path.join(self._tmpdir, "trunc.sock")
        proc = subprocess.Popen(
            [harness_bin, "-socket", trunc_sock, "-max-event-bytes", "1024"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        if ready != "READY":
            stderr_out = proc.stderr.read() if proc.stderr else ""
            proc.kill()
            self.fail(f"truncated harness failed to start: {ready!r} {stderr_out!r}")

        try:
            tclient = Client(trunc_sock)

            # 1. Non-truncated attempt reports truncated=False on result and status.
            non_trunc_h = tclient.start_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Hi"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=lambda _: Answer(
                    text="short",
                    usage=Usage(input_tokens=10, output_tokens=5, model="claude-sonnet-4-6"),
                ),
                timeout_ms=10000,
                heartbeat_ms=100,
                lease_ms=5000,
                grace_ms=300,
            )
            non_trunc_res = non_trunc_h.wait(timeout=5.0)
            self.assertFalse(non_trunc_res.truncated)
            self.assertFalse(bool(non_trunc_h.status().get("truncated", False)))

            # 2. Truncated completed attempt propagates truncated=True to result and status.
            trunc_att_h = tclient.start_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Big"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=2,
                ),
                model_fn=lambda _: Answer(
                    text="alpha-β-" * 400,
                    usage=Usage(input_tokens=100, output_tokens=40, cache_read_tokens=20, model="claude-sonnet-4-6"),
                ),
                timeout_ms=10000,
                heartbeat_ms=100,
                lease_ms=5000,
                grace_ms=300,
            )
            trunc_att_res = trunc_att_h.wait(timeout=5.0)
            self.assertTrue(trunc_att_res.truncated)
            self.assertEqual(trunc_att_res.usage.input_tokens, 100)
            self.assertTrue(bool(trunc_att_h.status().get("truncated", False)))

            # 3. Truncated failed attempt propagates truncated=True to TetherError.result and status.
            fail_turns = [0]

            def fail_att_model(_: dict) -> Answer:
                fail_turns[0] += 1
                if fail_turns[0] <= 12:
                    return Answer(
                        call=Call(id=f"c_{fail_turns[0]}", name="lookup", arguments={"query": f"q{fail_turns[0]}"}),
                        usage=Usage(input_tokens=10, output_tokens=5, model="claude-sonnet-4-6-20260201"),
                    )
                raise CallbackError(code="model_error", message="provider fail")

            trunc_fail_h = tclient.start_attempt(
                profile="claude",
                image=DIGEST,
                input=AttemptInput(
                    instructions="Help.",
                    parts=["Loop"],
                    model="claude-sonnet-4-6",
                    max_tokens=1024,
                    max_turns=20,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=fail_att_model,
                tool_fn=lambda _: ToolResult(text="ok"),
                timeout_ms=10000,
                heartbeat_ms=100,
                lease_ms=5000,
                grace_ms=300,
            )
            with self.assertRaises(TetherError) as fail_att_ctx:
                trunc_fail_h.wait(timeout=5.0)
            self.assertEqual(fail_att_ctx.exception.code, "model_error")
            self.assertIsNotNone(fail_att_ctx.exception.result)
            self.assertTrue(fail_att_ctx.exception.result.truncated)
            self.assertEqual(fail_att_ctx.exception.result.usage.input_tokens, 120)
            self.assertTrue(bool(trunc_fail_h.status().get("truncated", False)))

            # 4. Truncated completed session propagates truncated=True to terminate(), wait(), and status().
            sess_idle = queue.Queue()
            sess_calls = [0]

            def sess_model(_: SessionModelRequest) -> SessionModelResponse:
                sess_calls[0] += 1
                if sess_calls[0] <= 12:
                    return SessionModelResponse(
                        calls=[Call(id=f"sc_{sess_calls[0]}", name="lookup", arguments={"query": f"s{sess_calls[0]}"})],
                        usage=Usage(input_tokens=10, output_tokens=5, model="claude-sonnet-4-6-20260201"),
                    )
                return SessionModelResponse(
                    answer=Answer(text="done"),
                    usage=Usage(input_tokens=10, output_tokens=5, model="claude-sonnet-4-6-20260201"),
                )

            sess_h = tclient.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Go"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=sess_model,
                tool_fn=lambda _: ToolResult(text="ok"),
                on_idle=lambda ev: sess_idle.put(ev),
                timeout_ms=10000,
                heartbeat_ms=100,
                lease_ms=5000,
                grace_ms=300,
            )
            sess_idle.get(timeout=5.0)
            term_res = sess_h.terminate(reason="completed")
            wait_res = sess_h.wait(timeout=5.0)
            self.assertTrue(term_res.truncated)
            self.assertTrue(wait_res.truncated)
            self.assertEqual(term_res.usage.input_tokens, 130)
            self.assertEqual(wait_res.usage.input_tokens, 130)
            self.assertTrue(bool(sess_h.status().get("truncated", False)))

            # 5. Truncated failed session propagates truncated=True to TetherError.result and status().
            f_sess_calls = [0]

            def fail_sess_model(_: SessionModelRequest) -> SessionModelResponse:
                f_sess_calls[0] += 1
                if f_sess_calls[0] <= 12:
                    return SessionModelResponse(
                        calls=[Call(id=f"fsc_{f_sess_calls[0]}", name="lookup", arguments={"query": f"f{f_sess_calls[0]}"})],
                        usage=Usage(input_tokens=10, output_tokens=5, model="claude-sonnet-4-6-20260201"),
                    )
                raise CallbackError(code="model_error", message="boom")

            fail_sess_h = tclient.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Go"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=fail_sess_model,
                tool_fn=lambda _: ToolResult(text="ok"),
                timeout_ms=10000,
                heartbeat_ms=100,
                lease_ms=5000,
                grace_ms=300,
            )
            with self.assertRaises(TetherError) as fail_sess_ctx:
                fail_sess_h.wait(timeout=5.0)
            self.assertEqual(fail_sess_ctx.exception.code, "model_error")
            self.assertIsNotNone(fail_sess_ctx.exception.result)
            self.assertTrue(fail_sess_ctx.exception.result.truncated)
            self.assertEqual(fail_sess_ctx.exception.result.usage.input_tokens, 120)
            self.assertTrue(bool(fail_sess_h.status().get("truncated", False)))
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_queued_callbacks_do_not_start_after_revocation(self) -> None:
        # The service refuses the claim of a callback still queued in the executor after revoke().
        started_lock = threading.Lock()
        started_ids: list[str] = []
        pool_full = threading.Event()
        release_workers = threading.Event()
        model_done = threading.Event()

        def model_fn(_: SessionModelRequest) -> SessionModelResponse:
            model_done.set()
            return SessionModelResponse(
                calls=[
                    Call(id=f"c_q_{i}", name="lookup", arguments={"query": f"q{i}"})
                    for i in range(12)
                ]
            )

        def tool_fn(call: Call) -> ToolResult:
            with started_lock:
                started_ids.append(call.id)
                if len(started_ids) == 8:
                    pool_full.set()
            release_workers.wait(timeout=5.0)
            return ToolResult(text="ok")

        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Go"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
                tools=[LOOKUP_TOOL],
            ),
            model_fn=model_fn,
            tool_fn=tool_fn,
            timeout_ms=30000,
            heartbeat_ms=100,
            lease_ms=15000,
            grace_ms=300,
            limits=Limits(max_concurrency=16),
        )
        try:
            self.assertTrue(model_done.wait(timeout=5.0))
            self.assertTrue(pool_full.wait(timeout=5.0))
            # Give the stream thread a moment to queue the remaining 4 tool callbacks into _pool.
            time.sleep(0.1)
            sess.revoke()
            release_workers.set()
            with self.assertRaises(TetherError) as ctx:
                sess.wait(timeout=5.0)
            self.assertEqual(ctx.exception.code, "revoked")
            time.sleep(0.1)
            with started_lock:
                self.assertEqual(len(started_ids), 8, f"queued callbacks started after revoke: {started_ids}")
        finally:
            release_workers.set()

    def test_idle_handler_runs_off_the_callback_pool(self) -> None:
        # An idle handler may block (for instance on wait()); it must not take
        # a worker from the pool that answers model and tool callbacks.
        names: queue.Queue[str] = queue.Queue()
        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
            ),
            model_fn=lambda _: SessionModelResponse(answer=Answer(text="done")),
            on_idle=lambda _: names.put(threading.current_thread().name),
            timeout_ms=30000,
            heartbeat_ms=100,
            lease_ms=15000,
            grace_ms=300,
        )
        try:
            name = names.get(timeout=5.0)
        finally:
            sess.terminate(reason="completed")
        self.assertTrue(name.startswith("agent-tether-idle"), name)
        self.assertIsNot(sess._idle_pool, sess._pool)

    def test_on_idle_failure_revokes_run_and_surfaces_cause(self) -> None:
        def on_idle(_: IdleEvent) -> None:
            raise ValueError("idle handler bug")

        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
            ),
            model_fn=lambda _: SessionModelResponse(answer=Answer(text="done")),
            on_idle=on_idle,
            timeout_ms=30000,
            heartbeat_ms=100,
            lease_ms=15000,
            grace_ms=300,
        )
        with self.assertRaises(TetherError) as ctx:
            sess.wait(timeout=5.0)
        self.assertEqual(ctx.exception.code, "revoked")
        self.assertIsInstance(ctx.exception.__cause__, ValueError)
        self.assertIsInstance(sess.callback_error, ValueError)

    def test_run_ending_failure_is_the_cause_over_an_earlier_handler_error(self) -> None:
        class FalsyError(ValueError):
            # An exception may define its own truth value.
            def __bool__(self) -> bool:
                return False


        # C7: the failure that made the client revoke is the cause wait()
        # reports. An earlier handler error the run survived stays on
        # callback_error and is not blamed for the run's end.
        handle: queue.Queue = queue.Queue()

        def on_idle(_: IdleEvent) -> None:
            handle.get(timeout=5.0)._record_callback_error(KeyError("earlier, survived"))
            raise FalsyError("idle handler bug")

        sess = self.client.start_session(
            profile="claude",
            image=DIGEST,
            input=SessionInput(
                instructions="Help.",
                parts=["Hi"],
                model="claude-sonnet-4-6",
                allowed_models=["claude-sonnet-4-6"],
                max_tokens=1024,
            ),
            model_fn=lambda _: SessionModelResponse(answer=Answer(text="done")),
            on_idle=on_idle,
            timeout_ms=30000,
            heartbeat_ms=100,
            lease_ms=15000,
            grace_ms=300,
        )
        handle.put(sess)
        with self.assertRaises(TetherError) as ctx:
            sess.wait(timeout=5.0)
        self.assertEqual(ctx.exception.code, "revoked")
        self.assertIsInstance(ctx.exception.__cause__, FalsyError)
        self.assertIsInstance(sess.callback_error, KeyError)

    def test_ijson_tool_arguments_refused_by_service_before_dispatch(self) -> None:
        big = 9007199254740993
        for ijson in (False, True):
            seen: list[Call] = []
            results: list[str] = []

            def model_fn(req: SessionModelRequest) -> SessionModelResponse:
                if not seen and not results:
                    results.append("called")
                    return SessionModelResponse(
                        calls=[Call(id=f"c_big_{ijson}", name="lookup", arguments={"query": "x", "n": big})]
                    )
                results.append(str(req.body))
                return SessionModelResponse(answer=Answer(text="done"))

            def tool_fn(call: Call) -> ToolResult:
                seen.append(call)
                return ToolResult(text="ran")

            sess = self.client.start_session(
                profile="claude",
                image=DIGEST,
                input=SessionInput(
                    instructions="Help.",
                    parts=["Go"],
                    model="claude-sonnet-4-6",
                    allowed_models=["claude-sonnet-4-6"],
                    max_tokens=1024,
                    tools=[LOOKUP_TOOL],
                ),
                model_fn=model_fn,
                tool_fn=tool_fn,
                timeout_ms=30000,
                heartbeat_ms=100,
                lease_ms=15000,
                grace_ms=300,
                ijson_tool_arguments=ijson,
            )
            deadline = time.monotonic() + 5.0
            while len(results) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            sess.terminate(reason="completed")
            self.assertGreaterEqual(len(results), 2, "model never saw the tool result")
            if ijson:
                self.assertEqual(seen, [], "lossy arguments must not reach the host tool")
                self.assertIn("tool call refused", results[1])
            else:
                self.assertEqual(seen[0].arguments["n"], big)


class RequestDeadlineTests(unittest.TestCase):
    def test_client_refuses_a_timeout_it_cannot_apply(self) -> None:
        for bad in (0, -1, float("inf"), float("nan"), None, 10**20):
            with self.assertRaises(TetherError) as ctx:
                Client("/tmp/unused.sock", timeout=bad)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "config")

    def test_request_timeout_bounds_a_response_that_trickles_in(self) -> None:
        # A service that accepts a request and never finishes answering must
        # not hold the caller. The limit is on the whole request: each read
        # below succeeds well inside the socket's own per-read timeout.
        tmp = tempfile.mkdtemp(prefix="at-py-")
        path = os.path.join(tmp, "s.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(1)
        stop = threading.Event()
        received = threading.Event()

        def serve() -> None:
            conn, _ = listener.accept()
            try:
                conn.recv(65536)
                received.set()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
                )
                while not stop.wait(0.05):
                    conn.sendall(b"1\r\n \r\n")
            except OSError:
                pass
            finally:
                conn.close()

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        try:
            started = time.monotonic()
            with self.assertRaises(Exception):
                Client(path, timeout=0.3)._request("POST", "/v1/attempts/a/revoke")
            elapsed = time.monotonic() - started
            self.assertTrue(received.is_set(), "the request reached the service")
            self.assertGreaterEqual(elapsed, 0.25, "the limit ended it, not a failed connect")
            self.assertLess(elapsed, 5.0)
        finally:
            stop.set()
            server.join(timeout=5.0)
            listener.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
