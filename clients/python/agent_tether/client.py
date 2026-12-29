"""HTTP+JSON over Unix domain socket client for AgentTether C1 service mode."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import socket
import threading
import time
from typing import Any, Callable

from .errors import TetherError
from .types import (
    Answer,
    AttemptInput,
    AttemptResult,
    Call,
    CallbackError,
    IdleEvent,
    Limits,
    SessionInput,
    SessionModelRequest,
    SessionModelResponse,
    SessionResult,
    ToolResult,
)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float | None = None) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if self.timeout is not None:
                sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def _encode_body(body: Any) -> bytes:
    """The one encoder for everything sent to the service.

    Text is sent as UTF-8, not ASCII escapes, so a body is no larger on the
    wire than its content, and a number JSON cannot carry (NaN or an infinity)
    is an error here instead of an invalid document.
    """
    return json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")


def _raise_for_error(status: int, payload: dict[str, Any] | None) -> None:
    if 200 <= status < 300:
        return
    err_obj = (payload or {}).get("error") or {}
    code = err_obj.get("code") or "internal"
    not_sent = bool(err_obj.get("not_sent", False))
    msg = (payload or {}).get("message") or f"HTTP {status}"
    raise TetherError(code=code, not_sent=not_sent, message=msg)


class _BaseHandle:
    """Forwards service events to host callbacks.

    The service owns authorization: a handler runs only after the service
    grants its claim, and the service decides the outcome of every submission.
    The handle keeps no revocation or closing state of its own.
    """

    def __init__(
        self,
        client: Client,
        resource_prefix: str,
        item_id: str,
        max_workers: int = 8,
    ) -> None:
        self._client = client
        self._prefix = resource_prefix
        self.id = item_id
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        self._idle_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="agent-tether-idle"
        )
        self._done = threading.Event()
        self._result: Any = None
        self._error: TetherError | None = None
        self._state_lock = threading.Lock()
        self._callback_error: BaseException | None = None
        # The failure that made this side revoke the run. It is the cause of
        # the run's end, ahead of an earlier handler error the run survived.
        self._run_failure: BaseException | None = None
        # Set once the run's outcome is known. A handler that fails after
        # that is kept on callback_error and changes nothing else.
        self._ended = False
        self._end_cause: BaseException | None = None
        self._stream_conn: _UnixHTTPConnection | None = None
        self._thread: threading.Thread | None = None

    def _record_callback_error(self, exc: BaseException) -> None:
        with self._state_lock:
            if self._callback_error is None:
                self._callback_error = exc

    @property
    def callback_error(self) -> BaseException | None:
        """First host-side callback exception retained locally (never sent to service)."""
        with self._state_lock:
            return self._callback_error

    def _end(self) -> None:
        """Fix the cause of the run's end, when its outcome becomes known.

        That is the first of: the terminal stream event, the stream ending,
        the answer to terminate(), or a status() that reports the run over.
        """
        with self._state_lock:
            if not self._ended:
                self._ended = True
                self._end_cause = (
                    self._run_failure if self._run_failure is not None else self._callback_error
                )

    def _fail_run(self, exc: BaseException) -> None:
        """Host-side failure the service cannot see: keep the cause and revoke.

        Once the run's outcome is known there is nothing left to fail: the
        error is kept and the stream is left to deliver the outcome.
        """
        self._record_callback_error(exc)
        with self._state_lock:
            if self._ended:
                return
            if self._run_failure is None:
                self._run_failure = exc
        try:
            self._client._request("POST", f"{self._prefix}/{self.id}/revoke")
        except Exception:
            # Checked and broken under the one lock _end() takes, so the
            # stream is never broken after the outcome became known.
            with self._state_lock:
                if not self._ended and self._stream_conn is not None:
                    _abort_connection(self._stream_conn)

    def _post_callback(self, path: str, body: bytes | None = None) -> bool:
        """Reports whether the service accepted the request.

        A service refusal needs no client action: the service has already
        closed or failed that callback. Only a request the service never
        answered fails the run from this side.
        """
        try:
            self._client._request("POST", path, body)
            return True
        except TetherError:
            return False
        except BaseException as exc:
            self._fail_run(exc)
            return False

    def _run_callback(
        self,
        cb_id: str,
        default_code: str,
        produce: Callable[[], dict[str, Any]],
    ) -> None:
        path = f"{self._prefix}/{self.id}/callbacks/{cb_id}"
        if not self._post_callback(f"{path}/claim"):
            return
        # The claim is granted: from here every path either submits an answer
        # or revokes the run, so the service never waits on this callback.
        try:
            failure = _encode_body({"error": {"code": default_code}})
            try:
                # Encode here, once, so a payload that cannot be encoded is a
                # handler failure and never mistaken for a service refusal.
                payload = _encode_body(produce())
            except CallbackError as cb_err:
                self._record_callback_error(cb_err)
                try:
                    payload = _encode_body({"error": cb_err.to_dict(default_code=default_code)})
                except BaseException:
                    payload = failure
            except BaseException as exc:
                # A handler may raise outside Exception (asyncio.CancelledError,
                # SystemExit); it is reported like any other handler failure.
                self._record_callback_error(exc)
                payload = failure
            self._post_callback(path, payload)
        except BaseException as exc:
            self._fail_run(exc)

    def _run_tool(self, cb_id: str, tool_fn: Callable[[Call], ToolResult] | None, call: Call) -> None:
        def produce() -> dict[str, Any]:
            if tool_fn is None:
                raise CallbackError(
                    code="tool_refused",
                    message="no tool callback registered",
                    not_sent=True,
                )
            return {"tool_result": tool_fn(call).to_dict()}

        self._run_callback(cb_id, "tool_refused", produce)

    def _run_notification(self, fn: Callable[[Any], None], arg: Any) -> None:
        try:
            fn(arg)
        except BaseException as exc:
            self._fail_run(exc)

    def _terminal_error(self, ev: dict[str, Any], result: Any) -> TetherError:
        err_obj = ev.get("error") or {}
        return TetherError(
            code=err_obj.get("code", "internal"),
            not_sent=bool(err_obj.get("not_sent", False)),
            result=result,
        )

    def _start_stream(self, on_event: Callable[[dict[str, Any]], None]) -> None:
        def _run() -> None:
            conn = _UnixHTTPConnection(self._client.socket_path, timeout=None)
            with self._state_lock:
                self._stream_conn = conn
            finished = False
            try:
                conn.request("GET", f"{self._prefix}/{self.id}/events")
                resp = conn.getresponse()
                if resp.status != 200:
                    raw = resp.read()
                    payload = json.loads(raw.decode("utf-8")) if raw else None
                    err_obj = (payload or {}).get("error") or {}
                    self._error = TetherError(
                        code=err_obj.get("code", "internal"),
                        not_sent=bool(err_obj.get("not_sent", False)),
                        message=(payload or {}).get("message", f"HTTP {resp.status}"),
                    )
                    return
                while True:
                    line = resp.readline()
                    if not line:
                        break
                    text = line.decode("utf-8").strip()
                    if not text:
                        continue
                    ev = json.loads(text)
                    if ev.get("type") in ("completed", "failed"):
                        self._end()
                        finished = True
                    on_event(ev)
                    if finished:
                        break
            except Exception as exc:  # pragma: no cover - transport failure fallback
                if self._error is None:
                    self._error = TetherError("internal", False, str(exc))
            finally:
                with self._state_lock:
                    self._stream_conn = None
                conn.close()
                self._end()
                if not finished:
                    # The stream ended before the terminal event, so this side
                    # can no longer answer callbacks: revoke the run instead of
                    # leaving it to hold its sandbox until a timeout.
                    try:
                        self._client._request("POST", f"{self._prefix}/{self.id}/revoke")
                    except Exception:
                        pass  # The run may already be gone, or the service unreachable.
                self._done.set()
                self._pool.shutdown(wait=False, cancel_futures=True)
                # Idle notifications already received still run: wait() does
                # not wait for them, but they are not discarded either.
                self._idle_pool.shutdown(wait=False)

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()

    def revoke(self) -> None:
        """Revoke host authority immediately (G5)."""
        self._client._request("POST", f"{self._prefix}/{self.id}/revoke")

    def status(self) -> dict[str, Any]:
        data = self._client._request("GET", f"{self._prefix}/{self.id}")
        if data.get("status") in ("completed", "failed"):
            self._end()
        return data

    def _raise(self, err: TetherError) -> None:
        self._end()
        with self._state_lock:
            cause = self._end_cause
        if cause is not None and err.__cause__ is None:
            raise err from cause
        raise err

    def wait(self, timeout: float | None = None) -> Any:
        if not self._done.wait(timeout=timeout):
            raise TetherError("timeout", False, "timed out waiting for completion")
        if self._error is not None:
            self._raise(self._error)
        if self._result is None:
            self._raise(TetherError("internal", False, "stream ended without terminal event"))
        return self._result


class AttemptHandle(_BaseHandle):
    """Handle for a running or completed C1 attempt."""

    def wait(self, timeout: float | None = None) -> AttemptResult:
        return super().wait(timeout=timeout)


class SessionHandle(_BaseHandle):
    """Handle for a running or completed C1 session (S1/S3/S4/S5)."""

    def send_message(self, parts: list[str], clean_turn_boundary: bool = False) -> int:
        payload: dict[str, Any] = {"parts": list(parts)}
        if clean_turn_boundary:
            payload["clean_turn_boundary"] = True
        data = self._client._request("POST", f"/v1/sessions/{self.id}/messages", payload)
        return int(data["message_id"])

    def pause(self) -> None:
        """Host-only pause (S5)."""
        self._client._request("POST", f"/v1/sessions/{self.id}/pause")

    def resume(self) -> None:
        """Host-only resume draining held replies, queued requests, and queued messages."""
        self._client._request("POST", f"/v1/sessions/{self.id}/resume")

    def terminate(self, reason: str | None = None) -> SessionResult:
        """Clean session shutdown (shutdown -> exited)."""
        payload = {"reason": reason} if reason else None
        started = time.monotonic()
        data = self._client._request("POST", f"/v1/sessions/{self.id}/terminate", payload)
        # The answer is the session's outcome, whichever of it and the
        # terminal stream event arrives first.
        self._end()
        # Let the stream thread finish, within what is left of the client's
        # one limit for this call.
        left = self._client.timeout - (time.monotonic() - started)
        self._done.wait(timeout=max(0.0, min(5.0, left)))
        res = SessionResult.from_dict(
            data.get("session_result"),
            truncated=bool(data.get("truncated", False)),
        )
        if data.get("status") == "failed":
            self._raise(self._terminal_error(data, res))
        assert res is not None
        return res

    def wait(self, timeout: float | None = None) -> SessionResult:
        return super().wait(timeout=timeout)



def _set_run_options(
    req: dict[str, Any],
    runtime: str | None,
    timeout_ms: int | None,
    heartbeat_ms: int | None,
    lease_ms: int | None,
    grace_ms: int | None,
) -> None:
    """Add only the run options the caller set.

    The service owns the defaults (gVisor, and its heartbeat, lease, grace and
    timeout), so an option left unset is not sent.
    """
    for key, value in (
        ("runtime", runtime),
        ("timeout_ms", timeout_ms),
        ("heartbeat_ms", heartbeat_ms),
        ("lease_ms", lease_ms),
        ("grace_ms", grace_ms),
    ):
        if value:
            req[key] = value

def _abort_connection(conn: _UnixHTTPConnection) -> None:
    """Break a connection another thread is blocked on."""
    try:
        if conn.sock is not None:
            conn.sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass


MAX_TIMEOUT_SECONDS = 2_147_483.647


class Client:
    """HTTP+JSON client talking to an AgentTether C1 Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 30.0) -> None:
        # The socket and the timer both need a positive number they can hold.
        # The ceiling is the TypeScript client's: 2^31-1 milliseconds.
        if not (isinstance(timeout, (int, float)) and 0 < timeout <= MAX_TIMEOUT_SECONDS):
            raise TetherError(
                "config", True, f"timeout must be a number of seconds above 0 and at most {MAX_TIMEOUT_SECONDS}"
            )
        self.socket_path = socket_path
        self.timeout = timeout

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | bytes | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = body if isinstance(body, bytes) else _encode_body(body)
            headers["Content-Type"] = "application/json"
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        # The timeout bounds the exchange as a whole. The socket's own timeout
        # is per read, so a response that trickles in would never reach it.
        # The limit starts once the connection exists, so it always has a
        # socket to break; connecting is one operation under the same timeout.
        started = time.monotonic()
        deadline: threading.Timer | None = None
        try:
            conn.connect()
            # http.client reconnects by itself when it finds the socket gone.
            # A request the limit has broken must stay broken.
            conn.auto_open = 0
            # Connecting spent part of the one limit; the exchange gets the rest.
            remaining = self.timeout - (time.monotonic() - started)
            if remaining <= 0:
                raise TimeoutError("request limit reached while connecting")
            deadline = threading.Timer(remaining, _abort_connection, args=(conn,))
            deadline.daemon = True
            deadline.start()
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            _raise_for_error(resp.status, payload if isinstance(payload, dict) else None)
            return payload if isinstance(payload, dict) else {}
        finally:
            if deadline is not None:
                deadline.cancel()
            conn.close()

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/v1/health")

    def start_attempt(
        self,
        *,
        profile: str,
        image: str,
        input: AttemptInput,
        model_fn: Callable[[dict[str, Any]], Answer],
        tool_fn: Callable[[Call], ToolResult] | None = None,
        runtime: str | None = None,
        timeout_ms: int | None = None,
        heartbeat_ms: int | None = None,
        lease_ms: int | None = None,
        grace_ms: int | None = None,
        lease_ceiling_ms: int = 0,
        limits: Limits | None = None,
        ijson_tool_arguments: bool = True,
    ) -> AttemptHandle:
        req: dict[str, Any] = {
            "profile": profile,
            "image": image,
            "input": input.to_dict(),
        }
        _set_run_options(req, runtime, timeout_ms, heartbeat_ms, lease_ms, grace_ms)
        if lease_ceiling_ms:
            req["lease_ceiling_ms"] = lease_ceiling_ms
        if limits is not None:
            req["limits"] = limits.to_dict()
        # On by default: json.loads keeps integers exact but reads a decimal as
        # a float, so a number like 9007199254740993.0 would reach the tool
        # changed. The service refuses such a call before dispatch.
        if ijson_tool_arguments:
            # For hosts that parse numbers as float64: the service then refuses,
            # before dispatch, tool arguments such a parser would alter.
            req["ijson_tool_arguments"] = True

        created = self._request("POST", "/v1/attempts", req)
        handle = AttemptHandle(self, "/v1/attempts", created["id"])

        def _on_event(ev: dict[str, Any]) -> None:
            et = ev.get("type")
            if et == "model_callback":
                conv = ev["conversation"]
                handle._pool.submit(
                    handle._run_callback,
                    ev["callback_id"],
                    "model_error",
                    lambda: {"answer": model_fn(conv).to_dict()},
                )
            elif et == "tool_callback":
                handle._pool.submit(handle._run_tool, ev["callback_id"], tool_fn, Call.from_dict(ev["call"]))
            elif et in ("completed", "failed"):
                res = AttemptResult.from_dict(
                    ev.get("attempt_result"),
                    truncated=bool(ev.get("truncated", False)),
                )
                if et == "completed":
                    handle._result = res
                else:
                    handle._error = handle._terminal_error(ev, res)

        handle._start_stream(_on_event)
        return handle

    def run_attempt(self, **kwargs: Any) -> AttemptResult:
        handle = self.start_attempt(**kwargs)
        return handle.wait()

    def start_session(
        self,
        *,
        profile: str,
        image: str,
        input: SessionInput,
        model_fn: Callable[[SessionModelRequest], SessionModelResponse],
        tool_fn: Callable[[Call], ToolResult] | None = None,
        on_idle: Callable[[IdleEvent], None] | None = None,
        runtime: str | None = None,
        timeout_ms: int | None = None,
        heartbeat_ms: int | None = None,
        lease_ms: int | None = None,
        grace_ms: int | None = None,
        lease_ceiling_ms: int = 0,
        max_pause_ms: int = 0,
        limits: Limits | None = None,
        ijson_tool_arguments: bool = True,
    ) -> SessionHandle:
        req: dict[str, Any] = {
            "profile": profile,
            "image": image,
            "input": input.to_dict(),
        }
        _set_run_options(req, runtime, timeout_ms, heartbeat_ms, lease_ms, grace_ms)
        if lease_ceiling_ms:
            req["lease_ceiling_ms"] = lease_ceiling_ms
        if max_pause_ms:
            req["max_pause_ms"] = max_pause_ms
        if limits is not None:
            req["limits"] = limits.to_dict()
        # On by default: json.loads keeps integers exact but reads a decimal as
        # a float, so a number like 9007199254740993.0 would reach the tool
        # changed. The service refuses such a call before dispatch.
        if ijson_tool_arguments:
            # For hosts that parse numbers as float64: the service then refuses,
            # before dispatch, tool arguments such a parser would alter.
            req["ijson_tool_arguments"] = True

        created = self._request("POST", "/v1/sessions", req)
        handle = SessionHandle(self, "/v1/sessions", created["id"])

        def _on_event(ev: dict[str, Any]) -> None:
            et = ev.get("type")
            if et == "model_callback":
                mreq = SessionModelRequest.from_dict(ev["request"])
                handle._pool.submit(
                    handle._run_callback,
                    ev["callback_id"],
                    "model_error",
                    lambda: model_fn(mreq).to_callback_payload(),
                )
            elif et == "tool_callback":
                handle._pool.submit(handle._run_tool, ev["callback_id"], tool_fn, Call.from_dict(ev["call"]))
            elif et == "idle":
                if on_idle is not None:
                    # Idle handlers have their own bounded pool, apart from the
                    # one that answers model and tool callbacks: a handler may
                    # block (for instance on wait()) without holding up a
                    # callback, and handlers past the bound wait their turn.
                    handle._idle_pool.submit(handle._run_notification, on_idle, IdleEvent.from_dict(ev["idle"]))
            elif et in ("completed", "failed"):
                res = SessionResult.from_dict(
                    ev.get("session_result"),
                    truncated=bool(ev.get("truncated", False)),
                )
                if et == "completed":
                    handle._result = res
                else:
                    handle._error = handle._terminal_error(ev, res)

        handle._start_stream(_on_event)
        return handle
