"""Typed models for the AgentTether C1 HTTP+JSON API."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _strip_none(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


@dataclass
class Usage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    thinking_tokens: int | None = None
    model: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.input_tokens is not None:
            out["input_tokens"] = self.input_tokens
        if self.output_tokens is not None:
            out["output_tokens"] = self.output_tokens
        if self.cache_read_tokens is not None:
            out["cache_read_tokens"] = self.cache_read_tokens
        if self.cache_write_tokens is not None:
            out["cache_write_tokens"] = self.cache_write_tokens
        if self.thinking_tokens is not None:
            out["thinking_tokens"] = self.thinking_tokens
        if self.model:
            out["model"] = self.model
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Usage:
        if not data:
            return cls()
        return cls(
            input_tokens=data.get("input_tokens"),
            output_tokens=data.get("output_tokens"),
            cache_read_tokens=data.get("cache_read_tokens"),
            cache_write_tokens=data.get("cache_write_tokens"),
            thinking_tokens=data.get("thinking_tokens"),
            model=data.get("model", ""),
        )


@dataclass
class UsageTotals:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    thinking_tokens: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> UsageTotals:
        if not data:
            return cls()
        return cls(
            input_tokens=data.get("input_tokens"),
            output_tokens=data.get("output_tokens"),
            cache_read_tokens=data.get("cache_read_tokens"),
            cache_write_tokens=data.get("cache_write_tokens"),
            thinking_tokens=data.get("thinking_tokens"),
        )


@dataclass
class CallUsage:
    request_id: int
    usage: Usage

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CallUsage:
        return cls(
            request_id=data["request_id"],
            usage=Usage.from_dict(data.get("usage")),
        )


@dataclass
class Definition:
    name: str
    description: str
    schema: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "schema": self.schema}


@dataclass
class Call:
    id: str
    name: str
    arguments: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "arguments": self.arguments}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Call:
        return cls(id=data["id"], name=data["name"], arguments=data["arguments"])


@dataclass
class SeedToolCall:
    id: str
    name: str
    arguments: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "arguments": self.arguments}


@dataclass
class SeedToolResult:
    call_id: str
    text: str = ""
    content: Any = None
    is_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"call_id": self.call_id}
        if self.text:
            out["text"] = self.text
        if self.content is not None:
            out["content"] = self.content
        if self.is_error:
            out["is_error"] = True
        return out


@dataclass
class SeedMessage:
    role: str
    text: str = ""
    parts: list[str] | None = None
    tool_calls: list[SeedToolCall] | None = None
    tool_results: list[SeedToolResult] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"role": self.role}
        if self.text:
            out["text"] = self.text
        if self.parts:
            out["parts"] = list(self.parts)
        if self.tool_calls:
            out["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        if self.tool_results:
            out["tool_results"] = [tr.to_dict() for tr in self.tool_results]
        return out


@dataclass
class Limits:
    max_frame: int | None = None
    max_concurrency: int | None = None
    max_lifetime_ns: int | None = None
    max_model_calls: int | None = None
    max_output_tokens: int | None = None
    memory_bytes: int | None = None
    tmpfs_bytes: int | None = None
    max_pids: int | None = None
    cpus: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "max_frame": self.max_frame,
                "max_concurrency": self.max_concurrency,
                "max_lifetime": self.max_lifetime_ns,
                "max_model_calls": self.max_model_calls,
                "max_output_tokens": self.max_output_tokens,
                "memory_bytes": self.memory_bytes,
                "tmpfs_bytes": self.tmpfs_bytes,
                "max_pids": self.max_pids,
                "cpus": self.cpus,
            }
        )


@dataclass
class AttemptInput:
    instructions: str
    model: str
    max_tokens: int
    max_turns: int
    parts: list[str] = field(default_factory=list)
    seed: list[SeedMessage] = field(default_factory=list)
    tools: list[Definition] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "instructions": self.instructions,
            "parts": list(self.parts),
            "model": self.model,
            "max_tokens": self.max_tokens,
            "max_turns": self.max_turns,
            "tools": [t.to_dict() for t in self.tools],
        }
        if self.seed:
            out["seed"] = [m.to_dict() for m in self.seed]
        return out


@dataclass
class SessionInput:
    instructions: str
    model: str
    max_tokens: int
    parts: list[str] = field(default_factory=list)
    seed: list[SeedMessage] = field(default_factory=list)
    allowed_models: list[str] = field(default_factory=list)
    tools: list[Definition] = field(default_factory=list)
    native_features: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "instructions": self.instructions,
            "model": self.model,
            "max_tokens": self.max_tokens,
        }
        if self.parts:
            out["parts"] = list(self.parts)
        if self.seed:
            out["seed"] = [m.to_dict() for m in self.seed]
        if self.allowed_models:
            out["allowed_models"] = list(self.allowed_models)
        if self.tools:
            out["tools"] = [t.to_dict() for t in self.tools]
        if self.native_features:
            out["native_features"] = True
        return out


@dataclass
class Answer:
    text: str = ""
    call: Call | None = None
    usage: Usage | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"Text": self.text}
        if self.call is not None:
            out["Call"] = self.call.to_dict()
        if self.usage is not None:
            out["Usage"] = self.usage.to_dict()
        return out


@dataclass
class ToolResult:
    text: str = ""
    stop: bool = False
    # The tool failed: the model receives text as a tool error, not a result.
    is_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"Text": self.text, "Stop": self.stop}
        if self.is_error:
            out["IsError"] = True
        return out


@dataclass
class CallbackError(Exception):
    message: str = ""
    code: str = ""
    interrupted: bool = False
    not_sent: bool = False
    request_scoped: bool = False
    status: int = 0
    category: str = ""
    public_message: str = ""

    def __str__(self) -> str:
        return self.message or self.code or "callback error"

    def to_dict(self, default_code: str = "") -> dict[str, Any]:
        """Serialize only sanitized C7 failure codes and structured flags.

        Host-side exception messages stay local and are never sent to the service.
        """
        out: dict[str, Any] = {}
        code = self.code or ("" if self.interrupted else default_code)
        if code:
            out["code"] = code
        if self.interrupted:
            out["interrupted"] = True
        if self.not_sent:
            out["not_sent"] = True
        if self.request_scoped:
            out["request_scoped"] = True
        if self.status:
            out["status"] = self.status
        if self.category:
            out["category"] = self.category
        if self.public_message:
            out["public_message"] = self.public_message
        return out


@dataclass
class Attribution:
    role: str
    agent_id: str = ""
    positive: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Attribution:
        if not data:
            return cls(role="unknown")
        return cls(
            role=data.get("role", "unknown"),
            agent_id=data.get("agent_id", ""),
            positive=bool(data.get("positive", False)),
        )


@dataclass
class SessionModelRequest:
    request_id: int
    route: str
    query: str
    is_token_count: bool
    model: str
    max_tokens: int
    body: Any
    attribution: Attribution
    wrappers: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionModelRequest:
        return cls(
            request_id=data["request_id"],
            route=data["route"],
            query=data["query"],
            is_token_count=bool(data.get("is_token_count", False)),
            model=data["model"],
            max_tokens=data["max_tokens"],
            body=data.get("body"),
            attribution=Attribution.from_dict(data.get("attribution")),
            wrappers=list(data.get("wrappers") or []),
        )


@dataclass
class SessionModelResponse:
    answer: Answer | None = None
    calls: list[Call] | None = None
    raw_body: Any = None
    usage: Usage | None = None

    def to_callback_payload(self) -> dict[str, Any]:
        # Every part set is sent, and each part has one place: inside
        # session_response. The service refuses a raw body together with an
        # answer or calls as ambiguous; this side never picks one.
        sr: dict[str, Any] = {}
        if self.answer is not None:
            sr["Answer"] = self.answer.to_dict()
        if self.calls:
            sr["Calls"] = [c.to_dict() for c in self.calls]
        if self.raw_body is not None:
            sr["RawBody"] = self.raw_body
        if self.usage is not None:
            sr["Usage"] = self.usage.to_dict()
        return {"session_response": sr}


@dataclass
class IdleEvent:
    last_message_id: int
    status: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IdleEvent:
        return cls(
            last_message_id=data["last_message_id"],
            status=data.get("status", "ready"),
        )


@dataclass
class AttemptResult:
    text: str
    stopped: bool
    calls: int
    model_calls: int
    lease_renewals: int
    reason: str
    evidence: dict[str, Any] | None
    late: int
    egress: int
    usage: UsageTotals
    call_usage: list[CallUsage]
    truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, *, truncated: bool = False) -> AttemptResult | None:
        if not data:
            return None
        return cls(
            text=data.get("Text", ""),
            stopped=bool(data.get("Stopped", False)),
            calls=int(data.get("Calls", 0)),
            model_calls=int(data.get("ModelCalls", 0)),
            lease_renewals=int(data.get("LeaseRenewals", 0)),
            reason=data.get("Reason", ""),
            evidence=data.get("Evidence"),
            late=int(data.get("Late", 0)),
            egress=int(data.get("Egress", 0)),
            usage=UsageTotals.from_dict(data.get("Usage")),
            call_usage=[CallUsage.from_dict(cu) for cu in (data.get("CallUsage") or [])],
            truncated=bool(truncated or data.get("Truncated", False) or data.get("truncated", False)),
        )


@dataclass
class SessionResult:
    shutdown_reason: str
    calls: int
    model_calls: int
    tool_calls: int
    messages_sent: int
    lease_renewals: int
    reason: str
    evidence: dict[str, Any] | None
    late: int
    egress: int
    usage: UsageTotals
    call_usage: list[CallUsage]
    truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, *, truncated: bool = False) -> SessionResult | None:
        if not data:
            return None
        return cls(
            shutdown_reason=data.get("ShutdownReason", ""),
            calls=int(data.get("Calls", 0)),
            model_calls=int(data.get("ModelCalls", 0)),
            tool_calls=int(data.get("ToolCalls", 0)),
            messages_sent=int(data.get("MessagesSent", 0)),
            lease_renewals=int(data.get("LeaseRenewals", 0)),
            reason=data.get("Reason", ""),
            evidence=data.get("Evidence"),
            late=int(data.get("Late", 0)),
            egress=int(data.get("Egress", 0)),
            usage=UsageTotals.from_dict(data.get("Usage")),
            call_usage=[CallUsage.from_dict(cu) for cu in (data.get("CallUsage") or [])],
            truncated=bool(truncated or data.get("Truncated", False) or data.get("truncated", False)),
        )
