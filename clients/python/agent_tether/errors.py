"""Stable C7 error representation for AgentTether Python clients."""

from __future__ import annotations

from typing import Any


class TetherError(Exception):
    """Raised when an AgentTether operation fails with a stable C7 error code."""

    def __init__(
        self,
        code: str,
        not_sent: bool = False,
        message: str = "",
        result: Any = None,
    ) -> None:
        self.code = code
        self.not_sent = not_sent
        self.message = message or code
        self.result = result
        super().__init__(f"{self.code} (not_sent={self.not_sent}): {self.message}")
