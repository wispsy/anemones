"""Typed exception hierarchy distinguishing session, stream, capacity, and protocol errors."""

from __future__ import annotations


class SessionUnavailableError(OSError):
    """Raised when the underlying gateway, carrier, or mux session is closed or unavailable."""


class ProtocolViolationError(OSError):
    """Raised on malformed wire frames, invalid state transitions, or window violations."""


# Backward-compatible alias retained for 0.1.x/0.2.0 callers.
StreamProtocolError = ProtocolViolationError


class StreamResetError(OSError):
    """Raised when an individual stream is reset by either peer or aborted on session drop."""


class StreamLimitError(OSError):
    """Raised when concurrent stream capacity or stream ID space is exhausted."""


class ExportDeniedError(PermissionError):
    """Raised when the host policy denies opening the requested named export."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
