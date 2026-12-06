"""Compatibility facade re-exporting AMX1 multiplexer, stream, and bridge APIs."""

from __future__ import annotations

from .bridge import bridge_stream_with_tcp
from .errors import (
    ExportDeniedError,
    ProtocolViolationError,
    SessionUnavailableError,
    StreamLimitError,
    StreamProtocolError,
    StreamResetError,
)
from .protocol import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_STREAMS,
    DEFAULT_STREAM_WINDOW,
    MAX_FRAME_PAYLOAD,
    MUX_CLOSE,
    MUX_CREDIT,
    MUX_DATA,
    MUX_DISCOVER,
    MUX_DISCOVER_ERR,
    MUX_DISCOVER_OK,
    MUX_GOAWAY,
    MUX_MAGIC,
    MUX_OPEN,
    MUX_OPEN_ERR,
    MUX_OPEN_OK,
    MUX_PING,
    MUX_PONG,
    MUX_RESET,
    MUX_SETTINGS,
    SessionSettings,
)
from .scheduler import DRRScheduler
from .session import MuxSession
from .stream import MuxStream

__all__ = [
    "DRRScheduler",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_HEARTBEAT_INTERVAL",
    "DEFAULT_HEARTBEAT_TIMEOUT",
    "DEFAULT_MAX_STREAMS",
    "DEFAULT_STREAM_WINDOW",
    "ExportDeniedError",
    "MAX_FRAME_PAYLOAD",
    "MUX_CLOSE",
    "MUX_CREDIT",
    "MUX_DATA",
    "MUX_DISCOVER",
    "MUX_DISCOVER_ERR",
    "MUX_DISCOVER_OK",
    "MUX_GOAWAY",
    "MUX_MAGIC",
    "MUX_OPEN",
    "MUX_OPEN_ERR",
    "MUX_OPEN_OK",
    "MUX_PING",
    "MUX_PONG",
    "MUX_RESET",
    "MUX_SETTINGS",
    "MuxSession",
    "MuxStream",
    "ProtocolViolationError",
    "SessionSettings",
    "SessionUnavailableError",
    "StreamLimitError",
    "StreamProtocolError",
    "StreamResetError",
    "bridge_stream_with_tcp",
]
