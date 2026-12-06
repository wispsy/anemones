"""AMX1 binary protocol constants, settings negotiation, framing, and reader."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .errors import ProtocolViolationError
from .transport.base import ByteStream

MUX_MAGIC = b"AMX1"

MUX_OPEN = 0x01
MUX_OPEN_OK = 0x02
MUX_OPEN_ERR = 0x03
MUX_DATA = 0x04
MUX_CREDIT = 0x05
MUX_CLOSE = 0x06
MUX_RESET = 0x07
MUX_PING = 0x10
MUX_PONG = 0x11
MUX_GOAWAY = 0x12
MUX_SETTINGS = 0x13
MUX_DISCOVER = 0x14
MUX_DISCOVER_OK = 0x15
MUX_DISCOVER_ERR = 0x16

MAX_FRAME_PAYLOAD = 32_768
DEFAULT_CHUNK_SIZE = 16_384
DEFAULT_STREAM_WINDOW = 65_536
DEFAULT_MAX_STREAMS = 64
DEFAULT_HEARTBEAT_INTERVAL = 15.0
DEFAULT_HEARTBEAT_TIMEOUT = 5.0
MAX_STREAM_ID = 0xFFFF_FFFF

_SETTINGS_STRUCT = struct.Struct("!IIII")


@dataclass(frozen=True, slots=True)
class SessionSettings:
    """Per-session limits advertised during AMX1 handshake."""

    max_streams: int = DEFAULT_MAX_STREAMS
    initial_recv_window: int = DEFAULT_STREAM_WINDOW
    chunk_size: int = DEFAULT_CHUNK_SIZE
    max_frame_payload: int = MAX_FRAME_PAYLOAD

    def __post_init__(self) -> None:
        if self.max_streams < 1 or self.max_streams > 65_535:
            raise ValueError("max_streams must be between 1 and 65535")
        if self.initial_recv_window < 512:
            raise ValueError("initial_recv_window must be >= 512")
        if self.chunk_size < 256 or self.max_frame_payload < self.chunk_size:
            raise ValueError("invalid chunk_size or max_frame_payload")


def encode_settings(settings: SessionSettings) -> bytes:
    """Serialize SessionSettings into a 16-byte AMX1 settings payload."""
    return _SETTINGS_STRUCT.pack(
        settings.max_streams,
        settings.initial_recv_window,
        settings.chunk_size,
        settings.max_frame_payload,
    )


def decode_settings(payload: bytes) -> SessionSettings:
    """Decode and validate a peer's 16-byte AMX1 settings payload."""
    if len(payload) != _SETTINGS_STRUCT.size:
        raise ProtocolViolationError("invalid AMX1 settings payload length")
    max_streams, initial_window, chunk_size, max_payload = _SETTINGS_STRUCT.unpack(payload)
    try:
        return SessionSettings(
            max_streams=max_streams,
            initial_recv_window=initial_window,
            chunk_size=chunk_size,
            max_frame_payload=max_payload,
        )
    except ValueError as exc:
        raise ProtocolViolationError(f"invalid peer AMX1 settings: {exc}") from exc


def encode_frame(stream_id: int, frame_type: int, payload: bytes = b"") -> bytes:
    """Encode a 9-byte AMX1 header plus payload."""
    return struct.pack("!IBI", stream_id, frame_type, len(payload)) + payload


class FrameIO:
    """Buffered binary AMX1 frame reader over a ByteStream."""

    def __init__(self, channel: ByteStream, *, max_payload: int = MAX_FRAME_PAYLOAD) -> None:
        self._channel = channel
        self._max_payload = max_payload
        self._buf = bytearray()

    @property
    def max_payload(self) -> int:
        return self._max_payload

    @max_payload.setter
    def max_payload(self, value: int) -> None:
        if value < 1:
            raise ValueError("max_payload must be >= 1")
        self._max_payload = value

    async def read_exact(self, n: int, *, timeout: float | None = None) -> bytes:
        while len(self._buf) < n:
            chunk = await self._channel.read(max(16_384, n - len(self._buf)), timeout=timeout)
            if chunk == b"":
                raise EOFError("TLS stream reached EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def recv_frame(self, *, timeout: float | None = None) -> tuple[int, int, bytes]:
        header = await self.read_exact(9, timeout=timeout)
        stream_id, frame_type, length = struct.unpack("!IBI", header)
        if length > self._max_payload:
            raise ProtocolViolationError("incoming frame exceeds max_payload")
        payload = await self.read_exact(length, timeout=timeout) if length else b""
        return stream_id, frame_type, payload
