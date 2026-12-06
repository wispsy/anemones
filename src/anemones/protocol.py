"""AMX1 binary protocol constants, framing, and reader."""

from __future__ import annotations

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

MAX_FRAME_PAYLOAD = 32_768
DEFAULT_CHUNK_SIZE = 16_384
DEFAULT_STREAM_WINDOW = 65_536
DEFAULT_MAX_STREAMS = 64
DEFAULT_HEARTBEAT_INTERVAL = 15.0
DEFAULT_HEARTBEAT_TIMEOUT = 5.0
MAX_STREAM_ID = 0xFFFF_FFFF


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
