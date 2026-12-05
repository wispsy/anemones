"""Credit-bounded single-stream framing and TCP-over-TLS bridge."""

from __future__ import annotations

import asyncio
import struct

from .tls_channel import CarrierError, TLSChannel

FRAME_OPEN = 0x01
FRAME_OPEN_OK = 0x02
FRAME_OPEN_ERR = 0x03
FRAME_DATA = 0x04
FRAME_CREDIT = 0x05
FRAME_CLOSE = 0x06

MAX_FRAME_PAYLOAD = 32_768
DEFAULT_CHUNK_SIZE = 16_384
DEFAULT_STREAM_WINDOW = 65_536


class StreamProtocolError(OSError):
    """Raised on malformed inner stream frames or window violations."""


class ExportDeniedError(PermissionError):
    """Raised when the host rejects opening the requested named export."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class FrameCodec:
    """Buffered binary frame reader/writer layered over TLSChannel."""

    def __init__(self, channel: TLSChannel, *, max_payload: int = MAX_FRAME_PAYLOAD) -> None:
        self._channel = channel
        self._max_payload = max_payload
        self._buf = bytearray()

    async def send_frame(self, frame_type: int, payload: bytes = b"", *, timeout: float = 10.0) -> None:
        """Encode and write a single stream frame over the mTLS channel."""
        if len(payload) > self._max_payload:
            raise StreamProtocolError("frame payload exceeds max_payload")
        header = struct.pack("!BI", frame_type, len(payload))
        await self._channel.write(header + payload, timeout=timeout)

    async def _read_exact(self, n: int, *, timeout: float | None = None) -> bytes:
        while len(self._buf) < n:
            chunk = await self._channel.read(max(16_384, n - len(self._buf)), timeout=timeout)
            if chunk == b"":
                raise EOFError("TLS stream reached EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def recv_frame(self, *, timeout: float | None = None) -> tuple[int, bytes]:
        """Read and decode the next (frame_type, payload) from the mTLS channel."""
        header = await self._read_exact(5, timeout=timeout)
        frame_type, length = struct.unpack("!BI", header)
        if length > self._max_payload:
            raise StreamProtocolError("incoming frame exceeds max_payload")
        payload = await self._read_exact(length, timeout=timeout) if length else b""
        return frame_type, payload


async def bridge_tcp_over_tls(
    codec: FrameCodec,
    tcp_reader: asyncio.StreamReader,
    tcp_writer: asyncio.StreamWriter,
    *,
    initial_window: int = DEFAULT_STREAM_WINDOW,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    half_close_timeout: float = 5.0,
) -> None:
    """Bridge one bidirectional TCP stream over a single FrameCodec until EOF or disconnect."""
    if initial_window < chunk_size:
        raise ValueError("initial_window must be >= chunk_size")
    if half_close_timeout <= 0:
        raise ValueError("half_close_timeout must be positive")
    credit_threshold = max(1, initial_window // 4)
    max_window = initial_window * 2
    send_window = initial_window
    recv_window = initial_window
    window_event = asyncio.Event()
    window_event.set()
    remote_closed = False

    async def uplink() -> None:
        nonlocal send_window
        while True:
            while send_window <= 0:
                window_event.clear()
                if send_window > 0:
                    break
                await window_event.wait()
            to_read = min(chunk_size, send_window)
            data = await tcp_reader.read(to_read)
            if not data:
                await codec.send_frame(FRAME_CLOSE)
                return
            send_window -= len(data)
            if send_window <= 0:
                window_event.clear()
            await codec.send_frame(FRAME_DATA, data)

    async def downlink() -> None:
        nonlocal send_window, recv_window, remote_closed
        unacked = 0
        while True:
            try:
                frame_type, payload = await codec.recv_frame()
            except EOFError:
                if not remote_closed:
                    raise CarrierError("tls_eof_without_stream_close")
                return
            if frame_type == FRAME_DATA:
                if not payload:
                    raise StreamProtocolError("empty DATA frame")
                if len(payload) > recv_window:
                    raise StreamProtocolError("receive window exceeded")
                recv_window -= len(payload)
                tcp_writer.write(payload)
                await tcp_writer.drain()
                unacked += len(payload)
                if unacked >= credit_threshold:
                    grant = unacked
                    unacked = 0
                    recv_window = min(max_window, recv_window + grant)
                    await codec.send_frame(FRAME_CREDIT, struct.pack("!I", grant))
            elif frame_type == FRAME_CREDIT:
                if len(payload) != 4:
                    raise StreamProtocolError("malformed CREDIT frame")
                delta = struct.unpack("!I", payload)[0]
                if delta == 0:
                    raise StreamProtocolError("zero CREDIT frame")
                send_window = min(max_window, send_window + delta)
                if send_window > 0:
                    window_event.set()
            elif frame_type == FRAME_CLOSE:
                remote_closed = True
                if tcp_writer.can_write_eof():
                    try:
                        tcp_writer.write_eof()
                    except (OSError, RuntimeError):
                        pass
                return
            else:
                raise StreamProtocolError(f"unexpected stream frame type {frame_type}")

    up_task = asyncio.create_task(uplink())
    down_task = asyncio.create_task(downlink())
    try:
        done, pending = await asyncio.wait(
            [up_task, down_task],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            exc = task.exception()
            if exc is not None:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                raise exc
        if pending:
            try:
                async with asyncio.timeout(half_close_timeout):
                    await asyncio.gather(*pending)
            except TimeoutError:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
    except BaseException:
        for task in (up_task, down_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(up_task, down_task, return_exceptions=True)
        raise
