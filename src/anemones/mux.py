"""Multiplexed AMX1 session framing, heartbeats, and per-stream flow control."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import secrets
import struct

from .tls_channel import CarrierError, TLSChannel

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

MAX_FRAME_PAYLOAD = 32_768
DEFAULT_CHUNK_SIZE = 16_384
DEFAULT_STREAM_WINDOW = 65_536
DEFAULT_MAX_STREAMS = 64
DEFAULT_HEARTBEAT_INTERVAL = 15.0
DEFAULT_HEARTBEAT_TIMEOUT = 5.0
_MAX_CTRL_QUEUE = 512
_MAX_DATA_QUEUE = 256


class StreamProtocolError(OSError):
    """Raised on malformed AMX1 frames, parity errors, or window violations."""


class StreamResetError(OSError):
    """Raised when a stream is reset by the peer or aborted by session closure."""


class ExportDeniedError(PermissionError):
    """Raised when the host rejects opening the requested named export."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _FrameIO:
    """Buffered binary AMX1 frame reader over TLSChannel."""

    def __init__(self, channel: TLSChannel, *, max_payload: int = MAX_FRAME_PAYLOAD) -> None:
        self._channel = channel
        self._max_payload = max_payload
        self._buf = bytearray()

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
            raise StreamProtocolError("incoming frame exceeds max_payload")
        payload = await self.read_exact(length, timeout=timeout) if length else b""
        return stream_id, frame_type, payload


class MuxStream:
    """One independent bidirectional stream within a MuxSession."""

    def __init__(
        self,
        session: MuxSession,
        stream_id: int,
        *,
        initial_window: int = DEFAULT_STREAM_WINDOW,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        self._session = session
        self.stream_id = stream_id
        self._initial_window = initial_window
        self._chunk_size = chunk_size
        self._credit_threshold = max(1, initial_window // 4)
        self._max_window = initial_window * 2

        self._send_window = initial_window
        self._recv_window = initial_window
        self._unacked = 0
        self._send_window_event = asyncio.Event()
        self._send_window_event.set()

        self._recv_queue: asyncio.Queue[bytes | BaseException | None] = asyncio.Queue(
            maxsize=max(16, (initial_window // 512) + 8)
        )
        self._open_future: asyncio.Future[None] | None = None
        self._local_write_closed = False
        self._remote_write_closed = False
        self._reset = False
        self._error: BaseException | None = None

    @property
    def is_closed(self) -> bool:
        return self._reset or (self._local_write_closed and self._remote_write_closed)

    def _on_credit(self, delta: int) -> None:
        if self._reset:
            return
        self._send_window = min(self._max_window, self._send_window + delta)
        if self._send_window > 0:
            self._send_window_event.set()

    def _on_data(self, data: bytes) -> None:
        if self._reset or self._remote_write_closed:
            return
        if len(data) > self._recv_window:
            raise StreamProtocolError("receive window exceeded")
        self._recv_window -= len(data)
        if self._recv_queue.full():
            raise StreamProtocolError("stream receive queue overflow")
        self._recv_queue.put_nowait(data)

    def _on_remote_close(self) -> None:
        if self._reset or self._remote_write_closed:
            return
        self._remote_write_closed = True
        if not self._recv_queue.full():
            self._recv_queue.put_nowait(None)
        self._session._maybe_gc_stream(self.stream_id)

    def _fail_local(self, exc: BaseException) -> None:
        if self._error is None:
            self._error = exc
        self._reset = True
        self._local_write_closed = True
        self._remote_write_closed = True
        self._send_window_event.set()
        if self._open_future is not None and not self._open_future.done():
            self._open_future.set_exception(exc)
        if self._recv_queue.full():
            try:
                self._recv_queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            self._recv_queue.put_nowait(exc)
        except asyncio.QueueFull:
            pass
        self._session._maybe_gc_stream(self.stream_id)

    async def accept(self) -> None:
        """Accept an incoming host-side stream (sends MUX_OPEN_OK)."""
        self._session._enqueue_ctrl(self.stream_id, MUX_OPEN_OK)

    async def reject(self, reason: str) -> None:
        """Reject an incoming host-side stream (sends MUX_OPEN_ERR) and close locally."""
        self._session._enqueue_ctrl(self.stream_id, MUX_OPEN_ERR, reason.encode("utf-8"))
        self._fail_local(ExportDeniedError(reason))

    async def send_data(self, data: bytes, *, timeout: float | None = 10.0) -> None:
        """Send payload bytes under per-stream send window bounds."""
        if not data:
            return
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + self._chunk_size]
            if self._reset or self._local_write_closed:
                raise self._error or StreamResetError("stream closed for writing")
            while self._send_window <= 0:
                if self._reset or self._local_write_closed:
                    raise self._error or StreamResetError("stream closed for writing")
                self._send_window_event.clear()
                if self._send_window > 0:
                    break
                if timeout is None:
                    await self._send_window_event.wait()
                else:
                    async with asyncio.timeout(timeout):
                        await self._send_window_event.wait()
            take = min(len(chunk), self._send_window)
            piece = data[offset : offset + take]
            offset += take
            self._send_window -= take
            if self._send_window <= 0:
                self._send_window_event.clear()
            await self._session._enqueue_data(self.stream_id, MUX_DATA, piece, timeout=timeout)

    async def recv_data(self, *, timeout: float | None = None) -> bytes:
        """Read next chunk from the stream; returns b'' on clean remote close."""
        if self._error is not None and self._recv_queue.empty():
            raise self._error
        if timeout is None:
            item = await self._recv_queue.get()
        else:
            async with asyncio.timeout(timeout):
                item = await self._recv_queue.get()
        if isinstance(item, BaseException):
            raise item
        if item is None:
            return b""
        self._unacked += len(item)
        if self._unacked >= self._credit_threshold and not self._reset and not self._remote_write_closed:
            grant = self._unacked
            self._unacked = 0
            self._recv_window = min(self._max_window, self._recv_window + grant)
            self._session._enqueue_ctrl(self.stream_id, MUX_CREDIT, struct.pack("!I", grant))
        return item

    async def close_write(self) -> None:
        """Send clean write-half EOF (MUX_CLOSE) ordered after all queued data."""
        if self._reset or self._local_write_closed:
            return
        self._local_write_closed = True
        try:
            await self._session._enqueue_data(self.stream_id, MUX_CLOSE, b"", timeout=5.0)
        except (StreamResetError, TimeoutError, OSError):
            pass
        self._session._maybe_gc_stream(self.stream_id)

    async def reset(self, reason: str = "reset") -> None:
        """Abort this stream independently without affecting sibling streams."""
        if not self._reset:
            self._session._enqueue_ctrl(self.stream_id, MUX_RESET)
        self._fail_local(StreamResetError(reason))


class MuxSession:
    """Multiplexed AMX1 session layered over an authenticated TLSChannel."""

    def __init__(
        self,
        channel: TLSChannel,
        *,
        server_side: bool,
        on_open: Callable[[MuxStream, str], Awaitable[None]] | None = None,
        initial_window: int = DEFAULT_STREAM_WINDOW,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_streams: int = DEFAULT_MAX_STREAMS,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
    ) -> None:
        if max_streams < 1:
            raise ValueError("max_streams must be >= 1")
        if heartbeat_interval is not None and heartbeat_interval <= 0:
            raise ValueError("heartbeat_interval must be positive or None")
        if heartbeat_timeout <= 0:
            raise ValueError("heartbeat_timeout must be positive")

        self._channel = channel
        self._frame_io = _FrameIO(channel)
        self._server_side = server_side
        self._on_open = on_open
        self._initial_window = initial_window
        self._chunk_size = chunk_size
        self._max_streams = max_streams
        self._heartbeat_interval = heartbeat_interval
        self._heartbeat_timeout = heartbeat_timeout

        self._next_stream_id = 2 if server_side else 1
        self._streams: dict[int, MuxStream] = {}
        self._handler_tasks: set[asyncio.Task[None]] = set()

        self._ctrl_tx: asyncio.Queue[tuple[int, int, bytes]] = asyncio.Queue(maxsize=_MAX_CTRL_QUEUE)
        self._data_tx: asyncio.Queue[tuple[int, int, bytes]] = asyncio.Queue(maxsize=_MAX_DATA_QUEUE)
        self._tx_wakeup = asyncio.Event()

        self._pending_ping: tuple[bytes, asyncio.Future[None]] | None = None
        self._closed = False
        self._closed_event = asyncio.Event()
        self._error: BaseException | None = None

        self._reader_task: asyncio.Task[None] | None = None
        self._writer_task: asyncio.Task[None] | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def close_error(self) -> BaseException | None:
        return self._error

    async def start(self, *, timeout: float = 10.0) -> None:
        """Exchange the AMX1 protocol preamble and launch reader/writer/heartbeat tasks."""
        async with asyncio.timeout(timeout):
            await asyncio.gather(
                self._channel.write(MUX_MAGIC, timeout=timeout),
                self._verify_preamble(timeout=timeout),
            )
        self._writer_task = asyncio.create_task(self._writer_loop())
        self._reader_task = asyncio.create_task(self._reader_loop())
        if self._heartbeat_interval is not None:
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def _verify_preamble(self, *, timeout: float) -> None:
        magic = await self._frame_io.read_exact(len(MUX_MAGIC), timeout=timeout)
        if magic != MUX_MAGIC:
            raise StreamProtocolError("invalid mux protocol preamble")

    def _enqueue_ctrl(self, stream_id: int, frame_type: int, payload: bytes = b"") -> None:
        if self._closed:
            return
        if self._ctrl_tx.full():
            self._abort_session(StreamProtocolError("control_tx_overflow"))
            return
        self._ctrl_tx.put_nowait((stream_id, frame_type, payload))
        self._tx_wakeup.set()

    async def _enqueue_data(
        self,
        stream_id: int,
        frame_type: int,
        payload: bytes,
        *,
        timeout: float | None = 10.0,
    ) -> None:
        if self._closed:
            raise self._error or StreamResetError("mux session closed")
        if timeout is None:
            await self._data_tx.put((stream_id, frame_type, payload))
        else:
            async with asyncio.timeout(timeout):
                await self._data_tx.put((stream_id, frame_type, payload))
        if self._closed:
            raise self._error or StreamResetError("mux session closed")
        self._tx_wakeup.set()

    def _maybe_gc_stream(self, stream_id: int) -> None:
        stream = self._streams.get(stream_id)
        if stream is not None and stream.is_closed:
            self._streams.pop(stream_id, None)

    async def open_stream(self, export_name: str, *, timeout: float = 10.0) -> MuxStream:
        """Open a new multiplexed stream to a named host export."""
        if self._closed:
            raise self._error or StreamResetError("mux session closed")
        if len(self._streams) >= self._max_streams:
            raise StreamProtocolError("max concurrent streams reached")

        stream_id = self._next_stream_id
        self._next_stream_id += 2
        stream = MuxStream(
            self,
            stream_id,
            initial_window=self._initial_window,
            chunk_size=self._chunk_size,
        )
        loop = asyncio.get_running_loop()
        stream._open_future = loop.create_future()
        self._streams[stream_id] = stream
        self._enqueue_ctrl(stream_id, MUX_OPEN, export_name.encode("utf-8"))
        try:
            async with asyncio.timeout(timeout):
                await stream._open_future
            return stream
        except BaseException:
            self._streams.pop(stream_id, None)
            if not stream._reset:
                await stream.reset("open_aborted")
            raise

    async def _writer_loop(self) -> None:
        try:
            while not self._closed:
                while not self._ctrl_tx.empty():
                    stream_id, frame_type, payload = self._ctrl_tx.get_nowait()
                    header = struct.pack("!IBI", stream_id, frame_type, len(payload))
                    await self._channel.write(header + payload)
                if not self._data_tx.empty():
                    stream_id, frame_type, payload = self._data_tx.get_nowait()
                    header = struct.pack("!IBI", stream_id, frame_type, len(payload))
                    await self._channel.write(header + payload)
                    continue
                if self._ctrl_tx.empty() and self._data_tx.empty():
                    self._tx_wakeup.clear()
                    if not self._ctrl_tx.empty() or not self._data_tx.empty() or self._closed:
                        continue
                    await self._tx_wakeup.wait()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._abort_session(exc)

    async def _reader_loop(self) -> None:
        try:
            while not self._closed:
                try:
                    stream_id, frame_type, payload = await self._frame_io.recv_frame()
                except EOFError:
                    self._abort_session(CarrierError("mux_tls_eof"))
                    return

                if stream_id == 0:
                    self._handle_session_frame(frame_type, payload)
                    continue

                if frame_type == MUX_OPEN:
                    self._handle_open(stream_id, payload)
                    continue

                stream = self._streams.get(stream_id)
                if stream is None:
                    # Late frames for an already-closed/reset stream are ignored;
                    # unexpected non-cleanup frames can be ignored safely.
                    continue

                if frame_type == MUX_OPEN_OK:
                    if stream._open_future is not None and not stream._open_future.done():
                        stream._open_future.set_result(None)
                elif frame_type == MUX_OPEN_ERR:
                    reason = payload.decode("utf-8", errors="replace") or "denied"
                    stream._fail_local(ExportDeniedError(reason))
                elif frame_type == MUX_DATA:
                    if not payload:
                        raise StreamProtocolError("empty DATA frame")
                    try:
                        stream._on_data(payload)
                    except StreamProtocolError as exc:
                        self._enqueue_ctrl(stream_id, MUX_RESET)
                        stream._fail_local(exc)
                elif frame_type == MUX_CREDIT:
                    if len(payload) != 4:
                        raise StreamProtocolError("malformed CREDIT frame")
                    delta = struct.unpack("!I", payload)[0]
                    if delta == 0:
                        raise StreamProtocolError("zero CREDIT frame")
                    stream._on_credit(delta)
                elif frame_type == MUX_CLOSE:
                    stream._on_remote_close()
                elif frame_type == MUX_RESET:
                    stream._fail_local(StreamResetError("peer_reset"))
                else:
                    raise StreamProtocolError(f"unknown stream frame type {frame_type}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._abort_session(exc)

    def _handle_session_frame(self, frame_type: int, payload: bytes) -> None:
        if frame_type == MUX_PING:
            if len(payload) != 8:
                raise StreamProtocolError("PING payload must be 8 bytes")
            self._enqueue_ctrl(0, MUX_PONG, payload)
        elif frame_type == MUX_PONG:
            if len(payload) != 8:
                raise StreamProtocolError("PONG payload must be 8 bytes")
            if self._pending_ping is not None:
                nonce, fut = self._pending_ping
                if secrets.compare_digest(payload, nonce) and not fut.done():
                    fut.set_result(None)
        elif frame_type == MUX_GOAWAY:
            self._abort_session(CarrierError("peer_goaway"))
        else:
            raise StreamProtocolError(f"unknown session frame type {frame_type}")

    def _handle_open(self, stream_id: int, payload: bytes) -> None:
        expected_parity = 1 if self._server_side else 0
        if (stream_id % 2) != expected_parity:
            raise StreamProtocolError("invalid stream_id parity")
        if stream_id in self._streams:
            raise StreamProtocolError("duplicate stream_id")
        try:
            export_name = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StreamProtocolError("invalid export name encoding") from exc
        if len(self._streams) >= self._max_streams:
            self._enqueue_ctrl(stream_id, MUX_OPEN_ERR, b"stream_limit")
            return
        if self._on_open is None:
            self._enqueue_ctrl(stream_id, MUX_OPEN_ERR, b"unsupported")
            return
        stream = MuxStream(
            self,
            stream_id,
            initial_window=self._initial_window,
            chunk_size=self._chunk_size,
        )
        self._streams[stream_id] = stream
        task = asyncio.create_task(self._run_open_handler(stream, export_name))
        self._handler_tasks.add(task)
        task.add_done_callback(self._handler_tasks.discard)

    async def _run_open_handler(self, stream: MuxStream, export_name: str) -> None:
        assert self._on_open is not None
        try:
            await self._on_open(stream, export_name)
        except Exception as exc:
            if not stream.is_closed:
                await stream.reset(str(exc) or "handler_error")

    async def ping(self, *, timeout: float | None = None) -> None:
        """Send an application-level MUX_PING and wait for matching MUX_PONG."""
        if self._closed:
            raise self._error or CarrierError("mux_session_closed")
        nonce = secrets.token_bytes(8)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        self._pending_ping = (nonce, fut)
        self._enqueue_ctrl(0, MUX_PING, nonce)
        wait_timeout = self._heartbeat_timeout if timeout is None else timeout
        try:
            async with asyncio.timeout(wait_timeout):
                await fut
        finally:
            if self._pending_ping is not None and self._pending_ping[0] == nonce:
                self._pending_ping = None

    async def _heartbeat_loop(self) -> None:
        assert self._heartbeat_interval is not None
        try:
            while not self._closed:
                await asyncio.sleep(self._heartbeat_interval)
                if self._closed:
                    return
                await self.ping(timeout=self._heartbeat_timeout)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._abort_session(
                exc if isinstance(exc, CarrierError) else CarrierError("heartbeat_timeout")
            )

    def _abort_session(self, exc: BaseException) -> None:
        if self._error is None:
            self._error = exc
        if self._closed:
            return
        self._closed = True
        self._tx_wakeup.set()
        self._closed_event.set()
        if self._pending_ping is not None and not self._pending_ping[1].done():
            self._pending_ping[1].set_exception(exc)
        for stream in list(self._streams.values()):
            stream._fail_local(exc)
        self._streams.clear()

    async def wait_closed(self) -> None:
        """Wait until the MuxSession terminates."""
        await self._closed_event.wait()

    async def close(self, *, notify_peer: bool = True) -> None:
        """Gracefully shut down the MuxSession, streams, and underlying TLSChannel."""
        if notify_peer and not self._closed:
            try:
                header = struct.pack("!IBI", 0, MUX_GOAWAY, 0)
                async with asyncio.timeout(0.5):
                    await self._channel.write(header, timeout=0.5)
            except (CarrierError, OSError, TimeoutError):
                pass
        self._abort_session(CarrierError("mux_session_closed"))
        tasks = [t for t in (self._heartbeat_task, self._reader_task, self._writer_task) if t is not None]
        tasks.extend(self._handler_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await self._channel.close(notify_peer=notify_peer)


async def bridge_stream_with_tcp(
    stream: MuxStream,
    tcp_reader: asyncio.StreamReader,
    tcp_writer: asyncio.StreamWriter,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    half_close_timeout: float = 5.0,
) -> None:
    """Bridge one MuxStream with a local TCP socket until EOF, reset, or half-close deadline."""
    if half_close_timeout <= 0:
        raise ValueError("half_close_timeout must be positive")

    async def uplink() -> None:
        while True:
            data = await tcp_reader.read(chunk_size)
            if not data:
                await stream.close_write()
                return
            await stream.send_data(data)

    async def downlink() -> None:
        while True:
            chunk = await stream.recv_data()
            if not chunk:
                if tcp_writer.can_write_eof():
                    try:
                        tcp_writer.write_eof()
                    except (OSError, RuntimeError):
                        pass
                return
            tcp_writer.write(chunk)
            await tcp_writer.drain()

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
                await stream.reset("bridge_error")
                raise exc
        if pending:
            try:
                async with asyncio.timeout(half_close_timeout):
                    await asyncio.gather(*pending)
            except TimeoutError:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await stream.reset("half_close_timeout")
    except BaseException:
        for task in (up_task, down_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(up_task, down_task, return_exceptions=True)
        raise
