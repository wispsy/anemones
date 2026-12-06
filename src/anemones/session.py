"""Multiplexed AMX1 peer session lifecycle, settings negotiation, DRR scheduling, and heartbeats."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import secrets

from .errors import (
    ExportDeniedError,
    ProtocolViolationError,
    SessionUnavailableError,
    StreamLimitError,
    StreamResetError,
)
from .protocol import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_STREAMS,
    DEFAULT_STREAM_WINDOW,
    MAX_FRAME_PAYLOAD,
    MAX_STREAM_ID,
    MUX_CLOSE,
    MUX_CREDIT,
    MUX_DATA,
    MUX_GOAWAY,
    MUX_MAGIC,
    MUX_OPEN,
    MUX_OPEN_ERR,
    MUX_OPEN_OK,
    MUX_PING,
    MUX_PONG,
    MUX_RESET,
    MUX_SETTINGS,
    FrameIO,
    SessionSettings,
    decode_settings,
    encode_frame,
    encode_settings,
)
from .scheduler import DRRScheduler
from .stream import MuxStream
from .tls_channel import CarrierError
from .transport.base import ByteStream

_MAX_CTRL_QUEUE = 512


class MuxSession:
    """Multiplexed AMX1 session layered over an authenticated ByteStream."""

    def __init__(
        self,
        channel: ByteStream,
        *,
        server_side: bool,
        on_open: Callable[[MuxStream, str], Awaitable[None]] | None = None,
        initial_window: int = DEFAULT_STREAM_WINDOW,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_streams: int = DEFAULT_MAX_STREAMS,
        max_frame_payload: int = MAX_FRAME_PAYLOAD,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
    ) -> None:
        if heartbeat_interval is not None and heartbeat_interval <= 0:
            raise ValueError("heartbeat_interval must be positive or None")
        if heartbeat_timeout <= 0:
            raise ValueError("heartbeat_timeout must be positive")

        self._local_settings = SessionSettings(
            max_streams=max_streams,
            initial_recv_window=initial_window,
            chunk_size=chunk_size,
            max_frame_payload=max_frame_payload,
        )
        self._peer_settings: SessionSettings | None = None
        self.negotiated_max_streams = max_streams
        self.negotiated_chunk_size = chunk_size
        self.negotiated_max_payload = max_frame_payload
        self._peer_initial_window = initial_window

        self._channel = channel
        self._frame_io = FrameIO(channel, max_payload=max_frame_payload)
        self._server_side = server_side
        self._on_open = on_open
        self._heartbeat_interval = heartbeat_interval
        self._heartbeat_timeout = heartbeat_timeout

        self._next_stream_id = 2 if server_side else 1
        self._last_remote_stream_id = 0
        self._streams: dict[int, MuxStream] = {}
        self._handler_tasks: set[asyncio.Task[None]] = set()

        self._ctrl_tx: asyncio.Queue[tuple[int, int, bytes]] = asyncio.Queue(maxsize=_MAX_CTRL_QUEUE)
        self._scheduler = DRRScheduler(quantum=chunk_size)
        self._tx_wakeup = asyncio.Event()

        self._pending_pings: dict[bytes, asyncio.Future[None]] = {}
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

    @property
    def peer_settings(self) -> SessionSettings | None:
        return self._peer_settings

    async def start(self, *, timeout: float = 10.0) -> None:
        """Exchange AMX1 preamble + MUX_SETTINGS and launch reader/writer/heartbeat tasks."""
        preamble = MUX_MAGIC + encode_frame(0, MUX_SETTINGS, encode_settings(self._local_settings))
        async with asyncio.timeout(timeout):
            await asyncio.gather(
                self._channel.write(preamble, timeout=timeout),
                self._read_and_negotiate(timeout=timeout),
            )
        self._writer_task = asyncio.create_task(self._writer_loop())
        self._reader_task = asyncio.create_task(self._reader_loop())
        if self._heartbeat_interval is not None:
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def _read_and_negotiate(self, *, timeout: float) -> None:
        magic = await self._frame_io.read_exact(len(MUX_MAGIC), timeout=timeout)
        if magic != MUX_MAGIC:
            raise ProtocolViolationError("invalid mux protocol preamble")
        stream_id, frame_type, payload = await self._frame_io.recv_frame(timeout=timeout)
        if stream_id != 0 or frame_type != MUX_SETTINGS:
            raise ProtocolViolationError("expected initial MUX_SETTINGS frame")
        peer = decode_settings(payload)
        self._peer_settings = peer
        self.negotiated_max_streams = min(self._local_settings.max_streams, peer.max_streams)
        self.negotiated_chunk_size = min(self._local_settings.chunk_size, peer.chunk_size)
        self.negotiated_max_payload = min(self._local_settings.max_frame_payload, peer.max_frame_payload)
        self._peer_initial_window = peer.initial_recv_window
        self._frame_io.max_payload = self.negotiated_max_payload
        self._scheduler = DRRScheduler(quantum=self.negotiated_chunk_size)

    def _enqueue_ctrl(self, stream_id: int, frame_type: int, payload: bytes = b"") -> None:
        if self._closed:
            return
        if self._ctrl_tx.full():
            self._abort_session(ProtocolViolationError("control_tx_overflow"))
            return
        self._ctrl_tx.put_nowait((stream_id, frame_type, payload))
        self._tx_wakeup.set()

    async def _enqueue_stream_frame(
        self,
        stream: MuxStream,
        frame_type: int,
        payload: bytes,
        *,
        timeout: float | None = 10.0,
    ) -> None:
        if self._closed:
            raise self._error or SessionUnavailableError("mux session closed")
        await stream._tx_queue.put((frame_type, payload), timeout=timeout)
        if self._closed:
            raise self._error or SessionUnavailableError("mux session closed")
        self._scheduler.mark_ready(stream.stream_id)
        self._tx_wakeup.set()

    def _register_stream(self, stream: MuxStream) -> None:
        self._streams[stream.stream_id] = stream
        self._scheduler.register_stream(stream.stream_id, stream._tx_queue)

    def _maybe_gc_stream(self, stream_id: int) -> None:
        stream = self._streams.get(stream_id)
        if stream is not None and stream.is_closed and stream.tx_drained:
            self._streams.pop(stream_id, None)
            self._scheduler.unregister_stream(stream_id)

    async def open_stream(self, export_name: str, *, timeout: float = 10.0) -> MuxStream:
        """Open a new multiplexed stream to a named host export."""
        if self._closed:
            raise self._error or SessionUnavailableError("mux session closed")
        if len(self._streams) >= self.negotiated_max_streams:
            raise StreamLimitError("max concurrent streams reached")
        if self._next_stream_id > MAX_STREAM_ID:
            raise StreamLimitError("stream_id_exhausted")

        stream_id = self._next_stream_id
        self._next_stream_id += 2
        stream = MuxStream(
            self,
            stream_id,
            initial_send_window=self._peer_initial_window,
            initial_recv_window=self._local_settings.initial_recv_window,
            chunk_size=self.negotiated_chunk_size,
        )
        loop = asyncio.get_running_loop()
        stream._open_future = loop.create_future()
        self._register_stream(stream)
        self._enqueue_ctrl(stream_id, MUX_OPEN, export_name.encode("utf-8"))
        try:
            async with asyncio.timeout(timeout):
                await stream._open_future
            return stream
        except BaseException:
            if not stream._reset:
                await stream.reset("open_aborted")
            self._maybe_gc_stream(stream_id)
            raise

    async def _writer_loop(self) -> None:
        try:
            while not self._closed:
                while not self._ctrl_tx.empty():
                    stream_id, frame_type, payload = self._ctrl_tx.get_nowait()
                    await self._channel.write(encode_frame(stream_id, frame_type, payload))
                scheduled = self._scheduler.pop_next()
                if scheduled is not None:
                    stream_id, frame_type, payload = scheduled
                    await self._channel.write(encode_frame(stream_id, frame_type, payload))
                    self._maybe_gc_stream(stream_id)
                    continue
                if self._ctrl_tx.empty() and self._scheduler.empty:
                    self._tx_wakeup.clear()
                    if not self._ctrl_tx.empty() or not self._scheduler.empty or self._closed:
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
                    continue

                if frame_type == MUX_OPEN_OK:
                    if stream._open_future is not None and not stream._open_future.done():
                        stream._open_future.set_result(None)
                elif frame_type == MUX_OPEN_ERR:
                    reason = payload.decode("utf-8", errors="replace") or "denied"
                    err: BaseException = (
                        StreamLimitError(reason) if reason == "stream_limit" else ExportDeniedError(reason)
                    )
                    stream._fail_local(err)
                elif frame_type == MUX_DATA:
                    if not payload:
                        raise ProtocolViolationError("empty DATA frame")
                    try:
                        stream._on_data(payload)
                    except ProtocolViolationError as exc:
                        self._enqueue_ctrl(stream_id, MUX_RESET)
                        stream._fail_local(exc)
                elif frame_type == MUX_CREDIT:
                    if len(payload) != 4:
                        raise ProtocolViolationError("malformed CREDIT frame")
                    delta = int.from_bytes(payload, "big")
                    if delta == 0:
                        raise ProtocolViolationError("zero CREDIT frame")
                    stream._on_credit(delta)
                elif frame_type == MUX_CLOSE:
                    stream._on_remote_close()
                elif frame_type == MUX_RESET:
                    stream._fail_local(StreamResetError("peer_reset"))
                else:
                    raise ProtocolViolationError(f"unknown stream frame type {frame_type}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._abort_session(exc)

    def _handle_session_frame(self, frame_type: int, payload: bytes) -> None:
        if frame_type == MUX_PING:
            if len(payload) != 8:
                raise ProtocolViolationError("PING payload must be 8 bytes")
            self._enqueue_ctrl(0, MUX_PONG, payload)
        elif frame_type == MUX_PONG:
            if len(payload) != 8:
                raise ProtocolViolationError("PONG payload must be 8 bytes")
            fut = self._pending_pings.get(payload)
            if fut is not None and not fut.done():
                fut.set_result(None)
        elif frame_type == MUX_GOAWAY:
            self._abort_session(CarrierError("peer_goaway"))
        else:
            raise ProtocolViolationError(f"unknown session frame type {frame_type}")

    def _handle_open(self, stream_id: int, payload: bytes) -> None:
        expected_parity = 1 if self._server_side else 0
        if (stream_id % 2) != expected_parity:
            raise ProtocolViolationError("invalid stream_id parity")
        if stream_id <= self._last_remote_stream_id or stream_id in self._streams:
            raise ProtocolViolationError("non-monotonic or duplicate stream_id")
        self._last_remote_stream_id = stream_id
        try:
            export_name = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolViolationError("invalid export name encoding") from exc
        if len(self._streams) >= self.negotiated_max_streams:
            self._enqueue_ctrl(stream_id, MUX_OPEN_ERR, b"stream_limit")
            return
        if self._on_open is None:
            self._enqueue_ctrl(stream_id, MUX_OPEN_ERR, b"unsupported")
            return
        stream = MuxStream(
            self,
            stream_id,
            initial_send_window=self._peer_initial_window,
            initial_recv_window=self._local_settings.initial_recv_window,
            chunk_size=self.negotiated_chunk_size,
        )
        self._register_stream(stream)
        task = asyncio.create_task(self._run_open_handler(stream, export_name))
        self._handler_tasks.add(task)
        task.add_done_callback(self._handler_tasks.discard)

    async def _run_open_handler(self, stream: MuxStream, export_name: str) -> None:
        assert self._on_open is not None
        try:
            await self._on_open(stream, export_name)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not stream.is_closed:
                await stream.reset(str(exc) or "handler_error")

    async def ping(self, *, timeout: float | None = None) -> None:
        """Send an application-level MUX_PING and wait for matching MUX_PONG."""
        if self._closed:
            raise self._error or CarrierError("mux_session_closed")
        nonce = secrets.token_bytes(8)
        while nonce in self._pending_pings:
            nonce = secrets.token_bytes(8)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        self._pending_pings[nonce] = fut
        self._enqueue_ctrl(0, MUX_PING, nonce)
        wait_timeout = self._heartbeat_timeout if timeout is None else timeout
        try:
            async with asyncio.timeout(wait_timeout):
                await fut
        finally:
            self._pending_pings.pop(nonce, None)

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
        self._scheduler.close(exc)
        self._tx_wakeup.set()
        self._closed_event.set()
        for fut in list(self._pending_pings.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending_pings.clear()
        for stream in list(self._streams.values()):
            stream._fail_local(exc)
        self._streams.clear()

    async def wait_closed(self) -> None:
        """Wait until the MuxSession terminates."""
        await self._closed_event.wait()

    async def close(self, *, notify_peer: bool = True) -> None:
        """Gracefully shut down the MuxSession, streams, and underlying ByteStream."""
        if notify_peer and not self._closed:
            try:
                async with asyncio.timeout(0.5):
                    await self._channel.write(encode_frame(0, MUX_GOAWAY), timeout=0.5)
            except (CarrierError, SessionUnavailableError, OSError, TimeoutError):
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
