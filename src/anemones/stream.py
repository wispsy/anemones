"""AMX1 stream state, durable EOF, credit accounting, and per-stream outbound queue."""

from __future__ import annotations

import asyncio
import struct
from typing import TYPE_CHECKING

from .errors import ExportDeniedError, ProtocolViolationError, StreamLimitError, StreamResetError
from .flow import BoundedQueue
from .protocol import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_STREAM_WINDOW,
    MUX_CLOSE,
    MUX_CREDIT,
    MUX_DATA,
    MUX_OPEN_ERR,
    MUX_OPEN_OK,
    MUX_RESET,
)

if TYPE_CHECKING:
    from .session import MuxSession


class MuxStream:
    """One independent bidirectional stream within a MuxSession."""

    def __init__(
        self,
        session: MuxSession,
        stream_id: int,
        *,
        initial_send_window: int = DEFAULT_STREAM_WINDOW,
        initial_recv_window: int = DEFAULT_STREAM_WINDOW,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        self._session = session
        self.stream_id = stream_id
        self._chunk_size = chunk_size
        self._credit_threshold = max(1, initial_recv_window // 4)
        self._max_send_window = initial_send_window * 2
        self._max_recv_window = initial_recv_window * 2

        self._send_window = initial_send_window
        self._recv_window = initial_recv_window
        self._unacked = 0
        self._send_window_event = asyncio.Event()
        self._send_window_event.set()

        self._recv_queue: BoundedQueue[bytes] = BoundedQueue(
            maxsize=max(16, (initial_recv_window // 512) + 8)
        )
        self._tx_queue: BoundedQueue[tuple[int, bytes]] = BoundedQueue(
            maxsize=max(8, (initial_send_window // max(1, chunk_size)) + 4)
        )
        self._open_future: asyncio.Future[None] | None = None
        self._handler_task: asyncio.Task[None] | None = None
        self._local_write_closed = False
        self._remote_write_closed = False
        self._reset = False
        self._error: BaseException | None = None

    @property
    def is_closed(self) -> bool:
        return self._reset or (self._local_write_closed and self._remote_write_closed)

    @property
    def tx_drained(self) -> bool:
        return self._reset or self._tx_queue.empty

    def attach_task(self, task: asyncio.Task[None] | None) -> None:
        """Bind a host handler task so remote reset cancels pending work immediately."""
        self._handler_task = task
        if self._reset and task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()

    def _on_credit(self, delta: int) -> None:
        if self._reset:
            return
        self._send_window = min(self._max_send_window, self._send_window + delta)
        if self._send_window > 0:
            self._send_window_event.set()

    def _on_data(self, data: bytes) -> None:
        if self._reset or self._remote_write_closed:
            return
        if len(data) > self._recv_window:
            raise ProtocolViolationError("receive window exceeded")
        self._recv_window -= len(data)
        if not self._recv_queue.try_put(data):
            raise ProtocolViolationError("stream receive queue overflow")

    def _on_remote_close(self) -> None:
        if self._reset or self._remote_write_closed:
            return
        self._remote_write_closed = True
        self._recv_queue.mark_eof()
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
        self._recv_queue.close(exc)
        self._tx_queue.close(exc)
        if (
            self._handler_task is not None
            and not self._handler_task.done()
            and self._handler_task is not asyncio.current_task()
        ):
            self._handler_task.cancel()
        self._session._maybe_gc_stream(self.stream_id)

    async def accept(self) -> None:
        """Accept an incoming host-side stream (sends MUX_OPEN_OK)."""
        self._session._enqueue_ctrl(self.stream_id, MUX_OPEN_OK)

    async def reject(self, reason: str) -> None:
        """Reject an incoming host-side stream (sends MUX_OPEN_ERR) and close locally."""
        self._session._enqueue_ctrl(self.stream_id, MUX_OPEN_ERR, reason.encode("utf-8"))
        err: BaseException = StreamLimitError(reason) if reason == "stream_limit" else ExportDeniedError(reason)
        self._fail_local(err)

    async def send_data(self, data: bytes, *, timeout: float | None = 10.0) -> None:
        """Send payload bytes under per-stream send window and fair DRR queue bounds."""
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
            await self._session._enqueue_stream_frame(self, MUX_DATA, piece, timeout=timeout)

    async def recv_data(self, *, timeout: float | None = None) -> bytes:
        """Read next chunk from the stream; returns b'' durably after remote close."""
        if self._error is not None and self._recv_queue.empty:
            raise self._error
        item = await self._recv_queue.get(timeout=timeout)
        if item is None:
            return b""
        self._unacked += len(item)
        if self._unacked >= self._credit_threshold and not self._reset and not self._remote_write_closed:
            grant = self._unacked
            self._unacked = 0
            self._recv_window = min(self._max_recv_window, self._recv_window + grant)
            self._session._enqueue_ctrl(self.stream_id, MUX_CREDIT, struct.pack("!I", grant))
        return item

    async def close_write(self) -> None:
        """Send clean write-half EOF (MUX_CLOSE) ordered after all queued data."""
        if self._reset or self._local_write_closed:
            return
        self._local_write_closed = True
        try:
            await self._session._enqueue_stream_frame(self, MUX_CLOSE, b"", timeout=5.0)
        except (StreamResetError, TimeoutError, OSError):
            pass
        self._session._maybe_gc_stream(self.stream_id)

    async def reset(self, reason: str = "reset") -> None:
        """Abort this stream independently without affecting sibling streams."""
        if not self._reset:
            self._session._enqueue_ctrl(self.stream_id, MUX_RESET)
        self._fail_local(StreamResetError(reason))
