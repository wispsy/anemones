"""Close-aware bounded queues and flow-control helpers."""

from __future__ import annotations

import asyncio
from collections import deque
from typing import Generic, TypeVar

from .errors import StreamResetError

T = TypeVar("T")


class BoundedQueue(Generic[T]):
    """Bounded FIFO queue supporting durable EOF and immediate wakeup on close."""

    def __init__(self, maxsize: int) -> None:
        if maxsize < 1:
            raise ValueError("maxsize must be >= 1")
        self._maxsize = maxsize
        self._items: deque[T] = deque()
        self._put_waiters: deque[asyncio.Future[None]] = deque()
        self._get_waiters: deque[asyncio.Future[None]] = deque()
        self._eof = False
        self._closed = False
        self._close_error: BaseException | None = None

    def __len__(self) -> int:
        return len(self._items)

    @property
    def empty(self) -> bool:
        return not self._items

    @property
    def full(self) -> bool:
        return len(self._items) >= self._maxsize

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def is_eof(self) -> bool:
        return self._eof

    def _wake_one(self, waiters: deque[asyncio.Future[None]]) -> None:
        while waiters:
            fut = waiters.popleft()
            if not fut.done():
                fut.set_result(None)
                return

    def _fail_all(self, waiters: deque[asyncio.Future[None]], exc: BaseException) -> None:
        while waiters:
            fut = waiters.popleft()
            if not fut.done():
                fut.set_exception(exc)

    def try_put(self, item: T) -> bool:
        """Enqueue item without blocking; returns False if full, raises if closed/EOF."""
        if self._closed:
            raise self._close_error or StreamResetError("queue closed")
        if self._eof:
            raise StreamResetError("queue reached EOF")
        if len(self._items) >= self._maxsize:
            return False
        self._items.append(item)
        self._wake_one(self._get_waiters)
        return True

    async def put(self, item: T, *, timeout: float | None = None) -> None:
        """Enqueue item, waiting if full and waking immediately if closed."""
        loop = asyncio.get_running_loop()

        async def _wait_space() -> None:
            while len(self._items) >= self._maxsize:
                if self._closed:
                    raise self._close_error or StreamResetError("queue closed")
                if self._eof:
                    raise StreamResetError("queue reached EOF")
                fut: asyncio.Future[None] = loop.create_future()
                self._put_waiters.append(fut)
                try:
                    await fut
                finally:
                    if not fut.done():
                        fut.cancel()

        if len(self._items) >= self._maxsize:
            if timeout is None:
                await _wait_space()
            else:
                async with asyncio.timeout(timeout):
                    await _wait_space()

        if self._closed:
            raise self._close_error or StreamResetError("queue closed")
        if self._eof:
            raise StreamResetError("queue reached EOF")
        self._items.append(item)
        self._wake_one(self._get_waiters)

    def peek_nowait(self) -> T | None:
        """Inspect the head item without removing it, or return None if empty."""
        return self._items[0] if self._items else None

    def try_get_nowait(self) -> T | None:
        """Pop the next queued item if available, or return None."""
        if self._items:
            item = self._items.popleft()
            self._wake_one(self._put_waiters)
            return item
        return None

    async def get(self, *, timeout: float | None = None) -> T | None:
        """Pop the next item, or return None on durable EOF; raises close_error if failed."""
        loop = asyncio.get_running_loop()

        async def _wait_item() -> None:
            while not self._items:
                if self._closed:
                    raise self._close_error or StreamResetError("queue closed")
                if self._eof:
                    return
                fut: asyncio.Future[None] = loop.create_future()
                self._get_waiters.append(fut)
                try:
                    await fut
                finally:
                    if not fut.done():
                        fut.cancel()

        if not self._items:
            if timeout is None:
                await _wait_item()
            else:
                async with asyncio.timeout(timeout):
                    await _wait_item()

        if self._items:
            item = self._items.popleft()
            self._wake_one(self._put_waiters)
            return item
        if self._closed:
            raise self._close_error or StreamResetError("queue closed")
        if self._eof:
            return None
        raise StreamResetError("queue closed")

    def mark_eof(self) -> None:
        """Mark durable EOF; pending buffered items drain before get() returns None."""
        if self._closed or self._eof:
            return
        self._eof = True
        self._fail_all(self._put_waiters, StreamResetError("queue reached EOF"))
        while self._get_waiters:
            self._wake_one(self._get_waiters)

    def close(self, exc: BaseException | None = None, *, discard: bool = True) -> None:
        """Close the queue and immediately wake all waiting producers and consumers."""
        if self._closed:
            return
        err = exc or StreamResetError("queue closed")
        self._closed = True
        self._close_error = err
        if discard:
            self._items.clear()
        self._fail_all(self._put_waiters, err)
        self._fail_all(self._get_waiters, err)
