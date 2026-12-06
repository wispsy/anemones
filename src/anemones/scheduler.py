"""Deficit round-robin (DRR) scheduler for fair per-stream frame transmission."""

from __future__ import annotations

from collections import deque

from .flow import BoundedQueue
from .protocol import DEFAULT_CHUNK_SIZE


class DRRScheduler:
    """Fair byte-accounting round-robin scheduler over per-stream outbound queues."""

    def __init__(self, *, quantum: int = DEFAULT_CHUNK_SIZE) -> None:
        if quantum < 1:
            raise ValueError("quantum must be >= 1")
        self._quantum = quantum
        self._queues: dict[int, BoundedQueue[tuple[int, bytes]]] = {}
        self._active: deque[int] = deque()
        self._active_set: set[int] = set()
        self._deficits: dict[int, int] = {}
        self._turn_started = False

    @property
    def empty(self) -> bool:
        return not self._active

    def register_stream(self, stream_id: int, queue: BoundedQueue[tuple[int, bytes]]) -> None:
        """Register a stream's outbound queue with the scheduler."""
        self._queues[stream_id] = queue

    def unregister_stream(self, stream_id: int) -> None:
        """Remove a stream once its queue is no longer needed."""
        self._queues.pop(stream_id, None)
        self._deficits.pop(stream_id, None)
        if stream_id in self._active_set:
            if self._active and self._active[0] == stream_id:
                self._turn_started = False
            self._active_set.discard(stream_id)
            try:
                self._active.remove(stream_id)
            except ValueError:
                pass

    def mark_ready(self, stream_id: int) -> None:
        """Mark stream_id as having outbound frames queued."""
        q = self._queues.get(stream_id)
        if q is None or q.empty or stream_id in self._active_set:
            return
        self._active.append(stream_id)
        self._active_set.add(stream_id)

    def pop_next(self) -> tuple[int, int, bytes] | None:
        """Return (stream_id, frame_type, payload) for the next fairly scheduled frame."""
        while self._active:
            sid = self._active[0]
            q = self._queues.get(sid)
            if q is None or q.empty:
                self._active.popleft()
                self._active_set.discard(sid)
                self._deficits.pop(sid, None)
                self._turn_started = False
                continue

            if not self._turn_started:
                self._deficits[sid] = self._deficits.get(sid, 0) + self._quantum
                self._turn_started = True

            head = q.peek_nowait()
            if head is None:
                self._active.popleft()
                self._active_set.discard(sid)
                self._deficits.pop(sid, None)
                self._turn_started = False
                continue

            cost = max(1, len(head[1]))
            if cost <= self._deficits[sid]:
                item = q.try_get_nowait()
                assert item is not None
                self._deficits[sid] -= cost
                if q.empty:
                    self._active.popleft()
                    self._active_set.discard(sid)
                    self._deficits.pop(sid, None)
                    self._turn_started = False
                elif self._deficits[sid] <= 0:
                    self._active.rotate(-1)
                    self._turn_started = False
                return sid, item[0], item[1]

            self._active.rotate(-1)
            self._turn_started = False
        return None

    def close(self, exc: BaseException) -> None:
        """Close all registered per-stream outbound queues with exc."""
        for q in list(self._queues.values()):
            q.close(exc)
        self._queues.clear()
        self._active.clear()
        self._active_set.clear()
        self._deficits.clear()
        self._turn_started = False
