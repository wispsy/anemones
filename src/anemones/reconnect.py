"""Shared exponential backoff and jitter reconnection policy."""

from __future__ import annotations

import asyncio
import random


class RetryPolicy:
    """Bounded exponential backoff with jitter for persistent peer reconnection."""

    def __init__(
        self,
        *,
        initial_backoff: float = 0.05,
        max_backoff: float = 5.0,
        multiplier: float = 2.0,
        jitter_ratio: float = 0.25,
    ) -> None:
        if initial_backoff <= 0 or max_backoff < initial_backoff:
            raise ValueError("invalid backoff bounds")
        if multiplier < 1.0 or not 0.0 <= jitter_ratio <= 1.0:
            raise ValueError("invalid multiplier or jitter_ratio")
        self._initial = initial_backoff
        self._max = max_backoff
        self._multiplier = multiplier
        self._jitter_ratio = jitter_ratio
        self._current = initial_backoff

    def reset(self) -> None:
        """Reset backoff delay after a healthy session."""
        self._current = self._initial

    def next_delay(self, *, established: bool = False) -> float:
        """Return the next sleep duration in seconds, advancing the backoff state."""
        if established:
            self._current = self._initial
        jitter = random.uniform(0.0, self._current * self._jitter_ratio)
        delay = min(self._max, self._current + jitter)
        self._current = min(self._max, self._current * self._multiplier)
        return delay

    async def wait_next(
        self,
        *,
        stop_event: asyncio.Event | None = None,
        established: bool = False,
    ) -> bool:
        """Sleep for the next backoff interval; returns False if stop_event fires first."""
        delay = self.next_delay(established=established)
        if stop_event is None:
            await asyncio.sleep(delay)
            return True
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay)
            return False
        except TimeoutError:
            return True
