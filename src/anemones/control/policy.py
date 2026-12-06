"""Cross-session / cross-process grant concurrency accounting and policy projections."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from auth_crypto import random_token


class GrantLeaseTracker:
    """Authoritative active-stream concurrency accounting across sessions and processes."""

    def __init__(
        self,
        *,
        acquire_fn: Callable[[str, int | None, str, float | None], bool] | None = None,
        release_fn: Callable[[str, str], None] | None = None,
        count_fn: Callable[[str], int] | None = None,
    ) -> None:
        self._instance_id = random_token(8)
        self._acquire_fn = acquire_fn
        self._release_fn = release_fn
        self._count_fn = count_fn
        self._counts: dict[str, int] = {}

    def active_count(self, grant_id: str) -> int:
        if self._count_fn is not None:
            return self._count_fn(grant_id)
        return self._counts.get(grant_id, 0)

    def acquire(
        self,
        grant_id: str,
        max_streams: int | None,
        *,
        expires_at: float | None = None,
    ) -> bool:
        """Reserve one concurrent stream slot under grant_id."""
        if self._acquire_fn is not None:
            return self._acquire_fn(grant_id, max_streams, self._instance_id, expires_at)
        current = self._counts.get(grant_id, 0)
        if max_streams is not None and current >= max_streams:
            return False
        self._counts[grant_id] = current + 1
        return True

    def release(self, grant_id: str) -> None:
        """Release one active stream slot owned by this tracker instance."""
        if self._release_fn is not None:
            self._release_fn(grant_id, self._instance_id)
            return
        current = self._counts.get(grant_id, 0)
        if current <= 1:
            self._counts.pop(grant_id, None)
        else:
            self._counts[grant_id] = current - 1
