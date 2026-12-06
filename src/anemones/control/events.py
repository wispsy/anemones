"""Control-plane change events and live in-process / cross-process notification bus."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

RevocationCallback = Callable[[str, str, str], None]


@dataclass(frozen=True, slots=True)
class ControlEvent:
    """Monotonically sequenced control-plane state/revocation event."""

    seq: int
    kind: str
    target_id: str
    reason: str
    timestamp: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "target_id": self.target_id,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ControlEvent:
        return cls(
            seq=int(data["seq"]),
            kind=str(data["kind"]),
            target_id=str(data["target_id"]),
            reason=str(data.get("reason", "")),
            timestamp=float(data.get("timestamp", 0.0)),
        )


class ControlEventBus:
    """Dispatches local and cross-process control events to registered subscribers."""

    def __init__(self, *, initial_seq: int = 0) -> None:
        self._callbacks: list[RevocationCallback] = []
        self._last_seen_seq = initial_seq

    @property
    def last_seen_seq(self) -> int:
        return self._last_seen_seq

    def advance_cursor(self, seq: int) -> None:
        if seq > self._last_seen_seq:
            self._last_seen_seq = seq

    def subscribe(self, callback: RevocationCallback) -> Callable[[], None]:
        """Register callback(kind, target_id, reason) invoked on revocation/rotation events."""
        self._callbacks.append(callback)

        def unsubscribe() -> None:
            try:
                self._callbacks.remove(callback)
            except ValueError:
                pass

        return unsubscribe

    def emit_local(self, kind: str, target_id: str, reason: str, *, seq: int | None = None) -> None:
        if seq is not None and seq > self._last_seen_seq:
            self._last_seen_seq = seq
        for cb in list(self._callbacks):
            cb(kind, target_id, reason)

    def dispatch_external(self, events: Iterable[ControlEvent]) -> int:
        """Dispatch newly observed external events above last_seen_seq; returns newest seq."""
        for ev in events:
            if ev.seq <= self._last_seen_seq:
                continue
            self._last_seen_seq = ev.seq
            for cb in list(self._callbacks):
                cb(ev.kind, ev.target_id, ev.reason)
        return self._last_seen_seq


async def watch_events_loop(
    fetch_events: Callable[[int], Any],
    bus: ControlEventBus,
    *,
    poll_interval: float = 0.05,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Periodically poll external control events (SQLite or HTTP) until stopped or cancelled."""
    while stop_event is None or not stop_event.is_set():
        try:
            events = fetch_events(bus.last_seen_seq)
            if asyncio.iscoroutine(events):
                events = await events
            if events:
                bus.dispatch_external(events)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        if stop_event is not None:
            try:
                async with asyncio.timeout(poll_interval):
                    await stop_event.wait()
                return
            except TimeoutError:
                continue
        else:
            await asyncio.sleep(poll_interval)
