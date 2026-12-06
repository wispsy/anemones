"""Structural transport contracts for carriers and authenticated byte streams."""

from __future__ import annotations

from typing import Protocol

from ..gateway_client import SGWMessage


class ChannelClient(Protocol):
    """Minimal SGW1 transport surface required by PairedChannelCarrier."""

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None: ...
    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool: ...
    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage: ...
    async def close(self, code: int = 1000) -> None: ...


class ByteStream(Protocol):
    """Authenticated bidirectional byte stream carrying framed protocol sessions."""

    async def write(self, data: bytes, *, timeout: float = 10.0) -> None: ...
    async def read(self, max_bytes: int = 16_384, *, timeout: float | None = None) -> bytes: ...
    async def close(self, *, notify_peer: bool = True) -> None: ...
