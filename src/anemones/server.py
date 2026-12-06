"""Reference gateway ASGI server composing serve-gateway and serve-asgi."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
import hmac
import ssl
from typing import TYPE_CHECKING, Any

from serve_asgi import Config as AsgiConfig, Server as AsgiServer
from serve_gateway import Gateway, GatewayApp, Limits, NetworkLimits, PrincipalLimits, QuotaPolicy

from .identity import validate_identifier

if TYPE_CHECKING:
    from .registry import DeviceRegistry


@dataclass(frozen=True, slots=True)
class SessionGrant:
    """Authorizes a paired client and host principal on directional session channels."""

    session_id: str
    client_peer: str
    host_peer: str

    def __post_init__(self) -> None:
        validate_identifier(self.session_id, label="session_id")
        validate_identifier(self.client_peer, label="client_peer")
        validate_identifier(self.host_peer, label="host_peer")
        if self.client_peer == self.host_peer:
            raise ValueError("client_peer and host_peer must be distinct")

    @property
    def c2h_channel(self) -> str:
        return f"anem.{self.session_id}.c2h"

    @property
    def h2c_channel(self) -> str:
        return f"anem.{self.session_id}.h2c"


@dataclass(frozen=True, slots=True)
class GatewayServerConfig:
    """Configuration for the reference Anemones gateway server."""

    tokens: Mapping[str, str] = field(default_factory=dict)
    sessions: Mapping[str, SessionGrant] = field(default_factory=dict)
    registry: DeviceRegistry | None = None
    host: str = "127.0.0.1"
    port: int = 0
    allow_missing_origin: bool = True
    allowed_origins: tuple[str, ...] = ()
    gateway_limits: Limits = field(default_factory=Limits)
    network_limits: NetworkLimits = field(default_factory=NetworkLimits)
    principal_limits: PrincipalLimits = field(
        default_factory=lambda: PrincipalLimits(
            max_connections=16,
            max_sessions=16,
            max_subscriptions=32,
            command_burst=512,
            commands_per_second=128,
            byte_burst=2_097_152,
            bytes_per_second=524_288,
        )
    )


def create_gateway_app(config: GatewayServerConfig) -> GatewayApp:
    """Build a GatewayApp enforcing Bearer/JWT auth, revocation checks, and directional channels."""
    token_entries = tuple((token.encode("utf-8"), peer) for token, peer in config.tokens.items())
    channel_rules: dict[str, tuple[str, str]] = {}
    for grant in config.sessions.values():
        channel_rules[grant.c2h_channel] = (grant.client_peer, grant.host_peer)
        channel_rules[grant.h2c_channel] = (grant.host_peer, grant.client_peer)
    registry = config.registry

    async def authenticate(scope) -> str | None:
        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        raw_auth = headers.get(b"authorization")
        if not raw_auth or not raw_auth.startswith(b"Bearer "):
            return None
        supplied = raw_auth[7:]
        matched: str | None = None
        for expected_bytes, peer in token_entries:
            if hmac.compare_digest(supplied, expected_bytes):
                matched = peer
        if matched is not None:
            if registry is not None and registry.get_device(matched) is not None and registry.is_device_revoked(matched):
                return None
            return matched
        if registry is not None:
            try:
                tok_str = supplied.decode("ascii")
            except UnicodeDecodeError:
                return None
            claims = registry.verify_gateway_token(tok_str)
            if claims is not None:
                return claims.device_id
        return None

    async def authorize(peer: str, action: str, channel: str) -> bool:
        if registry is not None:
            if registry.get_device(peer) is not None and registry.is_device_revoked(peer):
                return False
            if registry.authorize_gateway_channel(peer, action, channel):
                return True
        rule = channel_rules.get(channel)
        if rule is None:
            return False
        publisher, subscriber = rule
        if action == "publish":
            return peer == publisher
        if action in ("subscribe", "receive"):
            return peer == subscriber
        return False

    return GatewayApp(
        gateway=Gateway(config.gateway_limits),
        authenticate=authenticate,
        authorize=authorize,
        allowed_origins=config.allowed_origins,
        allow_missing_origin=config.allow_missing_origin,
        limits=config.network_limits,
        principal_policy=QuotaPolicy(config.principal_limits),
    )


class GatewayServer:
    """Managed serve-asgi WSS/WS host for an Anemones GatewayApp."""

    def __init__(
        self,
        config: GatewayServerConfig,
        *,
        ssl_context: ssl.SSLContext | None = None,
        asgi_config: AsgiConfig | None = None,
        allow_insecure_ws: bool = False,
    ) -> None:
        if ssl_context is None and not allow_insecure_ws:
            raise ValueError(
                "GatewayServer requires ssl_context for WSS (pass allow_insecure_ws=True for plaintext ws://)"
            )
        self.config = config
        self.app = create_gateway_app(config)
        effective_asgi = asgi_config or AsgiConfig(
            host=config.host,
            port=config.port,
            lifespan="on",
            timeout_ws_idle=max(60.0, config.network_limits.timeout_idle),
        )
        self._server = AsgiServer(self.app, effective_asgi, ssl_context=ssl_context)
        self._task: asyncio.Task[None] | None = None

    @property
    def address(self) -> tuple[str, int] | None:
        if isinstance(self._server.address, tuple) and len(self._server.address) >= 2:
            return (str(self._server.address[0]), int(self._server.address[1]))
        return None

    async def start(self, *, timeout: float = 5.0) -> tuple[str, int]:
        """Start the underlying serve-asgi server and wait until listening."""
        if self._task is not None:
            raise RuntimeError("GatewayServer already started")
        self._task = asyncio.create_task(self._server.serve())
        try:
            async with asyncio.timeout(timeout):
                await self._server.started.wait()
        except BaseException:
            await self.close()
            raise
        addr = self.address
        if addr is None:
            raise RuntimeError("GatewayServer started without bound address")
        return addr

    async def close(self) -> None:
        """Stop the underlying serve-asgi server and wait for cleanup."""
        self._server.shutdown()
        if self._task is not None:
            try:
                async with asyncio.timeout(5.0):
                    await self._task
            except (TimeoutError, asyncio.CancelledError):
                self._task.cancel()
                await asyncio.gather(self._task, return_exceptions=True)

    async def __aenter__(self) -> GatewayServer:
        await self.start()
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()
