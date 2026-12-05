"""First-party multi-mode remote access over serve-gateway."""

from __future__ import annotations

from .agent import HostAgent
from .cli import main
from .client import ForwardListener, ForwardTunnel, open_forward_tunnel
from .gateway_client import (
    GatewayClientError,
    GatewayClosedError,
    GatewayCommandError,
    GatewayProtocolError,
    SGW1Client,
    SGWMessage,
)
from .identity import (
    AuthenticationError,
    ExportTarget,
    HostPolicy,
    PeerIdentity,
    build_mtls_context,
    cert_fingerprint,
    load_cert_fingerprint,
    pem_cert_fingerprint,
)
from .server import GatewayServer, GatewayServerConfig, SessionGrant, create_gateway_app
from .stream import ExportDeniedError, FrameCodec, StreamProtocolError, bridge_tcp_over_tls
from .tls_channel import CarrierError, PairedChannelCarrier, TLSChannel

__all__ = [
    "AuthenticationError",
    "CarrierError",
    "ExportDeniedError",
    "ExportTarget",
    "ForwardListener",
    "ForwardTunnel",
    "FrameCodec",
    "GatewayClientError",
    "GatewayClosedError",
    "GatewayCommandError",
    "GatewayProtocolError",
    "GatewayServer",
    "GatewayServerConfig",
    "HostAgent",
    "HostPolicy",
    "PairedChannelCarrier",
    "PeerIdentity",
    "SGW1Client",
    "SGWMessage",
    "SessionGrant",
    "StreamProtocolError",
    "TLSChannel",
    "bridge_tcp_over_tls",
    "build_mtls_context",
    "cert_fingerprint",
    "create_gateway_app",
    "load_cert_fingerprint",
    "main",
    "open_forward_tunnel",
    "pem_cert_fingerprint",
]
