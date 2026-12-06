"""First-party multi-mode remote access over serve-gateway."""

from __future__ import annotations

from .agent import HostAgent
from .bridge import bridge_stream_with_tcp
from .cli import main
from .client import ForwardClient, ForwardListener, ForwardSpec, ForwardTunnel, open_forward_tunnel
from .errors import (
    ExportDeniedError,
    ProtocolViolationError,
    SessionUnavailableError,
    StreamLimitError,
    StreamProtocolError,
    StreamResetError,
)
from .flow import BoundedQueue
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
from .protocol import SessionSettings
from .reconnect import RetryPolicy
from .scheduler import DRRScheduler
from .server import GatewayServer, GatewayServerConfig, SessionGrant, create_gateway_app
from .session import MuxSession
from .stream import MuxStream
from .tls_channel import CarrierError, PairedChannelCarrier, TLSChannel

__all__ = [
    "AuthenticationError",
    "BoundedQueue",
    "CarrierError",
    "DRRScheduler",
    "ExportDeniedError",
    "ExportTarget",
    "ForwardClient",
    "ForwardListener",
    "ForwardSpec",
    "ForwardTunnel",
    "GatewayClientError",
    "GatewayClosedError",
    "GatewayCommandError",
    "GatewayProtocolError",
    "GatewayServer",
    "GatewayServerConfig",
    "HostAgent",
    "HostPolicy",
    "MuxSession",
    "MuxStream",
    "PairedChannelCarrier",
    "PeerIdentity",
    "ProtocolViolationError",
    "RetryPolicy",
    "SGW1Client",
    "SGWMessage",
    "SessionGrant",
    "SessionSettings",
    "SessionUnavailableError",
    "StreamLimitError",
    "StreamProtocolError",
    "StreamResetError",
    "TLSChannel",
    "bridge_stream_with_tcp",
    "build_mtls_context",
    "cert_fingerprint",
    "create_gateway_app",
    "load_cert_fingerprint",
    "main",
    "open_forward_tunnel",
    "pem_cert_fingerprint",
]
