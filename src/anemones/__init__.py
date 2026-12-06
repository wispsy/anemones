"""First-party multi-mode remote access over serve-gateway."""

from __future__ import annotations

from .agent import HostAgent
from .audit import AuditCheckpoint, AuditEvent, AuditIntegrityError, AuditLog, AuditVerificationResult
from .bridge import bridge_stream_with_tcp
from .cli import main
from .client import ForwardClient, ForwardListener, ForwardSpec, ForwardTunnel, open_forward_tunnel
from .control import (
    ControlEvent,
    ControlEventBus,
    ControlPlaneClient,
    ControlPlaneError,
    ControlPlaneServer,
    ControlPlaneServerConfig,
    ControlStore,
    StoreAuditLog,
)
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
    CertBinding,
    ExportTarget,
    HostPolicy,
    PeerIdentity,
    VersionedTLSContextProvider,
    build_mtls_context,
    cert_fingerprint,
    load_cert_fingerprint,
    pem_cert_fingerprint,
)
from .protocol import SessionSettings
from .reconnect import RetryPolicy
from .registry import (
    DeviceRecord,
    DeviceRegistry,
    GatewayTokenClaims,
    GatewayTokenVerifier,
    GrantLeaseTracker,
    RegisteredSession,
)
from .resources import (
    AccessGrant,
    Resource,
    ResourceDescriptor,
    ResourceReference,
    parse_resource_reference,
)
from .scheduler import DRRScheduler
from .server import GatewayPrincipal, GatewayServer, GatewayServerConfig, SessionGrant, create_gateway_app
from .session import MuxSession
from .stream import MuxStream
from .tls_channel import CarrierError, PairedChannelCarrier, TLSChannel

__all__ = [
    "AccessGrant",
    "AuditCheckpoint",
    "AuditEvent",
    "AuditIntegrityError",
    "AuditLog",
    "AuditVerificationResult",
    "AuthenticationError",
    "BoundedQueue",
    "CarrierError",
    "CertBinding",
    "ControlEvent",
    "ControlEventBus",
    "ControlPlaneClient",
    "ControlPlaneError",
    "ControlPlaneServer",
    "ControlPlaneServerConfig",
    "ControlStore",
    "DRRScheduler",
    "DeviceRecord",
    "DeviceRegistry",
    "ExportDeniedError",
    "ExportTarget",
    "ForwardClient",
    "ForwardListener",
    "ForwardSpec",
    "ForwardTunnel",
    "GatewayClientError",
    "GatewayClosedError",
    "GatewayCommandError",
    "GatewayPrincipal",
    "GatewayProtocolError",
    "GatewayServer",
    "GatewayServerConfig",
    "GatewayTokenClaims",
    "GatewayTokenVerifier",
    "GrantLeaseTracker",
    "HostAgent",
    "HostPolicy",
    "MuxSession",
    "MuxStream",
    "PairedChannelCarrier",
    "PeerIdentity",
    "ProtocolViolationError",
    "RegisteredSession",
    "Resource",
    "ResourceDescriptor",
    "ResourceReference",
    "RetryPolicy",
    "SGW1Client",
    "SGWMessage",
    "SessionGrant",
    "SessionSettings",
    "SessionUnavailableError",
    "StoreAuditLog",
    "StreamLimitError",
    "StreamProtocolError",
    "StreamResetError",
    "TLSChannel",
    "VersionedTLSContextProvider",
    "bridge_stream_with_tcp",
    "build_mtls_context",
    "cert_fingerprint",
    "create_gateway_app",
    "load_cert_fingerprint",
    "main",
    "open_forward_tunnel",
    "parse_resource_reference",
    "pem_cert_fingerprint",
]
