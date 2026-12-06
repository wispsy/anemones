"""Authoritative control-plane package for Anemones."""

from .audit import (
    GENESIS_HASH,
    AuditCheckpoint,
    AuditEvent,
    AuditIntegrityError,
    AuditLog,
    AuditVerificationResult,
    verify_events,
)
from .credentials import GatewayTokenClaims, GatewayTokenVerifier
from .devices import DeviceRecord, RegisteredSession, VALID_DEVICE_ROLES
from .events import ControlEvent, ControlEventBus, RevocationCallback, watch_events_loop
from .policy import GrantLeaseTracker
from .registry import DeviceRegistry, StoreAuditLog
from .resources import (
    DEFAULT_NAMESPACE,
    RESOURCE_REF_SCHEME,
    VALID_GRANT_ACTIONS,
    AccessGrant,
    Resource,
    ResourceDescriptor,
    ResourceReference,
    parse_resource_reference,
)
from .service import ControlPlaneClient, ControlPlaneError, ControlPlaneServer, ControlPlaneServerConfig
from .store import ControlStore

__all__ = [
    "AccessGrant",
    "AuditCheckpoint",
    "AuditEvent",
    "AuditIntegrityError",
    "AuditLog",
    "AuditVerificationResult",
    "ControlEvent",
    "ControlEventBus",
    "ControlPlaneClient",
    "ControlPlaneError",
    "ControlPlaneServer",
    "ControlPlaneServerConfig",
    "ControlStore",
    "DEFAULT_NAMESPACE",
    "DeviceRecord",
    "DeviceRegistry",
    "GENESIS_HASH",
    "GatewayTokenClaims",
    "GatewayTokenVerifier",
    "GrantLeaseTracker",
    "RESOURCE_REF_SCHEME",
    "RegisteredSession",
    "Resource",
    "ResourceDescriptor",
    "ResourceReference",
    "RevocationCallback",
    "StoreAuditLog",
    "VALID_DEVICE_ROLES",
    "VALID_GRANT_ACTIONS",
    "parse_resource_reference",
    "verify_events",
    "watch_events_loop",
]
