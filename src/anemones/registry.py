"""Compatibility facade re-exporting DeviceRegistry and control-plane lifecycle types."""

from __future__ import annotations

from .control.credentials import (
    ENROLL_JWT_AUDIENCE,
    GATEWAY_JWT_AUDIENCE,
    JWT_ISSUER,
    GatewayTokenClaims,
    GatewayTokenVerifier,
)
from .control.devices import VALID_DEVICE_ROLES, DeviceRecord, RegisteredSession
from .control.events import ControlEvent, ControlEventBus, RevocationCallback
from .control.policy import GrantLeaseTracker
from .control.registry import DeviceRegistry, StoreAuditLog

__all__ = [
    "ControlEvent",
    "ControlEventBus",
    "DeviceRecord",
    "DeviceRegistry",
    "ENROLL_JWT_AUDIENCE",
    "GATEWAY_JWT_AUDIENCE",
    "GatewayTokenClaims",
    "GatewayTokenVerifier",
    "GrantLeaseTracker",
    "JWT_ISSUER",
    "RegisteredSession",
    "RevocationCallback",
    "StoreAuditLog",
    "VALID_DEVICE_ROLES",
]
