"""Compatibility facade re-exporting tamper-evident audit logging primitives."""

from __future__ import annotations

from .control.audit import (
    GENESIS_HASH,
    AuditCheckpoint,
    AuditEvent,
    AuditIntegrityError,
    AuditLog,
    AuditVerificationResult,
    verify_events,
)

__all__ = [
    "AuditCheckpoint",
    "AuditEvent",
    "AuditIntegrityError",
    "AuditLog",
    "AuditVerificationResult",
    "GENESIS_HASH",
    "verify_events",
]
