"""Device identity records, certificate binding lifecycle, and session registration models."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import time
from typing import Any

from ..identity import CertBinding, PeerIdentity, validate_identifier
from ..server import SessionGrant

VALID_DEVICE_ROLES = frozenset({"client", "host", "peer"})


def binding_to_dict(binding: CertBinding) -> dict[str, Any]:
    return {
        "cert_sha256": binding.cert_sha256,
        "cert_pem": binding.cert_pem,
        "activated_at": binding.activated_at,
        "expires_at": binding.expires_at,
    }


def binding_from_dict(data: Mapping[str, Any]) -> CertBinding:
    return CertBinding(
        cert_sha256=str(data["cert_sha256"]),
        cert_pem=str(data["cert_pem"]) if data.get("cert_pem") is not None else None,
        activated_at=float(data["activated_at"]) if data.get("activated_at") is not None else None,
        expires_at=float(data["expires_at"]) if data.get("expires_at") is not None else None,
    )


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    """Persistent device identity record tracking primary and rotating certificate bindings."""

    device_id: str
    role: str
    active_binding: CertBinding
    previous_binding: CertBinding | None = None
    revision: int = 1
    enrolled_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    revoked_at: float | None = None
    revoked_reason: str | None = None
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_identifier(self.device_id, label="device_id")
        if self.role not in VALID_DEVICE_ROLES:
            raise ValueError(f"role must be one of {sorted(VALID_DEVICE_ROLES)}")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("revision must be >= 1")
        object.__setattr__(self, "metadata", {str(k): str(v) for k, v in self.metadata.items()})

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def to_peer_identity(self, *, now: float | None = None) -> PeerIdentity | None:
        """Project active (non-revoked, non-expired) certificate bindings into a PeerIdentity."""
        if self.is_revoked or not self.active_binding.is_valid(now=now):
            return None
        alternates: tuple[CertBinding, ...] = ()
        if self.previous_binding is not None and self.previous_binding.is_valid(now=now):
            alternates = (self.previous_binding,)
        return PeerIdentity(
            device_id=self.device_id,
            cert_sha256=self.active_binding.cert_sha256,
            cert_pem=self.active_binding.cert_pem,
            alternate_fingerprints=alternates,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "role": self.role,
            "active_binding": binding_to_dict(self.active_binding),
            "previous_binding": binding_to_dict(self.previous_binding) if self.previous_binding else None,
            "revision": self.revision,
            "enrolled_at": self.enrolled_at,
            "updated_at": self.updated_at,
            "revoked_at": self.revoked_at,
            "revoked_reason": self.revoked_reason,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeviceRecord:
        prev = data.get("previous_binding")
        return cls(
            device_id=str(data["device_id"]),
            role=str(data["role"]),
            active_binding=binding_from_dict(data["active_binding"]),
            previous_binding=binding_from_dict(prev) if isinstance(prev, Mapping) else None,
            revision=int(data.get("revision", 1)),
            enrolled_at=float(data.get("enrolled_at", 0.0)),
            updated_at=float(data.get("updated_at", 0.0)),
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            revoked_reason=str(data["revoked_reason"]) if data.get("revoked_reason") is not None else None,
            metadata=dict(data.get("metadata", {})),
        )


def ensure_unique_fingerprint(
    devices: Iterable[DeviceRecord],
    fp: str,
    *,
    owner_device_id: str,
    now: float | None = None,
) -> None:
    """Reject duplicate active or valid grace-period certificate fingerprints across devices."""
    for existing in devices:
        if existing.device_id == owner_device_id or existing.is_revoked:
            continue
        if existing.active_binding.cert_sha256 == fp:
            raise ValueError(f"certificate fingerprint already owned by device {existing.device_id}")
        if existing.previous_binding is not None and existing.previous_binding.is_valid(now=now):
            if existing.previous_binding.cert_sha256 == fp:
                raise ValueError(f"certificate fingerprint in grace window for device {existing.device_id}")


@dataclass(frozen=True, slots=True)
class RegisteredSession:
    """Authorized paired gateway session backed by the registry."""

    grant: SessionGrant
    created_at: float = field(default_factory=time.time)
    expires_at: float | None = None
    revoked_at: float | None = None
    revoked_reason: str | None = None

    def is_active(self, *, now: float | None = None) -> bool:
        if self.revoked_at is not None:
            return False
        check_time = time.time() if now is None else now
        if self.expires_at is not None and check_time >= self.expires_at:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.grant.session_id,
            "client_peer": self.grant.client_peer,
            "host_peer": self.grant.host_peer,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "revoked_reason": self.revoked_reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RegisteredSession:
        return cls(
            grant=SessionGrant(
                session_id=str(data["session_id"]),
                client_peer=str(data["client_peer"]),
                host_peer=str(data["host_peer"]),
            ),
            created_at=float(data.get("created_at", 0.0)),
            expires_at=float(data["expires_at"]) if data.get("expires_at") is not None else None,
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            revoked_reason=str(data["revoked_reason"]) if data.get("revoked_reason") is not None else None,
        )
