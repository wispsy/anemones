"""Resource definitions, stable location-independent references, and access grants."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import json
import time
from typing import Any

from auth_crypto import sha256_hex

from ..identity import ExportTarget, validate_identifier

DEFAULT_NAMESPACE = "anemones"
RESOURCE_REF_SCHEME = "anemref://"
VALID_GRANT_ACTIONS = frozenset({"discover", "connect"})
_HEX_CHARS = frozenset("0123456789abcdef")


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


@dataclass(frozen=True, slots=True)
class ResourceReference:
    """Stable resource identifier independent of host address, session, or certificate."""

    resource_id: str
    namespace: str = DEFAULT_NAMESPACE
    revision_digest: str | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.namespace, label="namespace")
        validate_identifier(self.resource_id, label="resource_id")
        if self.revision_digest is not None:
            digest = self.revision_digest.lower()
            if len(digest) != 64 or any(ch not in _HEX_CHARS for ch in digest):
                raise ValueError("revision_digest must be a 64-character SHA-256 hex digest")
            object.__setattr__(self, "revision_digest", digest)

    @property
    def unpinned(self) -> ResourceReference:
        """Return this reference without an exact revision digest pin."""
        if self.revision_digest is None:
            return self
        return ResourceReference(resource_id=self.resource_id, namespace=self.namespace)

    @property
    def uri(self) -> str:
        """Format as an anemref:// URI."""
        base = f"{RESOURCE_REF_SCHEME}{self.namespace}/{self.resource_id}"
        return f"{base}@{self.revision_digest}" if self.revision_digest else base

    def __str__(self) -> str:
        return self.uri

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"namespace": self.namespace, "resource_id": self.resource_id}
        if self.revision_digest is not None:
            out["revision_digest"] = self.revision_digest
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResourceReference:
        return cls(
            namespace=str(data.get("namespace", DEFAULT_NAMESPACE)),
            resource_id=str(data["resource_id"]),
            revision_digest=data.get("revision_digest"),
        )


def parse_resource_reference(raw: str | ResourceReference, *, default_namespace: str = DEFAULT_NAMESPACE) -> ResourceReference:
    """Parse an anemref:// URI or bare resource_id into a ResourceReference."""
    if isinstance(raw, ResourceReference):
        return raw
    if not isinstance(raw, str) or not raw:
        raise ValueError("resource reference must be a non-empty string")
    if not raw.startswith(RESOURCE_REF_SCHEME):
        return ResourceReference(resource_id=raw, namespace=default_namespace)
    rest = raw[len(RESOURCE_REF_SCHEME) :]
    if "/" not in rest:
        raise ValueError("anemref URI must use anemref://<namespace>/<resource_id>[@<digest>]")
    namespace, tail = rest.split("/", 1)
    if "@" in tail:
        resource_id, revision_digest = tail.split("@", 1)
    else:
        resource_id, revision_digest = tail, None
    return ResourceReference(resource_id=resource_id, namespace=namespace, revision_digest=revision_digest)


@dataclass(frozen=True, slots=True)
class Resource:
    """Named host capability bound to an owner device and current target locator."""

    resource_id: str
    name: str
    owner_device_id: str
    target_host: str
    target_port: int
    resource_type: str = "tcp"
    interface: str = "stream/tcp"
    namespace: str = DEFAULT_NAMESPACE
    description: str = ""
    revision: int = 1
    predecessor_digest: str | None = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    revoked_at: float | None = None
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_identifier(self.namespace, label="namespace")
        validate_identifier(self.resource_id, label="resource_id")
        validate_identifier(self.name, label="resource name")
        validate_identifier(self.owner_device_id, label="owner_device_id")
        validate_identifier(self.resource_type, label="resource_type")
        if not isinstance(self.interface, str) or not self.interface or len(self.interface) > 64:
            raise ValueError("interface must be 1..64 characters")
        if not isinstance(self.target_host, str) or not self.target_host:
            raise ValueError("target_host must be non-empty")
        if type(self.target_port) is not int or not 1 <= self.target_port <= 65535:
            raise ValueError("target_port must be between 1 and 65535")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("revision must be >= 1")
        if self.predecessor_digest is not None:
            pred = self.predecessor_digest.lower()
            if len(pred) != 64 or any(ch not in _HEX_CHARS for ch in pred):
                raise ValueError("predecessor_digest must be a 64-character SHA-256 hex digest")
            object.__setattr__(self, "predecessor_digest", pred)
        cleaned_meta = {str(k): str(v) for k, v in self.metadata.items()}
        object.__setattr__(self, "metadata", cleaned_meta)

    @property
    def content_digest(self) -> str:
        """Canonical SHA-256 digest of the resource capability definition and target."""
        return sha256_hex(
            _canonical_json(
                {
                    "description": self.description,
                    "interface": self.interface,
                    "metadata": dict(sorted(self.metadata.items())),
                    "name": self.name,
                    "owner_device_id": self.owner_device_id,
                    "resource_id": self.resource_id,
                    "resource_type": self.resource_type,
                    "target_host": self.target_host,
                    "target_port": self.target_port,
                }
            )
        )

    @property
    def revision_digest(self) -> str:
        """Canonical SHA-256 digest binding reference identity, predecessor, and content."""
        return sha256_hex(
            _canonical_json(
                {
                    "content_digest": self.content_digest,
                    "namespace": self.namespace,
                    "predecessor_digest": self.predecessor_digest,
                    "resource_id": self.resource_id,
                    "revision": self.revision,
                }
            )
        )

    @property
    def reference(self) -> ResourceReference:
        """Unpinned stable reference for location-independent addressing."""
        return ResourceReference(resource_id=self.resource_id, namespace=self.namespace)

    @property
    def pinned_reference(self) -> ResourceReference:
        """Exact revision-pinned reference."""
        return ResourceReference(
            resource_id=self.resource_id,
            namespace=self.namespace,
            revision_digest=self.revision_digest,
        )

    def to_export_target(self) -> ExportTarget:
        """Project into a local TCP ExportTarget for HostAgent."""
        return ExportTarget(name=self.name, host=self.target_host, port=self.target_port)

    def to_descriptor(self) -> ResourceDescriptor:
        """Project into a redacted discovery descriptor (without internal target_host:port)."""
        return ResourceDescriptor(
            resource_id=self.resource_id,
            name=self.name,
            namespace=self.namespace,
            resource_type=self.resource_type,
            interface=self.interface,
            owner_device_id=self.owner_device_id,
            reference=self.reference.uri,
            revision=self.revision,
            revision_digest=self.revision_digest,
            description=self.description,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "name": self.name,
            "owner_device_id": self.owner_device_id,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "resource_type": self.resource_type,
            "interface": self.interface,
            "namespace": self.namespace,
            "description": self.description,
            "revision": self.revision,
            "predecessor_digest": self.predecessor_digest,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "revoked_at": self.revoked_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Resource:
        return cls(
            resource_id=str(data["resource_id"]),
            name=str(data["name"]),
            owner_device_id=str(data["owner_device_id"]),
            target_host=str(data["target_host"]),
            target_port=int(data["target_port"]),
            resource_type=str(data.get("resource_type", "tcp")),
            interface=str(data.get("interface", "stream/tcp")),
            namespace=str(data.get("namespace", DEFAULT_NAMESPACE)),
            description=str(data.get("description", "")),
            revision=int(data.get("revision", 1)),
            predecessor_digest=data.get("predecessor_digest"),
            created_at=float(data.get("created_at", 0.0)),
            updated_at=float(data.get("updated_at", 0.0)),
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(frozen=True, slots=True)
class ResourceDescriptor:
    """Client-visible capability summary returned by authenticated resource discovery."""

    resource_id: str
    name: str
    namespace: str
    resource_type: str
    interface: str
    owner_device_id: str
    reference: str
    revision: int
    revision_digest: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "name": self.name,
            "namespace": self.namespace,
            "resource_type": self.resource_type,
            "interface": self.interface,
            "owner_device_id": self.owner_device_id,
            "reference": self.reference,
            "revision": self.revision,
            "revision_digest": self.revision_digest,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResourceDescriptor:
        return cls(
            resource_id=str(data["resource_id"]),
            name=str(data["name"]),
            namespace=str(data["namespace"]),
            resource_type=str(data["resource_type"]),
            interface=str(data["interface"]),
            owner_device_id=str(data["owner_device_id"]),
            reference=str(data["reference"]),
            revision=int(data["revision"]),
            revision_digest=str(data["revision_digest"]),
            description=str(data.get("description", "")),
        )


@dataclass(frozen=True, slots=True)
class AccessGrant:
    """Explicit authorization binding a subject device to a ResourceReference."""

    grant_id: str
    subject_device_id: str
    resource_ref: ResourceReference
    actions: frozenset[str] = field(default_factory=lambda: frozenset({"discover", "connect"}))
    expires_at: float | None = None
    max_streams: int | None = None
    issued_at: float = field(default_factory=time.time)
    revoked_at: float | None = None
    revoked_reason: str | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.grant_id, label="grant_id")
        validate_identifier(self.subject_device_id, label="subject_device_id")
        normalized_actions = frozenset(str(a) for a in self.actions)
        if not normalized_actions or not normalized_actions.issubset(VALID_GRANT_ACTIONS):
            raise ValueError(f"actions must be a non-empty subset of {sorted(VALID_GRANT_ACTIONS)}")
        object.__setattr__(self, "actions", normalized_actions)
        if self.max_streams is not None and (type(self.max_streams) is not int or self.max_streams < 1):
            raise ValueError("max_streams must be a positive integer")

    def is_active(self, *, now: float | None = None) -> bool:
        if self.revoked_at is not None:
            return False
        check_time = time.time() if now is None else now
        if self.expires_at is not None and check_time >= self.expires_at:
            return False
        return True

    def allows(self, action: str, *, now: float | None = None) -> bool:
        return action in self.actions and self.is_active(now=now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "subject_device_id": self.subject_device_id,
            "resource_ref": self.resource_ref.to_dict(),
            "actions": sorted(self.actions),
            "expires_at": self.expires_at,
            "max_streams": self.max_streams,
            "issued_at": self.issued_at,
            "revoked_at": self.revoked_at,
            "revoked_reason": self.revoked_reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AccessGrant:
        return cls(
            grant_id=str(data["grant_id"]),
            subject_device_id=str(data["subject_device_id"]),
            resource_ref=ResourceReference.from_dict(data["resource_ref"]),
            actions=frozenset(str(a) for a in data.get("actions", ("discover", "connect"))),
            expires_at=float(data["expires_at"]) if data.get("expires_at") is not None else None,
            max_streams=int(data["max_streams"]) if data.get("max_streams") is not None else None,
            issued_at=float(data.get("issued_at", 0.0)),
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            revoked_reason=str(data["revoked_reason"]) if data.get("revoked_reason") is not None else None,
        )
