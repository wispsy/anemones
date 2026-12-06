"""Persistent device registry, enrollment/rotation, revocation, grants, and signed gateway tokens."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import stat
import time
from typing import Any

from auth_crypto import AuthCryptoError, Keyring, decode_jwt, encode_jwt, peek_jwt_header, random_bytes, random_token

from .audit import AuditEvent, AuditLog, AuditVerificationResult
from .identity import CertBinding, ExportTarget, HostPolicy, PeerIdentity, pem_cert_fingerprint, validate_identifier
from .resources import (
    DEFAULT_NAMESPACE,
    AccessGrant,
    Resource,
    ResourceDescriptor,
    ResourceReference,
    parse_resource_reference,
)
from .server import SessionGrant

VALID_DEVICE_ROLES = frozenset({"client", "host", "peer"})
JWT_ISSUER = "anemones"
GATEWAY_JWT_AUDIENCE = "anemones-gateway"
ENROLL_JWT_AUDIENCE = "anemones-enroll"

RevocationCallback = Callable[[str, str, str], None]


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _check_private_regular_file(path: Path) -> None:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{path} must be a regular non-symlink file")
    if os.name == "posix" and (info.st_mode & 0o077):
        raise PermissionError(f"{path} must not be group/world accessible (chmod 600)")


def _atomic_write_private_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{random_token(6)}.tmp")
    encoded = (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, encoded)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, path)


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
        if self.is_revoked:
            return None
        if not self.active_binding.is_valid(now=now):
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
            "active_binding": _binding_to_dict(self.active_binding),
            "previous_binding": _binding_to_dict(self.previous_binding) if self.previous_binding else None,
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
            active_binding=_binding_from_dict(data["active_binding"]),
            previous_binding=_binding_from_dict(prev) if isinstance(prev, Mapping) else None,
            revision=int(data.get("revision", 1)),
            enrolled_at=float(data.get("enrolled_at", 0.0)),
            updated_at=float(data.get("updated_at", 0.0)),
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            revoked_reason=str(data["revoked_reason"]) if data.get("revoked_reason") is not None else None,
            metadata=dict(data.get("metadata", {})),
        )


def _binding_to_dict(binding: CertBinding) -> dict[str, Any]:
    return {
        "cert_sha256": binding.cert_sha256,
        "cert_pem": binding.cert_pem,
        "activated_at": binding.activated_at,
        "expires_at": binding.expires_at,
    }


def _binding_from_dict(data: Mapping[str, Any]) -> CertBinding:
    return CertBinding(
        cert_sha256=str(data["cert_sha256"]),
        cert_pem=str(data["cert_pem"]) if data.get("cert_pem") is not None else None,
        activated_at=float(data["activated_at"]) if data.get("activated_at") is not None else None,
        expires_at=float(data["expires_at"]) if data.get("expires_at") is not None else None,
    )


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


@dataclass(frozen=True, slots=True)
class GatewayTokenClaims:
    """Verified claims from a registry-issued gateway admission JWT."""

    device_id: str
    session_id: str
    jti: str
    issued_at: int
    expires_at: int
    key_id: str


class GatewayTokenVerifier:
    """Edge-safe JWT verifier holding only derived 'jwt' verification keys, never master signing keys."""

    def __init__(
        self,
        *,
        jwt_keys: Mapping[str, bytes],
        revoked_check: Callable[[str, str, str], bool] | None = None,
    ) -> None:
        self._jwt_keys = dict(jwt_keys)
        self._revoked_check = revoked_check

    def verify(self, token: str, *, session_id: str | None = None) -> GatewayTokenClaims | None:
        """Verify JWT signature/claims without access to master, enrollment, or audit keys."""
        try:
            header = peek_jwt_header(token)
        except AuthCryptoError:
            return None
        kid = str(header.get("kid", ""))
        key = self._jwt_keys.get(kid)
        if key is None:
            return None
        try:
            claims = decode_jwt(
                token,
                key,
                issuer=JWT_ISSUER,
                audience=GATEWAY_JWT_AUDIENCE,
                require=("exp", "sub", "sid", "jti", "iat"),
                leeway=5,
            )
        except AuthCryptoError:
            return None
        device_id = str(claims["sub"])
        tok_sid = str(claims["sid"])
        jti = str(claims["jti"])
        if session_id is not None and tok_sid != session_id:
            return None
        if self._revoked_check is not None and self._revoked_check(device_id, tok_sid, jti):
            return None
        return GatewayTokenClaims(
            device_id=device_id,
            session_id=tok_sid,
            jti=jti,
            issued_at=int(claims["iat"]),
            expires_at=int(claims["exp"]),
            key_id=kid,
        )


class GrantLeaseTracker:
    """Cross-session active stream concurrency accounting per AccessGrant."""

    def __init__(self) -> None:
        self._counts: dict[str, int] = {}

    def active_count(self, grant_id: str) -> int:
        return self._counts.get(grant_id, 0)

    def acquire(self, grant_id: str, max_streams: int | None) -> bool:
        """Reserve one concurrent stream slot under grant_id across all sessions."""
        current = self._counts.get(grant_id, 0)
        if max_streams is not None and current >= max_streams:
            return False
        self._counts[grant_id] = current + 1
        return True

    def release(self, grant_id: str) -> None:
        """Release one stream slot under grant_id."""
        current = self._counts.get(grant_id, 0)
        if current <= 1:
            self._counts.pop(grant_id, None)
        else:
            self._counts[grant_id] = current - 1


def _keyring_to_dict(keyring: Keyring) -> dict[str, Any]:
    return {
        "active_id": keyring.active_id,
        "keys": {kid: secret.hex() for kid, secret in keyring.keys.items()},
    }


def _keyring_from_dict(data: Mapping[str, Any]) -> Keyring:
    raw_keys = data.get("keys")
    if not isinstance(raw_keys, Mapping):
        raise ValueError("keyring JSON keys must be an object")
    keys = {str(k): bytes.fromhex(str(v)) for k, v in raw_keys.items()}
    return Keyring(active_id=str(data["active_id"]), keys=keys)


class DeviceRegistry:
    """Control-plane store for device identities, enrollment, rotation, revocation, resources, and grants."""

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        keyring: Keyring | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self._state_dir = Path(state_dir) if state_dir is not None else None
        if self._state_dir is not None:
            if self._state_dir.exists() and self._state_dir.is_symlink():
                raise ValueError("state_dir must not be a symlink")
            self._state_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(self._state_dir, 0o700)

        self._keyring = self._init_or_load_keyring(keyring)
        audit_path = self._state_dir / "audit.jsonl" if self._state_dir is not None else None
        self._audit = audit_log if audit_log is not None else AuditLog(path=audit_path, keyring=self._keyring)

        self._devices: dict[str, DeviceRecord] = {}
        self._resources: dict[str, Resource] = {}
        self._resource_history: dict[str, list[Resource]] = {}
        self._grants: dict[str, AccessGrant] = {}
        self._sessions: dict[str, RegisteredSession] = {}
        self._pending_enroll_jtis: dict[str, dict[str, Any]] = {}
        self._consumed_enroll_jtis: dict[str, float] = {}
        self._revoked_token_jtis: dict[str, str] = {}
        self._revocation_callbacks: list[RevocationCallback] = []
        self._lease_tracker = GrantLeaseTracker()
        self._trust_version = 1

        if self._state_dir is not None:
            self._load_state()

    def _init_or_load_keyring(self, supplied: Keyring | None) -> Keyring:
        if supplied is not None:
            return supplied
        if self._state_dir is None:
            return Keyring(active_id="k1", keys={"k1": random_bytes(32)})
        kr_path = self._state_dir / "keyring.json"
        if kr_path.exists():
            _check_private_regular_file(kr_path)
            raw = json.loads(kr_path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
            if not isinstance(raw, Mapping):
                raise ValueError("keyring file must contain a JSON object")
            return _keyring_from_dict(raw)
        ring = Keyring(active_id="k1", keys={"k1": random_bytes(32)})
        _atomic_write_private_json(kr_path, _keyring_to_dict(ring))
        return ring

    @property
    def state_dir(self) -> Path | None:
        return self._state_dir

    @property
    def keyring(self) -> Keyring:
        return self._keyring

    @property
    def audit_log(self) -> AuditLog:
        return self._audit

    @property
    def trust_version(self) -> int:
        return self._trust_version

    @property
    def lease_tracker(self) -> GrantLeaseTracker:
        return self._lease_tracker

    def _load_state(self) -> None:
        assert self._state_dir is not None
        reg_path = self._state_dir / "registry.json"
        if not reg_path.exists():
            self._save_state()
            return
        _check_private_regular_file(reg_path)
        raw = json.loads(reg_path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(raw, Mapping) or raw.get("version") != 1:
            raise ValueError("unsupported registry snapshot format")
        self._devices = {
            did: DeviceRecord.from_dict(rec) for did, rec in dict(raw.get("devices", {})).items()
        }
        self._resources = {
            rid: Resource.from_dict(rec) for rid, rec in dict(raw.get("resources", {})).items()
        }
        raw_hist = raw.get("resource_history", {})
        self._resource_history = {
            rid: [Resource.from_dict(item) for item in list(items)]
            for rid, items in dict(raw_hist).items()
        }
        for rid, res in self._resources.items():
            self._resource_history.setdefault(rid, [res])
        self._grants = {
            gid: AccessGrant.from_dict(rec) for gid, rec in dict(raw.get("grants", {})).items()
        }
        self._sessions = {
            sid: RegisteredSession.from_dict(rec) for sid, rec in dict(raw.get("sessions", {})).items()
        }
        self._pending_enroll_jtis = {
            str(k): dict(v) for k, v in dict(raw.get("pending_enroll_jtis", {})).items()
        }
        self._consumed_enroll_jtis = {
            str(k): float(v) for k, v in dict(raw.get("consumed_enroll_jtis", {})).items()
        }
        self._revoked_token_jtis = {
            str(k): str(v) for k, v in dict(raw.get("revoked_token_jtis", {})).items()
        }

    def _save_state(self) -> None:
        if self._state_dir is None:
            return
        payload = {
            "version": 1,
            "devices": {did: dev.to_dict() for did, dev in sorted(self._devices.items())},
            "resources": {rid: res.to_dict() for rid, res in sorted(self._resources.items())},
            "resource_history": {
                rid: [rev.to_dict() for rev in revs]
                for rid, revs in sorted(self._resource_history.items())
            },
            "grants": {gid: g.to_dict() for gid, g in sorted(self._grants.items())},
            "sessions": {sid: s.to_dict() for sid, s in sorted(self._sessions.items())},
            "pending_enroll_jtis": self._pending_enroll_jtis,
            "consumed_enroll_jtis": self._consumed_enroll_jtis,
            "revoked_token_jtis": self._revoked_token_jtis,
        }
        _atomic_write_private_json(self._state_dir / "registry.json", payload)

    def rotate_control_key(self, new_secret: bytes | None = None, *, actor: str = "admin") -> str:
        """Rotate the active auth-crypto Keyring key ID while keeping old keys for verification."""
        secret = random_bytes(32) if new_secret is None else new_secret
        existing_nums = [
            int(k[1:]) for k in self._keyring.keys if k.startswith("k") and k[1:].isdigit()
        ]
        next_id = f"k{(max(existing_nums, default=0) + 1)}"
        updated = dict(self._keyring.keys)
        updated[next_id] = secret
        new_ring = Keyring(active_id=next_id, keys=updated, digest=self._keyring.digest)
        self._keyring = new_ring
        self._audit._keyring = new_ring
        if self._state_dir is not None:
            _atomic_write_private_json(self._state_dir / "keyring.json", _keyring_to_dict(new_ring))
        self._audit.append(actor=actor, action="keyring.rotated", target=next_id)
        return next_id

    def subscribe_revocations(self, callback: RevocationCallback) -> Callable[[], None]:
        """Register a listener invoked as callback(kind, target_id, reason) on revocations."""
        self._revocation_callbacks.append(callback)

        def unsubscribe() -> None:
            try:
                self._revocation_callbacks.remove(callback)
            except ValueError:
                pass

        return unsubscribe

    def _notify_revocation(self, kind: str, target_id: str, reason: str) -> None:
        for cb in list(self._revocation_callbacks):
            cb(kind, target_id, reason)

    def create_enrollment_token(
        self,
        device_id: str,
        *,
        role: str = "peer",
        ttl_seconds: float = 900.0,
        actor: str = "admin",
        now: float | None = None,
    ) -> str:
        """Issue a single-use signed bootstrap token to enroll device_id."""
        validate_identifier(device_id, label="device_id")
        if role not in VALID_DEVICE_ROLES:
            raise ValueError(f"role must be one of {sorted(VALID_DEVICE_ROLES)}")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        if device_id in self._devices and not self._devices[device_id].is_revoked:
            raise ValueError(f"device {device_id} is already registered")
        if device_id in self._devices and self._devices[device_id].is_revoked:
            raise PermissionError(f"device {device_id} is revoked")

        ts = int(time.time() if now is None else now)
        exp = ts + max(1, int(ttl_seconds))
        jti = random_token(12)
        claims = {
            "iss": JWT_ISSUER,
            "aud": ENROLL_JWT_AUDIENCE,
            "sub": device_id,
            "role": role,
            "jti": jti,
            "iat": ts,
            "nbf": ts,
            "exp": exp,
        }
        token = encode_jwt(claims, self._keyring.derive("enroll"), kid=self._keyring.active_id)
        self._pending_enroll_jtis[jti] = {"device_id": device_id, "role": role, "expires_at": float(exp)}
        self._save_state()
        self._audit.append(
            actor=actor,
            action="enrollment.token_issued",
            target=device_id,
            details={"jti": jti, "role": role, "exp": exp},
        )
        return token

    def enroll_device(
        self,
        enrollment_token: str,
        cert_pem: str,
        *,
        metadata: Mapping[str, str] | None = None,
        actor: str | None = None,
        now: float | None = None,
    ) -> DeviceRecord:
        """Consume a bootstrap enrollment token and bind device_id to cert_pem."""
        check_now = time.time() if now is None else now
        try:
            claims = decode_jwt(
                enrollment_token,
                self._keyring.resolver("enroll"),
                issuer=JWT_ISSUER,
                audience=ENROLL_JWT_AUDIENCE,
                require=("exp", "sub", "jti", "role"),
                leeway=5,
            )
        except AuthCryptoError as exc:
            self._audit.append(
                actor=actor or "unknown",
                action="device.enroll_denied",
                target="unknown",
                outcome="denied",
                details={"reason": type(exc).__name__},
            )
            raise PermissionError(f"invalid enrollment token: {exc}") from exc

        device_id = str(claims["sub"])
        role = str(claims["role"])
        jti = str(claims["jti"])
        if jti in self._consumed_enroll_jtis or jti not in self._pending_enroll_jtis:
            self._audit.append(
                actor=actor or device_id,
                action="device.enroll_denied",
                target=device_id,
                outcome="denied",
                details={"reason": "replayed_or_unknown_jti", "jti": jti},
            )
            raise PermissionError("enrollment token has already been used or revoked")

        if device_id in self._devices:
            raise PermissionError(f"device {device_id} already exists")

        fp = pem_cert_fingerprint(cert_pem)
        self._ensure_unique_fingerprint(fp, owner_device_id=device_id)
        binding = CertBinding(
            cert_sha256=fp,
            cert_pem=cert_pem,
            activated_at=check_now,
        )
        record = DeviceRecord(
            device_id=device_id,
            role=role,
            active_binding=binding,
            revision=1,
            enrolled_at=check_now,
            updated_at=check_now,
            metadata=metadata or {},
        )
        pending_info = self._pending_enroll_jtis.pop(jti)
        self._consumed_enroll_jtis[jti] = float(pending_info.get("expires_at", check_now))
        self._prune_expired_jtis(check_now)
        self._devices[device_id] = record
        self._trust_version += 1
        self._save_state()
        self._audit.append(
            actor=actor or device_id,
            action="device.enrolled",
            target=device_id,
            details={"cert_sha256": binding.cert_sha256, "role": role, "jti": jti},
        )
        return record

    def _ensure_unique_fingerprint(self, fp: str, *, owner_device_id: str, now: float | None = None) -> None:
        for existing in self._devices.values():
            if existing.device_id == owner_device_id or existing.is_revoked:
                continue
            if existing.active_binding.cert_sha256 == fp:
                raise ValueError(f"certificate fingerprint already owned by device {existing.device_id}")
            if existing.previous_binding is not None and existing.previous_binding.is_valid(now=now):
                if existing.previous_binding.cert_sha256 == fp:
                    raise ValueError(f"certificate fingerprint in grace window for device {existing.device_id}")

    def _prune_expired_jtis(self, now: float) -> None:
        expired = [j for j, exp in self._consumed_enroll_jtis.items() if exp < now - 3600]
        for j in expired:
            self._consumed_enroll_jtis.pop(j, None)

    def register_device(
        self,
        device_id: str,
        cert_pem: str,
        *,
        role: str = "peer",
        metadata: Mapping[str, str] | None = None,
        actor: str = "admin",
        now: float | None = None,
    ) -> DeviceRecord:
        """Directly provision an active device identity and certificate binding."""
        ts = time.time() if now is None else now
        if device_id in self._devices:
            raise ValueError(f"device {device_id} already registered")
        fp = pem_cert_fingerprint(cert_pem)
        self._ensure_unique_fingerprint(fp, owner_device_id=device_id, now=ts)
        binding = CertBinding(
            cert_sha256=fp,
            cert_pem=cert_pem,
            activated_at=ts,
        )
        record = DeviceRecord(
            device_id=device_id,
            role=role,
            active_binding=binding,
            revision=1,
            enrolled_at=ts,
            updated_at=ts,
            metadata=metadata or {},
        )
        self._devices[device_id] = record
        self._trust_version += 1
        self._save_state()
        self._audit.append(
            actor=actor,
            action="device.registered",
            target=device_id,
            details={"cert_sha256": binding.cert_sha256, "role": role},
        )
        return record

    def rotate_device_certificate(
        self,
        device_id: str,
        new_cert_pem: str,
        *,
        grace_seconds: float = 300.0,
        actor: str = "admin",
        now: float | None = None,
    ) -> DeviceRecord:
        """Install a new active certificate for device_id while optionally keeping a grace cert."""
        dev = self._require_active_device(device_id)
        ts = time.time() if now is None else now
        new_fp = pem_cert_fingerprint(new_cert_pem)
        self._ensure_unique_fingerprint(new_fp, owner_device_id=device_id, now=ts)
        if grace_seconds < 0:
            raise ValueError("grace_seconds must be >= 0")

        previous: CertBinding | None = None
        if grace_seconds > 0 and dev.active_binding.cert_sha256 != new_fp:
            previous = CertBinding(
                cert_sha256=dev.active_binding.cert_sha256,
                cert_pem=dev.active_binding.cert_pem,
                activated_at=dev.active_binding.activated_at,
                expires_at=ts + grace_seconds,
            )

        updated = DeviceRecord(
            device_id=dev.device_id,
            role=dev.role,
            active_binding=CertBinding(cert_sha256=new_fp, cert_pem=new_cert_pem, activated_at=ts),
            previous_binding=previous,
            revision=dev.revision + 1,
            enrolled_at=dev.enrolled_at,
            updated_at=ts,
            metadata=dev.metadata,
        )
        self._devices[device_id] = updated
        self._trust_version += 1
        self._save_state()
        self._audit.append(
            actor=actor,
            action="device.rotated",
            target=device_id,
            details={
                "revision": updated.revision,
                "new_cert_sha256": new_fp,
                "grace_seconds": grace_seconds,
            },
        )
        return updated

    def complete_rotation(self, device_id: str, *, actor: str = "admin", now: float | None = None) -> DeviceRecord:
        """Expire any grace-period previous certificate immediately."""
        dev = self._require_active_device(device_id)
        ts = time.time() if now is None else now
        updated = DeviceRecord(
            device_id=dev.device_id,
            role=dev.role,
            active_binding=dev.active_binding,
            previous_binding=None,
            revision=dev.revision + 1,
            enrolled_at=dev.enrolled_at,
            updated_at=ts,
            metadata=dev.metadata,
        )
        self._devices[device_id] = updated
        self._trust_version += 1
        self._save_state()
        self._audit.append(
            actor=actor,
            action="device.rotation_completed",
            target=device_id,
            details={"revision": updated.revision},
        )
        return updated

    def revoke_device(
        self,
        device_id: str,
        *,
        reason: str = "revoked",
        actor: str = "admin",
        now: float | None = None,
    ) -> DeviceRecord:
        """Revoke a device immediately, invalidating its certificates, tokens, and sessions."""
        dev = self._devices.get(device_id)
        if dev is None:
            raise KeyError(f"unknown device {device_id}")
        if dev.is_revoked:
            return dev
        ts = time.time() if now is None else now
        updated = DeviceRecord(
            device_id=dev.device_id,
            role=dev.role,
            active_binding=dev.active_binding,
            previous_binding=None,
            revision=dev.revision + 1,
            enrolled_at=dev.enrolled_at,
            updated_at=ts,
            revoked_at=ts,
            revoked_reason=reason,
            metadata=dev.metadata,
        )
        self._devices[device_id] = updated
        self._trust_version += 1
        for jti in [k for k, info in self._pending_enroll_jtis.items() if info.get("device_id") == device_id]:
            self._pending_enroll_jtis.pop(jti, None)
        self._save_state()
        self._audit.append(
            actor=actor,
            action="device.revoked",
            target=device_id,
            details={"reason": reason, "revision": updated.revision},
        )
        self._notify_revocation("device", device_id, reason)
        return updated

    def get_device(self, device_id: str) -> DeviceRecord | None:
        return self._devices.get(device_id)

    def is_device_revoked(self, device_id: str) -> bool:
        dev = self._devices.get(device_id)
        return dev is None or dev.is_revoked

    def trusted_peers(self, *, role: str | None = None, now: float | None = None) -> dict[str, PeerIdentity]:
        """Return currently trusted non-revoked PeerIdentity map (including grace bindings)."""
        peers: dict[str, PeerIdentity] = {}
        for dev in self._devices.values():
            if role is not None and dev.role != role and dev.role != "peer":
                continue
            peer = dev.to_peer_identity(now=now)
            if peer is not None:
                peers[dev.device_id] = peer
        return peers

    def _require_active_device(self, device_id: str) -> DeviceRecord:
        dev = self._devices.get(device_id)
        if dev is None:
            raise KeyError(f"unknown device {device_id}")
        if dev.is_revoked:
            raise PermissionError(f"device {device_id} is revoked")
        return dev

    def register_resource(
        self,
        *,
        resource_id: str,
        name: str,
        owner_device_id: str,
        target_host: str,
        target_port: int,
        resource_type: str = "tcp",
        interface: str = "stream/tcp",
        namespace: str = DEFAULT_NAMESPACE,
        description: str = "",
        metadata: Mapping[str, str] | None = None,
        actor: str = "admin",
        now: float | None = None,
    ) -> Resource:
        """Register a named host capability backed by a stable ResourceReference."""
        self._require_active_device(owner_device_id)
        ts = time.time() if now is None else now
        res = Resource(
            resource_id=resource_id,
            name=name,
            owner_device_id=owner_device_id,
            target_host=target_host,
            target_port=target_port,
            resource_type=resource_type,
            interface=interface,
            namespace=namespace,
            description=description,
            revision=1,
            created_at=ts,
            updated_at=ts,
            metadata=metadata or {},
        )
        key = res.reference.uri
        if key in self._resources:
            raise ValueError(f"resource {key} already exists")
        for existing in self._resources.values():
            if existing.revoked_at is None and existing.owner_device_id == owner_device_id and existing.name == name:
                raise ValueError(f"device {owner_device_id} already exports resource named {name!r}")
        self._resources[key] = res
        self._resource_history[key] = [res]
        self._save_state()
        self._audit.append(
            actor=actor,
            action="resource.registered",
            target=key,
            details={
                "name": name,
                "owner_device_id": owner_device_id,
                "resource_type": resource_type,
                "revision_digest": res.revision_digest,
            },
        )
        return res

    def rebind_resource(
        self,
        ref_or_id: str | ResourceReference,
        *,
        owner_device_id: str | None = None,
        target_host: str | None = None,
        target_port: int | None = None,
        name: str | None = None,
        description: str | None = None,
        actor: str = "admin",
        now: float | None = None,
    ) -> Resource:
        """Rebind a resource to a new host, port, or owner while preserving its ResourceReference."""
        ref = parse_resource_reference(ref_or_id)
        current = self._resources.get(ref.unpinned.uri)
        if current is None or current.revoked_at is not None:
            raise KeyError(f"unknown or revoked resource {ref.uri}")
        if ref.revision_digest is not None and ref.revision_digest != current.revision_digest:
            raise ValueError("resource revision_digest mismatch")

        new_owner = current.owner_device_id if owner_device_id is None else owner_device_id
        self._require_active_device(new_owner)
        new_name = current.name if name is None else name
        for existing in self._resources.values():
            if (
                existing.reference != current.reference
                and existing.revoked_at is None
                and existing.owner_device_id == new_owner
                and existing.name == new_name
            ):
                raise ValueError(f"device {new_owner} already exports resource named {new_name!r}")

        ts = time.time() if now is None else now
        updated = Resource(
            resource_id=current.resource_id,
            name=new_name,
            owner_device_id=new_owner,
            target_host=current.target_host if target_host is None else target_host,
            target_port=current.target_port if target_port is None else target_port,
            resource_type=current.resource_type,
            interface=current.interface,
            namespace=current.namespace,
            description=current.description if description is None else description,
            revision=current.revision + 1,
            predecessor_digest=current.revision_digest,
            created_at=current.created_at,
            updated_at=ts,
            metadata=current.metadata,
        )
        self._resources[current.reference.uri] = updated
        self._resource_history.setdefault(current.reference.uri, [current]).append(updated)
        self._save_state()
        self._audit.append(
            actor=actor,
            action="resource.rebound",
            target=updated.reference.uri,
            details={
                "revision": updated.revision,
                "predecessor_digest": updated.predecessor_digest,
                "revision_digest": updated.revision_digest,
                "owner_device_id": updated.owner_device_id,
            },
        )
        return updated

    def resolve_resource(
        self,
        ref_or_id: str | ResourceReference,
        *,
        include_history: bool = False,
    ) -> Resource | None:
        """Resolve a ResourceReference (head by default, or exact historical revision if requested)."""
        ref = parse_resource_reference(ref_or_id)
        key = ref.unpinned.uri
        if include_history and ref.revision_digest is not None:
            for rev in self._resource_history.get(key, ()):
                if rev.revision_digest == ref.revision_digest:
                    return rev
            return None
        res = self._resources.get(key)
        if res is None or res.revoked_at is not None:
            return None
        if ref.revision_digest is not None and ref.revision_digest != res.revision_digest:
            return None
        if self.is_device_revoked(res.owner_device_id):
            return None
        return res

    def list_resource_history(self, ref_or_id: str | ResourceReference) -> tuple[Resource, ...]:
        """Return all immutable historical revisions for a ResourceReference in creation order."""
        ref = parse_resource_reference(ref_or_id)
        return tuple(self._resource_history.get(ref.unpinned.uri, ()))

    def list_resources(self, *, owner_device_id: str | None = None, include_revoked: bool = False) -> tuple[Resource, ...]:
        return tuple(
            res
            for res in self._resources.values()
            if (include_revoked or (res.revoked_at is None and not self.is_device_revoked(res.owner_device_id)))
            and (owner_device_id is None or res.owner_device_id == owner_device_id)
        )

    def grant_access(
        self,
        *,
        subject_device_id: str,
        resource_ref: str | ResourceReference,
        actions: Sequence[str] = ("discover", "connect"),
        ttl_seconds: float | None = None,
        grant_id: str | None = None,
        max_streams: int | None = None,
        actor: str = "admin",
        now: float | None = None,
    ) -> AccessGrant:
        """Grant subject_device_id scoped permissions against a stable ResourceReference."""
        self._require_active_device(subject_device_id)
        ref = parse_resource_reference(resource_ref)
        resolved = self.resolve_resource(ref)
        if resolved is None:
            raise KeyError(f"resource {ref.uri} not found or inactive")
        ts = time.time() if now is None else now
        expires_at: float | None = None
        if ttl_seconds is not None:
            if ttl_seconds <= 0:
                raise ValueError("ttl_seconds must be > 0")
            expires_at = ts + ttl_seconds
        gid = grant_id or f"grant_{random_token(8)}"
        if gid in self._grants:
            raise ValueError(f"grant {gid} already exists")
        grant = AccessGrant(
            grant_id=gid,
            subject_device_id=subject_device_id,
            resource_ref=ref,
            actions=frozenset(actions),
            expires_at=expires_at,
            max_streams=max_streams,
            issued_at=ts,
        )
        self._grants[gid] = grant
        self._save_state()
        self._audit.append(
            actor=actor,
            action="grant.created",
            target=gid,
            details={
                "subject_device_id": subject_device_id,
                "resource_ref": ref.uri,
                "actions": sorted(grant.actions),
                "expires_at": expires_at,
            },
        )
        return grant

    def revoke_grant(
        self,
        grant_id: str,
        *,
        reason: str = "revoked",
        actor: str = "admin",
        now: float | None = None,
    ) -> AccessGrant:
        """Revoke an existing access grant immediately."""
        grant = self._grants.get(grant_id)
        if grant is None:
            raise KeyError(f"unknown grant {grant_id}")
        if grant.revoked_at is not None:
            return grant
        ts = time.time() if now is None else now
        updated = AccessGrant(
            grant_id=grant.grant_id,
            subject_device_id=grant.subject_device_id,
            resource_ref=grant.resource_ref,
            actions=grant.actions,
            expires_at=grant.expires_at,
            max_streams=grant.max_streams,
            issued_at=grant.issued_at,
            revoked_at=ts,
            revoked_reason=reason,
        )
        self._grants[grant_id] = updated
        self._save_state()
        self._audit.append(
            actor=actor,
            action="grant.revoked",
            target=grant_id,
            details={"reason": reason, "subject_device_id": grant.subject_device_id},
        )
        self._notify_revocation("grant", grant_id, reason)
        return updated

    def get_grant(self, grant_id: str) -> AccessGrant | None:
        return self._grants.get(grant_id)

    def authorize_access(
        self,
        subject_device_id: str,
        resource_name_or_ref: str | ResourceReference,
        *,
        host_device_id: str | None = None,
        action: str = "connect",
        now: float | None = None,
        record_audit: bool = False,
    ) -> tuple[Resource, AccessGrant] | None:
        """Authorize whether subject_device_id may perform action on a named resource or reference."""
        check_now = time.time() if now is None else now
        if self.is_device_revoked(subject_device_id):
            if record_audit:
                self._audit.append(
                    actor=subject_device_id,
                    action=f"resource.{action}",
                    target=str(resource_name_or_ref),
                    outcome="denied",
                    details={"reason": "subject_revoked_or_unknown"},
                )
            return None

        target_ref: ResourceReference | None = None
        if isinstance(resource_name_or_ref, ResourceReference) or (
            isinstance(resource_name_or_ref, str) and resource_name_or_ref.startswith("anemref://")
        ):
            target_ref = parse_resource_reference(resource_name_or_ref)

        matched: tuple[Resource, AccessGrant] | None = None
        for grant in self._grants.values():
            if grant.subject_device_id != subject_device_id or not grant.allows(action, now=check_now):
                continue
            res = self.resolve_resource(grant.resource_ref)
            if res is None:
                continue
            if host_device_id is not None and res.owner_device_id != host_device_id:
                continue
            if target_ref is not None:
                if res.reference != target_ref.unpinned:
                    continue
                if target_ref.revision_digest is not None and target_ref.revision_digest != res.revision_digest:
                    continue
            else:
                if res.name != resource_name_or_ref and res.resource_id != resource_name_or_ref:
                    continue
            matched = (res, grant)
            break

        if record_audit:
            if matched is None:
                self._audit.append(
                    actor=subject_device_id,
                    action=f"resource.{action}",
                    target=str(resource_name_or_ref),
                    outcome="denied",
                    details={"host_device_id": host_device_id},
                )
            else:
                self._audit.append(
                    actor=subject_device_id,
                    action=f"resource.{action}",
                    target=matched[0].reference.uri,
                    details={"grant_id": matched[1].grant_id, "host_device_id": matched[0].owner_device_id},
                )
        return matched

    def discover_resources(
        self,
        subject_device_id: str,
        *,
        host_device_id: str | None = None,
        now: float | None = None,
    ) -> tuple[ResourceDescriptor, ...]:
        """Return redacted ResourceDescriptors for resources subject_device_id can discover/connect to."""
        check_now = time.time() if now is None else now
        if self.is_device_revoked(subject_device_id):
            return ()
        seen: dict[str, ResourceDescriptor] = {}
        for grant in self._grants.values():
            if grant.subject_device_id != subject_device_id or not grant.is_active(now=check_now):
                continue
            if not (grant.allows("discover", now=check_now) or grant.allows("connect", now=check_now)):
                continue
            res = self.resolve_resource(grant.resource_ref)
            if res is None:
                continue
            if host_device_id is not None and res.owner_device_id != host_device_id:
                continue
            seen.setdefault(res.reference.uri, res.to_descriptor())
        return tuple(sorted(seen.values(), key=lambda d: (d.name, d.resource_id)))

    def host_policy(self, host_device_id: str, *, now: float | None = None) -> HostPolicy:
        """Build an immutable HostPolicy snapshot for host_device_id from active resources and grants."""
        check_now = time.time() if now is None else now
        exports: dict[str, ExportTarget] = {}
        for res in self.list_resources(owner_device_id=host_device_id):
            exports[res.name] = res.to_export_target()

        peer_grants: dict[str, set[str]] = {}
        for grant in self._grants.values():
            if not grant.allows("connect", now=check_now):
                continue
            if self.is_device_revoked(grant.subject_device_id):
                continue
            res = self.resolve_resource(grant.resource_ref)
            if res is None or res.owner_device_id != host_device_id:
                continue
            peer_grants.setdefault(grant.subject_device_id, set()).add(res.name)
        return HostPolicy(
            exports=exports,
            peer_grants={pid: frozenset(names) for pid, names in peer_grants.items()},
        )

    def register_session(
        self,
        session_id: str,
        client_device_id: str,
        host_device_id: str,
        *,
        ttl_seconds: float | None = None,
        actor: str = "admin",
        now: float | None = None,
    ) -> RegisteredSession:
        """Register an authorized paired gateway session between client_device_id and host_device_id."""
        self._require_active_device(client_device_id)
        self._require_active_device(host_device_id)
        ts = time.time() if now is None else now
        expires_at = ts + ttl_seconds if ttl_seconds is not None else None
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        reg = RegisteredSession(
            grant=SessionGrant(session_id=session_id, client_peer=client_device_id, host_peer=host_device_id),
            created_at=ts,
            expires_at=expires_at,
        )
        self._sessions[session_id] = reg
        self._save_state()
        self._audit.append(
            actor=actor,
            action="session.registered",
            target=session_id,
            details={"client_peer": client_device_id, "host_peer": host_device_id, "expires_at": expires_at},
        )
        return reg

    def revoke_session(
        self,
        session_id: str,
        *,
        reason: str = "revoked",
        actor: str = "admin",
        now: float | None = None,
    ) -> RegisteredSession:
        """Revoke a paired session grant immediately."""
        sess = self._sessions.get(session_id)
        if sess is None:
            raise KeyError(f"unknown session {session_id}")
        if sess.revoked_at is not None:
            return sess
        ts = time.time() if now is None else now
        updated = RegisteredSession(
            grant=sess.grant,
            created_at=sess.created_at,
            expires_at=sess.expires_at,
            revoked_at=ts,
            revoked_reason=reason,
        )
        self._sessions[session_id] = updated
        self._save_state()
        self._audit.append(
            actor=actor,
            action="session.revoked",
            target=session_id,
            details={"reason": reason},
        )
        self._notify_revocation("session", session_id, reason)
        return updated

    def get_session(self, session_id: str) -> RegisteredSession | None:
        return self._sessions.get(session_id)

    def active_sessions(self, *, now: float | None = None) -> dict[str, SessionGrant]:
        """Return currently active non-revoked SessionGrants whose client and host are both active."""
        check_now = time.time() if now is None else now
        out: dict[str, SessionGrant] = {}
        for sid, sess in self._sessions.items():
            if not sess.is_active(now=check_now):
                continue
            if self.is_device_revoked(sess.grant.client_peer) or self.is_device_revoked(sess.grant.host_peer):
                continue
            out[sid] = sess.grant
        return out

    def issue_gateway_token(
        self,
        device_id: str,
        session_id: str,
        *,
        ttl_seconds: float = 300.0,
        actor: str = "admin",
        now: float | None = None,
    ) -> str:
        """Issue a short-lived signed HS256 JWT authorizing device_id for gateway transport."""
        self._require_active_device(device_id)
        validate_identifier(session_id, label="session_id")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        sess = self._sessions.get(session_id)
        if sess is not None:
            if not sess.is_active(now=now):
                raise PermissionError(f"session {session_id} is inactive or revoked")
            if device_id not in (sess.grant.client_peer, sess.grant.host_peer):
                raise PermissionError(f"device {device_id} is not authorized on session {session_id}")
        ts = int(time.time() if now is None else now)
        exp = ts + max(1, int(ttl_seconds))
        jti = random_token(12)
        claims = {
            "iss": JWT_ISSUER,
            "aud": GATEWAY_JWT_AUDIENCE,
            "sub": device_id,
            "sid": session_id,
            "jti": jti,
            "iat": ts,
            "nbf": ts,
            "exp": exp,
        }
        token = encode_jwt(claims, self._keyring.derive("jwt"), kid=self._keyring.active_id)
        self._audit.append(
            actor=actor,
            action="token.issued",
            target=device_id,
            details={"session_id": session_id, "jti": jti, "exp": exp, "kid": self._keyring.active_id},
        )
        return token

    def revoke_credential(self, jti: str, *, reason: str = "revoked", actor: str = "admin") -> None:
        """Revoke a specific gateway admission JWT by its jti claim."""
        if jti in self._revoked_token_jtis:
            return
        self._revoked_token_jtis[jti] = reason
        self._save_state()
        self._audit.append(actor=actor, action="credential.revoked", target=jti, details={"reason": reason})
        self._notify_revocation("credential", jti, reason)

    def is_credential_revoked(self, jti: str) -> bool:
        return jti in self._revoked_token_jtis

    def export_jwt_verifier(self) -> GatewayTokenVerifier:
        """Export an edge-safe JWT verifier containing derived 'jwt' subkeys only."""
        derived = {kid: self._keyring.derive("jwt", kid=kid) for kid in self._keyring.keys}

        def _is_revoked(device_id: str, session_id: str, jti: str) -> bool:
            if self.is_device_revoked(device_id) or self.is_credential_revoked(jti):
                return True
            sess = self._sessions.get(session_id)
            if sess is not None and (
                not sess.is_active() or device_id not in (sess.grant.client_peer, sess.grant.host_peer)
            ):
                return True
            return False

        return GatewayTokenVerifier(jwt_keys=derived, revoked_check=_is_revoked)

    def verify_gateway_token(
        self,
        token: str,
        *,
        session_id: str | None = None,
        now: float | None = None,
    ) -> GatewayTokenClaims | None:
        """Verify a gateway admission JWT and check live device/session/credential revocation."""
        try:
            header = peek_jwt_header(token)
            claims = decode_jwt(
                token,
                self._keyring.resolver("jwt"),
                issuer=JWT_ISSUER,
                audience=GATEWAY_JWT_AUDIENCE,
                require=("exp", "sub", "sid", "jti", "iat"),
                leeway=5,
            )
        except AuthCryptoError:
            return None

        device_id = str(claims["sub"])
        tok_sid = str(claims["sid"])
        jti = str(claims["jti"])
        if session_id is not None and tok_sid != session_id:
            return None
        if self.is_device_revoked(device_id) or self.is_credential_revoked(jti):
            return None
        sess = self._sessions.get(tok_sid)
        if sess is not None:
            if not sess.is_active(now=now):
                return None
            if device_id not in (sess.grant.client_peer, sess.grant.host_peer):
                return None
        return GatewayTokenClaims(
            device_id=device_id,
            session_id=tok_sid,
            jti=jti,
            issued_at=int(claims["iat"]),
            expires_at=int(claims["exp"]),
            key_id=str(header.get("kid", "")),
        )

    def authorize_gateway_channel(
        self,
        peer_id: str,
        action: str,
        channel: str,
        *,
        now: float | None = None,
    ) -> bool:
        """Dynamically authorize directional SGW1 channel operations against active sessions and devices."""
        if self.is_device_revoked(peer_id):
            return False
        if not channel.startswith("anem."):
            return False
        body = channel[5:]
        if "." not in body:
            return False
        session_id, direction = body.rsplit(".", 1)
        if direction not in ("c2h", "h2c"):
            return False
        sess = self._sessions.get(session_id)
        if sess is None or not sess.is_active(now=now):
            return False
        if self.is_device_revoked(sess.grant.client_peer) or self.is_device_revoked(sess.grant.host_peer):
            return False
        publisher, subscriber = (
            (sess.grant.client_peer, sess.grant.host_peer)
            if direction == "c2h"
            else (sess.grant.host_peer, sess.grant.client_peer)
        )
        if action == "publish":
            return peer_id == publisher
        if action in ("subscribe", "receive"):
            return peer_id == subscriber
        return False

    def verify_audit_log(self) -> AuditVerificationResult:
        return self._audit.verify(keyring=self._keyring)

    def query_audit(
        self,
        *,
        actor: str | None = None,
        action: str | None = None,
        target: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
    ) -> tuple[AuditEvent, ...]:
        return self._audit.query(actor=actor, action=action, target=target, outcome=outcome, limit=limit)
