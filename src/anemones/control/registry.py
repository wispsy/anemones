"""Authoritative DeviceRegistry coordinating SQLite transactions, credentials, policy, and events."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
import time
from typing import Any

from auth_crypto import AuthCryptoError, Keyring, decode_jwt, random_bytes, random_token

from ..identity import CertBinding, ExportTarget, HostPolicy, PeerIdentity, pem_cert_fingerprint, validate_identifier
from ..server import SessionGrant
from .audit import AuditCheckpoint, AuditEvent, AuditVerificationResult
from .credentials import (
    ENROLL_JWT_AUDIENCE,
    GATEWAY_JWT_AUDIENCE,
    JWT_ISSUER,
    GatewayTokenClaims,
    GatewayTokenVerifier,
    mint_enrollment_jwt,
    mint_gateway_jwt,
)
from .devices import DeviceRecord, RegisteredSession, VALID_DEVICE_ROLES, ensure_unique_fingerprint
from .events import ControlEvent, ControlEventBus, RevocationCallback
from .policy import GrantLeaseTracker
from .resources import (
    DEFAULT_NAMESPACE,
    AccessGrant,
    Resource,
    ResourceDescriptor,
    ResourceReference,
    parse_resource_reference,
)
from .store import ControlStore


class StoreAuditLog:
    """Transactional audit log adapter backed by ControlStore."""

    def __init__(self, store: ControlStore) -> None:
        self._store = store

    def append(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        outcome: str = "ok",
        details: Mapping[str, Any] | None = None,
        timestamp: float | None = None,
    ) -> AuditEvent:
        with self._store.write_tx() as cur:
            return self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action=action,
                target=target,
                outcome=outcome,
                details=details,
                timestamp=timestamp,
            )

    def query(
        self,
        *,
        actor: str | None = None,
        action: str | None = None,
        target: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
    ) -> tuple[AuditEvent, ...]:
        return self._store.query_audit(actor=actor, action=action, target=target, outcome=outcome, limit=limit)

    def checkpoint(self) -> AuditCheckpoint:
        return self._store.checkpoint_audit()

    def verify(
        self,
        *,
        keyring: Keyring | None = None,
        checkpoint: AuditCheckpoint | None = None,
    ) -> AuditVerificationResult:
        return self._store.verify_audit(keyring=keyring, checkpoint=checkpoint)


class DeviceRegistry:
    """Authoritative control-plane registry backed by transactional SQLite WAL storage."""

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        keyring: Keyring | None = None,
        store: ControlStore | None = None,
    ) -> None:
        self._store = store if store is not None else ControlStore(state_dir=state_dir, keyring=keyring)
        self._audit = StoreAuditLog(self._store)
        self._events = ControlEventBus(initial_seq=self._store.latest_event_seq())
        self._lease_tracker = GrantLeaseTracker(
            acquire_fn=self._store.acquire_lease,
            release_fn=self._store.release_lease,
            count_fn=self._store.active_lease_count,
        )

    @property
    def state_dir(self) -> Path | None:
        return self._store.state_dir

    @property
    def keyring(self) -> Keyring:
        return self._store.keyring

    @property
    def audit_log(self) -> StoreAuditLog:
        return self._audit

    @property
    def event_bus(self) -> ControlEventBus:
        return self._events

    @property
    def store(self) -> ControlStore:
        return self._store

    @property
    def trust_version(self) -> int:
        return self._store.get_trust_version()

    @property
    def lease_tracker(self) -> GrantLeaseTracker:
        return self._lease_tracker

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._store.close()

    def __enter__(self) -> DeviceRegistry:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def poll_events(self) -> list[ControlEvent]:
        """Pull new control-plane events committed by other processes and dispatch locally."""
        events = self._store.poll_events(self._events.last_seen_seq)
        if events:
            self._events.dispatch_external(events)
        return events

    def subscribe_revocations(self, callback: RevocationCallback) -> Callable[[], None]:
        """Register callback(kind, target_id, reason) invoked on local or external revocations."""
        return self._events.subscribe(callback)

    def rotate_control_key(self, new_secret: bytes | None = None, *, actor: str = "admin") -> str:
        """Rotate active Keyring key ID while keeping old keys for verification."""
        secret = random_bytes(32) if new_secret is None else new_secret
        ring = self._store.reload_keyring()
        existing_nums = [int(k[1:]) for k in ring.keys if k.startswith("k") and k[1:].isdigit()]
        next_id = f"k{(max(existing_nums, default=0) + 1)}"
        updated = dict(ring.keys)
        updated[next_id] = secret
        new_ring = Keyring(active_id=next_id, keys=updated, digest=ring.digest)
        self._store.save_keyring(new_ring)
        with self._store.write_tx() as cur:
            self._store.append_audit_in_tx(cur, actor=actor, action="keyring.rotated", target=next_id)
            ev = self._store.emit_event_in_tx(cur, kind="keyring", target_id=next_id, reason="rotated")
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return next_id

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

        ts = int(time.time() if now is None else now)
        exp = ts + max(1, int(ttl_seconds))
        ring = self._store.reload_keyring()
        token, jti = mint_enrollment_jwt(ring, device_id=device_id, role=role, issued_at=ts, expires_at=exp)

        with self._store.write_tx() as cur:
            existing = cur.execute("SELECT revoked_at FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            if existing is not None:
                if existing[0] is not None:
                    raise PermissionError(f"device {device_id} is revoked")
                raise ValueError(f"device {device_id} is already registered")
            cur.execute(
                """
                INSERT INTO enrollment_jtis (jti, device_id, role, expires_at, consumed_at)
                VALUES (?, ?, ?, ?, NULL)
                """,
                (jti, device_id, role, float(exp)),
            )
            self._store.append_audit_in_tx(
                cur,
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
        """Consume a bootstrap enrollment token and bind device_id to cert_pem atomically."""
        check_now = time.time() if now is None else now
        ring = self._store.reload_keyring()
        try:
            claims = decode_jwt(
                enrollment_token,
                ring.resolver("enroll"),
                issuer=JWT_ISSUER,
                audience=ENROLL_JWT_AUDIENCE,
                require=("exp", "sub", "jti", "role"),
                leeway=5,
            )
        except AuthCryptoError as exc:
            with self._store.write_tx() as cur:
                self._store.append_audit_in_tx(
                    cur,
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
        fp = pem_cert_fingerprint(cert_pem)

        with self._store.write_tx() as cur:
            jti_row = cur.execute(
                "SELECT consumed_at FROM enrollment_jtis WHERE jti = ?", (jti,)
            ).fetchone()
            if jti_row is None or jti_row[0] is not None:
                self._store.append_audit_in_tx(
                    cur,
                    actor=actor or device_id,
                    action="device.enroll_denied",
                    target=device_id,
                    outcome="denied",
                    details={"reason": "replayed_or_unknown_jti", "jti": jti},
                )
                raise PermissionError("enrollment token has already been used or revoked")

            if cur.execute("SELECT 1 FROM devices WHERE device_id = ?", (device_id,)).fetchone() is not None:
                raise PermissionError(f"device {device_id} already exists")

            ensure_unique_fingerprint(self._store.list_devices(cur=cur), fp, owner_device_id=device_id, now=check_now)
            binding = CertBinding(cert_sha256=fp, cert_pem=cert_pem, activated_at=check_now)
            record = DeviceRecord(
                device_id=device_id,
                role=role,
                active_binding=binding,
                revision=1,
                enrolled_at=check_now,
                updated_at=check_now,
                metadata=metadata or {},
            )
            cur.execute("UPDATE enrollment_jtis SET consumed_at = ? WHERE jti = ?", (check_now, jti))
            self._store.upsert_device(cur, record)
            self._store.bump_trust_version(cur)
            self._store.append_audit_in_tx(
                cur,
                actor=actor or device_id,
                action="device.enrolled",
                target=device_id,
                details={"cert_sha256": fp, "role": role, "jti": jti},
            )
            ev = self._store.emit_event_in_tx(cur, kind="trust", target_id=device_id, reason="enrolled")
        self._events.advance_cursor(ev.seq)
        return record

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
        fp = pem_cert_fingerprint(cert_pem)
        binding = CertBinding(cert_sha256=fp, cert_pem=cert_pem, activated_at=ts)
        record = DeviceRecord(
            device_id=device_id,
            role=role,
            active_binding=binding,
            revision=1,
            enrolled_at=ts,
            updated_at=ts,
            metadata=metadata or {},
        )
        with self._store.write_tx() as cur:
            if cur.execute("SELECT 1 FROM devices WHERE device_id = ?", (device_id,)).fetchone() is not None:
                raise ValueError(f"device {device_id} already registered")
            ensure_unique_fingerprint(self._store.list_devices(cur=cur), fp, owner_device_id=device_id, now=ts)
            self._store.upsert_device(cur, record)
            self._store.bump_trust_version(cur)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="device.registered",
                target=device_id,
                details={"cert_sha256": fp, "role": role},
            )
            ev = self._store.emit_event_in_tx(cur, kind="trust", target_id=device_id, reason="registered")
        self._events.advance_cursor(ev.seq)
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
        if grace_seconds < 0:
            raise ValueError("grace_seconds must be >= 0")
        ts = time.time() if now is None else now
        new_fp = pem_cert_fingerprint(new_cert_pem)

        with self._store.write_tx() as cur:
            dev = self._require_active_device_in_tx(cur, device_id)
            ensure_unique_fingerprint(self._store.list_devices(cur=cur), new_fp, owner_device_id=device_id, now=ts)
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
            self._store.upsert_device(cur, updated)
            self._store.bump_trust_version(cur)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="device.rotated",
                target=device_id,
                details={"revision": updated.revision, "new_cert_sha256": new_fp, "grace_seconds": grace_seconds},
            )
            ev = self._store.emit_event_in_tx(cur, kind="trust", target_id=device_id, reason="rotated")
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return updated

    def complete_rotation(self, device_id: str, *, actor: str = "admin", now: float | None = None) -> DeviceRecord:
        """Expire any grace-period previous certificate immediately."""
        ts = time.time() if now is None else now
        with self._store.write_tx() as cur:
            dev = self._require_active_device_in_tx(cur, device_id)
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
            self._store.upsert_device(cur, updated)
            self._store.bump_trust_version(cur)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="device.rotation_completed",
                target=device_id,
                details={"revision": updated.revision},
            )
            ev = self._store.emit_event_in_tx(cur, kind="trust", target_id=device_id, reason="rotation_completed")
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return updated

    def revoke_device(
        self,
        device_id: str,
        *,
        reason: str = "revoked",
        actor: str = "admin",
        now: float | None = None,
    ) -> DeviceRecord:
        """Revoke a device immediately across all processes."""
        ts = time.time() if now is None else now
        with self._store.write_tx() as cur:
            dev = self._get_device_in_tx(cur, device_id)
            if dev is None:
                raise KeyError(f"unknown device {device_id}")
            if dev.is_revoked:
                return dev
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
            self._store.upsert_device(cur, updated)
            cur.execute("DELETE FROM enrollment_jtis WHERE device_id = ? AND consumed_at IS NULL", (device_id,))
            self._store.bump_trust_version(cur)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="device.revoked",
                target=device_id,
                details={"reason": reason, "revision": updated.revision},
            )
            ev = self._store.emit_event_in_tx(cur, kind="device", target_id=device_id, reason=reason, timestamp=ts)
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return updated

    def get_device(self, device_id: str) -> DeviceRecord | None:
        return self._store.get_device(device_id)

    def is_device_revoked(self, device_id: str) -> bool:
        dev = self._store.get_device(device_id)
        return dev is None or dev.is_revoked

    def trusted_peers(self, *, role: str | None = None, now: float | None = None) -> dict[str, PeerIdentity]:
        """Return currently trusted non-revoked PeerIdentity map (including grace bindings)."""
        peers: dict[str, PeerIdentity] = {}
        for dev in self._store.list_devices():
            if role is not None and dev.role != role and dev.role != "peer":
                continue
            peer = dev.to_peer_identity(now=now)
            if peer is not None:
                peers[dev.device_id] = peer
        return peers

    def _get_device_in_tx(self, cur: Any, device_id: str) -> DeviceRecord | None:
        from .store import reject_json_constant
        import json

        row = cur.execute("SELECT data_json FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if row is None:
            return None
        return DeviceRecord.from_dict(json.loads(str(row[0]), parse_constant=reject_json_constant))

    def _require_active_device_in_tx(self, cur: Any, device_id: str) -> DeviceRecord:
        dev = self._get_device_in_tx(cur, device_id)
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
        with self._store.write_tx() as cur:
            self._require_active_device_in_tx(cur, owner_device_id)
            if cur.execute("SELECT 1 FROM resources WHERE uri = ?", (key,)).fetchone() is not None:
                raise ValueError(f"resource {key} already exists")
            for existing in self._store.list_resources(cur=cur):
                if existing.revoked_at is None and existing.owner_device_id == owner_device_id and existing.name == name:
                    raise ValueError(f"device {owner_device_id} already exports resource named {name!r}")
            self._store.upsert_resource(cur, res)
            self._store.append_audit_in_tx(
                cur,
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
        ts = time.time() if now is None else now
        with self._store.write_tx() as cur:
            from .store import reject_json_constant
            import json

            row = cur.execute("SELECT data_json FROM resources WHERE uri = ?", (ref.unpinned.uri,)).fetchone()
            current = Resource.from_dict(json.loads(str(row[0]), parse_constant=reject_json_constant)) if row else None
            if current is None or current.revoked_at is not None:
                raise KeyError(f"unknown or revoked resource {ref.uri}")
            if ref.revision_digest is not None and ref.revision_digest != current.revision_digest:
                raise ValueError("resource revision_digest mismatch")

            new_owner = current.owner_device_id if owner_device_id is None else owner_device_id
            self._require_active_device_in_tx(cur, new_owner)
            new_name = current.name if name is None else name
            for existing in self._store.list_resources(cur=cur):
                if (
                    existing.reference != current.reference
                    and existing.revoked_at is None
                    and existing.owner_device_id == new_owner
                    and existing.name == new_name
                ):
                    raise ValueError(f"device {new_owner} already exports resource named {new_name!r}")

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
            self._store.upsert_resource(cur, updated)
            self._store.append_audit_in_tx(
                cur,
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
            return self._store.get_historical_resource(key, ref.revision_digest)
        res = self._store.get_resource(key)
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
        return self._store.list_resource_history(ref.unpinned.uri)

    def list_resources(self, *, owner_device_id: str | None = None, include_revoked: bool = False) -> tuple[Resource, ...]:
        return tuple(
            res
            for res in self._store.list_resources()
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
        ref = parse_resource_reference(resource_ref)
        ts = time.time() if now is None else now
        expires_at: float | None = None
        if ttl_seconds is not None:
            if ttl_seconds <= 0:
                raise ValueError("ttl_seconds must be > 0")
            expires_at = ts + ttl_seconds
        gid = grant_id or f"grant_{random_token(8)}"
        grant = AccessGrant(
            grant_id=gid,
            subject_device_id=subject_device_id,
            resource_ref=ref,
            actions=frozenset(actions),
            expires_at=expires_at,
            max_streams=max_streams,
            issued_at=ts,
        )
        with self._store.write_tx() as cur:
            self._require_active_device_in_tx(cur, subject_device_id)
            if self.resolve_resource(ref) is None:
                raise KeyError(f"resource {ref.uri} not found or inactive")
            if cur.execute("SELECT 1 FROM grants WHERE grant_id = ?", (gid,)).fetchone() is not None:
                raise ValueError(f"grant {gid} already exists")
            self._store.upsert_grant(cur, grant)
            self._store.append_audit_in_tx(
                cur,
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
        ts = time.time() if now is None else now
        with self._store.write_tx() as cur:
            grant = self._store.get_grant(grant_id)
            if grant is None:
                raise KeyError(f"unknown grant {grant_id}")
            if grant.revoked_at is not None:
                return grant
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
            self._store.upsert_grant(cur, updated)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="grant.revoked",
                target=grant_id,
                details={"reason": reason, "subject_device_id": grant.subject_device_id},
            )
            ev = self._store.emit_event_in_tx(cur, kind="grant", target_id=grant_id, reason=reason, timestamp=ts)
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return updated

    def get_grant(self, grant_id: str) -> AccessGrant | None:
        return self._store.get_grant(grant_id)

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
        for grant in self._store.list_grants(subject_device_id=subject_device_id):
            if not grant.allows(action, now=check_now):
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
        for grant in self._store.list_grants(subject_device_id=subject_device_id):
            if not grant.is_active(now=check_now):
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
        for grant in self._store.list_grants():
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
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        ts = time.time() if now is None else now
        expires_at = ts + ttl_seconds if ttl_seconds is not None else None
        reg = RegisteredSession(
            grant=SessionGrant(session_id=session_id, client_peer=client_device_id, host_peer=host_device_id),
            created_at=ts,
            expires_at=expires_at,
        )
        with self._store.write_tx() as cur:
            self._require_active_device_in_tx(cur, client_device_id)
            self._require_active_device_in_tx(cur, host_device_id)
            self._store.upsert_session(cur, reg)
            self._store.append_audit_in_tx(
                cur,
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
        ts = time.time() if now is None else now
        with self._store.write_tx() as cur:
            sess = self._store.get_session(session_id)
            if sess is None:
                raise KeyError(f"unknown session {session_id}")
            if sess.revoked_at is not None:
                return sess
            updated = RegisteredSession(
                grant=sess.grant,
                created_at=sess.created_at,
                expires_at=sess.expires_at,
                revoked_at=ts,
                revoked_reason=reason,
            )
            self._store.upsert_session(cur, updated)
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="session.revoked",
                target=session_id,
                details={"reason": reason},
            )
            ev = self._store.emit_event_in_tx(cur, kind="session", target_id=session_id, reason=reason, timestamp=ts)
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)
        return updated

    def get_session(self, session_id: str) -> RegisteredSession | None:
        return self._store.get_session(session_id)

    def active_sessions(self, *, now: float | None = None) -> dict[str, SessionGrant]:
        """Return currently active non-revoked SessionGrants whose client and host are both active."""
        check_now = time.time() if now is None else now
        out: dict[str, SessionGrant] = {}
        for sess in self._store.list_sessions():
            if not sess.is_active(now=check_now):
                continue
            if self.is_device_revoked(sess.grant.client_peer) or self.is_device_revoked(sess.grant.host_peer):
                continue
            out[sess.grant.session_id] = sess.grant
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
        validate_identifier(session_id, label="session_id")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        check_now = time.time() if now is None else now
        if self.is_device_revoked(device_id):
            dev = self.get_device(device_id)
            raise KeyError(f"unknown device {device_id}") if dev is None else PermissionError(f"device {device_id} is revoked")
        sess = self.get_session(session_id)
        if sess is not None:
            if not sess.is_active(now=check_now):
                raise PermissionError(f"session {session_id} is inactive or revoked")
            if device_id not in (sess.grant.client_peer, sess.grant.host_peer):
                raise PermissionError(f"device {device_id} is not authorized on session {session_id}")
        ts = int(check_now)
        exp = ts + max(1, int(ttl_seconds))
        ring = self._store.reload_keyring()
        token, jti = mint_gateway_jwt(ring, device_id=device_id, session_id=session_id, issued_at=ts, expires_at=exp)
        with self._store.write_tx() as cur:
            self._store.append_audit_in_tx(
                cur,
                actor=actor,
                action="token.issued",
                target=device_id,
                details={"session_id": session_id, "jti": jti, "exp": exp, "kid": ring.active_id},
            )
        return token

    def revoke_credential(self, jti: str, *, reason: str = "revoked", actor: str = "admin") -> None:
        """Revoke a specific gateway admission JWT by its jti claim."""
        ts = time.time()
        with self._store.write_tx() as cur:
            if cur.execute("SELECT 1 FROM revoked_credentials WHERE jti = ?", (jti,)).fetchone() is not None:
                return
            cur.execute(
                "INSERT INTO revoked_credentials (jti, reason, revoked_at) VALUES (?, ?, ?)",
                (jti, reason, ts),
            )
            self._store.append_audit_in_tx(cur, actor=actor, action="credential.revoked", target=jti, details={"reason": reason})
            ev = self._store.emit_event_in_tx(cur, kind="credential", target_id=jti, reason=reason, timestamp=ts)
        self._events.emit_local(ev.kind, ev.target_id, ev.reason, seq=ev.seq)

    def is_credential_revoked(self, jti: str) -> bool:
        with self._store.read_tx() as cur:
            return cur.execute("SELECT 1 FROM revoked_credentials WHERE jti = ?", (jti,)).fetchone() is not None

    def export_jwt_verifier(self) -> GatewayTokenVerifier:
        """Export an edge-safe JWT verifier containing derived 'jwt' subkeys only."""
        ring = self._store.reload_keyring()
        derived = {kid: ring.derive("jwt", kid=kid) for kid in ring.keys}

        def _is_revoked(device_id: str, session_id: str, jti: str) -> bool:
            if self.is_device_revoked(device_id) or self.is_credential_revoked(jti):
                return True
            sess = self.get_session(session_id)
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
        from auth_crypto import peek_jwt_header

        ring = self._store.reload_keyring()
        try:
            header = peek_jwt_header(token)
            claims = decode_jwt(
                token,
                ring.resolver("jwt"),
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
        sess = self.get_session(tok_sid)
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
        sess = self.get_session(session_id)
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

    def verify_audit_log(self, *, checkpoint: AuditCheckpoint | None = None) -> AuditVerificationResult:
        return self._audit.verify(keyring=self._store.reload_keyring(), checkpoint=checkpoint)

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
