"""Tamper-evident hash-chained and HMAC-signed audit log primitives."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import time
from typing import Any

from auth_crypto import Keyring, constant_time_equal, sha256_hex

GENESIS_HASH = "0" * 64
_AUDIT_KEY_PURPOSE = "audit"


class AuditIntegrityError(ValueError):
    """Raised when an audit log fails hash-chain or HMAC verification."""


def canonical_event_bytes(
    *,
    seq: int,
    timestamp: float,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    details: Mapping[str, Any],
    prev_hash: str,
) -> bytes:
    payload = {
        "seq": seq,
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details": dict(details),
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_audit_signature(entry_hash: str, keyring: Keyring, *, kid: str | None = None) -> str:
    chosen_kid = keyring.active_id if kid is None else kid
    key = keyring.derive(_AUDIT_KEY_PURPOSE, kid=chosen_kid)
    mac = hmac.new(key, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{chosen_kid}:{mac}"


def verify_audit_signature(entry_hash: str, signature: str, keyring: Keyring) -> bool:
    if ":" not in signature:
        return False
    kid, mac = signature.split(":", 1)
    try:
        key = keyring.derive(_AUDIT_KEY_PURPOSE, kid=kid)
    except Exception:
        return False
    expected = hmac.new(key, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
    return constant_time_equal(mac, expected)


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Single immutable audit record linked into a hash/HMAC chain."""

    seq: int
    timestamp: float
    actor: str
    action: str
    target: str
    outcome: str
    details: Mapping[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "outcome": self.outcome,
            "details": dict(self.details),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
        if self.signature is not None:
            out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditEvent:
        details = data.get("details", {})
        if not isinstance(details, Mapping):
            raise AuditIntegrityError("audit details must be an object")
        return cls(
            seq=int(data["seq"]),
            timestamp=float(data["timestamp"]),
            actor=str(data["actor"]),
            action=str(data["action"]),
            target=str(data["target"]),
            outcome=str(data["outcome"]),
            details=dict(details),
            prev_hash=str(data["prev_hash"]),
            entry_hash=str(data["entry_hash"]),
            signature=str(data["signature"]) if data.get("signature") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class AuditCheckpoint:
    """External checkpoint anchoring a prefix of the audit log against tail truncation."""

    seq: int
    entry_hash: str
    timestamp: float
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "seq": self.seq,
            "entry_hash": self.entry_hash,
            "timestamp": self.timestamp,
        }
        if self.signature is not None:
            out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditCheckpoint:
        return cls(
            seq=int(data["seq"]),
            entry_hash=str(data["entry_hash"]),
            timestamp=float(data["timestamp"]),
            signature=str(data["signature"]) if data.get("signature") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Summary of hash-chain and optional HMAC signature verification."""

    ok: bool
    event_count: int
    verified_signatures: int
    error: str | None = None
    present_signatures: int = 0


def verify_events(
    events: list[AuditEvent] | tuple[AuditEvent, ...],
    *,
    keyring: Keyring | None = None,
    checkpoint: AuditCheckpoint | None = None,
) -> AuditVerificationResult:
    """Verify contiguous sequences, prev_hash chaining, entry hashes, HMAC signatures, and checkpoint."""
    expected_prev = GENESIS_HASH
    present_sigs = 0
    verified_sigs = 0
    for idx, ev in enumerate(events, start=1):
        if ev.signature is not None:
            present_sigs += 1
        if ev.seq != idx:
            return AuditVerificationResult(
                False, len(events), verified_sigs, f"unexpected seq {ev.seq} at index {idx}", present_sigs
            )
        if not constant_time_equal(ev.prev_hash, expected_prev):
            return AuditVerificationResult(
                False, len(events), verified_sigs, f"broken prev_hash at seq {ev.seq}", present_sigs
            )
        canonical = canonical_event_bytes(
            seq=ev.seq,
            timestamp=ev.timestamp,
            actor=ev.actor,
            action=ev.action,
            target=ev.target,
            outcome=ev.outcome,
            details=ev.details,
            prev_hash=ev.prev_hash,
        )
        expected_hash = sha256_hex(canonical)
        if not constant_time_equal(ev.entry_hash, expected_hash):
            return AuditVerificationResult(
                False, len(events), verified_sigs, f"hash mismatch at seq {ev.seq}", present_sigs
            )
        if keyring is not None:
            if ev.signature is None:
                return AuditVerificationResult(
                    False, len(events), verified_sigs, f"missing signature at seq {ev.seq}", present_sigs
                )
            if not verify_audit_signature(ev.entry_hash, ev.signature, keyring):
                return AuditVerificationResult(
                    False, len(events), verified_sigs, f"invalid signature at seq {ev.seq}", present_sigs
                )
            verified_sigs += 1
        expected_prev = ev.entry_hash
    if checkpoint is not None and checkpoint.seq > 0:
        if len(events) < checkpoint.seq:
            return AuditVerificationResult(
                False,
                len(events),
                verified_sigs,
                f"log truncated before checkpoint seq {checkpoint.seq}",
                present_sigs,
            )
        anchored = events[checkpoint.seq - 1]
        if not constant_time_equal(anchored.entry_hash, checkpoint.entry_hash):
            return AuditVerificationResult(
                False,
                len(events),
                verified_sigs,
                f"checkpoint hash mismatch at seq {checkpoint.seq}",
                present_sigs,
            )
        if keyring is not None and checkpoint.signature is not None:
            if not verify_audit_signature(checkpoint.entry_hash, checkpoint.signature, keyring):
                return AuditVerificationResult(
                    False, len(events), verified_sigs, "invalid checkpoint signature", present_sigs
                )
    return AuditVerificationResult(True, len(events), verified_sigs, None, present_sigs)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant in audit log: {token}")


class AuditLog:
    """Append-only hash-chained (and optionally HMAC-signed) JSONL audit log."""

    def __init__(
        self,
        *,
        path: str | Path | None = None,
        keyring: Keyring | None = None,
        verify_on_load: bool = True,
    ) -> None:
        self._path = Path(path) if path is not None else None
        self._keyring = keyring
        self._events: list[AuditEvent] = []
        if self._path is not None:
            self._load_existing(verify_on_load=verify_on_load)

    @property
    def path(self) -> Path | None:
        return self._path

    def _load_existing(self, *, verify_on_load: bool) -> None:
        assert self._path is not None
        if not self._path.exists():
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            return
        info = self._path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise AuditIntegrityError("audit log path must be a regular non-symlink file")
        lines = self._path.read_text(encoding="utf-8").splitlines()
        loaded: list[AuditEvent] = []
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped, parse_constant=_reject_json_constant)
                if not isinstance(raw, dict):
                    raise AuditIntegrityError(f"audit line {lineno} must be a JSON object")
                loaded.append(AuditEvent.from_dict(raw))
            except AuditIntegrityError:
                raise
            except Exception as exc:
                raise AuditIntegrityError(f"malformed audit record at line {lineno}: {exc}") from exc
        if verify_on_load:
            res = verify_events(loaded, keyring=self._keyring)
            if not res.ok:
                raise AuditIntegrityError(res.error or "audit log verification failed")
        self._events = loaded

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
        """Append a new canonical, hash-chained audit event."""
        seq = len(self._events) + 1
        ts = time.time() if timestamp is None else float(timestamp)
        prev_hash = self._events[-1].entry_hash if self._events else GENESIS_HASH
        clean_details = dict(details) if details else {}
        canonical = canonical_event_bytes(
            seq=seq,
            timestamp=ts,
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            details=clean_details,
            prev_hash=prev_hash,
        )
        entry_hash = sha256_hex(canonical)
        signature = compute_audit_signature(entry_hash, self._keyring) if self._keyring is not None else None
        event = AuditEvent(
            seq=seq,
            timestamp=ts,
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            details=clean_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            signature=signature,
        )
        if self._path is not None:
            line = json.dumps(event.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
            fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        self._events.append(event)
        return event

    def query(
        self,
        *,
        actor: str | None = None,
        action: str | None = None,
        target: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
    ) -> tuple[AuditEvent, ...]:
        """Filter recorded audit events."""
        results = [
            ev
            for ev in self._events
            if (actor is None or ev.actor == actor)
            and (action is None or ev.action == action)
            and (target is None or ev.target == target)
            and (outcome is None or ev.outcome == outcome)
        ]
        if limit is not None:
            if limit < 0:
                raise ValueError("limit must be non-negative")
            results = results[-limit:] if limit else []
        return tuple(results)

    def checkpoint(self) -> AuditCheckpoint:
        """Create an anchor checkpoint of the latest event in the audit log."""
        if not self._events:
            return AuditCheckpoint(seq=0, entry_hash=GENESIS_HASH, timestamp=time.time())
        last = self._events[-1]
        sig = compute_audit_signature(last.entry_hash, self._keyring) if self._keyring is not None else None
        return AuditCheckpoint(
            seq=last.seq,
            entry_hash=last.entry_hash,
            timestamp=last.timestamp,
            signature=sig,
        )

    def verify(
        self,
        *,
        keyring: Keyring | None = None,
        checkpoint: AuditCheckpoint | None = None,
    ) -> AuditVerificationResult:
        """Verify integrity of all loaded events (or disk contents if file-backed)."""
        check_keyring = self._keyring if keyring is None else keyring
        if self._path is not None:
            return self.verify_file(self._path, keyring=check_keyring, checkpoint=checkpoint)
        return verify_events(self._events, keyring=check_keyring, checkpoint=checkpoint)

    @classmethod
    def verify_file(
        cls,
        path: str | Path,
        *,
        keyring: Keyring | None = None,
        checkpoint: AuditCheckpoint | None = None,
    ) -> AuditVerificationResult:
        """Verify an audit JSONL file directly from disk."""
        try:
            log = cls(path=path, keyring=keyring, verify_on_load=False)
        except AuditIntegrityError as exc:
            return AuditVerificationResult(False, 0, 0, str(exc), 0)
        return verify_events(log._events, keyring=keyring, checkpoint=checkpoint)
