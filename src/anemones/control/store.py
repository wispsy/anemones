"""Transactional SQLite storage engine unifying control-plane state, audit chains, and events."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time
from typing import Any
import weakref

from auth_crypto import Keyring, random_bytes, random_token, sha256_hex

from .audit import (
    GENESIS_HASH,
    AuditCheckpoint,
    AuditEvent,
    AuditIntegrityError,
    AuditVerificationResult,
    canonical_event_bytes,
    compute_audit_signature,
    verify_events,
)
from .credentials import keyring_from_dict, keyring_to_dict
from .devices import DeviceRecord, RegisteredSession
from .events import ControlEvent
from .resources import AccessGrant, Resource

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    active_fp TEXT NOT NULL,
    grace_fp TEXT,
    grace_expires_at REAL,
    revoked_at REAL,
    revision INTEGER NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
    uri TEXT PRIMARY KEY,
    owner_device_id TEXT NOT NULL,
    name TEXT NOT NULL,
    revoked_at REAL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resource_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uri TEXT NOT NULL,
    revision INTEGER NOT NULL,
    revision_digest TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resource_history_uri ON resource_history(uri, revision);
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    subject_device_id TEXT NOT NULL,
    resource_uri TEXT NOT NULL,
    expires_at REAL,
    revoked_at REAL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_subject ON grants(subject_device_id);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    client_peer TEXT NOT NULL,
    host_peer TEXT NOT NULL,
    expires_at REAL,
    revoked_at REAL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment_jtis (
    jti TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    role TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL
);
CREATE TABLE IF NOT EXISTS revoked_credentials (
    jti TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    revoked_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_leases (
    lease_id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    owner_instance TEXT NOT NULL,
    expires_at REAL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grant_leases_gid ON grant_leases(grant_id);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY,
    timestamp REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signature TEXT
);
CREATE TABLE IF NOT EXISTS control_events (
    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    timestamp REAL NOT NULL
);
"""


def reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def check_private_regular_file(path: Path) -> None:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{path} must be a regular non-symlink file")
    if os.name == "posix" and (info.st_mode & 0o077):
        raise PermissionError(f"{path} must not be group/world accessible (chmod 600)")


def atomic_write_private_json(path: Path, data: Mapping[str, Any]) -> None:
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


def _loads_strict(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _dumps_compact(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


class ControlStore:
    """Authoritative SQLite WAL store supporting multi-process transactions and event tailing."""

    def __init__(self, *, state_dir: str | Path | None = None, keyring: Keyring | None = None) -> None:
        self._state_dir = Path(state_dir) if state_dir is not None else None
        if self._state_dir is not None:
            if self._state_dir.exists() and self._state_dir.is_symlink():
                raise ValueError("state_dir must not be a symlink")
            self._state_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(self._state_dir, 0o700)

        self._lock = threading.RLock()
        self._keyring = self._init_or_load_keyring(keyring)

        if self._state_dir is not None:
            db_path = self._state_dir / "registry.sqlite3"
            if db_path.exists():
                check_private_regular_file(db_path)
            else:
                fd = os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
            uri_or_path = str(db_path)
        else:
            uri_or_path = ":memory:"

        self._conn = sqlite3.connect(uri_or_path, isolation_level=None, timeout=10.0, check_same_thread=False)
        self._tx_depth = 0
        self._finalizer = weakref.finalize(self, self._close_conn_quietly, self._conn)
        with self._lock:
            if self._state_dir is not None:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(_SCHEMA_SQL)
            with self.write_tx() as cur:
                cur.execute("INSERT OR IGNORE INTO kv (key, value) VALUES ('trust_version', '1')")

    @property
    def state_dir(self) -> Path | None:
        return self._state_dir

    @property
    def keyring(self) -> Keyring:
        return self._keyring

    def _init_or_load_keyring(self, supplied: Keyring | None) -> Keyring:
        if supplied is not None:
            return supplied
        if self._state_dir is None:
            return Keyring(active_id="k1", keys={"k1": random_bytes(32)})
        kr_path = self._state_dir / "keyring.json"
        if kr_path.exists():
            check_private_regular_file(kr_path)
            raw = _loads_strict(kr_path.read_text(encoding="utf-8"))
            if not isinstance(raw, Mapping):
                raise ValueError("keyring file must contain a JSON object")
            return keyring_from_dict(raw)
        ring = Keyring(active_id="k1", keys={"k1": random_bytes(32)})
        atomic_write_private_json(kr_path, keyring_to_dict(ring))
        return ring

    def reload_keyring(self) -> Keyring:
        """Reload keyring.json from disk if present to pick up rotations from another process."""
        if self._state_dir is None:
            return self._keyring
        kr_path = self._state_dir / "keyring.json"
        if kr_path.exists():
            check_private_regular_file(kr_path)
            raw = _loads_strict(kr_path.read_text(encoding="utf-8"))
            if isinstance(raw, Mapping):
                self._keyring = keyring_from_dict(raw)
        return self._keyring

    def save_keyring(self, new_ring: Keyring) -> None:
        self._keyring = new_ring
        if self._state_dir is not None:
            atomic_write_private_json(self._state_dir / "keyring.json", keyring_to_dict(new_ring))

    @staticmethod
    def _close_conn_quietly(conn: sqlite3.Connection) -> None:
        try:
            conn.close()
        except sqlite3.Error:
            pass

    def close(self) -> None:
        with self._lock:
            self._finalizer.detach()
            self._close_conn_quietly(self._conn)

    @contextmanager
    def read_tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            started = self._tx_depth == 0
            if started:
                cur.execute("BEGIN")
            self._tx_depth += 1
            try:
                yield cur
            finally:
                self._tx_depth -= 1
                if started:
                    cur.execute("ROLLBACK")
                cur.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            started = self._tx_depth == 0
            if started:
                cur.execute("BEGIN IMMEDIATE")
            else:
                cur.execute("SAVEPOINT _sp")
            self._tx_depth += 1
            try:
                yield cur
                if started:
                    cur.execute("COMMIT")
                else:
                    cur.execute("RELEASE SAVEPOINT _sp")
            except BaseException:
                if started:
                    cur.execute("ROLLBACK")
                else:
                    cur.execute("ROLLBACK TO SAVEPOINT _sp")
                    cur.execute("RELEASE SAVEPOINT _sp")
                raise
            finally:
                self._tx_depth -= 1
                cur.close()

    def bump_trust_version(self, cur: sqlite3.Cursor) -> int:
        row = cur.execute("SELECT value FROM kv WHERE key='trust_version'").fetchone()
        next_ver = (int(row[0]) if row is not None else 0) + 1
        cur.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('trust_version', ?)", (str(next_ver),))
        return next_ver

    def get_trust_version(self) -> int:
        with self.read_tx() as cur:
            row = cur.execute("SELECT value FROM kv WHERE key='trust_version'").fetchone()
            return int(row[0]) if row is not None else 1

    def append_audit_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        actor: str,
        action: str,
        target: str,
        outcome: str = "ok",
        details: Mapping[str, Any] | None = None,
        timestamp: float | None = None,
    ) -> AuditEvent:
        """Append a contiguous, hash-chained, HMAC-signed AuditEvent inside an active write_tx."""
        row = cur.execute("SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (int(row[0]) + 1) if row is not None else 1
        prev_hash = str(row[1]) if row is not None else GENESIS_HASH
        ts = time.time() if timestamp is None else float(timestamp)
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
        signature = compute_audit_signature(entry_hash, self._keyring)
        cur.execute(
            """
            INSERT INTO audit_events
                (seq, timestamp, actor, action, target, outcome, details_json, prev_hash, entry_hash, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq, ts, actor, action, target, outcome, _dumps_compact(clean_details), prev_hash, entry_hash, signature),
        )
        return AuditEvent(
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

    def emit_event_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        kind: str,
        target_id: str,
        reason: str = "",
        timestamp: float | None = None,
    ) -> ControlEvent:
        ts = time.time() if timestamp is None else float(timestamp)
        cur.execute(
            "INSERT INTO control_events (kind, target_id, reason, timestamp) VALUES (?, ?, ?, ?)",
            (kind, target_id, reason, ts),
        )
        seq = int(cur.lastrowid or 0)
        return ControlEvent(seq=seq, kind=kind, target_id=target_id, reason=reason, timestamp=ts)

    def poll_events(self, since_seq: int = 0) -> list[ControlEvent]:
        with self.read_tx() as cur:
            rows = cur.execute(
                "SELECT event_seq, kind, target_id, reason, timestamp FROM control_events WHERE event_seq > ? ORDER BY event_seq ASC",
                (since_seq,),
            ).fetchall()
            return [
                ControlEvent(seq=int(r[0]), kind=str(r[1]), target_id=str(r[2]), reason=str(r[3]), timestamp=float(r[4]))
                for r in rows
            ]

    def latest_event_seq(self) -> int:
        with self.read_tx() as cur:
            row = cur.execute("SELECT COALESCE(MAX(event_seq), 0) FROM control_events").fetchone()
            return int(row[0]) if row is not None else 0

    def query_audit(
        self,
        *,
        actor: str | None = None,
        action: str | None = None,
        target: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
    ) -> tuple[AuditEvent, ...]:
        clauses: list[str] = []
        params: list[Any] = []
        if actor is not None:
            clauses.append("actor = ?")
            params.append(actor)
        if action is not None:
            clauses.append("action = ?")
            params.append(action)
        if target is not None:
            clauses.append("target = ?")
            params.append(target)
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        if limit is not None:
            if limit < 0:
                raise ValueError("limit must be non-negative")
            if limit == 0:
                return ()
            sql = f"""
                SELECT seq, timestamp, actor, action, target, outcome, details_json, prev_hash, entry_hash, signature
                FROM audit_events {where} ORDER BY seq DESC LIMIT ?
            """
            params.append(limit)
            desc = True
        else:
            sql = f"""
                SELECT seq, timestamp, actor, action, target, outcome, details_json, prev_hash, entry_hash, signature
                FROM audit_events {where} ORDER BY seq ASC
            """
            desc = False
        with self.read_tx() as cur:
            rows = cur.execute(sql, tuple(params)).fetchall()
        events = [
            AuditEvent(
                seq=int(r[0]),
                timestamp=float(r[1]),
                actor=str(r[2]),
                action=str(r[3]),
                target=str(r[4]),
                outcome=str(r[5]),
                details=dict(_loads_strict(str(r[6]))),
                prev_hash=str(r[7]),
                entry_hash=str(r[8]),
                signature=str(r[9]) if r[9] is not None else None,
            )
            for r in rows
        ]
        if desc:
            events.reverse()
        return tuple(events)

    def verify_audit(self, *, keyring: Keyring | None = None, checkpoint: AuditCheckpoint | None = None) -> AuditVerificationResult:
        check_keyring = self.reload_keyring() if keyring is None else keyring
        try:
            events = self.query_audit()
        except Exception as exc:
            return AuditVerificationResult(False, 0, 0, f"failed to load audit records: {exc}", 0)
        return verify_events(events, keyring=check_keyring, checkpoint=checkpoint)

    def checkpoint_audit(self) -> AuditCheckpoint:
        events = self.query_audit(limit=1)
        if not events:
            return AuditCheckpoint(seq=0, entry_hash=GENESIS_HASH, timestamp=time.time())
        last = events[-1]
        return AuditCheckpoint(
            seq=last.seq,
            entry_hash=last.entry_hash,
            timestamp=last.timestamp,
            signature=compute_audit_signature(last.entry_hash, self._keyring),
        )

    def acquire_lease(
        self,
        grant_id: str,
        max_streams: int | None,
        owner_instance: str,
        expires_at: float | None = None,
    ) -> bool:
        now = time.time()
        lease_id = f"lease_{random_token(8)}"
        with self.write_tx() as cur:
            cur.execute(
                "DELETE FROM grant_leases WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )
            row = cur.execute("SELECT COUNT(*) FROM grant_leases WHERE grant_id = ?", (grant_id,)).fetchone()
            current = int(row[0]) if row is not None else 0
            if max_streams is not None and current >= max_streams:
                return False
            cur.execute(
                """
                INSERT INTO grant_leases (lease_id, grant_id, owner_instance, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (lease_id, grant_id, owner_instance, expires_at, now),
            )
            return True

    def release_lease(self, grant_id: str, owner_instance: str) -> None:
        with self.write_tx() as cur:
            row = cur.execute(
                "SELECT lease_id FROM grant_leases WHERE grant_id = ? AND owner_instance = ? ORDER BY created_at DESC LIMIT 1",
                (grant_id, owner_instance),
            ).fetchone()
            if row is not None:
                cur.execute("DELETE FROM grant_leases WHERE lease_id = ?", (str(row[0]),))

    def active_lease_count(self, grant_id: str) -> int:
        now = time.time()
        with self.read_tx() as cur:
            row = cur.execute(
                "SELECT COUNT(*) FROM grant_leases WHERE grant_id = ? AND (expires_at IS NULL OR expires_at > ?)",
                (grant_id, now),
            ).fetchone()
            return int(row[0]) if row is not None else 0

    def upsert_device(self, cur: sqlite3.Cursor, dev: DeviceRecord) -> None:
        grace_fp = dev.previous_binding.cert_sha256 if dev.previous_binding else None
        grace_exp = dev.previous_binding.expires_at if dev.previous_binding else None
        cur.execute(
            """
            INSERT OR REPLACE INTO devices
                (device_id, role, active_fp, grace_fp, grace_expires_at, revoked_at, revision, data_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dev.device_id,
                dev.role,
                dev.active_binding.cert_sha256,
                grace_fp,
                grace_exp,
                dev.revoked_at,
                dev.revision,
                _dumps_compact(dev.to_dict()),
            ),
        )

    def get_device(self, device_id: str) -> DeviceRecord | None:
        with self.read_tx() as cur:
            row = cur.execute("SELECT data_json FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            return DeviceRecord.from_dict(_loads_strict(str(row[0]))) if row is not None else None

    def list_devices(self, *, cur: sqlite3.Cursor | None = None) -> list[DeviceRecord]:
        if cur is not None:
            rows = cur.execute("SELECT data_json FROM devices ORDER BY device_id ASC").fetchall()
            return [DeviceRecord.from_dict(_loads_strict(str(r[0]))) for r in rows]
        with self.read_tx() as rcur:
            rows = rcur.execute("SELECT data_json FROM devices ORDER BY device_id ASC").fetchall()
            return [DeviceRecord.from_dict(_loads_strict(str(r[0]))) for r in rows]

    def upsert_resource(self, cur: sqlite3.Cursor, res: Resource) -> None:
        uri = res.reference.uri
        cur.execute(
            """
            INSERT OR REPLACE INTO resources (uri, owner_device_id, name, revoked_at, data_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (uri, res.owner_device_id, res.name, res.revoked_at, _dumps_compact(res.to_dict())),
        )
        cur.execute(
            """
            INSERT INTO resource_history (uri, revision, revision_digest, data_json)
            VALUES (?, ?, ?, ?)
            """,
            (uri, res.revision, res.revision_digest, _dumps_compact(res.to_dict())),
        )

    def get_resource(self, uri: str) -> Resource | None:
        with self.read_tx() as cur:
            row = cur.execute("SELECT data_json FROM resources WHERE uri = ?", (uri,)).fetchone()
            return Resource.from_dict(_loads_strict(str(row[0]))) if row is not None else None

    def list_resources(self, *, cur: sqlite3.Cursor | None = None) -> list[Resource]:
        if cur is not None:
            rows = cur.execute("SELECT data_json FROM resources ORDER BY uri ASC").fetchall()
            return [Resource.from_dict(_loads_strict(str(r[0]))) for r in rows]
        with self.read_tx() as rcur:
            rows = rcur.execute("SELECT data_json FROM resources ORDER BY uri ASC").fetchall()
            return [Resource.from_dict(_loads_strict(str(r[0]))) for r in rows]

    def list_resource_history(self, uri: str) -> tuple[Resource, ...]:
        with self.read_tx() as cur:
            rows = cur.execute(
                "SELECT data_json FROM resource_history WHERE uri = ? ORDER BY revision ASC", (uri,)
            ).fetchall()
            return tuple(Resource.from_dict(_loads_strict(str(r[0]))) for r in rows)

    def get_historical_resource(self, uri: str, revision_digest: str) -> Resource | None:
        with self.read_tx() as cur:
            row = cur.execute(
                "SELECT data_json FROM resource_history WHERE uri = ? AND revision_digest = ? LIMIT 1",
                (uri, revision_digest),
            ).fetchone()
            return Resource.from_dict(_loads_strict(str(row[0]))) if row is not None else None

    def upsert_grant(self, cur: sqlite3.Cursor, grant: AccessGrant) -> None:
        cur.execute(
            """
            INSERT OR REPLACE INTO grants
                (grant_id, subject_device_id, resource_uri, expires_at, revoked_at, data_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                grant.grant_id,
                grant.subject_device_id,
                grant.resource_ref.unpinned.uri,
                grant.expires_at,
                grant.revoked_at,
                _dumps_compact(grant.to_dict()),
            ),
        )

    def get_grant(self, grant_id: str) -> AccessGrant | None:
        with self.read_tx() as cur:
            row = cur.execute("SELECT data_json FROM grants WHERE grant_id = ?", (grant_id,)).fetchone()
            return AccessGrant.from_dict(_loads_strict(str(row[0]))) if row is not None else None

    def list_grants(self, *, subject_device_id: str | None = None) -> list[AccessGrant]:
        with self.read_tx() as cur:
            if subject_device_id is not None:
                rows = cur.execute(
                    "SELECT data_json FROM grants WHERE subject_device_id = ? ORDER BY grant_id ASC",
                    (subject_device_id,),
                ).fetchall()
            else:
                rows = cur.execute("SELECT data_json FROM grants ORDER BY grant_id ASC").fetchall()
            return [AccessGrant.from_dict(_loads_strict(str(r[0]))) for r in rows]

    def upsert_session(self, cur: sqlite3.Cursor, sess: RegisteredSession) -> None:
        cur.execute(
            """
            INSERT OR REPLACE INTO sessions
                (session_id, client_peer, host_peer, expires_at, revoked_at, data_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                sess.grant.session_id,
                sess.grant.client_peer,
                sess.grant.host_peer,
                sess.expires_at,
                sess.revoked_at,
                _dumps_compact(sess.to_dict()),
            ),
        )

    def get_session(self, session_id: str) -> RegisteredSession | None:
        with self.read_tx() as cur:
            row = cur.execute("SELECT data_json FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return RegisteredSession.from_dict(_loads_strict(str(row[0]))) if row is not None else None

    def list_sessions(self) -> list[RegisteredSession]:
        with self.read_tx() as cur:
            rows = cur.execute("SELECT data_json FROM sessions ORDER BY session_id ASC").fetchall()
            return [RegisteredSession.from_dict(_loads_strict(str(r[0]))) for r in rows]
