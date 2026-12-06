"""Unit tests for v0.3.0 resource references, grace cert bindings, and tamper-evident audit logs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from auth_crypto import Keyring, random_bytes

from anemones.audit import AuditIntegrityError, AuditLog
from anemones.identity import CertBinding, PeerIdentity, build_mtls_context, pem_cert_fingerprint
from anemones.resources import (
    AccessGrant,
    Resource,
    ResourceReference,
    parse_resource_reference,
)
from cert_fixtures import generate_device_cert


class ResourcesAndAuditTests(unittest.TestCase):
    def test_resource_reference_parsing_and_digest_lineage(self) -> None:
        r1 = Resource(
            resource_id="notes-svc",
            name="notes",
            owner_device_id="host-a",
            target_host="127.0.0.1",
            target_port=9001,
            description="Host notes endpoint",
        )
        r2 = Resource(
            resource_id="notes-svc",
            name="notes",
            owner_device_id="host-b",
            target_host="10.0.0.12",
            target_port=9443,
            revision=2,
            predecessor_digest=r1.revision_digest,
            description="Host notes endpoint",
        )
        # Unpinned references match across rebinding to new host/address.
        self.assertEqual(r1.reference, r2.reference)
        self.assertEqual(str(r1.reference), "anemref://anemones/notes-svc")
        self.assertEqual(parse_resource_reference("notes-svc"), r1.reference)
        self.assertEqual(parse_resource_reference(r2.pinned_reference.uri), r2.pinned_reference)
        self.assertNotEqual(r1.content_digest, r2.content_digest)
        self.assertEqual(r2.predecessor_digest, r1.revision_digest)

        # Descriptor must never leak internal host/port target details.
        desc = r2.to_descriptor().to_dict()
        self.assertNotIn("target_host", desc)
        self.assertNotIn("target_port", desc)
        self.assertEqual(desc["reference"], "anemref://anemones/notes-svc")

    def test_access_grant_constraints_expiry_and_revocation(self) -> None:
        ref = ResourceReference("echo-svc")
        now = 1_700_000_000.0
        grant = AccessGrant(
            grant_id="g-1",
            subject_device_id="client-a",
            resource_ref=ref,
            actions=frozenset({"connect"}),
            issued_at=now - 10,
            expires_at=now + 60,
            max_streams=4,
        )
        self.assertTrue(grant.allows("connect", now=now))
        self.assertFalse(grant.allows("discover", now=now))
        self.assertFalse(grant.allows("connect", now=now + 60))

        revoked = AccessGrant.from_dict({**grant.to_dict(), "revoked_at": now, "revoked_reason": "compromised"})
        self.assertFalse(revoked.is_active(now=now))
        self.assertFalse(revoked.allows("connect", now=now))

        with self.assertRaises(ValueError):
            AccessGrant(grant_id="g-bad", subject_device_id="client-a", resource_ref=ref, actions=frozenset({"admin"}))

    def test_peer_identity_grace_cert_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            new_cert, new_key = generate_device_cert(tmp, "dev-new")
            old_cert, _ = generate_device_cert(tmp, "dev-old")
            new_pem = new_cert.read_text(encoding="utf-8")
            old_pem = old_cert.read_text(encoding="utf-8")
            now = time.time()

            active_grace = CertBinding(
                cert_sha256=pem_cert_fingerprint(old_pem),
                cert_pem=old_pem,
                activated_at=now - 60,
                expires_at=now + 120,
            )
            expired_grace = CertBinding(
                cert_sha256=pem_cert_fingerprint(old_pem),
                cert_pem=old_pem,
                activated_at=now - 120,
                expires_at=now - 10,
            )
            peer = PeerIdentity(
                device_id="dev-a",
                cert_sha256=pem_cert_fingerprint(new_pem),
                cert_pem=new_pem,
                alternate_fingerprints=(active_grace,),
            )
            self.assertTrue(peer.matches_fingerprint(pem_cert_fingerprint(new_pem), now=now))
            self.assertTrue(peer.matches_fingerprint(pem_cert_fingerprint(old_pem), now=now))
            self.assertEqual(len(peer.valid_cert_pems(now=now)), 2)

            ctx = build_mtls_context(
                server_side=True,
                certfile=new_cert,
                keyfile=new_key,
                trusted_peers=(peer,),
            )
            self.assertIsNotNone(ctx)

            peer_expired = PeerIdentity(
                device_id="dev-a",
                cert_sha256=pem_cert_fingerprint(new_pem),
                cert_pem=new_pem,
                alternate_fingerprints=(expired_grace,),
            )
            self.assertFalse(peer_expired.matches_fingerprint(pem_cert_fingerprint(old_pem), now=now))
            self.assertEqual(len(peer_expired.valid_cert_pems(now=now)), 1)

    def test_audit_log_hmac_chain_key_rotation_and_tamper_detection(self) -> None:
        k1 = random_bytes(32)
        k2 = random_bytes(32)
        ring_v1 = Keyring(active_id="k1", keys={"k1": k1})
        ring_v2 = Keyring(active_id="k2", keys={"k1": k1, "k2": k2})

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            log = AuditLog(path=log_path, keyring=ring_v1)
            ev1 = log.append(actor="admin", action="device.enrolled", target="host-a", details={"rev": 1})
            self.assertEqual(ev1.seq, 1)
            self.assertTrue(ev1.signature and ev1.signature.startswith("k1:"))

            # Reopen after Keyring rotation to k2 and append second event.
            log2 = AuditLog(path=log_path, keyring=ring_v2)
            ev2 = log2.append(actor="admin", action="grant.created", target="g-1", details={"resource": "notes"})
            self.assertEqual(ev2.seq, 2)
            self.assertEqual(ev2.prev_hash, ev1.entry_hash)
            self.assertTrue(ev2.signature and ev2.signature.startswith("k2:"))

            res = AuditLog.verify_file(log_path, keyring=ring_v2)
            self.assertTrue(res.ok, res.error)
            self.assertEqual(res.event_count, 2)
            self.assertEqual(res.verified_signatures, 2)
            self.assertEqual(len(log2.query(actor="admin", action="grant.created")), 1)
            if os.name == "posix":
                self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)

            # Tamper with event 1 details without updating hash/HMAC.
            lines = log_path.read_text(encoding="utf-8").splitlines()
            obj = json.loads(lines[0])
            obj["target"] = "evil-host"
            lines[0] = json.dumps(obj)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            bad = AuditLog.verify_file(log_path, keyring=ring_v2)
            self.assertFalse(bad.ok)
            with self.assertRaises(AuditIntegrityError):
                AuditLog(path=log_path, keyring=ring_v2)


if __name__ == "__main__":
    unittest.main()
