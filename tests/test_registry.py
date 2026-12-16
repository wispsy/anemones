"""Unit tests for DeviceRegistry persistence, enrollment, rotation, revocation, and tokens."""

from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import time
import unittest

from anemones.registry import DeviceRegistry
from anemones.resources import parse_resource_reference
from cert_fixtures import generate_device_cert


class RegistryTests(unittest.TestCase):
    def test_persistent_enrollment_replay_prevention_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as td, ExitStack() as registries:
            tmp = Path(td)
            state_dir = tmp / "state"
            host_cert, _ = generate_device_cert(tmp, "host-a")
            client_cert, _ = generate_device_cert(tmp, "client-a")
            host_pem = host_cert.read_text(encoding="utf-8")
            client_pem = client_cert.read_text(encoding="utf-8")

            reg = registries.enter_context(DeviceRegistry(state_dir=state_dir))
            tok_host = reg.create_enrollment_token("host-a", role="host")
            tok_client = reg.create_enrollment_token("client-a", role="client")

            host_rec = reg.enroll_device(tok_host, host_pem)
            self.assertEqual(host_rec.role, "host")
            # Replaying the single-use token must fail.
            with self.assertRaises(PermissionError):
                reg.enroll_device(tok_host, host_pem)

            # Rotate control key before client consumes tok_client — old key remains valid via kid!
            k2 = reg.rotate_control_key()
            self.assertEqual(k2, "k2")
            reg.enroll_device(tok_client, client_pem)

            # Register resource, grant access, register session, and persist across fresh load.
            res = reg.register_resource(
                resource_id="notes-1",
                name="notes",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=9001,
                description="Shared notes",
            )
            grant = reg.grant_access(
                subject_device_id="client-a",
                resource_ref=res.reference,
                actions=("discover", "connect"),
            )
            reg.register_session("s1", "client-a", "host-a")

            if os.name == "posix":
                self.assertEqual(state_dir.stat().st_mode & 0o777, 0o700)
                self.assertEqual((state_dir / "keyring.json").stat().st_mode & 0o777, 0o600)
                self.assertEqual((state_dir / "registry.sqlite3").stat().st_mode & 0o777, 0o600)

            reloaded = registries.enter_context(DeviceRegistry(state_dir=state_dir))
            self.assertEqual(set(reloaded.trusted_peers()), {"host-a", "client-a"})
            self.assertEqual(len(reloaded.discover_resources("client-a")), 1)
            authorized = reloaded.authorize_access("client-a", "notes", host_device_id="host-a")
            self.assertIsNotNone(authorized)
            self.assertEqual(authorized[1].grant_id, grant.grant_id)
            audit_res = reloaded.verify_audit_log()
            self.assertTrue(audit_res.ok, audit_res.error)

    def test_certificate_rotation_resource_rebinding_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h1_cert, _ = generate_device_cert(tmp, "host-a-1")
            h2_cert, _ = generate_device_cert(tmp, "host-a-2")
            hb_cert, _ = generate_device_cert(tmp, "host-b")
            c_cert, _ = generate_device_cert(tmp, "client-a")

            reg = DeviceRegistry()
            reg.register_device("host-a", h1_cert.read_text(encoding="utf-8"), role="host")
            reg.register_device("host-b", hb_cert.read_text(encoding="utf-8"), role="host")
            reg.register_device("client-a", c_cert.read_text(encoding="utf-8"), role="client")

            res1 = reg.register_resource(
                resource_id="app-res",
                name="app",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=8080,
            )
            grant = reg.grant_access(subject_device_id="client-a", resource_ref=res1.reference)

            # Rotate host-a certificate with grace period: both certs match under host-a.
            h1_fp = reg.get_device("host-a").active_binding.cert_sha256  # type: ignore[union-attr]
            reg.rotate_device_certificate("host-a", h2_cert.read_text(encoding="utf-8"), grace_seconds=60.0)
            h2_fp = reg.get_device("host-a").active_binding.cert_sha256  # type: ignore[union-attr]
            peer = reg.trusted_peers()["host-a"]
            self.assertTrue(peer.matches_fingerprint(h2_fp))
            self.assertTrue(peer.matches_fingerprint(h1_fp))

            # Completing rotation immediately drops the old cert binding.
            reg.complete_rotation("host-a")
            peer_after = reg.trusted_peers()["host-a"]
            self.assertTrue(peer_after.matches_fingerprint(h2_fp))
            self.assertFalse(peer_after.matches_fingerprint(h1_fp))

            # Rebind resource to host-b: stable ResourceReference and grant remain valid.
            res2 = reg.rebind_resource(
                res1.reference,
                owner_device_id="host-b",
                target_host="10.1.2.3",
                target_port=9090,
            )
            self.assertEqual(res2.reference, res1.reference)
            self.assertEqual(res2.predecessor_digest, res1.revision_digest)
            auth = reg.authorize_access("client-a", parse_resource_reference(res1.reference.uri), record_audit=True)
            self.assertIsNotNone(auth)
            self.assertEqual(auth[0].owner_device_id, "host-b")
            self.assertEqual(auth[0].target_port, 9090)

            # Revoke grant: discovery and authorization deny immediately.
            events: list[tuple[str, str, str]] = []
            reg.subscribe_revocations(lambda k, t, r: events.append((k, t, r)))
            reg.revoke_grant(grant.grant_id, reason="expired_review")
            self.assertEqual(events[-1], ("grant", grant.grant_id, "expired_review"))
            self.assertEqual(reg.discover_resources("client-a"), ())
            self.assertIsNone(reg.authorize_access("client-a", res1.reference, record_audit=True))

    def test_gateway_jwt_admission_and_channel_authorization_on_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hc, _ = generate_device_cert(tmp, "host-a")
            cc, _ = generate_device_cert(tmp, "client-a")
            reg = DeviceRegistry()
            reg.register_device("host-a", hc.read_text(encoding="utf-8"), role="host")
            reg.register_device("client-a", cc.read_text(encoding="utf-8"), role="client")
            reg.register_session("s1", "client-a", "host-a")

            tok = reg.issue_gateway_token("client-a", "s1", ttl_seconds=120)
            claims = reg.verify_gateway_token(tok, session_id="s1")
            self.assertIsNotNone(claims)
            self.assertEqual(claims.device_id, "client-a")

            # Rotate signing key and confirm prior token still validates while new token uses k2.
            reg.rotate_control_key()
            self.assertIsNotNone(reg.verify_gateway_token(tok, session_id="s1"))
            host_tok = reg.issue_gateway_token("host-a", "s1", ttl_seconds=120)
            host_claims = reg.verify_gateway_token(host_tok, session_id="s1")
            self.assertIsNotNone(host_claims)
            self.assertEqual(host_claims.key_id, "k2")

            self.assertTrue(reg.authorize_gateway_channel("client-a", "publish", "anem.s1.c2h"))
            self.assertFalse(reg.authorize_gateway_channel("client-a", "publish", "anem.s1.h2c"))
            self.assertTrue(reg.authorize_gateway_channel("host-a", "subscribe", "anem.s1.c2h"))

            # Revoking client-a immediately invalidates both token verification and channel ops.
            reg.revoke_device("client-a", reason="stolen_laptop")
            self.assertIsNone(reg.verify_gateway_token(tok))
            self.assertFalse(reg.authorize_gateway_channel("client-a", "publish", "anem.s1.c2h"))
            self.assertNotIn("client-a", reg.trusted_peers())
            self.assertEqual(reg.active_sessions(), {})

    def test_grant_ttl_expiration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hc, _ = generate_device_cert(tmp, "host-a")
            cc, _ = generate_device_cert(tmp, "client-a")
            reg = DeviceRegistry()
            now = time.time()
            reg.register_device("host-a", hc.read_text(encoding="utf-8"), role="host", now=now)
            reg.register_device("client-a", cc.read_text(encoding="utf-8"), role="client", now=now)
            res = reg.register_resource(
                resource_id="db-1",
                name="db",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=5432,
                now=now,
            )
            reg.grant_access(subject_device_id="client-a", resource_ref=res.reference, ttl_seconds=30.0, now=now)
            self.assertIsNotNone(reg.authorize_access("client-a", "db", now=now + 10.0))
            self.assertIsNone(reg.authorize_access("client-a", "db", now=now + 31.0))


if __name__ == "__main__":
    unittest.main()
