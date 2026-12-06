"""Unit and WSS tests covering all v0.3.1 control-plane correctness findings."""

from __future__ import annotations

import asyncio
from pathlib import Path
import ssl
import tempfile
import unittest

from anemones.agent import HostAgent
from anemones.audit import AuditLog, verify_events
from anemones.client import ForwardClient
from anemones.errors import StreamLimitError, StreamResetError
from anemones.gateway_client import GatewayCommandError, SGW1Client
from anemones.identity import VersionedTLSContextProvider, build_mtls_context
from anemones.registry import DeviceRegistry
from anemones.server import GatewayServer, GatewayServerConfig, SessionGrant
from cert_fixtures import generate_device_cert, generate_server_cert


async def _start_echo_server(*, accept_delay: float = 0.0) -> tuple[asyncio.Server, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if accept_delay > 0:
                await asyncio.sleep(accept_delay)
            while chunk := await reader.read(8192):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, int(srv.sockets[0].getsockname()[1])


class V031CorrectnessTests(unittest.IsolatedAsyncioTestCase):
    def test_audit_present_vs_verified_signatures_and_checkpoint_truncation(self) -> None:
        reg = DeviceRegistry()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hc, _ = generate_device_cert(tmp, "host-a")
            reg.register_device("host-a", hc.read_text(encoding="utf-8"), role="host")
            res1 = reg.register_resource(
                resource_id="notes-1",
                name="notes",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=9001,
            )
            res2 = reg.rebind_resource(res1.reference, target_port=9002)

            # History retains rev 1 and rev 2.
            hist = reg.list_resource_history(res1.reference)
            self.assertEqual([r.revision for r in hist], [1, 2])
            self.assertEqual(
                reg.resolve_resource(res1.pinned_reference, include_history=True),
                res1,
            )
            self.assertEqual(reg.resolve_resource(res2.pinned_reference), res2)

            # Without keyring, present_signatures != verified_signatures (must report 0 verified).
            events = reg.query_audit()
            no_key_res = verify_events(events, keyring=None)
            self.assertTrue(no_key_res.ok)
            self.assertEqual(no_key_res.present_signatures, len(events))
            self.assertEqual(no_key_res.verified_signatures, 0)

            with_key_res = reg.verify_audit_log()
            self.assertTrue(with_key_res.ok)
            self.assertEqual(with_key_res.verified_signatures, len(events))

            # Checkpoint detects tail truncation if latest event disappears.
            cp = reg.audit_log.checkpoint()
            self.assertEqual(cp.seq, len(events))
            trunc_res = verify_events(events[:-1], keyring=reg.keyring, checkpoint=cp)
            self.assertFalse(trunc_res.ok)
            self.assertIn("truncated", trunc_res.error or "")

    def test_unique_fingerprint_and_explicit_host_id_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shared_cert, shared_key = generate_device_cert(tmp, "shared")
            shared_pem = shared_cert.read_text(encoding="utf-8")
            reg = DeviceRegistry()
            reg.register_device("host-a", shared_pem, role="host")
            with self.assertRaises(ValueError):
                reg.register_device("client-b", shared_pem, role="client")

            ssl_ctx = build_mtls_context(
                server_side=True,
                certfile=shared_cert,
                keyfile=shared_key,
                trusted_peers=(reg.trusted_peers()["host-a"],),
            )
            with self.assertRaises(ValueError):
                HostAgent(
                    gateway_url="wss://127.0.0.1:8443/",
                    host_ssl_context=ssl_ctx,
                    registry=reg,
                )

    async def test_gateway_jwt_scope_static_override_block_and_edge_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_cert, srv_key = generate_server_cert(tmp)
            hc, _ = generate_device_cert(tmp, "host-a")
            cc, _ = generate_device_cert(tmp, "client-a")

            reg = DeviceRegistry()
            reg.register_device("host-a", hc.read_text(encoding="utf-8"), role="host")
            reg.register_device("client-a", cc.read_text(encoding="utf-8"), role="client")
            reg.register_session("s1", "client-a", "host-a")
            reg.register_session("s2", "client-a", "host-a")

            verifier = reg.export_jwt_verifier()
            gw_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            gw_ssl.load_cert_chain(srv_cert, srv_key)
            gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))

            # Supply BOTH static sessions/tokens AND edge token_verifier + registry revocation guard.
            cfg = GatewayServerConfig(
                tokens={"static-client": "client-a"},
                sessions={
                    "s1": SessionGrant("s1", "client-a", "host-a"),
                    "s2": SessionGrant("s2", "client-a", "host-a"),
                },
                registry=reg,
                token_verifier=verifier,
            )
            async with GatewayServer(cfg, ssl_context=gw_ssl) as gw:
                url = f"wss://127.0.0.1:{gw.address[1]}/"
                # JWT scoped strictly to s1 MUST NOT publish/subscribe on s2!
                jwt_s1 = reg.issue_gateway_token("client-a", "s1", ttl_seconds=60)
                sgw = await SGW1Client.connect(
                    url,
                    ssl_context=gw_client_ssl,
                    headers={"Authorization": f"Bearer {jwt_s1}"},
                )
                try:
                    await sgw.publish("anem.s1.c2h", b"ok")
                    with self.assertRaises(GatewayCommandError):
                        await sgw.publish("anem.s2.c2h", b"cross-session-denied")
                finally:
                    await sgw.close()

                # Static token works initially, then fails once revoked on registry (no override!).
                static_gw = await SGW1Client.connect(
                    url,
                    ssl_context=gw_client_ssl,
                    headers={"Authorization": "Bearer static-client"},
                )
                try:
                    await static_gw.publish("anem.s1.c2h", b"before-revoke")
                    reg.revoke_device("client-a", reason="revoked")
                    with self.assertRaises(GatewayCommandError):
                        await static_gw.publish("anem.s1.c2h", b"after-revoke")
                finally:
                    await static_gw.close()

    async def test_cross_session_grant_limit_ttl_expiry_and_versioned_tls_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            c1_cert, c1_key = generate_device_cert(tmp, "client-a-1")
            c2_cert, c2_key = generate_device_cert(tmp, "client-a-2")

            echo_srv, echo_port = await _start_echo_server()
            reg = DeviceRegistry()
            reg.register_device("host-a", host_cert.read_text(encoding="utf-8"), role="host")
            reg.register_device("client-a", c1_cert.read_text(encoding="utf-8"), role="client")
            res = reg.register_resource(
                resource_id="echo-1",
                name="echo",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=echo_port,
            )
            # Grant max_streams=1 with a short TTL of 0.45s across sessions s1 and s2!
            reg.grant_access(
                subject_device_id="client-a",
                resource_ref=res.reference,
                max_streams=1,
                ttl_seconds=0.45,
            )
            reg.register_session("s1", "client-a", "host-a")
            reg.register_session("s2", "client-a", "host-a")

            host_tls_provider = VersionedTLSContextProvider(
                server_side=True,
                certfile=host_cert,
                keyfile=host_key,
                peers_provider=lambda: tuple(reg.trusted_peers(role="client").values()),
            )
            client_tls_provider = VersionedTLSContextProvider(
                server_side=False,
                certfile=c1_cert,
                keyfile=c1_key,
                peers_provider=lambda: tuple(reg.trusted_peers(role="host").values()),
            )
            gw_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            gw_ssl.load_cert_chain(srv_cert, srv_key)
            gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))

            gw = GatewayServer(GatewayServerConfig(registry=reg), ssl_context=gw_ssl)
            _, gw_port = await gw.start()
            url = f"wss://127.0.0.1:{gw_port}/"

            stop_agents = asyncio.Event()
            agent1 = HostAgent(
                gateway_url=url,
                registry=reg,
                host_device_id="host-a",
                tls_context_provider=host_tls_provider,
                gateway_ssl_context=gw_client_ssl,
                heartbeat_interval=None,
            )
            agent2 = HostAgent(
                gateway_url=url,
                registry=reg,
                host_device_id="host-a",
                tls_context_provider=host_tls_provider,
                gateway_ssl_context=gw_client_ssl,
                heartbeat_interval=None,
            )
            a1_task = asyncio.create_task(agent1.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agents))
            a2_task = asyncio.create_task(agent2.serve_forever("s2", expected_client_id="client-a", stop_event=stop_agents))

            c1 = ForwardClient(
                gateway_url=url,
                session_id="s1",
                expected_host_id="host-a",
                registry=reg,
                client_device_id="client-a",
                tls_context_provider=client_tls_provider,
                gateway_ssl_context=gw_client_ssl,
                auto_reconnect=False,
                heartbeat_interval=None,
            )
            c2 = ForwardClient(
                gateway_url=url,
                session_id="s2",
                expected_host_id="host-a",
                registry=reg,
                client_device_id="client-a",
                tls_context_provider=client_tls_provider,
                gateway_ssl_context=gw_client_ssl,
                auto_reconnect=False,
                heartbeat_interval=None,
            )
            try:
                await c1.start()
                await c2.start()

                st1 = await c1.open_stream("echo")
                # Opening across a SEPARATE session s2 must hit the cross-session grant max_streams=1 limit!
                with self.assertRaises(StreamLimitError):
                    await c2.open_stream("echo")

                # Wait past grant TTL (0.45s): active stream st1 must expire and reset cleanly!
                await st1.send_data(b"ping")
                self.assertEqual(await st1.recv_data(timeout=2.0), b"ping")
                with self.assertRaises(StreamResetError):
                    while await st1.recv_data(timeout=2.0):
                        pass

                # Now grant a fresh long-lived access and rotate client-a cert without recreating HostAgents!
                reg.grant_access(subject_device_id="client-a", resource_ref=res.reference)
                initial_version = host_tls_provider.version
                reg.rotate_device_certificate("client-a", c2_cert.read_text(encoding="utf-8"), grace_seconds=60.0)
                c3_provider = VersionedTLSContextProvider(
                    server_side=False,
                    certfile=c2_cert,
                    keyfile=c2_key,
                    peers_provider=lambda: tuple(reg.trusted_peers(role="host").values()),
                )
                await c1.close()
                c1_rotated = ForwardClient(
                    gateway_url=url,
                    session_id="s1",
                    expected_host_id="host-a",
                    registry=reg,
                    client_device_id="client-a",
                    tls_context_provider=c3_provider,
                    gateway_ssl_context=gw_client_ssl,
                    auto_reconnect=False,
                    heartbeat_interval=None,
                )
                try:
                    await c1_rotated.start()
                    self.assertGreater(host_tls_provider.version, initial_version)
                    st2 = await c1_rotated.open_stream("echo")
                    await st2.send_data(b"after-rotation")
                    await st2.close_write()
                    self.assertEqual(await st2.recv_data(timeout=2.0), b"after-rotation")
                finally:
                    await c1_rotated.close()
            finally:
                stop_agents.set()
                await c1.close()
                await c2.close()
                await gw.close()
                await asyncio.gather(a1_task, a2_task, return_exceptions=True)
                echo_srv.close()
                await echo_srv.wait_closed()


if __name__ == "__main__":
    unittest.main()
