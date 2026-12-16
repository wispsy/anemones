"""End-to-end WSS + mTLS control-plane tests for v0.3.0 registry, discovery, rotation, and revocation."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
from pathlib import Path
import ssl
import tempfile
import unittest

from anemones.agent import HostAgent
from anemones.cli import build_parser, main as cli_main
from anemones.client import ForwardClient
from anemones.errors import ExportDeniedError, StreamLimitError
from anemones.identity import build_mtls_context
from anemones.registry import DeviceRegistry
from anemones.server import GatewayServer, GatewayServerConfig
from cert_fixtures import generate_device_cert, generate_server_cert


async def _start_echo_server() -> tuple[asyncio.Server, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while chunk := await reader.read(8192):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, int(srv.sockets[0].getsockname()[1])


class ControlPlaneWSSTests(unittest.IsolatedAsyncioTestCase):
    async def test_enrollment_jwt_discovery_grant_and_device_revocation_over_wss(self) -> None:
        with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as registries:
            tmp = Path(td)
            state_dir = tmp / "registry"
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            client_cert, client_key = generate_device_cert(tmp, "client-a")

            echo_srv, echo_port = await _start_echo_server()
            reg = registries.enter_context(DeviceRegistry(state_dir=state_dir))
            tok_host = reg.create_enrollment_token("host-a", role="host")
            tok_client = reg.create_enrollment_token("client-a", role="client")
            reg.enroll_device(tok_host, host_cert.read_text(encoding="utf-8"))
            reg.enroll_device(tok_client, client_cert.read_text(encoding="utf-8"))

            echo_res = reg.register_resource(
                resource_id="echo-1",
                name="echo",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=echo_port,
                description="Echo stream service",
            )
            reg.register_resource(
                resource_id="secret-1",
                name="secret",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=echo_port,
                description="Ungranted admin service",
            )
            grant = reg.grant_access(
                subject_device_id="client-a",
                resource_ref=echo_res.reference,
                actions=("discover", "connect"),
                max_streams=1,
            )
            reg.register_session("s1", "client-a", "host-a")

            gw_server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            gw_server_ssl.load_cert_chain(srv_cert, srv_key)
            gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))

            peers = reg.trusted_peers()
            host_mtls = build_mtls_context(
                server_side=True,
                certfile=host_cert,
                keyfile=host_key,
                trusted_peers=(peers["client-a"],),
            )
            client_mtls = build_mtls_context(
                server_side=False,
                certfile=client_cert,
                keyfile=client_key,
                trusted_peers=(peers["host-a"],),
            )

            gw = GatewayServer(GatewayServerConfig(registry=reg), ssl_context=gw_server_ssl)
            _, gw_port = await gw.start()
            gw_url = f"wss://127.0.0.1:{gw_port}/"

            stop_agent = asyncio.Event()
            agent = HostAgent(
                gateway_url=gw_url,
                host_ssl_context=host_mtls,
                registry=reg,
                host_device_id="host-a",
                gateway_ssl_context=gw_client_ssl,
                heartbeat_interval=2.0,
                heartbeat_timeout=3.0,
            )
            agent_task = asyncio.create_task(
                agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
            )
            client = ForwardClient(
                gateway_url=gw_url,
                session_id="s1",
                client_ssl_context=client_mtls,
                expected_host_id="host-a",
                registry=reg,
                client_device_id="client-a",
                gateway_ssl_context=gw_client_ssl,
                auto_reconnect=False,
                heartbeat_interval=2.0,
                heartbeat_timeout=3.0,
            )
            try:
                await client.start()

                # 1. Discovery over AMX1 returns only granted resources and hides internal targets.
                discovered = await client.discover_resources()
                self.assertEqual([d.name for d in discovered], ["echo"])
                self.assertEqual(discovered[0].reference, "anemref://anemones/echo-1")

                # 2. Ungranted resource is denied without killing the session.
                with self.assertRaises(ExportDeniedError):
                    await client.open_stream("secret")

                # 3. Grant max_streams=1 is enforced, and revoking the grant resets the live stream.
                st1 = await client.open_stream("echo")
                await st1.send_data(b"hello-v03")
                self.assertEqual(await st1.recv_data(timeout=5.0), b"hello-v03")

                with self.assertRaises(StreamLimitError):
                    await client.open_stream("echo")

                reg.revoke_grant(grant.grant_id, reason="access_ended")
                with self.assertRaises(Exception):
                    await st1.recv_data(timeout=2.0)

                # Subsequent stream attempts and discovery now reflect revocation.
                self.assertEqual(await client.discover_resources(), ())
                with self.assertRaises(ExportDeniedError):
                    await client.open_stream("echo")

                # 4. Revoking the device immediately terminates the active MuxSession.
                reg.revoke_device("client-a", reason="stolen_key")
                await asyncio.wait_for(client._mux.wait_closed(), timeout=3.0)  # type: ignore[union-attr]

                # Reload from disk and verify tamper-evident audit log recorded everything cleanly.
                reloaded = registries.enter_context(DeviceRegistry(state_dir=state_dir))
                audit_res = reloaded.verify_audit_log()
                self.assertTrue(audit_res.ok, audit_res.error)
                actions = [ev.action for ev in reloaded.query_audit()]
                self.assertIn("device.enrolled", actions)
                self.assertIn("token.issued", actions)
                self.assertIn("session.admitted", actions)
                self.assertIn("resource.connect", actions)
                self.assertIn("grant.revoked", actions)
                self.assertIn("device.revoked", actions)
            finally:
                stop_agent.set()
                await client.close()
                await gw.close()
                await asyncio.wait_for(agent_task, 5.0)
                echo_srv.close()
                await echo_srv.wait_closed()

    async def test_rotated_device_certificate_connects_within_grace_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            c1_cert, c1_key = generate_device_cert(tmp, "client-a-old")
            c2_cert, c2_key = generate_device_cert(tmp, "client-a-new")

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
            reg.grant_access(subject_device_id="client-a", resource_ref=res.reference)
            reg.register_session("s1", "client-a", "host-a")

            # Rotate client-a to c2 while keeping c1 active in grace period; rebuild host SSL context with trusted peers.
            reg.rotate_device_certificate("client-a", c2_cert.read_text(encoding="utf-8"), grace_seconds=120.0)
            peers = reg.trusted_peers()
            host_mtls = build_mtls_context(
                server_side=True,
                certfile=host_cert,
                keyfile=host_key,
                trusted_peers=(peers["client-a"],),
            )
            client_new_mtls = build_mtls_context(
                server_side=False,
                certfile=c2_cert,
                keyfile=c2_key,
                trusted_peers=(peers["host-a"],),
            )

            gw_server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            gw_server_ssl.load_cert_chain(srv_cert, srv_key)
            gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))

            gw = GatewayServer(GatewayServerConfig(registry=reg), ssl_context=gw_server_ssl)
            _, gw_port = await gw.start()
            gw_url = f"wss://127.0.0.1:{gw_port}/"

            stop_agent = asyncio.Event()
            agent = HostAgent(
                gateway_url=gw_url,
                host_ssl_context=host_mtls,
                registry=reg,
                host_device_id="host-a",
                gateway_ssl_context=gw_client_ssl,
                heartbeat_interval=None,
            )
            agent_task = asyncio.create_task(
                agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
            )
            client = ForwardClient(
                gateway_url=gw_url,
                session_id="s1",
                client_ssl_context=client_new_mtls,
                expected_host_id="host-a",
                registry=reg,
                client_device_id="client-a",
                gateway_ssl_context=gw_client_ssl,
                auto_reconnect=False,
                heartbeat_interval=None,
            )
            try:
                await client.start()
                st = await client.open_stream("echo")
                await st.send_data(b"rotated-ok")
                await st.close_write()
                self.assertEqual(await st.recv_data(timeout=5.0), b"rotated-ok")
            finally:
                stop_agent.set()
                await client.close()
                await gw.close()
                await asyncio.wait_for(agent_task, 5.0)
                echo_srv.close()
                await echo_srv.wait_closed()

    def test_cli_registry_roundtrip_and_audit_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / "state"
            h_cert, _ = generate_device_cert(tmp, "host-a")
            c_cert, _ = generate_device_cert(tmp, "client-a")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["registry", "--state-dir", str(state_dir), "init"]), 0)
                self.assertEqual(
                    cli_main(["registry", "--state-dir", str(state_dir), "register-device", "--device-id", "host-a", "--cert", str(h_cert), "--role", "host"]),
                    0,
                )
            tok_buf = io.StringIO()
            with contextlib.redirect_stdout(tok_buf):
                self.assertEqual(
                    cli_main(["registry", "--state-dir", str(state_dir), "enroll-token", "--device-id", "client-a", "--role", "client"]),
                    0,
                )
            enroll_tok = tok_buf.getvalue().strip()

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli_main(["registry", "--state-dir", str(state_dir), "enroll", "--token", enroll_tok, "--cert", str(c_cert)]),
                    0,
                )
                self.assertEqual(
                    cli_main([
                        "registry",
                        "--state-dir",
                        str(state_dir),
                        "resource-add",
                        "--resource-id",
                        "echo-1",
                        "--name",
                        "echo",
                        "--owner",
                        "host-a",
                        "--target",
                        "127.0.0.1:9001",
                    ]),
                    0,
                )
                self.assertEqual(
                    cli_main([
                        "registry",
                        "--state-dir",
                        str(state_dir),
                        "grant",
                        "--subject",
                        "client-a",
                        "--ref",
                        "anemref://anemones/echo-1",
                    ]),
                    0,
                )
                self.assertEqual(
                    cli_main([
                        "registry",
                        "--state-dir",
                        str(state_dir),
                        "session-add",
                        "--session-id",
                        "s1",
                        "--client",
                        "client-a",
                        "--host",
                        "host-a",
                    ]),
                    0,
                )

            verify_buf = io.StringIO()
            with contextlib.redirect_stdout(verify_buf):
                self.assertEqual(cli_main(["registry", "--state-dir", str(state_dir), "audit-verify"]), 0)
            payload = json.loads(verify_buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertGreaterEqual(payload["event_count"], 5)

            disc_args = build_parser().parse_args([
                "discover",
                "--gateway",
                "wss://127.0.0.1:8443/",
                "--session",
                "s1",
                "--cert",
                str(c_cert),
                "--key",
                str(c_cert),
                "--host-id",
                "host-a",
                "--host-cert",
                str(h_cert),
                "--json",
            ])
            self.assertTrue(disc_args.json)


if __name__ == "__main__":
    unittest.main()
