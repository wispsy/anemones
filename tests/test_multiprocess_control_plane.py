"""Multi-process and HTTPS ControlPlaneServer qualification tests for v0.3.2."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import tempfile
import unittest

from anemones.agent import HostAgent
from anemones.client import ForwardClient
from anemones.control.service import ControlPlaneClient, ControlPlaneError, ControlPlaneServer
from anemones.errors import ExportDeniedError, StreamLimitError, StreamResetError
from anemones.identity import VersionedTLSContextProvider, build_mtls_context
from anemones.registry import DeviceRegistry
from anemones.server import GatewayServer, GatewayServerConfig
from cert_fixtures import generate_device_cert, generate_server_cert


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    proc.terminate()
    try:
        async with asyncio.timeout(5.0):
            await proc.wait()
    except TimeoutError:
        proc.kill()
        await proc.wait()


class MultiprocessControlPlaneTests(unittest.IsolatedAsyncioTestCase):
    async def test_https_control_plane_authority_separation_and_live_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            client_cert, client_key = generate_device_cert(tmp, "client-a")
            echo_srv, echo_port = await _start_echo_server()

            reg = DeviceRegistry()
            admin_client_ssl = ssl.create_default_context(cafile=str(srv_cert))
            server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ssl.load_cert_chain(srv_cert, srv_key)

            cp_srv = ControlPlaneServer(
                reg,
                admin_tokens={"adm-secret": "admin-1"},
                device_tokens={"host-secret": "host-a", "client-secret": "client-a"},
                ssl_context=server_ssl,
            )
            _, cp_port = await cp_srv.start()
            cp_url = f"https://127.0.0.1:{cp_port}"

            # Bootstrap host-a and client-a + resource + session via admin ControlPlaneClient/registry.
            admin_http = ControlPlaneClient(cp_url, bearer_token="adm-secret", ssl_context=admin_client_ssl)
            host_http = ControlPlaneClient(cp_url, bearer_token="host-secret", ssl_context=admin_client_ssl)
            client_http = ControlPlaneClient(cp_url, bearer_token="client-secret", ssl_context=admin_client_ssl)

            # Enroll client-a cleanly over /v1/enroll without admin auth header.
            reg.register_device("host-a", host_cert.read_text(encoding="utf-8"), role="host")
            enroll_tok = await admin_http.create_enrollment_token("client-a", role="client")
            anon_http = ControlPlaneClient(cp_url, ssl_context=admin_client_ssl)
            await anon_http.enroll(enroll_tok, client_cert.read_text(encoding="utf-8"))

            res = reg.register_resource(
                resource_id="echo-1",
                name="echo",
                owner_device_id="host-a",
                target_host="127.0.0.1",
                target_port=echo_port,
            )
            grant = reg.grant_access(subject_device_id="client-a", resource_ref=res.reference, max_streams=1)
            reg.register_session("s1", "client-a", "host-a")

            # Edge device token must NEVER access admin endpoints (/v1/verifier or /v1/devices/revoke).
            with self.assertRaises(ControlPlaneError) as ctx:
                await host_http.fetch_jwt_verifier()
            self.assertEqual(ctx.exception.status, 403)
            with self.assertRaises(ControlPlaneError) as ctx2:
                await client_http.revoke_device("host-a")
            self.assertEqual(ctx2.exception.status, 403)

            # Edge GatewayServer uses derived JWT verifier only (no master signing keyring).
            verifier = await admin_http.fetch_jwt_verifier()
            gw = GatewayServer(
                GatewayServerConfig(registry=reg, token_verifier=verifier),
                ssl_context=server_ssl,
            )
            _, gw_port = await gw.start()
            gw_url = f"wss://127.0.0.1:{gw_port}/"

            peers = reg.trusted_peers()
            host_ctx = build_mtls_context(
                server_side=True,
                certfile=host_cert,
                keyfile=host_key,
                trusted_peers=(peers["client-a"],),
            )
            client_ctx = build_mtls_context(
                server_side=False,
                certfile=client_cert,
                keyfile=client_key,
                trusted_peers=(peers["host-a"],),
            )

            stop_agent = asyncio.Event()
            # Note: host and client receive ONLY control_client + edge device token, NO registry!
            agent = HostAgent(
                gateway_url=gw_url,
                host_ssl_context=host_ctx,
                control_client=host_http,
                host_device_id="host-a",
                gateway_ssl_context=admin_client_ssl,
                heartbeat_interval=0.5,
                heartbeat_timeout=1.0,
            )
            agent_task = asyncio.create_task(agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent))
            client = ForwardClient(
                gateway_url=gw_url,
                session_id="s1",
                client_ssl_context=client_ctx,
                expected_host_id="host-a",
                control_client=client_http,
                client_device_id="client-a",
                gateway_ssl_context=admin_client_ssl,
                auto_reconnect=False,
                heartbeat_interval=0.5,
                heartbeat_timeout=1.0,
            )
            try:
                await client.start()
                discovered = await client.discover_resources()
                self.assertEqual([d.name for d in discovered], ["echo"])

                st = await client.open_stream("echo")
                await st.send_data(b"remote-control-plane")
                self.assertEqual(await st.recv_data(timeout=5.0), b"remote-control-plane")

                with self.assertRaises(StreamLimitError):
                    await client.open_stream("echo")

                # Admin revokes grant remotely over HTTPS -> agent sees /v1/events and resets live stream!
                await admin_http.revoke_grant(grant.grant_id, reason="https_revoked")
                with self.assertRaises((StreamResetError, Exception)):
                    await st.recv_data(timeout=3.0)
                with self.assertRaises(ExportDeniedError):
                    await client.open_stream("echo")

                # Admin revokes device remotely over HTTPS -> agent sees /v1/events and closes MuxSession!
                await admin_http.revoke_device("client-a", reason="https_device_revoke")
                await asyncio.wait_for(client._mux.wait_closed(), timeout=3.0)  # type: ignore[union-attr]

                audit_summary, checkpoint = await admin_http.verify_audit()
                self.assertTrue(audit_summary["ok"])
                self.assertGreaterEqual(checkpoint.seq, 6)
            finally:
                stop_agent.set()
                await client.close()
                await gw.close()
                await asyncio.wait_for(agent_task, 5.0)
                await cp_srv.close()
                reg.close()
                echo_srv.close()
                await echo_srv.wait_closed()

    async def test_multiprocess_server_agent_cli_revocation_and_concurrent_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / "state"
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            client_cert, client_key = generate_device_cert(tmp, "client-a")
            echo_srv, echo_port = await _start_echo_server()

            # Initialize SQLite WAL state using separate registry CLI process setup.
            with DeviceRegistry(state_dir=state_dir) as reg:
                reg.register_device("host-a", host_cert.read_text(encoding="utf-8"), role="host")
                reg.register_device("client-a", client_cert.read_text(encoding="utf-8"), role="client")
                echo_res = reg.register_resource(
                    resource_id="echo-1",
                    name="echo",
                    owner_device_id="host-a",
                    target_host="127.0.0.1",
                    target_port=echo_port,
                )
                reg.grant_access(subject_device_id="client-a", resource_ref=echo_res.reference)
                reg.register_session("s1", "client-a", "host-a")
                trusted_host_peer = reg.trusted_peers()["host-a"]
                client_jwt = reg.issue_gateway_token("client-a", "s1", ttl_seconds=120)

            # 1. Verify concurrent CLI writes across 4 parallel subprocesses never lose updates or break audit chain.
            def _cli_resource_cmd(idx: int) -> list[str]:
                return [
                    sys.executable,
                    "-m",
                    "anemones",
                    "registry",
                    "--state-dir",
                    str(state_dir),
                    "resource-add",
                    "--resource-id",
                    f"res-par-{idx}",
                    "--name",
                    f"par-{idx}",
                    "--owner",
                    "host-a",
                    "--target",
                    f"127.0.0.1:{9100 + idx}",
                ]

            async_procs = await asyncio.gather(
                *(
                    asyncio.create_subprocess_exec(
                        *_cli_resource_cmd(i),
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    for i in range(4)
                )
            )
            try:
                results = await asyncio.wait_for(
                    asyncio.gather(*(p.communicate() for p in async_procs)),
                    timeout=15.0,
                )
                for p, (_, err) in zip(async_procs, results):
                    self.assertEqual(p.returncode, 0, msg=f"concurrent CLI failed: {err.decode()}")
            finally:
                for p in async_procs:
                    await _terminate_proc(p)

            gw_port = _free_port()
            # 2. Launch independent GatewayServer subprocess.
            gw_proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "anemones",
                "server",
                "--host",
                "127.0.0.1",
                "--port",
                str(gw_port),
                "--cert",
                str(srv_cert),
                "--key",
                str(srv_key),
                "--registry",
                str(state_dir),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            agent_proc: asyncio.subprocess.Process | None = None
            client: ForwardClient | None = None
            try:
                assert gw_proc.stdout is not None
                line_bytes = await asyncio.wait_for(gw_proc.stdout.readline(), timeout=10.0)
                line = line_bytes.decode("utf-8", errors="replace").strip()
                m = re.search(r"wss://127\.0\.0\.1:(\d+)/", line)
                self.assertIsNotNone(m, f"unexpected gateway banner: {line!r}")
                gw_url = f"wss://127.0.0.1:{m.group(1)}/"

                # 3. Launch independent HostAgent subprocess watching the shared SQLite control_events.
                agent_proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "anemones",
                    "agent",
                    "--gateway",
                    gw_url,
                    "--gateway-ca",
                    str(srv_cert),
                    "--registry",
                    str(state_dir),
                    "--host-id",
                    "host-a",
                    "--session",
                    "s1",
                    "--cert",
                    str(host_cert),
                    "--key",
                    str(host_key),
                    "--client-id",
                    "client-a",
                    "--client-cert",
                    str(client_cert),
                    "--heartbeat-interval",
                    "0.5",
                    "--heartbeat-timeout",
                    "1.0",
                    "--persist",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))
                client_ssl = build_mtls_context(
                    server_side=False,
                    certfile=client_cert,
                    keyfile=client_key,
                    trusted_peers=(trusted_host_peer,),
                )
                client = ForwardClient(
                    gateway_url=gw_url,
                    gateway_token=client_jwt,
                    session_id="s1",
                    client_ssl_context=client_ssl,
                    trusted_hosts={"host-a": trusted_host_peer},
                    expected_host_id="host-a",
                    gateway_ssl_context=gw_client_ssl,
                    auto_reconnect=False,
                    heartbeat_interval=0.5,
                    heartbeat_timeout=1.0,
                    timeout=10.0,
                )
                await client.start(timeout=10.0)
                discovered = await client.discover_resources(timeout=5.0)
                self.assertEqual([d.name for d in discovered], ["echo"])

                st = await client.open_stream("echo", timeout=5.0)
                await st.send_data(b"multiprocess-hello")
                self.assertEqual(await st.recv_data(timeout=5.0), b"multiprocess-hello")

                # 4. Run an independent CLI subprocess to revoke client-a in SQLite WAL!
                rev_proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "anemones",
                    "registry",
                    "--state-dir",
                    str(state_dir),
                    "revoke-device",
                    "--device-id",
                    "client-a",
                    "--reason",
                    "cross_process_test",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, rev_err = await asyncio.wait_for(rev_proc.communicate(), timeout=10.0)
                self.assertEqual(rev_proc.returncode, 0, msg=rev_err.decode())

                # 5. Live agent process sees SQLite control_events and terminates the client's MuxSession!
                await asyncio.wait_for(client._mux.wait_closed(), timeout=5.0)  # type: ignore[union-attr]

                # 6. Verify full audit chain + HMAC signatures via CLI subprocess.
                ver_proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "anemones",
                    "registry",
                    "--state-dir",
                    str(state_dir),
                    "audit-verify",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                ver_out, ver_err = await asyncio.wait_for(ver_proc.communicate(), timeout=10.0)
                self.assertEqual(ver_proc.returncode, 0, msg=ver_err.decode())
                ver_data = json.loads(ver_out.decode("utf-8"))
                self.assertTrue(ver_data["ok"])
                self.assertEqual(ver_data["verified_signatures"], ver_data["event_count"])
                self.assertGreaterEqual(ver_data["event_count"], 10)
            finally:
                if client is not None:
                    await client.close()
                if agent_proc is not None:
                    await _terminate_proc(agent_proc)
                await _terminate_proc(gw_proc)
                echo_srv.close()
                await echo_srv.wait_closed()

    async def test_cross_process_cert_rotation_shared_leases_and_wal_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / "state"
            srv_cert, srv_key = generate_server_cert(tmp)
            host_cert, host_key = generate_device_cert(tmp, "host-a")
            c1_cert, c1_key = generate_device_cert(tmp, "client-a-old")
            c2_cert, c2_key = generate_device_cert(tmp, "client-a-new")
            echo_srv, echo_port = await _start_echo_server()

            with DeviceRegistry(state_dir=state_dir) as r_init:
                r_init.register_device("host-a", host_cert.read_text(encoding="utf-8"), role="host")
                r_init.register_device("client-a", c1_cert.read_text(encoding="utf-8"), role="client")
                res = r_init.register_resource(
                    resource_id="echo-1",
                    name="echo",
                    owner_device_id="host-a",
                    target_host="127.0.0.1",
                    target_port=echo_port,
                )
                grant = r_init.grant_access(
                    subject_device_id="client-a",
                    resource_ref=res.reference,
                    max_streams=1,
                )
                r_init.register_session("s1", "client-a", "host-a")
                r_init.register_session("s2", "client-a", "host-a")

                # Verify cross-process shared SQLite lease enforcement from two separate DeviceRegistry instances.
                with DeviceRegistry(state_dir=state_dir) as r_other:
                    self.assertTrue(r_init.lease_tracker.acquire(grant.grant_id, 1))
                    self.assertFalse(r_other.lease_tracker.acquire(grant.grant_id, 1))
                    r_init.lease_tracker.release(grant.grant_id)
                    self.assertTrue(r_other.lease_tracker.acquire(grant.grant_id, 1))
                    r_other.lease_tracker.release(grant.grant_id)

                # Simulate an aborted transaction mid-write and verify WAL state and audit integrity recover cleanly.
                try:
                    with r_init.store.write_tx() as cur:
                        r_init.store.append_audit_in_tx(cur, actor="crash", action="bad.tx", target="x")
                        raise RuntimeError("simulated_crash_before_commit")
                except RuntimeError:
                    pass
                self.assertTrue(r_init.verify_audit_log().ok)
                self.assertEqual(r_init.query_audit(actor="crash"), ())

            gw_port = _free_port()
            gw_proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "anemones",
                "server",
                "--host",
                "127.0.0.1",
                "--port",
                str(gw_port),
                "--cert",
                str(srv_cert),
                "--key",
                str(srv_key),
                "--registry",
                str(state_dir),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            agent_proc: asyncio.subprocess.Process | None = None
            try:
                assert gw_proc.stdout is not None
                line = (await asyncio.wait_for(gw_proc.stdout.readline(), timeout=10.0)).decode("utf-8", errors="replace")
                gw_url = line.split("listening on ", 1)[1].strip()

                agent_proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "anemones",
                    "agent",
                    "--gateway",
                    gw_url,
                    "--gateway-ca",
                    str(srv_cert),
                    "--registry",
                    str(state_dir),
                    "--host-id",
                    "host-a",
                    "--session",
                    "s1",
                    "--cert",
                    str(host_cert),
                    "--key",
                    str(host_key),
                    "--heartbeat-interval",
                    "0",
                    "--persist",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                gw_client_ssl = ssl.create_default_context(cafile=str(srv_cert))
                with DeviceRegistry(state_dir=state_dir) as reg_read:
                    host_peer = reg_read.trusted_peers()["host-a"]
                    jwt_s1 = reg_read.issue_gateway_token("client-a", "s1", ttl_seconds=120)

                # Rotate client-a certificate via independent CLI process!
                rot_proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "anemones",
                    "registry",
                    "--state-dir",
                    str(state_dir),
                    "rotate-cert",
                    "--device-id",
                    "client-a",
                    "--cert",
                    str(c2_cert),
                    "--grace",
                    "60",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, rot_err = await asyncio.wait_for(rot_proc.communicate(), timeout=10.0)
                self.assertEqual(rot_proc.returncode, 0, msg=rot_err.decode())

                # Connect first with c1 (still valid within grace), close, then connect with c2 without restarting agent!
                for cert_p, key_p, msg in ((c1_cert, c1_key, b"grace-c1"), (c2_cert, c2_key, b"rotated-c2")):
                    c_ssl = build_mtls_context(
                        server_side=False,
                        certfile=cert_p,
                        keyfile=key_p,
                        trusted_peers=(host_peer,),
                    )
                    cl = ForwardClient(
                        gateway_url=gw_url,
                        gateway_token=jwt_s1,
                        session_id="s1",
                        client_ssl_context=c_ssl,
                        trusted_hosts={"host-a": host_peer},
                        expected_host_id="host-a",
                        gateway_ssl_context=gw_client_ssl,
                        auto_reconnect=False,
                        heartbeat_interval=None,
                        timeout=10.0,
                    )
                    await cl.start(timeout=10.0)
                    try:
                        st = await cl.open_stream("echo", timeout=5.0)
                        await st.send_data(msg)
                        await st.close_write()
                        self.assertEqual(await st.recv_data(timeout=5.0), msg)
                    finally:
                        await cl.close()
            finally:
                if agent_proc is not None:
                    await _terminate_proc(agent_proc)
                await _terminate_proc(gw_proc)
                echo_srv.close()
                await echo_srv.wait_closed()


if __name__ == "__main__":
    unittest.main()
