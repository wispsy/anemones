import asyncio
from pathlib import Path
import socket
import ssl
import tempfile
import unittest

from cert_fixtures import generate_device_cert, generate_server_cert

from anemones import (
    ExportTarget,
    ForwardListener,
    ForwardSpec,
    GatewayServer,
    GatewayServerConfig,
    HostAgent,
    HostPolicy,
    PeerIdentity,
    SessionGrant,
    build_mtls_context,
)
from anemones.cli import _parse_agent_exports, _parse_client_forwards, build_parser


def _reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class WSSMuxQualificationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.srv_crt, self.srv_key = generate_server_cert(self.root)
        self.host_crt, self.host_key = generate_device_cert(self.root, "host-a")
        self.client_crt, self.client_key = generate_device_cert(self.root, "client-a")

        self.host_peer = PeerIdentity.from_pem_file("host-a", self.host_crt)
        self.client_peer = PeerIdentity.from_pem_file("client-a", self.client_crt)

        self.server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ssl.load_cert_chain(str(self.srv_crt), str(self.srv_key))
        self.gw_client_ssl = ssl.create_default_context(cafile=str(self.srv_crt))

        self.host_mtls = build_mtls_context(
            server_side=True,
            certfile=self.host_crt,
            keyfile=self.host_key,
            trusted_peers=(self.client_peer,),
        )
        self.client_mtls = build_mtls_context(
            server_side=False,
            certfile=self.client_crt,
            keyfile=self.client_key,
            trusted_peers=(self.host_peer,),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _gateway_config(self, *, port: int = 0) -> GatewayServerConfig:
        return GatewayServerConfig(
            port=port,
            tokens={"token-host": "host-a", "token-client": "client-a"},
            sessions={"s1": SessionGrant("s1", "client-a", "host-a")},
        )

    async def _start_transform_server(self, transform) -> tuple[asyncio.Server, int]:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while chunk := await reader.read(16_384):
                    writer.write(transform(chunk))
                    await writer.drain()
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        return srv, int(srv.sockets[0].getsockname()[1])

    async def test_concurrent_multi_export_streams_and_denied_isolation_over_wss(self) -> None:
        echo_srv, echo_port = await self._start_transform_server(lambda b: b)
        upper_srv, upper_port = await self._start_transform_server(lambda b: b.upper())
        try:
            policy = HostPolicy(
                exports={
                    "echo": ExportTarget("echo", "127.0.0.1", echo_port),
                    "upper": ExportTarget("upper", "127.0.0.1", upper_port),
                    "secret": ExportTarget("secret", "127.0.0.1", echo_port),
                },
                peer_grants={"client-a": frozenset({"echo", "upper"})},
            )
            async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
                ghost, gport = gw.address  # type: ignore[misc]
                url = f"wss://{ghost}:{gport}/"
                stop_agent = asyncio.Event()
                agent = HostAgent(
                    gateway_url=url,
                    gateway_token="token-host",
                    host_ssl_context=self.host_mtls,
                    trusted_clients={"client-a": self.client_peer},
                    policy=policy,
                    gateway_ssl_context=self.gw_client_ssl,
                    heartbeat_interval=0.2,
                    heartbeat_timeout=1.0,
                )
                agent_task = asyncio.create_task(
                    agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
                )
                try:
                    forwards = (
                        ForwardSpec("echo"),
                        ForwardSpec("upper"),
                        ForwardSpec("secret"),
                    )
                    async with ForwardListener(
                        forwards=forwards,
                        gateway_url=url,
                        gateway_token="token-client",
                        session_id="s1",
                        client_ssl_context=self.client_mtls,
                        trusted_hosts={"host-a": self.host_peer},
                        expected_host_id="host-a",
                        gateway_ssl_context=self.gw_client_ssl,
                        once=False,
                        heartbeat_interval=0.2,
                        heartbeat_timeout=1.0,
                    ) as listener:
                        echo_addr, upper_addr, secret_addr = listener.addresses

                        async def tcp_roundtrip(addr: tuple[str, int], payload: bytes) -> bytes:
                            r, w = await asyncio.open_connection(addr[0], addr[1])
                            w.write(payload)
                            await w.drain()
                            w.write_eof()
                            got = await r.read()
                            w.close()
                            await w.wait_closed()
                            return got

                        async def denied_probe() -> bytes:
                            r, w = await asyncio.open_connection(secret_addr[0], secret_addr[1])
                            w.write(b"hi")
                            await w.drain()
                            got = await r.read()
                            w.close()
                            await w.wait_closed()
                            return got

                        p_echo1 = b"echo1-" * 14_000
                        p_echo2 = b"echo2-" * 14_000
                        p_up1 = b"upper1-" * 14_000
                        p_up2 = b"upper2-" * 14_000

                        r_e1, r_e2, r_u1, r_u2, r_denied = await asyncio.gather(
                            tcp_roundtrip(echo_addr, p_echo1),
                            tcp_roundtrip(echo_addr, p_echo2),
                            tcp_roundtrip(upper_addr, p_up1),
                            tcp_roundtrip(upper_addr, p_up2),
                            denied_probe(),
                        )
                        self.assertEqual(r_e1, p_echo1)
                        self.assertEqual(r_e2, p_echo2)
                        self.assertEqual(r_u1, p_up1.upper())
                        self.assertEqual(r_u2, p_up2.upper())
                        self.assertEqual(r_denied, b"")
                finally:
                    stop_agent.set()
                    await asyncio.wait_for(agent_task, 5.0)
        finally:
            echo_srv.close()
            upper_srv.close()
            await asyncio.gather(echo_srv.wait_closed(), upper_srv.wait_closed())

    async def test_gateway_restart_closes_active_stream_and_auto_reconnects(self) -> None:
        echo_srv, echo_port = await self._start_transform_server(lambda b: b)
        try:
            policy = HostPolicy(
                exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
                peer_grants={"client-a": frozenset({"echo"})},
            )
            gw_port = _reserve_free_port()
            gw1 = GatewayServer(self._gateway_config(port=gw_port), ssl_context=self.server_ssl)
            await gw1.start()
            url = f"wss://127.0.0.1:{gw_port}/"
            stop_agent = asyncio.Event()
            agent = HostAgent(
                gateway_url=url,
                gateway_token="token-host",
                host_ssl_context=self.host_mtls,
                trusted_clients={"client-a": self.client_peer},
                policy=policy,
                gateway_ssl_context=self.gw_client_ssl,
                heartbeat_interval=0.15,
                heartbeat_timeout=0.5,
            )
            agent_task = asyncio.create_task(
                agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
            )
            gw2: GatewayServer | None = None
            try:
                async with ForwardListener(
                    export_name="echo",
                    gateway_url=url,
                    gateway_token="token-client",
                    session_id="s1",
                    client_ssl_context=self.client_mtls,
                    trusted_hosts={"host-a": self.host_peer},
                    expected_host_id="host-a",
                    gateway_ssl_context=self.gw_client_ssl,
                    once=False,
                    heartbeat_interval=0.15,
                    heartbeat_timeout=0.5,
                ) as listener:
                    lhost, lport = listener.address  # type: ignore[misc]

                    # 1. Connection before drop works
                    r1, w1 = await asyncio.open_connection(lhost, lport)
                    w1.write(b"before-drop")
                    await w1.drain()
                    w1.write_eof()
                    self.assertEqual(await r1.read(), b"before-drop")
                    w1.close()
                    await w1.wait_closed()

                    # 2. Active in-flight connection closes when gateway shuts down
                    r2, w2 = await asyncio.open_connection(lhost, lport)
                    w2.write(b"in-flight")
                    await w2.drain()
                    self.assertEqual(await r2.readexactly(9), b"in-flight")

                    await gw1.close()
                    self.assertEqual(await asyncio.wait_for(r2.read(), 3.0), b"")
                    w2.close()
                    await w2.wait_closed()

                    # 3. Restart gateway; agent and listener auto-reconnect and serve new connections
                    gw2 = GatewayServer(self._gateway_config(port=gw_port), ssl_context=self.server_ssl)
                    await gw2.start()

                    r3, w3 = await asyncio.open_connection(lhost, lport)
                    w3.write(b"after-reconnect")
                    await w3.drain()
                    w3.write_eof()
                    self.assertEqual(await asyncio.wait_for(r3.read(), 5.0), b"after-reconnect")
                    w3.close()
                    await w3.wait_closed()
            finally:
                stop_agent.set()
                if gw2 is not None:
                    await gw2.close()
                else:
                    await gw1.close()
                await asyncio.wait_for(agent_task, 5.0)
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    def test_cli_multi_export_and_multi_forward_parsing(self) -> None:
        parser = build_parser()
        ag_args = parser.parse_args([
            "agent", "--gateway", "wss://127.0.0.1:8443/", "--token", "t", "--session", "s1",
            "--cert", "h.crt", "--key", "h.key", "--client-id", "c", "--client-cert", "c.crt",
            "--export", "echo=127.0.0.1:9001", "--export", "upper=127.0.0.1:9002", "--persist",
        ])
        exports = _parse_agent_exports(ag_args)
        self.assertEqual(set(exports), {"echo", "upper"})
        self.assertEqual(exports["upper"].port, 9002)

        fw_args = parser.parse_args([
            "forward", "--gateway", "wss://127.0.0.1:8443/", "--token", "t", "--session", "s1",
            "--cert", "c.crt", "--key", "c.key", "--host-id", "h", "--host-cert", "h.crt",
            "--forward", "echo=19001", "--forward", "upper=127.0.0.1:19002", "--persist",
        ])
        specs = _parse_client_forwards(fw_args)
        self.assertEqual(
            specs,
            (
                ForwardSpec("echo", "127.0.0.1", 19001),
                ForwardSpec("upper", "127.0.0.1", 19002),
            ),
        )
