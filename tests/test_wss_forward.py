import asyncio
from pathlib import Path
import ssl
import tempfile
import unittest

from cert_fixtures import generate_device_cert, generate_server_cert

from anemones import (
    AuthenticationError,
    CarrierError,
    ExportDeniedError,
    ExportTarget,
    ForwardListener,
    GatewayCommandError,
    GatewayServer,
    GatewayServerConfig,
    HostAgent,
    HostPolicy,
    PairedChannelCarrier,
    PeerIdentity,
    SGW1Client,
    SGWMessage,
    SessionGrant,
    build_mtls_context,
    open_forward_tunnel,
)


class _FakeSequenceClient:
    def __init__(self, *, overflow_on_publish: bool = False) -> None:
        self.inbox: asyncio.Queue[SGWMessage] = asyncio.Queue()
        self.overflow_on_publish = overflow_on_publish

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        return None

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        return self.overflow_on_publish

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        return await self.inbox.get()

    async def close(self, code: int = 1000) -> None:
        return None


class WSSForwardQualificationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.srv_crt, self.srv_key = generate_server_cert(self.root)
        self.host_crt, self.host_key = generate_device_cert(self.root, "host-a")
        self.client_crt, self.client_key = generate_device_cert(self.root, "client-a")
        self.rogue_crt, self.rogue_key = generate_device_cert(self.root, "rogue")

        self.host_peer = PeerIdentity.from_pem_file("host-a", self.host_crt)
        self.client_peer = PeerIdentity.from_pem_file("client-a", self.client_crt)
        self.rogue_peer = PeerIdentity.from_pem_file("rogue", self.rogue_crt)

        self.server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ssl.load_cert_chain(str(self.srv_crt), str(self.srv_key))
        self.gateway_client_ssl = ssl.create_default_context(cafile=str(self.srv_crt))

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
        self.rogue_mtls = build_mtls_context(
            server_side=False,
            certfile=self.rogue_crt,
            keyfile=self.rogue_key,
            trusted_peers=(self.host_peer,),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _gateway_config(self) -> GatewayServerConfig:
        return GatewayServerConfig(
            tokens={
                "token-host": "host-a",
                "token-client": "client-a",
                "token-rogue": "rogue",
            },
            sessions={
                "s1": SessionGrant("s1", "client-a", "host-a"),
                "s-rogue": SessionGrant("s-rogue", "rogue", "host-a"),
            },
        )

    async def _start_echo_server(self) -> tuple[asyncio.Server, int, asyncio.Event]:
        disconnected = asyncio.Event()

        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while chunk := await reader.read(16_384):
                    writer.write(chunk)
                    await writer.drain()
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            finally:
                disconnected.set()
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        return srv, port, disconnected

    async def test_live_wss_tcp_forward_sustained_payload(self) -> None:
        echo_srv, echo_port, echo_done = await self._start_echo_server()
        try:
            policy = HostPolicy(
                exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
                peer_grants={"client-a": frozenset({"echo"})},
            )
            async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
                host, port = gw.address  # type: ignore[misc]
                url = f"wss://{host}:{port}/"
                agent = HostAgent(
                    gateway_url=url,
                    gateway_token="token-host",
                    host_ssl_context=self.host_mtls,
                    trusted_clients={"client-a": self.client_peer},
                    policy=policy,
                    gateway_ssl_context=self.gateway_client_ssl,
                )
                agent_task = asyncio.create_task(agent.serve_session("s1", expected_client_id="client-a"))

                async with ForwardListener(
                    gateway_url=url,
                    gateway_token="token-client",
                    session_id="s1",
                    export_name="echo",
                    client_ssl_context=self.client_mtls,
                    trusted_hosts={"host-a": self.host_peer},
                    expected_host_id="host-a",
                    gateway_ssl_context=self.gateway_client_ssl,
                ) as listener:
                    lhost, lport = listener.address  # type: ignore[misc]
                    reader, writer = await asyncio.open_connection(lhost, lport)
                    payload = bytes((i % 251 for i in range(300_000)))
                    writer.write(payload)
                    await writer.drain()
                    writer.write_eof()

                    received = await reader.read()
                    self.assertEqual(received, payload)
                    writer.close()
                    await writer.wait_closed()
                    await asyncio.wait_for(listener.wait_done(), 5.0)

                await asyncio.wait_for(agent_task, 5.0)
                await asyncio.wait_for(echo_done.wait(), 5.0)
                async with asyncio.timeout(2.0):
                    while gw.app.gateway.connections or gw.app.gateway.sessions:
                        await asyncio.sleep(0.01)
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    async def test_unauthorized_export_rejected_over_wss(self) -> None:
        dialed = asyncio.Event()

        async def handle_forbidden(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            dialed.set()
            writer.close()

        secret_srv = await asyncio.start_server(handle_forbidden, "127.0.0.1", 0)
        secret_port = int(secret_srv.sockets[0].getsockname()[1])
        try:
            policy = HostPolicy(
                exports={"notes": ExportTarget("notes", "127.0.0.1", secret_port)},
                peer_grants={"client-a": frozenset()},
            )
            async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
                host, port = gw.address  # type: ignore[misc]
                url = f"wss://{host}:{port}/"
                agent = HostAgent(
                    gateway_url=url,
                    gateway_token="token-host",
                    host_ssl_context=self.host_mtls,
                    trusted_clients={"client-a": self.client_peer},
                    policy=policy,
                    gateway_ssl_context=self.gateway_client_ssl,
                )
                agent_task = asyncio.create_task(agent.serve_session("s1", expected_client_id="client-a"))

                with self.assertRaises(ExportDeniedError) as ctx:
                    await open_forward_tunnel(
                        gateway_url=url,
                        gateway_token="token-client",
                        session_id="s1",
                        export_name="notes",
                        client_ssl_context=self.client_mtls,
                        trusted_hosts={"host-a": self.host_peer},
                        expected_host_id="host-a",
                        gateway_ssl_context=self.gateway_client_ssl,
                    )
                self.assertEqual(ctx.exception.reason, "forbidden")
                await asyncio.wait_for(agent_task, 5.0)
                self.assertFalse(dialed.is_set())
        finally:
            secret_srv.close()
            await secret_srv.wait_closed()

    async def test_wrong_peer_certificate_rejected_over_wss(self) -> None:
        policy = HostPolicy(
            exports={"echo": ExportTarget("echo", "127.0.0.1", 9999)},
            peer_grants={"rogue": frozenset({"echo"}), "client-a": frozenset({"echo"})},
        )
        async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
            host, port = gw.address  # type: ignore[misc]
            url = f"wss://{host}:{port}/"
            agent = HostAgent(
                gateway_url=url,
                gateway_token="token-host",
                host_ssl_context=self.host_mtls,
                trusted_clients={"client-a": self.client_peer},
                policy=policy,
                gateway_ssl_context=self.gateway_client_ssl,
            )
            agent_task = asyncio.create_task(
                agent.serve_session("s-rogue", expected_client_id="client-a", timeout=3.0)
            )
            client_result = None
            try:
                await open_forward_tunnel(
                    gateway_url=url,
                    gateway_token="token-rogue",
                    session_id="s-rogue",
                    export_name="echo",
                    client_ssl_context=self.rogue_mtls,
                    trusted_hosts={"host-a": self.host_peer},
                    expected_host_id="host-a",
                    gateway_ssl_context=self.gateway_client_ssl,
                    timeout=3.0,
                )
            except BaseException as exc:
                client_result = exc
            self.assertIsInstance(client_result, (ssl.SSLError, AuthenticationError, CarrierError))

            host_result = await asyncio.gather(agent_task, return_exceptions=True)
            self.assertIsInstance(host_result[0], (ssl.SSLError, AuthenticationError, CarrierError))

    async def test_disconnect_under_load_cleans_up_host_and_target(self) -> None:
        echo_srv, echo_port, echo_done = await self._start_echo_server()
        try:
            policy = HostPolicy(
                exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
                peer_grants={"client-a": frozenset({"echo"})},
            )
            async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
                host, port = gw.address  # type: ignore[misc]
                url = f"wss://{host}:{port}/"
                agent = HostAgent(
                    gateway_url=url,
                    gateway_token="token-host",
                    host_ssl_context=self.host_mtls,
                    trusted_clients={"client-a": self.client_peer},
                    policy=policy,
                    gateway_ssl_context=self.gateway_client_ssl,
                )
                agent_task = asyncio.create_task(agent.serve_session("s1", expected_client_id="client-a"))

                async with ForwardListener(
                    gateway_url=url,
                    gateway_token="token-client",
                    session_id="s1",
                    export_name="echo",
                    client_ssl_context=self.client_mtls,
                    trusted_hosts={"host-a": self.host_peer},
                    expected_host_id="host-a",
                    gateway_ssl_context=self.gateway_client_ssl,
                ) as listener:
                    lhost, lport = listener.address  # type: ignore[misc]
                    reader, writer = await asyncio.open_connection(lhost, lport)
                    chunk = b"X" * 32_768
                    for _ in range(4):
                        writer.write(chunk)
                    await writer.drain()
                    await reader.read(4096)
                    # Abruptly drop local TCP socket mid-transfer
                    transport = writer.transport
                    transport.abort()

                    await asyncio.wait_for(asyncio.gather(listener.wait_done(), return_exceptions=True), 5.0)

                host_res = await asyncio.wait_for(asyncio.gather(agent_task, return_exceptions=True), 5.0)
                self.assertEqual(len(host_res), 1)
                await asyncio.wait_for(echo_done.wait(), 5.0)
                async with asyncio.timeout(2.0):
                    while gw.app.gateway.connections:
                        await asyncio.sleep(0.01)
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    async def test_gateway_disconnect_under_load_closes_tunnel_and_target(self) -> None:
        echo_srv, echo_port, echo_done = await self._start_echo_server()
        try:
            policy = HostPolicy(
                exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
                peer_grants={"client-a": frozenset({"echo"})},
            )
            gw = GatewayServer(self._gateway_config(), ssl_context=self.server_ssl)
            host, port = await gw.start()
            url = f"wss://{host}:{port}/"
            agent = HostAgent(
                gateway_url=url,
                gateway_token="token-host",
                host_ssl_context=self.host_mtls,
                trusted_clients={"client-a": self.client_peer},
                policy=policy,
                gateway_ssl_context=self.gateway_client_ssl,
            )
            agent_task = asyncio.create_task(agent.serve_session("s1", expected_client_id="client-a"))

            async with ForwardListener(
                gateway_url=url,
                gateway_token="token-client",
                session_id="s1",
                export_name="echo",
                client_ssl_context=self.client_mtls,
                trusted_hosts={"host-a": self.host_peer},
                expected_host_id="host-a",
                gateway_ssl_context=self.gateway_client_ssl,
            ) as listener:
                lhost, lport = listener.address  # type: ignore[misc]
                reader, writer = await asyncio.open_connection(lhost, lport)
                writer.write(b"Z" * 32_768)
                await writer.drain()
                await reader.read(4096)

                # Tear down the gateway mid-stream
                await gw.close()

                rest = await asyncio.wait_for(reader.read(), 5.0)
                self.assertIsInstance(rest, bytes)
                writer.close()
                await writer.wait_closed()
                await asyncio.wait_for(asyncio.gather(listener.wait_done(), return_exceptions=True), 5.0)

            await asyncio.wait_for(asyncio.gather(agent_task, return_exceptions=True), 5.0)
            await asyncio.wait_for(echo_done.wait(), 5.0)
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    async def test_directional_channel_policy_enforced(self) -> None:
        async with GatewayServer(self._gateway_config(), ssl_context=self.server_ssl) as gw:
            host, port = gw.address  # type: ignore[misc]
            c1 = await SGW1Client.connect(
                f"wss://{host}:{port}/",
                ssl_context=self.gateway_client_ssl,
                headers={"Authorization": "Bearer token-client"},
            )
            try:
                with self.assertRaises(GatewayCommandError) as sub_err:
                    await c1.subscribe("anem.s1.c2h")
                self.assertEqual(sub_err.exception.code, "forbidden")

                with self.assertRaises(GatewayCommandError) as pub_err:
                    await c1.publish("anem.s1.h2c", b"bad")
                self.assertEqual(pub_err.exception.code, "forbidden")
            finally:
                await c1.close()

    async def test_carrier_fails_closed_on_overflow_and_sequence_gap(self) -> None:
        overflow_client = _FakeSequenceClient(overflow_on_publish=True)
        c_over = PairedChannelCarrier(overflow_client, send_channel="s", recv_channel="r")
        with self.assertRaises(CarrierError):
            await c_over.send_tls(b"abc")
        await c_over.close(notify_peer=False)

        gap_client = _FakeSequenceClient()
        c_gap = PairedChannelCarrier(gap_client, send_channel="s", recv_channel="r")
        gap_client.inbox.put_nowait(SGWMessage(channel="r", peer="p", message_id="1", payload=b"\x01\x00"))
        await c_gap.wait_ready(timeout=1.0)
        # Send seq=1 when seq=0 is expected
        gap_client.inbox.put_nowait(
            SGWMessage(channel="r", peer="p", message_id="2", payload=b"\x02\x00\x00\x00\x01hi")
        )
        with self.assertRaises(CarrierError):
            await c_gap.recv_tls(timeout=1.0)
        await c_gap.close(notify_peer=False)
