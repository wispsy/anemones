import asyncio
from pathlib import Path
import socket
import ssl
import tempfile
import time
import tracemalloc
import unittest

from cert_fixtures import generate_device_cert, generate_server_cert

from anemones import (
    ExportTarget,
    ForwardClient,
    GatewayServer,
    GatewayServerConfig,
    HostAgent,
    HostPolicy,
    MuxSession,
    MuxStream,
    PairedChannelCarrier,
    PeerIdentity,
    SGWMessage,
    SessionGrant,
    StreamLimitError,
    TLSChannel,
    build_mtls_context,
)


class _LoopbackChannel:
    def __init__(self) -> None:
        self.inbox: asyncio.Queue[SGWMessage] = asyncio.Queue()
        self.peer: _LoopbackChannel | None = None

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        return None

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        assert self.peer is not None
        self.peer.inbox.put_nowait(SGWMessage(channel=channel, peer="p", message_id="m", payload=payload))
        return False

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        return await self.inbox.get()

    async def close(self, code: int = 1000) -> None:
        return None


def _reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class StressQualificationTests(unittest.IsolatedAsyncioTestCase):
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
            server_side=True, certfile=self.host_crt, keyfile=self.host_key, trusted_peers=(self.client_peer,)
        )
        self.client_mtls = build_mtls_context(
            server_side=False, certfile=self.client_crt, keyfile=self.client_key, trusted_peers=(self.host_peer,)
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _paired_tls(self) -> tuple[TLSChannel, TLSChannel]:
        a, b = _LoopbackChannel(), _LoopbackChannel()
        a.peer, b.peer = b, a
        h_tls = TLSChannel(PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h"), self.host_mtls, server_side=True)
        c_tls = TLSChannel(PairedChannelCarrier(b, send_channel="c2h", recv_channel="h2c"), self.client_mtls, server_side=False)
        await asyncio.gather(
            h_tls.handshake({"client-a": self.client_peer}),
            c_tls.handshake({"host-a": self.host_peer}, expected_device_id="host-a"),
        )
        return h_tls, c_tls

    async def test_1000_sequential_streams_bounded_memory_and_clean_gc(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            await stream.accept()
            data = await stream.recv_data()
            if data:
                await stream.send_data(data)
            await stream.close_write()

        host_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        tracemalloc.start()
        try:
            # Warm up 20 streams before snapshot
            for i in range(20):
                s = await client_mux.open_stream("echo")
                await s.send_data(b"warmup")
                await s.close_write()
                self.assertEqual(await s.recv_data(), b"warmup")
                self.assertEqual(await s.recv_data(), b"")
            snap_before = tracemalloc.take_snapshot()

            for i in range(1000):
                s = await client_mux.open_stream("echo")
                await s.send_data(b"ping")
                await s.close_write()
                self.assertEqual(await s.recv_data(timeout=2.0), b"ping")
                self.assertEqual(await s.recv_data(timeout=2.0), b"")

            await asyncio.sleep(0.02)
            self.assertFalse(client_mux._streams)
            self.assertFalse(host_mux._streams)
            self.assertFalse(host_mux._handler_tasks)

            snap_after = tracemalloc.take_snapshot()
            diff_bytes = sum(stat.size_diff for stat in snap_after.compare_to(snap_before, "lineno") if stat.size_diff > 0)
            self.assertLess(diff_bytes, 2 * 1024 * 1024)
        finally:
            tracemalloc.stop()
            await asyncio.gather(client_mux.close(), host_mux.close())

    async def test_interactive_responsiveness_under_concurrent_bulk_load(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            await stream.accept()
            while chunk := await stream.recv_data():
                if export_name == "interactive":
                    await stream.send_data(chunk)
            await stream.close_write()

        host_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            bulk_stream = await client_mux.open_stream("bulk")
            interactive_stream = await client_mux.open_stream("interactive")
            bulk_chunk = b"B" * 16_384
            bulk_done = asyncio.Event()

            async def push_bulk() -> None:
                for _ in range(128):  # 2 MiB
                    await bulk_stream.send_data(bulk_chunk)
                await bulk_stream.close_write()
                await bulk_stream.recv_data()
                bulk_done.set()

            bulk_task = asyncio.create_task(push_bulk())
            await asyncio.sleep(0.005)
            latencies: list[float] = []
            for idx in range(20):
                t0 = time.monotonic()
                probe = f"probe-{idx}".encode()
                await interactive_stream.send_data(probe)
                reply = await interactive_stream.recv_data(timeout=2.0)
                self.assertEqual(reply, probe)
                latencies.append(time.monotonic() - t0)
            await interactive_stream.close_write()
            self.assertEqual(await interactive_stream.recv_data(timeout=2.0), b"")
            await asyncio.wait_for(bulk_task, 10.0)
            self.assertLess(max(latencies), 0.5)
        finally:
            await asyncio.gather(client_mux.close(), host_mux.close())

    async def test_max_64_concurrent_streams_and_repeated_gateway_bounces_over_wss(self) -> None:
        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while chunk := await reader.read(8192):
                    writer.write(chunk)
                    await writer.drain()
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        echo_port = int(echo_srv.sockets[0].getsockname()[1])
        gw_port = _reserve_free_port()
        cfg = GatewayServerConfig(
            port=gw_port,
            tokens={"token-host": "host-a", "token-client": "client-a"},
            sessions={"s1": SessionGrant("s1", "client-a", "host-a")},
        )
        policy = HostPolicy(
            exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
            peer_grants={"client-a": frozenset({"echo"})},
        )
        url = f"wss://127.0.0.1:{gw_port}/"
        stop_agent = asyncio.Event()
        gw: GatewayServer | None = GatewayServer(cfg, ssl_context=self.server_ssl)
        assert gw is not None
        await gw.start()

        agent = HostAgent(
            gateway_url=url,
            gateway_token="token-host",
            host_ssl_context=self.host_mtls,
            trusted_clients={"client-a": self.client_peer},
            policy=policy,
            gateway_ssl_context=self.gw_client_ssl,
            max_streams=64,
            heartbeat_interval=2.0,
            heartbeat_timeout=15.0,
        )
        agent_task = asyncio.create_task(agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent))
        client = ForwardClient(
            gateway_url=url,
            gateway_token="token-client",
            session_id="s1",
            client_ssl_context=self.client_mtls,
            trusted_hosts={"host-a": self.host_peer},
            expected_host_id="host-a",
            gateway_ssl_context=self.gw_client_ssl,
            auto_reconnect=True,
            max_streams=64,
            heartbeat_interval=2.0,
            heartbeat_timeout=15.0,
        )
        await client.start()
        try:
            # 1. Open all 64 concurrent streams simultaneously over one WSS session
            streams = await asyncio.gather(*(client.open_stream("echo") for _ in range(64)))
            with self.assertRaises(StreamLimitError):
                await client.open_stream("echo")

            async def exercise(idx: int, st: MuxStream) -> None:
                msg = f"stream-{idx:02d}".encode()
                await st.send_data(msg)
                await st.close_write()
                got = bytearray()
                while c := await st.recv_data(timeout=15.0):
                    got.extend(c)
                self.assertEqual(bytes(got), msg)

            await asyncio.gather(*(exercise(i, st) for i, st in enumerate(streams)))

            # 2. Repeated gateway restarts (2 consecutive bounces)
            for bounce in range(2):
                await gw.close()
                gw = GatewayServer(cfg, ssl_context=self.server_ssl)
                await gw.start()
                st = await client.open_stream("echo", timeout=5.0)
                payload = f"bounce-{bounce}".encode()
                await st.send_data(payload)
                await st.close_write()
                self.assertEqual(await st.recv_data(timeout=5.0), payload)
                self.assertEqual(await st.recv_data(timeout=5.0), b"")
        finally:
            stop_agent.set()
            await client.close()
            if gw is not None:
                await gw.close()
            await asyncio.wait_for(agent_task, 5.0)
            echo_srv.close()
            await echo_srv.wait_closed()
