import asyncio
from pathlib import Path
import socket
import ssl
import tempfile
import unittest

from cert_fixtures import generate_device_cert, generate_server_cert

from anemones import (
    BoundedQueue,
    CarrierError,
    ExportTarget,
    ForwardClient,
    ForwardListener,
    GatewayServer,
    GatewayServerConfig,
    HostAgent,
    HostPolicy,
    MuxSession,
    MuxStream,
    PairedChannelCarrier,
    PeerIdentity,
    ProtocolViolationError,
    SGWMessage,
    SessionGrant,
    SessionUnavailableError,
    StreamLimitError,
    StreamResetError,
    TLSChannel,
    bridge_stream_with_tcp,
    build_mtls_context,
)
from anemones.protocol import MUX_OPEN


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


class V021RegressionTests(unittest.IsolatedAsyncioTestCase):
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

    async def test_bounded_queue_wakes_blocked_put_on_close_and_preserves_durable_eof(self) -> None:
        q: BoundedQueue[bytes] = BoundedQueue(maxsize=2)
        await q.put(b"one")
        await q.put(b"two")
        blocked_put = asyncio.create_task(q.put(b"three", timeout=None))
        await asyncio.sleep(0.02)
        self.assertFalse(blocked_put.done())

        # Durable EOF when queue is full still wakes puts cleanly and drains buffered items first
        q.mark_eof()
        with self.assertRaises(StreamResetError):
            await asyncio.wait_for(blocked_put, 1.0)
        self.assertEqual(await q.get(), b"one")
        self.assertEqual(await q.get(), b"two")
        self.assertIsNone(await q.get())
        self.assertIsNone(await q.get())

        # Immediate failure wakeup on close(exc)
        q2: BoundedQueue[bytes] = BoundedQueue(maxsize=1)
        await q2.put(b"x")
        waiter = asyncio.create_task(q2.put(b"y", timeout=None))
        await asyncio.sleep(0.02)
        q2.close(SessionUnavailableError("boom"))
        with self.assertRaises(SessionUnavailableError):
            await asyncio.wait_for(waiter, 1.0)

    async def test_session_close_wakes_blocked_send_data_producers(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            await stream.accept()

        host_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            s = await client_mux.open_stream("echo")
            # Fill _data_tx while pausing writer task
            assert client_mux._writer_task is not None
            client_mux._writer_task.cancel()
            await asyncio.gather(client_mux._writer_task, return_exceptions=True)

            while not client_mux._data_tx.full:
                client_mux._data_tx.try_put((s.stream_id, 0x04, b"x"))

            blocked_send = asyncio.create_task(s.send_data(b"hello", timeout=None))
            await asyncio.sleep(0.02)
            self.assertFalse(blocked_send.done())

            await client_mux.close(notify_peer=False)
            with self.assertRaises((SessionUnavailableError, StreamResetError, CarrierError)):
                await asyncio.wait_for(blocked_send, 1.0)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())

    async def test_active_half_close_transfer_not_truncated_by_idle_timeout(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def trickle_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.read()  # waits for client EOF
                for _ in range(5):
                    await asyncio.sleep(0.06)  # total 0.30s > half_close_idle_timeout=0.15s
                    writer.write(b"tick")
                    await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(trickle_server, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])

        async def on_open(stream: MuxStream, export_name: str) -> None:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await stream.accept()
            try:
                await bridge_stream_with_tcp(stream, r, w, half_close_idle_timeout=0.15)
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except OSError:
                    pass

        host_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            s = await client_mux.open_stream("trickle")
            await s.close_write()
            got = bytearray()
            while chunk := await s.recv_data(timeout=2.0):
                got.extend(chunk)
            self.assertEqual(bytes(got), b"tick" * 5)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())
            srv.close()
            await srv.wait_closed()

    async def test_concurrent_pings_and_monotonic_stream_id_enforcement(self) -> None:
        h_tls, c_tls = await self._paired_tls()
        host_mux = MuxSession(h_tls, server_side=True, on_open=None, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            await asyncio.gather(*(client_mux.ping(timeout=1.0) for _ in range(5)))

            # Stream ID monotonicity: send stream_id=3 then stream_id=1 -> host rejects
            client_mux._enqueue_ctrl(3, MUX_OPEN, b"a")
            client_mux._enqueue_ctrl(1, MUX_OPEN, b"b")
            await asyncio.wait_for(host_mux.wait_closed(), 2.0)
            self.assertIsInstance(host_mux.close_error, ProtocolViolationError)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())

    async def test_forward_client_no_starvation_at_stream_limit_and_bg_start_retry(self) -> None:
        async def slow_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.read(64)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        echo_srv = await asyncio.start_server(slow_echo, "127.0.0.1", 0)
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
        errors: list[BaseException] = []
        url = f"wss://127.0.0.1:{gw_port}/"

        # Start ForwardClient with wait_connected=False BEFORE gateway/agent come up
        client = ForwardClient(
            gateway_url=url,
            gateway_token="token-client",
            session_id="s1",
            client_ssl_context=self.client_mtls,
            trusted_hosts={"host-a": self.host_peer},
            expected_host_id="host-a",
            gateway_ssl_context=self.gw_client_ssl,
            auto_reconnect=True,
            max_streams=1,
            heartbeat_interval=None,
            initial_backoff=0.05,
            on_error=errors.append,
        )
        await client.start(wait_connected=False)
        stop_agent = asyncio.Event()
        gw: GatewayServer | None = None
        agent_task: asyncio.Task[None] | None = None
        try:
            await asyncio.sleep(0.1)
            self.assertTrue(errors)  # initial connect failure was recorded and retried

            gw = GatewayServer(cfg, ssl_context=self.server_ssl)
            await gw.start()
            agent = HostAgent(
                gateway_url=url,
                gateway_token="token-host",
                host_ssl_context=self.host_mtls,
                trusted_clients={"client-a": self.client_peer},
                policy=policy,
                gateway_ssl_context=self.gw_client_ssl,
                max_streams=1,
                heartbeat_interval=None,
            )
            agent_task = asyncio.create_task(agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent))

            # Background retry connects and opens stream #1
            s1 = await client.open_stream("echo", timeout=5.0)
            # Opening stream #2 at max_streams=1 must raise StreamLimitError immediately (no spin!)
            with self.assertRaises(StreamLimitError):
                await asyncio.wait_for(client.open_stream("echo", timeout=2.0), 0.5)
            await s1.reset()
        finally:
            stop_agent.set()
            await client.close()
            if gw is not None:
                await gw.close()
            if agent_task is not None:
                await asyncio.wait_for(agent_task, 5.0)
            echo_srv.close()
            await echo_srv.wait_closed()

    async def test_gateway_server_requires_ssl_by_default(self) -> None:
        cfg = GatewayServerConfig(
            tokens={"t": "p"},
            sessions={"s1": SessionGrant("s1", "p", "h")},
        )
        with self.assertRaises(ValueError):
            GatewayServer(cfg)
        async with GatewayServer(cfg, allow_insecure_ws=True) as srv:
            self.assertIsNotNone(srv.address)

    async def test_host_agent_cancels_slow_target_dial_on_reset(self) -> None:
        # Listen on a socket with a tiny server or simulate reset during dial via MuxStream.attach_task
        h_tls, c_tls = await self._paired_tls()
        dial_cancelled = asyncio.Event()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            stream.attach_task(asyncio.current_task())
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                dial_cancelled.set()
                raise
            finally:
                stream.attach_task(None)

        host_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            open_task = asyncio.create_task(client_mux.open_stream("slow", timeout=5.0))
            await asyncio.sleep(0.05)
            open_task.cancel()
            await asyncio.gather(open_task, return_exceptions=True)
            await asyncio.wait_for(dial_cancelled.wait(), 2.0)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())

    async def test_forward_listener_rejects_excess_local_connections_at_max_streams(self) -> None:
        async def hold_open(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.read(), 2.0)
            except TimeoutError:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(hold_open, "127.0.0.1", 0)
        target_port = int(srv.sockets[0].getsockname()[1])
        cfg = GatewayServerConfig(
            tokens={"token-host": "host-a", "token-client": "client-a"},
            sessions={"s1": SessionGrant("s1", "client-a", "host-a")},
        )
        policy = HostPolicy(
            exports={"echo": ExportTarget("echo", "127.0.0.1", target_port)},
            peer_grants={"client-a": frozenset({"echo"})},
        )
        try:
            async with GatewayServer(cfg, ssl_context=self.server_ssl) as gw:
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
                    max_streams=1,
                    heartbeat_interval=None,
                )
                agent_task = asyncio.create_task(
                    agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
                )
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
                        max_streams=1,
                        heartbeat_interval=None,
                    ) as listener:
                        lhost, lport = listener.address  # type: ignore[misc]
                        r1, w1 = await asyncio.open_connection(lhost, lport)
                        await asyncio.sleep(0.05)  # ensure stream 1 is active
                        # 2nd concurrent connection exceeds max_streams=1 and is closed immediately
                        r2, w2 = await asyncio.open_connection(lhost, lport)
                        self.assertEqual(await asyncio.wait_for(r2.read(), 1.0), b"")
                        w2.close()
                        w1.close()
                        await asyncio.gather(w1.wait_closed(), w2.wait_closed())
                finally:
                    stop_agent.set()
                    await asyncio.wait_for(agent_task, 5.0)
        finally:
            srv.close()
            await srv.wait_closed()
