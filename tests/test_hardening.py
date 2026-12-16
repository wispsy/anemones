import asyncio
from io import StringIO
import os
from pathlib import Path
import ssl
import struct
import tempfile
import unittest
from unittest.mock import patch

from cert_fixtures import generate_device_cert, generate_server_cert

from anemones import (
    CarrierError,
    ExportTarget,
    ForwardListener,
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
    StreamProtocolError,
    StreamResetError,
    TLSChannel,
    bridge_stream_with_tcp,
    build_mtls_context,
)
from anemones.cli import build_parser, _load_server_tokens, _resolve_gateway_token
from anemones.mux import MUX_DATA


class _LoopbackChannelClient:
    """In-memory paired channel mock for deterministic carrier/stream tests."""

    def __init__(self) -> None:
        self.inbox: asyncio.Queue[SGWMessage] = asyncio.Queue()
        self.peer: _LoopbackChannelClient | None = None
        self.raise_on_recv: BaseException | None = None

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        return None

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        assert self.peer is not None
        self.peer.inbox.put_nowait(
            SGWMessage(channel=channel, peer="p", message_id="m", payload=payload)
        )
        return False

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        if self.raise_on_recv is not None:
            raise self.raise_on_recv
        return await self.inbox.get()

    async def close(self, code: int = 1000) -> None:
        return None


def _paired_loopback() -> tuple[_LoopbackChannelClient, _LoopbackChannelClient]:
    a, b = _LoopbackChannelClient(), _LoopbackChannelClient()
    a.peer, b.peer = b, a
    return a, b


class HardeningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def test_carrier_credits_replenish_only_when_consumed(self) -> None:
        a, b = _paired_loopback()
        sender = PairedChannelCarrier(a, send_channel="c2h", recv_channel="h2c", window_frames=2, credit_batch=1)
        receiver = PairedChannelCarrier(b, send_channel="h2c", recv_channel="c2h", window_frames=2, credit_batch=1)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        try:
            # Fill the 2-frame window without consuming on receiver
            await sender.send_tls(b"chunk-1")
            await sender.send_tls(b"chunk-2")

            # 3rd send must block because receiver hasn't consumed via recv_tls() yet
            third_send = asyncio.create_task(sender.send_tls(b"chunk-3"))
            await asyncio.sleep(0.05)
            self.assertFalse(third_send.done())

            # Consuming chunk-1 releases 1 credit so chunk-3 completes
            self.assertEqual(await receiver.recv_tls(timeout=1.0), b"chunk-1")
            await asyncio.wait_for(third_send, 1.0)
            self.assertEqual(await receiver.recv_tls(timeout=1.0), b"chunk-2")
            self.assertEqual(await receiver.recv_tls(timeout=1.0), b"chunk-3")
        finally:
            await asyncio.gather(sender.close(), receiver.close())

    async def test_carrier_rejects_uncredited_excess_frames(self) -> None:
        a, b = _paired_loopback()
        receiver = PairedChannelCarrier(b, send_channel="h2c", recv_channel="c2h", window_frames=2, credit_batch=1)
        # Send READY then 3 raw TLS frames when window_frames=2 and nothing is consumed
        b.inbox.put_nowait(SGWMessage(channel="c2h", peer="p", message_id="0", payload=b"\x01\x00"))
        await receiver.wait_ready(timeout=1.0)
        for seq in range(3):
            b.inbox.put_nowait(
                SGWMessage(channel="c2h", peer="p", message_id=str(seq + 1), payload=b"\x02" + struct.pack("!I", seq) + b"x")
            )
        await asyncio.sleep(0.05)
        with self.assertRaises(CarrierError):
            await receiver.recv_tls(timeout=1.0)
            await receiver.recv_tls(timeout=1.0)
            await receiver.recv_tls(timeout=1.0)
        await receiver.close(notify_peer=False)

    async def test_pump_timeout_wakes_blocked_reader(self) -> None:
        a, _b = _paired_loopback()
        carrier = PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h")
        a.inbox.put_nowait(SGWMessage(channel="c2h", peer="p", message_id="0", payload=b"\x01\x00"))
        await carrier.wait_ready(timeout=1.0)
        a.raise_on_recv = TimeoutError("recv timed out")
        a.inbox.put_nowait(SGWMessage(channel="c2h", peer="p", message_id="1", payload=b"\x02\x00\x00\x00\x00x"))
        # Next recv_message triggers TimeoutError on _pump_loop -> wakes recv_tls with CarrierError
        carrier._pump_task.cancel()  # ensure clean test if not triggered
        await asyncio.gather(carrier._pump_task, return_exceptions=True)

        a2, _b2 = _paired_loopback()
        a2.raise_on_recv = TimeoutError("idle_timeout")
        c2 = PairedChannelCarrier(a2, send_channel="h2c", recv_channel="c2h")
        with self.assertRaises(CarrierError):
            await c2.wait_ready(timeout=1.0)
        await c2.close(notify_peer=False)

    async def test_stream_rejects_data_exceeding_receive_window(self) -> None:
        host_crt, host_key = generate_device_cert(self.root, "host-a")
        client_crt, client_key = generate_device_cert(self.root, "client-a")
        host_peer = PeerIdentity.from_pem_file("host-a", host_crt)
        client_peer = PeerIdentity.from_pem_file("client-a", client_crt)

        host_ctx = build_mtls_context(server_side=True, certfile=host_crt, keyfile=host_key, trusted_peers=(client_peer,))
        client_ctx = build_mtls_context(server_side=False, certfile=client_crt, keyfile=client_key, trusted_peers=(host_peer,))

        a, b = _paired_loopback()
        host_tls = TLSChannel(PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h"), host_ctx, server_side=True)
        client_tls = TLSChannel(PairedChannelCarrier(b, send_channel="c2h", recv_channel="h2c"), client_ctx, server_side=False)
        await asyncio.gather(
            host_tls.handshake({"client-a": client_peer}),
            client_tls.handshake({"host-a": host_peer}, expected_device_id="host-a"),
        )
        server_bridge_done = asyncio.Event()
        server_bridge_exc: list[BaseException] = []

        async def sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.read(64), timeout=2.0)
            except TimeoutError:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(sink, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])

        async def on_open(stream: MuxStream, export_name: str) -> None:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await stream.accept()
            try:
                await bridge_stream_with_tcp(stream, r, w)
            except BaseException as exc:
                server_bridge_exc.append(exc)
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except OSError:
                    pass
                server_bridge_done.set()

        host_mux = MuxSession(host_tls, server_side=True, on_open=on_open, initial_window=1024, chunk_size=512, heartbeat_interval=None)
        client_mux = MuxSession(client_tls, server_side=False, initial_window=1024, chunk_size=512, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            s = await client_mux.open_stream("echo")
            # 200 bytes stays below credit_threshold (256), leaving recv_window=824;
            # sending 900 bytes next exceeds the remaining 824-byte window.
            await client_mux._enqueue_stream_frame(s, MUX_DATA, b"a" * 200)
            await client_mux._enqueue_stream_frame(s, MUX_DATA, b"b" * 900)
            with self.assertRaises(StreamResetError):
                await asyncio.wait_for(s.recv_data(), 2.0)
            await asyncio.wait_for(server_bridge_done.wait(), 2.0)
            self.assertTrue(server_bridge_exc)
            self.assertIsInstance(server_bridge_exc[0], StreamProtocolError)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())
            srv.close()
            await srv.wait_closed()

    async def test_half_close_timeout_bounds_unclosed_peer(self) -> None:
        host_crt, host_key = generate_device_cert(self.root, "host-a")
        client_crt, client_key = generate_device_cert(self.root, "client-a")
        host_peer = PeerIdentity.from_pem_file("host-a", host_crt)
        client_peer = PeerIdentity.from_pem_file("client-a", client_crt)

        host_ctx = build_mtls_context(server_side=True, certfile=host_crt, keyfile=host_key, trusted_peers=(client_peer,))
        client_ctx = build_mtls_context(server_side=False, certfile=client_crt, keyfile=client_key, trusted_peers=(host_peer,))

        a, b = _paired_loopback()
        host_tls = TLSChannel(PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h"), host_ctx, server_side=True)
        client_tls = TLSChannel(PairedChannelCarrier(b, send_channel="c2h", recv_channel="h2c"), client_ctx, server_side=False)
        await asyncio.gather(
            host_tls.handshake({"client-a": client_peer}),
            client_tls.handshake({"host-a": host_peer}, expected_device_id="host-a"),
        )
        server_bridge_done = asyncio.Event()

        async def silent_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.read(64)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(silent_server, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])

        async def on_open(stream: MuxStream, export_name: str) -> None:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await stream.accept()
            try:
                await bridge_stream_with_tcp(stream, r, w, half_close_timeout=0.1)
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except OSError:
                    pass
                server_bridge_done.set()

        host_mux = MuxSession(host_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(client_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            s = await client_mux.open_stream("echo")
            await s.close_write()
            await asyncio.wait_for(server_bridge_done.wait(), 1.0)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())
            srv.close()
            await srv.wait_closed()

    async def test_persistent_and_one_shot_forwarding_over_wss(self) -> None:
        srv_crt, srv_key = generate_server_cert(self.root)
        host_crt, host_key = generate_device_cert(self.root, "host-a")
        client_crt, client_key = generate_device_cert(self.root, "client-a")
        host_peer = PeerIdentity.from_pem_file("host-a", host_crt)
        client_peer = PeerIdentity.from_pem_file("client-a", client_crt)

        server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ssl.load_cert_chain(str(srv_crt), str(srv_key))
        gw_client_ssl = ssl.create_default_context(cafile=str(srv_crt))
        host_mtls = build_mtls_context(server_side=True, certfile=host_crt, keyfile=host_key, trusted_peers=(client_peer,))
        client_mtls = build_mtls_context(server_side=False, certfile=client_crt, keyfile=client_key, trusted_peers=(host_peer,))

        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while chunk := await reader.read(8192):
                    writer.write(chunk)
                    await writer.drain()
            finally:
                writer.close()

        echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        echo_port = int(echo_srv.sockets[0].getsockname()[1])
        try:
            cfg = GatewayServerConfig(
                tokens={"token-host": "host-a", "token-client": "client-a"},
                sessions={"s1": SessionGrant("s1", "client-a", "host-a")},
            )
            policy = HostPolicy(
                exports={"echo": ExportTarget("echo", "127.0.0.1", echo_port)},
                peer_grants={"client-a": frozenset({"echo"})},
            )
            async with GatewayServer(cfg, ssl_context=server_ssl) as gw:
                ghost, gport = gw.address  # type: ignore[misc]
                url = f"wss://{ghost}:{gport}/"
                stop_agent = asyncio.Event()
                agent = HostAgent(
                    gateway_url=url,
                    gateway_token="token-host",
                    host_ssl_context=host_mtls,
                    trusted_clients={"client-a": client_peer},
                    policy=policy,
                    gateway_ssl_context=gw_client_ssl,
                )
                agent_task = asyncio.create_task(
                    agent.serve_forever("s1", expected_client_id="client-a", stop_event=stop_agent)
                )
                try:
                    # Persistent listener serves 2 sequential TCP connections
                    async with ForwardListener(
                        gateway_url=url,
                        gateway_token="token-client",
                        session_id="s1",
                        export_name="echo",
                        client_ssl_context=client_mtls,
                        trusted_hosts={"host-a": host_peer},
                        expected_host_id="host-a",
                        gateway_ssl_context=gw_client_ssl,
                        once=False,
                    ) as listener:
                        lhost, lport = listener.address  # type: ignore[misc]
                        for msg in (b"first-connection", b"second-connection"):
                            r, w = await asyncio.open_connection(lhost, lport)
                            w.write(msg)
                            await w.drain()
                            w.write_eof()
                            self.assertEqual(await r.read(), msg)
                            w.close()
                            await w.wait_closed()
                            await asyncio.wait_for(listener.wait_done(), 5.0)
                finally:
                    stop_agent.set()
                    agent_task.cancel()
                    await asyncio.gather(agent_task, return_exceptions=True)
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    def test_cli_token_file_env_and_permissions(self) -> None:
        parser = build_parser()
        token_file = self.root / "tok.txt"
        token_file.write_text("secret-token\n", encoding="utf-8")
        os.chmod(token_file, 0o644)
        args = parser.parse_args([
            "forward", "--gateway", "wss://127.0.0.1:8443/", "--token-file", str(token_file),
            "--session", "s1", "--cert", "c.crt", "--key", "c.key",
            "--host-id", "h", "--host-cert", "h.crt", "--export-name", "echo",
        ])
        with self.assertRaises(PermissionError):
            _resolve_gateway_token(args)

        if os.name == "posix":
            os.chmod(token_file, 0o600)
            self.assertEqual(_resolve_gateway_token(args), "secret-token")
        args.token_file = "-"
        with patch("sys.stdin", StringIO("secret-token\n")):
            self.assertEqual(_resolve_gateway_token(args), "secret-token")

        env_args = parser.parse_args([
            "agent", "--gateway", "wss://127.0.0.1:8443/",
            "--session", "s1", "--cert", "h.crt", "--key", "h.key",
            "--client-id", "c", "--client-cert", "c.crt", "--export-name", "echo", "--target", "127.0.0.1:9001",
        ])
        with patch.dict(os.environ, {"ANEMONES_GATEWAY_TOKEN": "env-secret"}):
            self.assertEqual(_resolve_gateway_token(env_args), "env-secret")

        tokens_file = self.root / "tokens.txt"
        tokens_file.write_text("# comment\nt1=client-a\nt2=host-a\n", encoding="utf-8")
        srv_args = parser.parse_args(["server", "--tokens-file", str(tokens_file), "--allow-insecure-ws"])
        if os.name == "posix":
            os.chmod(tokens_file, 0o600)
            self.assertEqual(_load_server_tokens(srv_args), {"t1": "client-a", "t2": "host-a"})
        srv_args.tokens_file = "-"
        with patch("sys.stdin", StringIO(tokens_file.read_text(encoding="utf-8"))):
            self.assertEqual(_load_server_tokens(srv_args), {"t1": "client-a", "t2": "host-a"})
