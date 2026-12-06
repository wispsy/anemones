import asyncio
from pathlib import Path
import struct
import tempfile
import unittest

from cert_fixtures import generate_device_cert

from anemones.mux import (
    ExportDeniedError,
    MUX_DATA,
    MUX_MAGIC,
    MuxSession,
    MuxStream,
    StreamLimitError,
    StreamProtocolError,
    StreamResetError,
)
from anemones.identity import PeerIdentity, build_mtls_context
from anemones.tls_channel import CarrierError, PairedChannelCarrier, SGWMessage, TLSChannel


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


class MuxTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.host_crt, self.host_key = generate_device_cert(self.root, "host-a")
        self.client_crt, self.client_key = generate_device_cert(self.root, "client-a")
        self.host_peer = PeerIdentity.from_pem_file("host-a", self.host_crt)
        self.client_peer = PeerIdentity.from_pem_file("client-a", self.client_crt)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _paired_tls(self) -> tuple[TLSChannel, TLSChannel]:
        a, b = _LoopbackChannel(), _LoopbackChannel()
        a.peer, b.peer = b, a
        h_ctx = build_mtls_context(
            server_side=True, certfile=self.host_crt, keyfile=self.host_key, trusted_peers=(self.client_peer,)
        )
        c_ctx = build_mtls_context(
            server_side=False, certfile=self.client_crt, keyfile=self.client_key, trusted_peers=(self.host_peer,)
        )
        h_tls = TLSChannel(PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h"), h_ctx, server_side=True)
        c_tls = TLSChannel(PairedChannelCarrier(b, send_channel="c2h", recv_channel="h2c"), c_ctx, server_side=False)
        await asyncio.gather(
            h_tls.handshake({"client-a": self.client_peer}),
            c_tls.handshake({"host-a": self.host_peer}, expected_device_id="host-a"),
        )
        return h_tls, c_tls

    async def test_concurrent_streams_and_independent_reset_and_reject(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            if export_name == "forbidden":
                await stream.reject("forbidden")
                return
            await stream.accept()
            if export_name == "reset-me":
                await stream.reset("boom")
                return
            while chunk := await stream.recv_data():
                await stream.send_data(chunk.upper())
            await stream.close_write()

        server_mux = MuxSession(h_tls, server_side=True, on_open=on_open, heartbeat_interval=None)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(server_mux.start(), client_mux.start())
        try:
            # 1. Rejected stream does not affect session
            with self.assertRaises(ExportDeniedError):
                await client_mux.open_stream("forbidden")

            # 2. Multiple concurrent streams succeed and isolate a reset sibling
            s1, s2, s3 = await asyncio.gather(
                client_mux.open_stream("echo"),
                client_mux.open_stream("echo"),
                client_mux.open_stream("reset-me"),
            )
            with self.assertRaises(StreamResetError):
                await s3.recv_data(timeout=2.0)

            async def roundtrip(stream: MuxStream, payload: bytes) -> bytes:
                await stream.send_data(payload)
                await stream.close_write()
                out = bytearray()
                while chunk := await stream.recv_data(timeout=2.0):
                    out.extend(chunk)
                return bytes(out)

            p1 = b"alpha-" * 15_000
            p2 = b"beta-" * 15_000
            r1, r2 = await asyncio.gather(roundtrip(s1, p1), roundtrip(s2, p2))
            self.assertEqual(r1, p1.upper())
            self.assertEqual(r2, p2.upper())
            self.assertFalse(client_mux.is_closed)
            self.assertFalse(server_mux.is_closed)
        finally:
            await asyncio.gather(client_mux.close(), server_mux.close())

    async def test_max_streams_and_receive_window_enforced(self) -> None:
        h_tls, c_tls = await self._paired_tls()
        opened: list[MuxStream] = []

        async def on_open(stream: MuxStream, export_name: str) -> None:
            opened.append(stream)
            await stream.accept()

        server_mux = MuxSession(
            h_tls, server_side=True, on_open=on_open, max_streams=1, initial_window=512, chunk_size=256, heartbeat_interval=None
        )
        client_mux = MuxSession(
            c_tls, server_side=False, max_streams=4, initial_window=512, chunk_size=256, heartbeat_interval=None
        )
        await asyncio.gather(server_mux.start(), client_mux.start())
        try:
            s1 = await client_mux.open_stream("echo")
            with self.assertRaises(StreamLimitError) as exc:
                await client_mux.open_stream("echo")
            self.assertIn("stream_limit", str(exc.exception))

            # Exceed s1's 512-byte recv_window without draining on server
            await client_mux._enqueue_data(s1.stream_id, MUX_DATA, b"x" * 600)
            with self.assertRaises(StreamResetError):
                await asyncio.wait_for(s1.recv_data(), 2.0)
        finally:
            await asyncio.gather(client_mux.close(), server_mux.close())

    async def test_heartbeat_ping_pong_and_timeout(self) -> None:
        h_tls, c_tls = await self._paired_tls()
        server_mux = MuxSession(h_tls, server_side=True, heartbeat_interval=0.05, heartbeat_timeout=0.3)
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=0.05, heartbeat_timeout=0.3)
        await asyncio.gather(server_mux.start(), client_mux.start())
        try:
            await client_mux.ping(timeout=1.0)
            await asyncio.sleep(0.15)
            self.assertFalse(client_mux.is_closed)

            # Stop server reader so PONG stops arriving -> client heartbeat must time out and abort
            assert server_mux._reader_task is not None
            server_mux._reader_task.cancel()
            await asyncio.gather(server_mux._reader_task, return_exceptions=True)
            await asyncio.wait_for(client_mux.wait_closed(), 2.0)
            self.assertIsInstance(client_mux.close_error, CarrierError)
        finally:
            await asyncio.gather(client_mux.close(), server_mux.close())

    async def test_invalid_preamble_fails_closed(self) -> None:
        h_tls, c_tls = await self._paired_tls()
        bad_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        try:
            await h_tls.write(b"BAD!" if MUX_MAGIC != b"BAD!" else b"NOPE")
            with self.assertRaises(StreamProtocolError):
                await bad_mux.start(timeout=2.0)
        finally:
            await asyncio.gather(bad_mux.close(), h_tls.close())
