import asyncio
from pathlib import Path
import tempfile
import unittest

from cert_fixtures import generate_device_cert

from anemones import (
    DRRScheduler,
    MuxSession,
    MuxStream,
    PairedChannelCarrier,
    PeerIdentity,
    ProtocolViolationError,
    SGWMessage,
    TLSChannel,
    build_mtls_context,
)
from anemones.flow import BoundedQueue
from anemones.protocol import MUX_MAGIC, MUX_SETTINGS, SessionSettings, encode_frame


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


class SchedulerAndNegotiationTests(unittest.IsolatedAsyncioTestCase):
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

    def test_drr_scheduler_fairness_across_bulk_and_interactive_streams(self) -> None:
        sched = DRRScheduler(quantum=1024)
        q_bulk: BoundedQueue[tuple[int, bytes]] = BoundedQueue(64)
        q_interactive: BoundedQueue[tuple[int, bytes]] = BoundedQueue(64)
        sched.register_stream(1, q_bulk)
        sched.register_stream(3, q_interactive)

        for _ in range(10):
            q_bulk.try_put((0x04, b"B" * 1024))
        q_interactive.try_put((0x04, b"hi"))
        sched.mark_ready(1)
        sched.mark_ready(3)

        order: list[int] = []
        while (item := sched.pop_next()) is not None:
            order.append(item[0])

        # Stream 1 sends 1 quantum (1024 bytes), then Stream 3 is scheduled immediately in round 2!
        self.assertEqual(order[0], 1)
        self.assertEqual(order[1], 3)
        self.assertEqual(len(order), 11)

    def test_drr_handles_frame_larger_than_single_quantum(self) -> None:
        sched = DRRScheduler(quantum=512)
        q_big: BoundedQueue[tuple[int, bytes]] = BoundedQueue(4)
        sched.register_stream(1, q_big)
        q_big.try_put((0x04, b"X" * 1000))
        sched.mark_ready(1)
        item = sched.pop_next()
        self.assertEqual(item, (1, 0x04, b"X" * 1000))
        self.assertTrue(sched.empty)

    async def test_session_settings_negotiate_minimum_limits_and_asymmetric_windows(self) -> None:
        h_tls, c_tls = await self._paired_tls()

        async def on_open(stream: MuxStream, export_name: str) -> None:
            await stream.accept()
            while chunk := await stream.recv_data():
                await stream.send_data(chunk)
            await stream.close_write()

        host_mux = MuxSession(
            h_tls,
            server_side=True,
            on_open=on_open,
            max_streams=4,
            initial_window=4096,
            chunk_size=1024,
            max_frame_payload=8192,
            heartbeat_interval=None,
        )
        client_mux = MuxSession(
            c_tls,
            server_side=False,
            max_streams=16,
            initial_window=16384,
            chunk_size=2048,
            max_frame_payload=16384,
            heartbeat_interval=None,
        )
        await asyncio.gather(host_mux.start(), client_mux.start())
        try:
            self.assertEqual(client_mux.negotiated_max_streams, 4)
            self.assertEqual(host_mux.negotiated_max_streams, 4)
            self.assertEqual(client_mux.negotiated_chunk_size, 1024)
            self.assertEqual(client_mux.negotiated_max_payload, 8192)
            self.assertEqual(client_mux.peer_settings, SessionSettings(4, 4096, 1024, 8192))
            self.assertEqual(host_mux.peer_settings, SessionSettings(16, 16384, 2048, 16384))

            s = await client_mux.open_stream("echo")
            self.assertEqual(s._send_window, 4096)
            self.assertEqual(s._recv_window, 16384)
            payload = b"negotiated-" * 1000
            await s.send_data(payload)
            await s.close_write()
            out = bytearray()
            while c := await s.recv_data(timeout=2.0):
                out.extend(c)
            self.assertEqual(bytes(out), payload)
        finally:
            await asyncio.gather(host_mux.close(), client_mux.close())

    async def test_invalid_peer_settings_rejected(self) -> None:
        h_tls, c_tls = await self._paired_tls()
        client_mux = MuxSession(c_tls, server_side=False, heartbeat_interval=None)
        try:
            # Send valid AMX1 preamble + invalid 0-stream settings payload
            bad_settings = encode_frame(0, MUX_SETTINGS, b"\x00" * 16)
            await h_tls.write(MUX_MAGIC + bad_settings)
            with self.assertRaises(ProtocolViolationError):
                await client_mux.start(timeout=2.0)
        finally:
            await asyncio.gather(client_mux.close(), h_tls.close())
