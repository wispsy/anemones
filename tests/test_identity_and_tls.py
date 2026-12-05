import asyncio
from pathlib import Path
import ssl
import tempfile
import unittest

from serve_gateway import Gateway, Limits

from anemones.gateway_client import SGWMessage
from anemones.identity import (
    AuthenticationError,
    ExportTarget,
    HostPolicy,
    PeerIdentity,
    build_mtls_context,
    load_cert_fingerprint,
)
from anemones.tls_channel import CarrierError, PairedChannelCarrier, TLSChannel
from cert_fixtures import generate_device_cert


class _InMemoryGatewayTransport:
    """In-memory adapter around serve_gateway.Gateway matching ChannelClient."""

    def __init__(self, gateway: Gateway, peer_id: str) -> None:
        self._gateway = gateway
        self._session = gateway.open_session(peer_id)
        self._conn = gateway.connect(self._session.id)

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        self._gateway.subscribe(self._conn.id, channel)

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        report = self._gateway.publish(channel, payload, sender=self._conn.id)
        return bool(report.rejected)

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        msg = await self._conn.receive()
        return SGWMessage(channel=msg.channel, peer=msg.peer_id or "", message_id=msg.id, payload=msg.payload)

    async def close(self, code: int = 1000) -> None:
        if not self._conn.closed:
            self._gateway.disconnect(self._conn.id)


class IdentityAndTLSTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.host_crt, self.host_key = generate_device_cert(self.root, "host-a")
        self.client_crt, self.client_key = generate_device_cert(self.root, "client-a")
        self.rogue_crt, self.rogue_key = generate_device_cert(self.root, "rogue")

        self.host_peer = PeerIdentity.from_pem_file("host-a", self.host_crt)
        self.client_peer = PeerIdentity.from_pem_file("client-a", self.client_crt)
        self.rogue_peer = PeerIdentity.from_pem_file("rogue", self.rogue_crt)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_host_policy_authorizes_only_granted_exports(self) -> None:
        policy = HostPolicy(
            exports={"echo": ExportTarget("echo", "127.0.0.1", 9001)},
            peer_grants={"client-a": frozenset({"echo"})},
        )
        self.assertEqual(policy.authorize_export("client-a", "echo"), ExportTarget("echo", "127.0.0.1", 9001))
        self.assertIsNone(policy.authorize_export("client-a", "notes"))
        self.assertIsNone(policy.authorize_export("rogue", "echo"))
        self.assertEqual(load_cert_fingerprint(self.host_crt), self.host_peer.cert_sha256)

    async def test_mtls_over_gateway_bidirectional_and_rejects_unpaired_cert(self) -> None:
        gateway = Gateway(Limits(queue_size=16))
        try:
            host_tr = _InMemoryGatewayTransport(gateway, "host-a")
            client_tr = _InMemoryGatewayTransport(gateway, "client-a")

            host_carrier = PairedChannelCarrier(host_tr, send_channel="h2c", recv_channel="c2h")
            client_carrier = PairedChannelCarrier(client_tr, send_channel="c2h", recv_channel="h2c")

            host_ctx = build_mtls_context(
                server_side=True,
                certfile=self.host_crt,
                keyfile=self.host_key,
                trusted_peers=(self.client_peer,),
            )
            client_ctx = build_mtls_context(
                server_side=False,
                certfile=self.client_crt,
                keyfile=self.client_key,
                trusted_peers=(self.host_peer,),
            )

            host_tls = TLSChannel(host_carrier, host_ctx, server_side=True)
            client_tls = TLSChannel(client_carrier, client_ctx, server_side=False)

            peer_on_host, peer_on_client = await asyncio.gather(
                host_tls.handshake({"client-a": self.client_peer}),
                client_tls.handshake({"host-a": self.host_peer}, expected_device_id="host-a"),
            )
            self.assertEqual(peer_on_host.device_id, "client-a")
            self.assertEqual(peer_on_client.device_id, "host-a")

            payload = b"anemones-tls-payload-" * 3000  # > 32 KiB to exercise chunking + credits
            async def echo_server() -> bytes:
                received = bytearray()
                while len(received) < len(payload):
                    chunk = await host_tls.read()
                    self.assertTrue(chunk)
                    received.extend(chunk)
                    await host_tls.write(chunk)
                return bytes(received)

            async def client_roundtrip() -> bytes:
                await client_tls.write(payload)
                echoed = bytearray()
                while len(echoed) < len(payload):
                    chunk = await client_tls.read()
                    self.assertTrue(chunk)
                    echoed.extend(chunk)
                return bytes(echoed)

            got_host, got_client = await asyncio.gather(echo_server(), client_roundtrip())
            self.assertEqual(got_host, payload)
            self.assertEqual(got_client, payload)
            await asyncio.gather(client_tls.close(), host_tls.close())

            # Unpaired / wrong cert must fail closed
            host_tr2 = _InMemoryGatewayTransport(gateway, "host-a")
            rogue_tr = _InMemoryGatewayTransport(gateway, "rogue")
            host_c2 = PairedChannelCarrier(host_tr2, send_channel="h2c2", recv_channel="c2h2")
            rogue_c = PairedChannelCarrier(rogue_tr, send_channel="c2h2", recv_channel="h2c2")

            rogue_ctx = build_mtls_context(
                server_side=False,
                certfile=self.rogue_crt,
                keyfile=self.rogue_key,
                trusted_peers=(self.host_peer,),
            )
            host_tls2 = TLSChannel(host_c2, host_ctx, server_side=True)
            rogue_tls = TLSChannel(rogue_c, rogue_ctx, server_side=False)

            results = await asyncio.gather(
                host_tls2.handshake({"client-a": self.client_peer}, timeout=2.0),
                rogue_tls.handshake({"host-a": self.host_peer}, timeout=2.0),
                return_exceptions=True,
            )
            self.assertTrue(any(isinstance(r, (ssl.SSLError, AuthenticationError, CarrierError)) for r in results))
        finally:
            gateway.close()
