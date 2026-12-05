import asyncio
from pathlib import Path
import ssl
import tempfile
import unittest

from serve_asgi import Config, Server
from serve_gateway import GatewayApp

from anemones.gateway_client import GatewayProtocolError, SGW1Client
from cert_fixtures import generate_server_cert


class GatewayClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_sgw1_client_over_real_serve_asgi_wss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crt, key = generate_server_cert(Path(tmp))
            server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ssl.load_cert_chain(str(crt), str(key))

            client_ssl = ssl.create_default_context(cafile=str(crt))

            async def authenticate(scope):
                token = dict(scope["headers"]).get(b"authorization")
                return {b"Bearer t1": "peer-1", b"Bearer t2": "peer-2"}.get(token)

            async def authorize(peer, op, channel):
                return channel == "c12"

            app = GatewayApp(
                authenticate=authenticate,
                authorize=authorize,
                allow_missing_origin=True,
            )
            server = Server(app, Config(host="127.0.0.1", port=0, lifespan="on"), ssl_context=server_ssl)
            srv_task = asyncio.create_task(server.serve())
            try:
                await asyncio.wait_for(server.started.wait(), 5)
                host, port = server.address[:2]
                url = f"wss://{host}:{port}/"

                c1 = await SGW1Client.connect(url, ssl_context=client_ssl, headers={"Authorization": "Bearer t1"})
                c2 = await SGW1Client.connect(url, ssl_context=client_ssl, headers={"Authorization": "Bearer t2"})
                try:
                    await c1.subscribe("c12")
                    overflow = await c2.publish("c12", b"\x00\x01hello-sgw1\xff")
                    self.assertFalse(overflow)
                    msg = await c1.recv_message(timeout=2.0)
                    self.assertEqual(msg.channel, "c12")
                    self.assertEqual(msg.peer, "peer-2")
                    self.assertEqual(msg.payload, b"\x00\x01hello-sgw1\xff")
                finally:
                    await c1.close()
                    await c2.close()

                with self.assertRaises(GatewayProtocolError):
                    await SGW1Client.connect(url, ssl_context=client_ssl, headers={"Authorization": "Bearer invalid"})
            finally:
                server._stop.set()
                await asyncio.wait_for(srv_task, 5)
