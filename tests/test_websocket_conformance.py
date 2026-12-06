import asyncio
import base64
import hashlib
import struct
import unittest

from anemones.gateway_client import (
    GatewayClosedError,
    GatewayProtocolError,
    SGW1Client,
    SUBPROTOCOL,
    encode_sgw1,
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_server_frame(opcode: int, payload: bytes, *, fin: bool = True, rsv: int = 0, masked: bool = False) -> bytes:
    first = (0x80 if fin else 0x00) | (rsv << 4) | opcode
    length = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if length < 126:
        header = struct.pack("!BB", first, mask_bit | length)
    elif length < 65536:
        header = struct.pack("!BBH", first, mask_bit | 126, length)
    else:
        header = struct.pack("!BBQ", first, mask_bit | 127, length)
    if masked:
        key = b"\x11\x22\x33\x44"
        body = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
        return header + key + body
    return header + payload


async def _read_client_frame(reader: asyncio.StreamReader) -> tuple[bool, int, bytes]:
    b1, b2 = await reader.readexactly(2)
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    if not (b2 & 0x80):
        raise AssertionError("client frame must be masked")
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    mask = await reader.readexactly(4)
    masked = await reader.readexactly(length)
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(masked))
    return fin, opcode, payload


async def _accept_ws_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    bad_accept: bool = False,
    omit_subprotocol: bool = False,
    status_line: str = "HTTP/1.1 101 Switching Protocols",
    omit_upgrade: bool = False,
) -> None:
    raw = await reader.readuntil(b"\r\n\r\n")
    headers = {}
    for line in raw.decode("latin1").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    key = headers["sec-websocket-key"]
    accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
    if bad_accept:
        accept = "AAAA" + accept[4:]
    resp = [status_line]
    if not omit_upgrade:
        resp.extend(["Upgrade: websocket", "Connection: Upgrade"])
    resp.append(f"Sec-WebSocket-Accept: {accept}")
    if not omit_subprotocol:
        resp.append(f"Sec-WebSocket-Protocol: {SUBPROTOCOL}")
    resp.extend(["", ""])
    writer.write("\r\n".join(resp).encode("latin1"))
    await writer.drain()


class WebSocketConformanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_plaintext_ws_disabled_by_default_and_opt_in_works(self) -> None:
        with self.assertRaises(ValueError):
            await SGW1Client.connect("ws://127.0.0.1:1/")

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                await writer.drain()
                await asyncio.sleep(0.1)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        try:
            client = await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            self.assertEqual(client.session_id, "s1")
            await client.close()
        finally:
            srv.close()
            await srv.wait_closed()

    async def test_fragmented_binary_message_with_interleaved_ping_pong(self) -> None:
        pong_received = asyncio.Event()

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                await writer.drain()

                full_msg = encode_sgw1(
                    {"v": 1, "op": "message", "id": "m1", "peer": "p1", "channel": "ch"},
                    b"hello-fragmented-world",
                )
                mid = len(full_msg) // 2
                writer.write(_ws_server_frame(0x2, full_msg[:mid], fin=False))
                writer.write(_ws_server_frame(0x9, b"ping-1", fin=True))
                writer.write(_ws_server_frame(0x0, full_msg[mid:], fin=True))
                await writer.drain()

                fin, op, payload = await _read_client_frame(reader)
                self.assertTrue(fin)
                self.assertEqual(op, 0xA)
                self.assertEqual(payload, b"ping-1")
                pong_received.set()
                await asyncio.sleep(0.1)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        try:
            client = await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            try:
                msg = await client.recv_message(timeout=2.0)
                self.assertEqual(msg.payload, b"hello-fragmented-world")
                await asyncio.wait_for(pong_received.wait(), 2.0)
            finally:
                await client.close()
        finally:
            srv.close()
            await srv.wait_closed()

    async def test_protocol_violations_rejected(self) -> None:
        bad_frames = [
            _ws_server_frame(0x2, b"SGW1", masked=True),  # masked server frame
            _ws_server_frame(0x2, b"SGW1", rsv=0x4),  # unexpected RSV1 extension bit
            _ws_server_frame(0x0, b"orphan"),  # unexpected continuation
            _ws_server_frame(0x2, b"part1", fin=False) + _ws_server_frame(0x2, b"part2", fin=True),  # non-cont data
            _ws_server_frame(0x9, b"ctrl", fin=False),  # fragmented control frame
            _ws_server_frame(0x9, b"x" * 126, fin=True),  # oversized control frame
            _ws_server_frame(0x1, b'{"v":1,"op":"connected"}'),  # text frame instead of binary
            _ws_server_frame(0x2, b"BAD!" + b"\x00\x02{}"),  # invalid SGW1 magic
            _ws_server_frame(0x2, b"SGW1" + struct.pack("!H", 50) + b"{}"),  # truncated SGW1 metadata
            _ws_server_frame(0x2, b"SGW1" + struct.pack("!H", 3) + b"{no"),  # invalid SGW1 JSON
            _ws_server_frame(0x2, b"SGW1" + struct.pack("!H", 2) + b"[]"),  # non-object JSON metadata
            _ws_server_frame(0x2, b"SGW1" + struct.pack("!H", 8) + b'{"v":NaN}'),  # non-finite NaN constant
            _ws_server_frame(0x3, b"reserved-data-op"),  # reserved non-control opcode
            _ws_server_frame(0xB, b"reserved-ctrl-op"),  # reserved control opcode
            _ws_server_frame(0x2, b"x" * 300),  # exceeds max_frame_bytes=256
        ]

        for bad in bad_frames:
            async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, frame: bytes = bad) -> None:
                try:
                    await _accept_ws_handshake(reader, writer)
                    writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                    writer.write(frame)
                    await writer.drain()
                    await asyncio.sleep(0.05)
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

            srv = await asyncio.start_server(handler, "127.0.0.1", 0)
            port = int(srv.sockets[0].getsockname()[1])
            try:
                client = await SGW1Client.connect(
                    f"ws://127.0.0.1:{port}/",
                    allow_insecure_ws=True,
                    max_frame_bytes=256,
                )
                try:
                    with self.assertRaises(GatewayProtocolError):
                        await client.recv_message(timeout=2.0)
                finally:
                    await client.close()
            finally:
                srv.close()
                await srv.wait_closed()

    async def test_extended_16bit_and_64bit_lengths_and_empty_or_non_utf8_close(self) -> None:
        async def handler_extended(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                # 16-bit extended length (200 bytes > 125) and 64-bit extended length (> 65535 bytes)
                p16 = encode_sgw1({"v": 1, "op": "message", "id": "m16", "peer": "p", "channel": "ch"}, b"A" * 200)
                p64 = encode_sgw1({"v": 1, "op": "message", "id": "m64", "peer": "p", "channel": "ch"}, b"B" * 70_000)
                writer.write(_ws_server_frame(0x2, p16))
                writer.write(_ws_server_frame(0x2, p64))
                # Empty close frame -> code 1005
                writer.write(_ws_server_frame(0x8, b""))
                await writer.drain()
                await asyncio.sleep(0.05)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handler_extended, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        try:
            client = await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            try:
                m16 = await client.recv_message(timeout=2.0)
                m64 = await client.recv_message(timeout=2.0)
                self.assertEqual(m16.payload, b"A" * 200)
                self.assertEqual(m64.payload, b"B" * 70_000)
                with self.assertRaises(GatewayClosedError) as closed_exc:
                    await client.recv_message(timeout=2.0)
                self.assertEqual(closed_exc.exception.code, 1005)
            finally:
                await client.close()
        finally:
            srv.close()
            await srv.wait_closed()

        async def handler_bad_utf8_close(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                writer.write(_ws_server_frame(0x8, struct.pack("!H", 1008) + b"\xff\xfe"))
                await writer.drain()
                await asyncio.sleep(0.05)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv2 = await asyncio.start_server(handler_bad_utf8_close, "127.0.0.1", 0)
        port2 = int(srv2.sockets[0].getsockname()[1])
        try:
            client2 = await SGW1Client.connect(f"ws://127.0.0.1:{port2}/", allow_insecure_ws=True)
            try:
                with self.assertRaises(GatewayClosedError) as closed2:
                    await client2.recv_message(timeout=2.0)
                self.assertEqual(closed2.exception.code, 1008)
                self.assertIn("\ufffd", closed2.exception.reason)
            finally:
                await client2.close()
        finally:
            srv2.close()
            await srv2.wait_closed()

    async def test_close_codes_propagate_to_inbox_and_pending_commands(self) -> None:
        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                await writer.drain()
                # Wait for client's publish frame, then close with 1013
                await _read_client_frame(reader)
                writer.write(_ws_server_frame(0x8, struct.pack("!H", 1013) + b"overloaded"))
                await writer.drain()
                fin, op, _ = await _read_client_frame(reader)
                self.assertTrue(fin)
                self.assertEqual(op, 0x8)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        try:
            client = await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            try:
                with self.assertRaises(GatewayClosedError) as pub_exc:
                    await client.publish("ch", b"hello")
                self.assertEqual(pub_exc.exception.code, 1013)
                self.assertEqual(pub_exc.exception.reason, "overloaded")

                with self.assertRaises(GatewayClosedError) as recv_exc:
                    await client.recv_message(timeout=1.0)
                self.assertEqual(recv_exc.exception.code, 1013)
            finally:
                await client.close()
        finally:
            srv.close()
            await srv.wait_closed()

    async def test_handshake_rejects_bad_http_upgrade_responses(self) -> None:
        cases = [
            {"bad_accept": True},
            {"omit_subprotocol": True},
            {"omit_upgrade": True},
            {"status_line": "HTTP/1.1 403 Forbidden"},
        ]
        for kwargs in cases:
            async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, kw=kwargs) -> None:
                try:
                    await _accept_ws_handshake(reader, writer, **kw)
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

            srv = await asyncio.start_server(handler, "127.0.0.1", 0)
            port = int(srv.sockets[0].getsockname()[1])
            try:
                with self.assertRaises(GatewayProtocolError):
                    await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            finally:
                srv.close()
                await srv.wait_closed()

    async def test_extended_16bit_and_64bit_lengths_and_empty_or_non_utf8_close(self) -> None:
        async def handler_extended(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                # 16-bit extended length (200 bytes > 125) and 64-bit extended length (> 65535 bytes)
                p16 = encode_sgw1({"v": 1, "op": "message", "id": "m16", "peer": "p", "channel": "ch"}, b"A" * 200)
                p64 = encode_sgw1({"v": 1, "op": "message", "id": "m64", "peer": "p", "channel": "ch"}, b"B" * 70_000)
                writer.write(_ws_server_frame(0x2, p16))
                writer.write(_ws_server_frame(0x2, p64))
                # Empty close frame -> code 1005
                writer.write(_ws_server_frame(0x8, b""))
                await writer.drain()
                await asyncio.sleep(0.05)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv = await asyncio.start_server(handler_extended, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        try:
            client = await SGW1Client.connect(f"ws://127.0.0.1:{port}/", allow_insecure_ws=True)
            try:
                m16 = await client.recv_message(timeout=2.0)
                m64 = await client.recv_message(timeout=2.0)
                self.assertEqual(m16.payload, b"A" * 200)
                self.assertEqual(m64.payload, b"B" * 70_000)
                with self.assertRaises(GatewayClosedError) as closed_exc:
                    await client.recv_message(timeout=2.0)
                self.assertEqual(closed_exc.exception.code, 1005)
            finally:
                await client.close()
        finally:
            srv.close()
            await srv.wait_closed()

        async def handler_bad_utf8_close(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await _accept_ws_handshake(reader, writer)
                writer.write(_ws_server_frame(0x2, encode_sgw1({"v": 1, "op": "connected", "session": "s1"})))
                writer.write(_ws_server_frame(0x8, struct.pack("!H", 1008) + b"\xff\xfe"))
                await writer.drain()
                await asyncio.sleep(0.05)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        srv2 = await asyncio.start_server(handler_bad_utf8_close, "127.0.0.1", 0)
        port2 = int(srv2.sockets[0].getsockname()[1])
        try:
            client2 = await SGW1Client.connect(f"ws://127.0.0.1:{port2}/", allow_insecure_ws=True)
            try:
                with self.assertRaises(GatewayClosedError) as closed2:
                    await client2.recv_message(timeout=2.0)
                self.assertEqual(closed2.exception.code, 1008)
                self.assertIn("\ufffd", closed2.exception.reason)
            finally:
                await client2.close()
        finally:
            srv2.close()
            await srv2.wait_closed()
