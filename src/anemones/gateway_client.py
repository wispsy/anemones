"""First-party asyncio RFC 6455 WebSocket client for SGW1 binary messaging."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import secrets
import ssl
import struct
from typing import Any
from urllib.parse import urlsplit

from .identity import validate_identifier

MAGIC = b"SGW1"
SUBPROTOCOL = "serve-gateway.v1.binary"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

DEFAULT_MAX_FRAME_BYTES = 262_144
DEFAULT_MAX_HEADER_BYTES = 16_384
DEFAULT_MAX_INBOX = 64

_OP_CONTINUATION = 0x0
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA


class GatewayClientError(Exception):
    """Base error for SGW1 WebSocket client failures."""


class GatewayProtocolError(GatewayClientError):
    """Raised on malformed WebSocket or SGW1 wire frames."""


class GatewayCommandError(GatewayClientError):
    """Raised when the gateway rejects a subscribe/unsubscribe/publish command."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class GatewayClosedError(GatewayClientError):
    """Raised when the WebSocket connection closes."""

    def __init__(self, code: int = 1006, reason: str = "") -> None:
        super().__init__(f"gateway closed ({code}): {reason}" if reason else f"gateway closed ({code})")
        self.code = code
        self.reason = reason


@dataclass(frozen=True, slots=True)
class SGWMessage:
    """Decoded inbound message delivered over an SGW1 channel."""

    channel: str
    peer: str
    message_id: str
    payload: bytes
    sequence: int | None = None


def encode_sgw1(metadata: Mapping[str, Any], payload: bytes = b"") -> bytes:
    """Encode a metadata dict and binary payload into an SGW1 packet."""
    header = json.dumps(metadata, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(header) > 65535:
        raise GatewayProtocolError("SGW1 metadata exceeds 65535 bytes")
    return MAGIC + struct.pack("!H", len(header)) + header + payload


def _reject_json_constant(_value: str) -> None:
    raise GatewayProtocolError("non-finite JSON constant in SGW1 metadata")


def decode_sgw1(raw: bytes) -> tuple[dict[str, Any], bytes]:
    """Decode an SGW1 binary packet into (metadata_dict, payload)."""
    if len(raw) < 6 or raw[:4] != MAGIC:
        raise GatewayProtocolError("invalid SGW1 magic header")
    meta_len = struct.unpack("!H", raw[4:6])[0]
    if 6 + meta_len > len(raw):
        raise GatewayProtocolError("truncated SGW1 metadata")
    meta_raw = raw[6 : 6 + meta_len]
    payload = raw[6 + meta_len :]
    try:
        meta = json.loads(meta_raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise GatewayProtocolError("invalid SGW1 JSON metadata") from exc
    if not isinstance(meta, dict):
        raise GatewayProtocolError("SGW1 metadata must be a JSON object")
    return meta, payload


def _mask_payload(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    repeated = (mask * ((len(data) // 4) + 1))[: len(data)]
    masked_int = int.from_bytes(data, "big") ^ int.from_bytes(repeated, "big")
    return masked_int.to_bytes(len(data), "big")


def _sanitize_header(value: str) -> str:
    if "\r" in value or "\n" in value:
        raise ValueError("header values must not contain CR or LF")
    return value


def _parse_ws_url(url: str) -> tuple[bool, str, int, str, str]:
    parsed = urlsplit(url)
    if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
        raise ValueError("URL must use ws:// or wss:// with a hostname")
    use_tls = parsed.scheme == "wss"
    host = parsed.hostname
    port = parsed.port or (443 if use_tls else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    host_header = parsed.netloc
    return use_tls, host, port, target, host_header


class SGW1Client:
    """Asyncio RFC 6455 client speaking the serve-gateway.v1.binary (SGW1) protocol."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        max_inbox: int = DEFAULT_MAX_INBOX,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._max_frame_bytes = max_frame_bytes
        self._write_lock = asyncio.Lock()
        self._inbox: asyncio.Queue[SGWMessage | BaseException] = asyncio.Queue(maxsize=max_inbox)
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._connected = asyncio.Event()
        self._connect_error: BaseException | None = None
        self._closed = False
        self._close_sent = False
        self._req_counter = 0
        self.session_id: str | None = None
        self._reader_task = asyncio.create_task(self._reader_loop())

    @classmethod
    async def connect(
        cls,
        url: str,
        *,
        ssl_context: ssl.SSLContext | None = None,
        headers: Mapping[str, str] | None = None,
        origin: str | None = None,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        max_inbox: int = DEFAULT_MAX_INBOX,
        connect_timeout: float = 10.0,
        allow_insecure_ws: bool = False,
    ) -> SGW1Client:
        """Open a WebSocket connection, negotiate SGW1, and wait for gateway 'connected'."""
        use_tls, host, port, target, host_header = _parse_ws_url(url)
        if not use_tls and not allow_insecure_ws:
            raise ValueError("plaintext ws:// is disabled by default; use wss:// or pass allow_insecure_ws=True")
        ctx = ssl_context
        if use_tls and ctx is None:
            ctx = ssl.create_default_context()
        if not use_tls and ctx is not None:
            raise ValueError("ssl_context requires a wss:// URL")

        async with asyncio.timeout(connect_timeout):
            reader, writer = await asyncio.open_connection(
                host,
                port,
                ssl=ctx,
                server_hostname=host if use_tls else None,
            )
            try:
                ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
                req_lines = [
                    f"GET {target} HTTP/1.1",
                    f"Host: {_sanitize_header(host_header)}",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    f"Sec-WebSocket-Key: {ws_key}",
                    "Sec-WebSocket-Version: 13",
                    f"Sec-WebSocket-Protocol: {SUBPROTOCOL}",
                ]
                if origin is not None:
                    req_lines.append(f"Origin: {_sanitize_header(origin)}")
                if headers:
                    for name, val in headers.items():
                        req_lines.append(f"{_sanitize_header(name)}: {_sanitize_header(val)}")
                req_lines.extend(["", ""])
                writer.write("\r\n".join(req_lines).encode("latin1"))
                await writer.drain()

                raw_headers = await reader.readuntil(b"\r\n\r\n")
                if len(raw_headers) > DEFAULT_MAX_HEADER_BYTES:
                    raise GatewayProtocolError("HTTP upgrade response headers too large")
                cls._verify_upgrade_response(raw_headers, ws_key)
            except BaseException:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                raise

        client = cls(reader, writer, max_frame_bytes=max_frame_bytes, max_inbox=max_inbox)
        try:
            async with asyncio.timeout(connect_timeout):
                await client._connected.wait()
        except BaseException:
            await client.close()
            raise
        if client._connect_error is not None:
            err = client._connect_error
            await client.close()
            raise err
        return client

    @staticmethod
    def _verify_upgrade_response(raw_headers: bytes, ws_key: str) -> None:
        text = raw_headers.decode("latin1")
        lines = text.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or status_parts[1] != "101":
            raise GatewayProtocolError(f"WebSocket handshake rejected: {lines[0]}")
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                raise GatewayProtocolError("malformed HTTP response header")
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()

        if hdrs.get("upgrade", "").lower() != "websocket":
            raise GatewayProtocolError("missing Upgrade: websocket header")
        conn_tokens = {tok.strip().lower() for tok in hdrs.get("connection", "").split(",")}
        if "upgrade" not in conn_tokens:
            raise GatewayProtocolError("missing Connection: Upgrade header")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if hdrs.get("sec-websocket-accept") != expected_accept:
            raise GatewayProtocolError("invalid Sec-WebSocket-Accept")
        if hdrs.get("sec-websocket-protocol") != SUBPROTOCOL:
            raise GatewayProtocolError(f"server did not select {SUBPROTOCOL}")

    async def _send_ws_frame(self, opcode: int, data: bytes) -> None:
        if self._closed and opcode != _OP_CLOSE:
            raise GatewayClosedError(1000, "client closed")
        mask = secrets.token_bytes(4)
        length = len(data)
        first = 0x80 | opcode
        if length < 126:
            header = struct.pack("!BB", first, 0x80 | length)
        elif length < 65536:
            header = struct.pack("!BBH", first, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", first, 0x80 | 127, length)
        frame = header + mask + _mask_payload(data, mask)
        async with self._write_lock:
            if self._writer.is_closing():
                raise GatewayClosedError(1006, "transport closing")
            self._writer.write(frame)
            await self._writer.drain()

    async def _read_single_frame(self) -> tuple[bool, int, bytes]:
        b1, b2 = await self._reader.readexactly(2)
        fin = bool(b1 & 0x80)
        if b1 & 0x70:
            raise GatewayProtocolError("unexpected RSV bits")
        opcode = b1 & 0x0F
        if b2 & 0x80:
            raise GatewayProtocolError("server frames must not be masked")
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._reader.readexactly(8))[0]
        if length > self._max_frame_bytes:
            raise GatewayProtocolError("frame exceeds max_frame_bytes")
        payload = await self._reader.readexactly(length) if length else b""
        return fin, opcode, payload

    async def _recv_ws_message(self) -> tuple[int, bytes]:
        chunks: list[bytes] = []
        message_opcode: int | None = None
        total = 0
        while True:
            fin, opcode, payload = await self._read_single_frame()
            if opcode >= 0x8:
                if not fin or len(payload) > 125:
                    raise GatewayProtocolError("invalid control frame")
                if opcode == _OP_PING:
                    await self._send_ws_frame(_OP_PONG, payload)
                    continue
                if opcode == _OP_PONG:
                    continue
                if opcode == _OP_CLOSE:
                    code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1005
                    reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
                    if not self._close_sent:
                        self._close_sent = True
                        try:
                            await self._send_ws_frame(_OP_CLOSE, struct.pack("!H", 1000))
                        except (OSError, GatewayClientError):
                            pass
                    raise GatewayClosedError(code, reason)
                raise GatewayProtocolError(f"unknown control opcode {opcode}")

            if message_opcode is None:
                if opcode == _OP_CONTINUATION:
                    raise GatewayProtocolError("unexpected continuation frame")
                message_opcode = opcode
            elif opcode != _OP_CONTINUATION:
                raise GatewayProtocolError("expected continuation frame")

            total += len(payload)
            if total > self._max_frame_bytes:
                raise GatewayProtocolError("fragmented message exceeds max_frame_bytes")
            chunks.append(payload)
            if fin:
                return message_opcode, b"".join(chunks)

    async def _reader_loop(self) -> None:
        failure: BaseException | None = None
        try:
            while True:
                opcode, raw = await self._recv_ws_message()
                if opcode != _OP_BINARY:
                    raise GatewayProtocolError("expected binary SGW1 frame")
                meta, payload = decode_sgw1(raw)
                op = meta.get("op")
                if not self._connected.is_set():
                    if op == "connected":
                        self.session_id = meta.get("session")
                        self._connected.set()
                        continue
                    if op == "error":
                        raise GatewayCommandError(str(meta.get("code", "error")))
                    raise GatewayProtocolError(f"unexpected initial gateway op {op!r}")

                if op == "message":
                    msg = SGWMessage(
                        channel=str(meta["channel"]),
                        peer=str(meta["peer"]),
                        message_id=str(meta["id"]),
                        payload=payload,
                        sequence=meta.get("sequence"),
                    )
                    if self._inbox.full():
                        raise GatewayProtocolError("client inbox overflow")
                    self._inbox.put_nowait(msg)
                    continue

                req_id = meta.get("request_id")
                if isinstance(req_id, str) and req_id in self._pending:
                    fut = self._pending.pop(req_id)
                    if not fut.done():
                        fut.set_result(meta)
                    continue

                if op == "error":
                    raise GatewayCommandError(str(meta.get("code", "error")))
        except asyncio.CancelledError:
            failure = GatewayClosedError(1000, "cancelled")
            raise
        except BaseException as exc:
            failure = exc
        finally:
            self._closed = True
            if failure is not None and not self._connected.is_set():
                self._connect_error = failure
                self._connected.set()
            err = failure or GatewayClosedError(1006, "eof")
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()
            if self._inbox.full():
                try:
                    self._inbox.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                self._inbox.put_nowait(err)
            except asyncio.QueueFull:
                pass

    async def _command(
        self,
        op: str,
        channel: str,
        payload: bytes = b"",
        *,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        if self._closed:
            raise GatewayClosedError(1000, "client closed")
        validate_identifier(channel, label="channel", max_length=128)
        self._req_counter += 1
        req_id = f"r{self._req_counter}"
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut
        try:
            packet = encode_sgw1({"v": 1, "op": op, "channel": channel, "request_id": req_id}, payload)
            async with asyncio.timeout(timeout):
                await self._send_ws_frame(_OP_BINARY, packet)
                reply = await fut
        except BaseException:
            self._pending.pop(req_id, None)
            raise
        if reply.get("op") == "error":
            raise GatewayCommandError(str(reply.get("code", "error")))
        return reply

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        """Subscribe to a gateway channel and await acknowledgement."""
        reply = await self._command("subscribe", channel, timeout=timeout)
        if reply.get("op") != "subscribed":
            raise GatewayProtocolError(f"unexpected subscribe reply: {reply.get('op')!r}")

    async def unsubscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        """Unsubscribe from a gateway channel and await acknowledgement."""
        reply = await self._command("unsubscribe", channel, timeout=timeout)
        if reply.get("op") != "unsubscribed":
            raise GatewayProtocolError(f"unexpected unsubscribe reply: {reply.get('op')!r}")

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        """Publish binary payload to channel; returns True if gateway reported overflow."""
        reply = await self._command("publish", channel, payload=payload, timeout=timeout)
        if reply.get("op") != "published":
            raise GatewayProtocolError(f"unexpected publish reply: {reply.get('op')!r}")
        return bool(reply.get("overflow"))

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        """Receive the next inbound SGWMessage, raising if the connection closed or errored."""
        if timeout is None:
            item = await self._inbox.get()
        else:
            async with asyncio.timeout(timeout):
                item = await self._inbox.get()
        if isinstance(item, BaseException):
            raise item
        return item

    async def close(self, code: int = 1000) -> None:
        """Close the WebSocket connection cleanly and release background tasks."""
        if not self._closed:
            self._closed = True
            if not self._close_sent:
                self._close_sent = True
                try:
                    async with asyncio.timeout(1.0):
                        await self._send_ws_frame(_OP_CLOSE, struct.pack("!H", code))
                except (OSError, TimeoutError, GatewayClientError):
                    pass
        if not self._writer.is_closing():
            self._writer.close()
        if not self._reader_task.done():
            self._reader_task.cancel()
        await asyncio.gather(self._reader_task, return_exceptions=True)
        try:
            async with asyncio.timeout(1.0):
                await self._writer.wait_closed()
        except (OSError, TimeoutError):
            pass
