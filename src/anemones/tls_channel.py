"""Mutual TLS 1.3 over paired directional SGW1 channels with readiness and credit bounds."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import ssl
import struct
from typing import Protocol

from .errors import SessionUnavailableError
from .gateway_client import GatewayClientError, SGWMessage
from .identity import PeerIdentity, authenticate_peer

_TAG_READY = 0x01
_TAG_TLS = 0x02
_TAG_CREDIT = 0x03
_TAG_CLOSE = 0x04

DEFAULT_CHUNK_BYTES = 24_576
DEFAULT_WINDOW_FRAMES = 6
DEFAULT_CREDIT_BATCH = 2


class ChannelClient(Protocol):
    """Minimal SGW1 transport surface required by PairedChannelCarrier."""

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None: ...
    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool: ...
    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage: ...
    async def close(self, code: int = 1000) -> None: ...


class CarrierError(SessionUnavailableError):
    """Raised when the underlying SGW1 carrier overflows, drops sequence, or disconnects."""


class PairedChannelCarrier:
    """Ordered, credit-bounded byte-chunk carrier over two directional SGW1 channels."""

    def __init__(
        self,
        client: ChannelClient,
        *,
        send_channel: str,
        recv_channel: str,
        window_frames: int = DEFAULT_WINDOW_FRAMES,
        credit_batch: int = DEFAULT_CREDIT_BATCH,
        max_chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> None:
        if send_channel == recv_channel:
            raise ValueError("send_channel and recv_channel must be distinct")
        if window_frames < 2 or credit_batch < 1 or credit_batch > window_frames:
            raise ValueError("invalid carrier window/credit parameters")
        self._client = client
        self.send_channel = send_channel
        self.recv_channel = recv_channel
        self._window_frames = window_frames
        self._credit_batch = credit_batch
        self._max_chunk_bytes = max_chunk_bytes

        self._send_credits = window_frames
        self._recv_credits = window_frames
        self._credit_event = asyncio.Event()
        self._credit_event.set()
        self._publish_lock = asyncio.Lock()

        self._send_seq = 0
        self._expected_recv_seq = 0
        self._consumed_since_credit = 0

        self._ready_event = asyncio.Event()
        self._ack_sent = False
        self._closed = False
        self._error: BaseException | None = None
        self._tls_inbox: asyncio.Queue[bytes | BaseException | None] = asyncio.Queue(
            maxsize=window_frames + 2
        )
        self._pump_task: asyncio.Task[None] | None = None

    async def wait_ready(self, *, timeout: float = 5.0) -> None:
        """Subscribe and confirm both peers are ready before sending TLS handshake bytes."""
        await self._client.subscribe(self.recv_channel, timeout=timeout)
        self._pump_task = asyncio.create_task(self._pump_loop())
        try:
            async with asyncio.timeout(timeout):
                while not self._ready_event.is_set():
                    if self._closed:
                        raise self._error or CarrierError("carrier_closed_during_ready")
                    await self._publish_control(bytes([_TAG_READY, 0]), timeout=timeout)
                    try:
                        await asyncio.wait_for(self._ready_event.wait(), timeout=0.025)
                    except TimeoutError:
                        continue
                if self._closed:
                    raise self._error or CarrierError("carrier_closed_during_ready")
        except BaseException:
            await self.close(notify_peer=False)
            raise

    async def _publish_control(self, frame: bytes, *, timeout: float = 5.0) -> None:
        async with self._publish_lock:
            if self._closed:
                raise self._error or CarrierError("carrier_closed")
            overflow = await self._client.publish(self.send_channel, frame, timeout=timeout)
            if overflow:
                self._fail(CarrierError("gateway_queue_overflow"))
                raise self._error  # type: ignore[misc]

    async def _pump_loop(self) -> None:
        try:
            while not self._closed:
                msg = await self._client.recv_message()
                if msg.channel != self.recv_channel:
                    continue
                raw = msg.payload
                if not raw:
                    raise CarrierError("empty_carrier_frame")
                tag = raw[0]
                body = raw[1:]
                if tag == _TAG_READY:
                    if len(body) != 1:
                        raise CarrierError("malformed_ready_frame")
                    self._ready_event.set()
                    if body[0] == 0 and not self._ack_sent:
                        self._ack_sent = True
                        await self._publish_control(bytes([_TAG_READY, 1]))
                elif tag == _TAG_CREDIT:
                    if len(body) != 2:
                        raise CarrierError("malformed_credit_frame")
                    delta = struct.unpack("!H", body)[0]
                    if delta == 0:
                        raise CarrierError("zero_credit_frame")
                    self._send_credits = min(self._window_frames, self._send_credits + delta)
                    if self._send_credits > 0:
                        self._credit_event.set()
                elif tag == _TAG_TLS:
                    if len(body) < 4:
                        raise CarrierError("truncated_tls_frame")
                    seq = struct.unpack("!I", body[:4])[0]
                    if seq != self._expected_recv_seq:
                        raise CarrierError(f"tls_sequence_gap: expected {self._expected_recv_seq}, got {seq}")
                    self._expected_recv_seq += 1
                    data = body[4:]
                    if not data:
                        raise CarrierError("empty_tls_frame")
                    if self._recv_credits <= 0:
                        raise CarrierError("carrier_credit_exceeded")
                    if self._tls_inbox.full():
                        raise CarrierError("tls_inbox_overflow")
                    self._recv_credits -= 1
                    self._tls_inbox.put_nowait(data)
                elif tag == _TAG_CLOSE:
                    self._signal_eof()
                    return
                else:
                    raise CarrierError(f"unknown_carrier_tag: {tag}")
        except asyncio.CancelledError:
            self._signal_eof()
            raise
        except Exception as exc:
            self._fail(exc if isinstance(exc, CarrierError) else CarrierError(str(exc) or type(exc).__name__))

    def _signal_eof(self) -> None:
        self._closed = True
        self._ready_event.set()
        self._credit_event.set()
        if not self._tls_inbox.full():
            self._tls_inbox.put_nowait(None)

    def _fail(self, exc: BaseException) -> None:
        if self._error is None:
            self._error = exc
        self._closed = True
        self._ready_event.set()
        self._credit_event.set()
        if self._tls_inbox.full():
            try:
                self._tls_inbox.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            self._tls_inbox.put_nowait(exc)
        except asyncio.QueueFull:
            pass

    async def send_tls(self, data: bytes, *, timeout: float = 10.0) -> None:
        """Send encrypted TLS bytes in bounded chunks under carrier window credits."""
        if not data:
            return
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + self._max_chunk_bytes]
            offset += len(chunk)
            async with asyncio.timeout(timeout):
                while self._send_credits <= 0:
                    if self._closed:
                        raise self._error or CarrierError("carrier_closed")
                    self._credit_event.clear()
                    if self._send_credits > 0:
                        break
                    await self._credit_event.wait()
            async with self._publish_lock:
                if self._closed:
                    raise self._error or CarrierError("carrier_closed")
                self._send_credits -= 1
                if self._send_credits <= 0:
                    self._credit_event.clear()
                seq = self._send_seq
                self._send_seq += 1
                frame = bytes([_TAG_TLS]) + struct.pack("!I", seq) + chunk
                overflow = await self._client.publish(self.send_channel, frame, timeout=timeout)
                if overflow:
                    err = CarrierError("gateway_queue_overflow")
                    self._fail(err)
                    raise err

    async def recv_tls(self, *, timeout: float | None = None) -> bytes | None:
        """Receive the next ordered TLS ciphertext chunk and replenish credits on consumption."""
        if self._error is not None and self._tls_inbox.empty():
            raise self._error
        if timeout is None:
            item = await self._tls_inbox.get()
        else:
            async with asyncio.timeout(timeout):
                item = await self._tls_inbox.get()
        if isinstance(item, BaseException):
            raise item
        if item is not None:
            self._consumed_since_credit += 1
            if self._consumed_since_credit >= self._credit_batch and not self._closed:
                grant = self._consumed_since_credit
                self._consumed_since_credit = 0
                self._recv_credits = min(self._window_frames, self._recv_credits + grant)
                await self._publish_control(bytes([_TAG_CREDIT]) + struct.pack("!H", grant))
        return item

    async def close(self, *, notify_peer: bool = True) -> None:
        """Close the carrier and signal the peer if still connected."""
        if notify_peer and not self._closed:
            try:
                async with asyncio.timeout(1.0):
                    await self._publish_control(bytes([_TAG_CLOSE]), timeout=1.0)
            except (CarrierError, GatewayClientError, OSError, TimeoutError):
                pass
        self._signal_eof()
        if self._pump_task is not None and not self._pump_task.done():
            self._pump_task.cancel()
            await asyncio.gather(self._pump_task, return_exceptions=True)


class TLSChannel:
    """Mutual TLS 1.3 byte stream backed by ssl.SSLObject + MemoryBIO over PairedChannelCarrier."""

    def __init__(
        self,
        carrier: PairedChannelCarrier,
        ssl_context: ssl.SSLContext,
        *,
        server_side: bool,
    ) -> None:
        self._carrier = carrier
        self._in_bio = ssl.MemoryBIO()
        self._out_bio = ssl.MemoryBIO()
        self._ssl_obj = ssl_context.wrap_bio(self._in_bio, self._out_bio, server_side=server_side)
        self._send_lock = asyncio.Lock()
        self._read_lock = asyncio.Lock()
        self._peer_identity: PeerIdentity | None = None
        self._closed = False
        self._eof = False

    @property
    def peer_identity(self) -> PeerIdentity | None:
        """Return the authenticated PeerIdentity once handshake succeeds."""
        return self._peer_identity

    async def _flush_out(self, *, timeout: float = 10.0) -> None:
        async with self._send_lock:
            if self._out_bio.pending:
                out = self._out_bio.read()
                if out:
                    await self._carrier.send_tls(out, timeout=timeout)

    async def handshake(
        self,
        trusted_peers: Mapping[str, PeerIdentity],
        *,
        expected_device_id: str | None = None,
        timeout: float = 10.0,
    ) -> PeerIdentity:
        """Complete pre-TLS carrier readiness, TLS 1.3 mTLS handshake, and fingerprint pinning."""
        try:
            await self._carrier.wait_ready(timeout=timeout)
            async with asyncio.timeout(timeout):
                while True:
                    need_read = False
                    try:
                        self._ssl_obj.do_handshake()
                        await self._flush_out(timeout=timeout)
                        break
                    except ssl.SSLWantReadError:
                        need_read = True
                    await self._flush_out(timeout=timeout)
                    if need_read:
                        chunk = await self._carrier.recv_tls()
                        if chunk is None:
                            raise CarrierError("carrier_eof_during_handshake")
                        self._in_bio.write(chunk)

            peer = authenticate_peer(
                self._ssl_obj,
                trusted_peers,
                expected_device_id=expected_device_id,
            )
            self._peer_identity = peer
            return peer
        except BaseException:
            await self.close(notify_peer=True)
            raise

    async def write(self, data: bytes, *, timeout: float = 10.0) -> None:
        """Encrypt and transmit plaintext bytes atomically over the mTLS channel."""
        if not data:
            return
        async with self._send_lock:
            if self._closed:
                raise CarrierError("tls_channel_closed")
            offset = 0
            while offset < len(data):
                written = self._ssl_obj.write(data[offset : offset + 16_384])
                offset += written
                out = self._out_bio.read()
                if out:
                    await self._carrier.send_tls(out, timeout=timeout)

    async def read(self, max_bytes: int = 16_384, *, timeout: float | None = None) -> bytes:
        """Read decrypted plaintext bytes; returns b'' on clean TLS EOF."""
        async with self._read_lock:
            if self._eof:
                return b""
            while True:
                try:
                    data = self._ssl_obj.read(max_bytes)
                    if self._out_bio.pending:
                        await self._flush_out()
                    if data == b"":
                        self._eof = True
                    return data
                except ssl.SSLWantReadError:
                    if self._out_bio.pending:
                        await self._flush_out()
                    chunk = await self._carrier.recv_tls(timeout=timeout)
                    if chunk is None:
                        self._in_bio.write_eof()
                        raise CarrierError("carrier_eof_before_tls_close_notify")
                    self._in_bio.write(chunk)
                except ssl.SSLEOFError as exc:
                    raise CarrierError("unexpected_tls_eof") from exc

    async def close(self, *, notify_peer: bool = True) -> None:
        """Send TLS close_notify if possible and close the underlying carrier."""
        if not self._closed:
            self._closed = True
            if notify_peer and self._peer_identity is not None:
                try:
                    async with asyncio.timeout(1.0):
                        async with self._send_lock:
                            try:
                                self._ssl_obj.unwrap()
                            except (ssl.SSLWantReadError, ssl.SSLError):
                                pass
                            if self._out_bio.pending:
                                out = self._out_bio.read()
                                if out:
                                    await self._carrier.send_tls(out, timeout=1.0)
                except (CarrierError, GatewayClientError, OSError, TimeoutError):
                    pass
        await self._carrier.close(notify_peer=notify_peer)
