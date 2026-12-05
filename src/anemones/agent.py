"""Host agent terminating mTLS gateway tunnels onto authorized local TCP exports."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import ssl

from .gateway_client import GatewayClosedError, SGW1Client
from .identity import AuthenticationError, HostPolicy, PeerIdentity
from .stream import (
    FRAME_OPEN,
    FRAME_OPEN_ERR,
    FRAME_OPEN_OK,
    FrameCodec,
    StreamProtocolError,
    bridge_tcp_over_tls,
)
from .tls_channel import PairedChannelCarrier, TLSChannel


class HostAgent:
    """Serves a single paired gateway session and bridges one authorized local TCP export."""

    def __init__(
        self,
        *,
        gateway_url: str,
        gateway_token: str,
        host_ssl_context: ssl.SSLContext,
        trusted_clients: Mapping[str, PeerIdentity],
        policy: HostPolicy,
        gateway_ssl_context: ssl.SSLContext | None = None,
        allow_insecure_ws: bool = False,
    ) -> None:
        self._gateway_url = gateway_url
        self._gateway_token = gateway_token
        self._host_ssl_context = host_ssl_context
        self._trusted_clients = dict(trusted_clients)
        self._policy = policy
        self._gateway_ssl_context = gateway_ssl_context
        self._allow_insecure_ws = allow_insecure_ws

    async def serve_session(
        self,
        session_id: str,
        *,
        expected_client_id: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        """Connect to the gateway, authenticate client mTLS, authorize export, and bridge TCP."""
        client = await SGW1Client.connect(
            self._gateway_url,
            ssl_context=self._gateway_ssl_context,
            headers={"Authorization": f"Bearer {self._gateway_token}"},
            connect_timeout=timeout,
            allow_insecure_ws=self._allow_insecure_ws,
        )
        carrier = PairedChannelCarrier(
            client,
            send_channel=f"anem.{session_id}.h2c",
            recv_channel=f"anem.{session_id}.c2h",
        )
        tls = TLSChannel(carrier, self._host_ssl_context, server_side=True)
        tcp_writer: asyncio.StreamWriter | None = None
        try:
            peer = await tls.handshake(
                self._trusted_clients,
                expected_device_id=expected_client_id,
                timeout=timeout,
            )
            codec = FrameCodec(tls)
            frame_type, payload = await codec.recv_frame(timeout=timeout)
            if frame_type != FRAME_OPEN:
                raise StreamProtocolError("expected OPEN frame")
            try:
                export_name = payload.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise StreamProtocolError("invalid export name encoding") from exc

            target = self._policy.authorize_export(peer.device_id, export_name)
            if target is None:
                await codec.send_frame(FRAME_OPEN_ERR, b"forbidden", timeout=timeout)
                return

            try:
                async with asyncio.timeout(timeout):
                    tcp_reader, tcp_writer = await asyncio.open_connection(target.host, target.port)
            except (OSError, TimeoutError):
                await codec.send_frame(FRAME_OPEN_ERR, b"connect_failed", timeout=timeout)
                return

            await codec.send_frame(FRAME_OPEN_OK, timeout=timeout)
            await bridge_tcp_over_tls(codec, tcp_reader, tcp_writer)
        finally:
            if tcp_writer is not None and not tcp_writer.is_closing():
                tcp_writer.close()
                try:
                    async with asyncio.timeout(1.0):
                        await tcp_writer.wait_closed()
                except (OSError, TimeoutError):
                    pass
            await tls.close(notify_peer=True)
            await client.close()

    async def serve_forever(
        self,
        session_id: str,
        *,
        expected_client_id: str | None = None,
        timeout: float = 10.0,
        stop_event: asyncio.Event | None = None,
        retry_delay: float = 0.05,
    ) -> None:
        """Repeatedly serve sequential sessions until stop_event is set or cancelled."""
        while stop_event is None or not stop_event.is_set():
            try:
                await self.serve_session(
                    session_id,
                    expected_client_id=expected_client_id,
                    timeout=timeout,
                )
            except (
                OSError,
                EOFError,
                TimeoutError,
                ssl.SSLError,
                AuthenticationError,
                GatewayClosedError,
            ):
                if stop_event is not None and stop_event.is_set():
                    break
                await asyncio.sleep(retry_delay)
