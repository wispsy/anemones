"""Client connector opening mTLS forward tunnels to a host export via SGW1."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import ssl

from .gateway_client import GatewayClientError, SGW1Client
from .identity import PeerIdentity
from .stream import (
    FRAME_OPEN,
    FRAME_OPEN_ERR,
    FRAME_OPEN_OK,
    ExportDeniedError,
    FrameCodec,
    StreamProtocolError,
    bridge_tcp_over_tls,
)
from .tls_channel import PairedChannelCarrier, TLSChannel


class ForwardTunnel:
    """Active client-side mTLS forward tunnel bound to a host export."""

    def __init__(self, sgw_client: SGW1Client, tls: TLSChannel, codec: FrameCodec) -> None:
        self._sgw = sgw_client
        self._tls = tls
        self.codec = codec

    async def bridge(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Bridge a local TCP connection through this forward tunnel."""
        await bridge_tcp_over_tls(self.codec, reader, writer)

    async def close(self) -> None:
        """Close the TLS session and underlying SGW1 WebSocket."""
        await self._tls.close(notify_peer=True)
        await self._sgw.close()


async def open_forward_tunnel(
    *,
    gateway_url: str,
    gateway_token: str,
    session_id: str,
    export_name: str,
    client_ssl_context: ssl.SSLContext,
    trusted_hosts: Mapping[str, PeerIdentity],
    expected_host_id: str,
    gateway_ssl_context: ssl.SSLContext | None = None,
    timeout: float = 10.0,
    allow_insecure_ws: bool = False,
) -> ForwardTunnel:
    """Connect to the gateway, authenticate host mTLS, and open a named export stream."""
    sgw = await SGW1Client.connect(
        gateway_url,
        ssl_context=gateway_ssl_context,
        headers={"Authorization": f"Bearer {gateway_token}"},
        connect_timeout=timeout,
        allow_insecure_ws=allow_insecure_ws,
    )
    carrier = PairedChannelCarrier(
        sgw,
        send_channel=f"anem.{session_id}.c2h",
        recv_channel=f"anem.{session_id}.h2c",
    )
    tls = TLSChannel(carrier, client_ssl_context, server_side=False)
    try:
        await tls.handshake(
            trusted_hosts,
            expected_device_id=expected_host_id,
            timeout=timeout,
        )
        codec = FrameCodec(tls)
        await codec.send_frame(FRAME_OPEN, export_name.encode("utf-8"), timeout=timeout)
        reply_type, reply_payload = await codec.recv_frame(timeout=timeout)
        if reply_type == FRAME_OPEN_ERR:
            reason = reply_payload.decode("utf-8", errors="replace") or "denied"
            raise ExportDeniedError(reason)
        if reply_type != FRAME_OPEN_OK:
            raise StreamProtocolError(f"unexpected OPEN reply frame {reply_type}")
        return ForwardTunnel(sgw, tls, codec)
    except BaseException:
        await tls.close(notify_peer=True)
        await sgw.close()
        raise


class ForwardListener:
    """Local TCP listener forwarding an accepted socket to a named remote export."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        gateway_url: str,
        gateway_token: str,
        session_id: str,
        export_name: str,
        client_ssl_context: ssl.SSLContext,
        trusted_hosts: Mapping[str, PeerIdentity],
        expected_host_id: str,
        gateway_ssl_context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
        allow_insecure_ws: bool = False,
        once: bool = True,
    ) -> None:
        self._listen_host = listen_host
        self._listen_port = listen_port
        self._gateway_url = gateway_url
        self._gateway_token = gateway_token
        self._session_id = session_id
        self._export_name = export_name
        self._client_ssl_context = client_ssl_context
        self._trusted_hosts = dict(trusted_hosts)
        self._expected_host_id = expected_host_id
        self._gateway_ssl_context = gateway_ssl_context
        self._timeout = timeout
        self._allow_insecure_ws = allow_insecure_ws
        self._once = once
        self._server: asyncio.Server | None = None
        self._active_task: asyncio.Task[None] | None = None
        self._accepted = False
        self._busy = False
        self._done = asyncio.Event()
        self.address: tuple[str, int] | None = None

    async def start(self) -> tuple[str, int]:
        """Bind the local TCP listener."""
        self._server = await asyncio.start_server(
            self._handle_conn,
            self._listen_host,
            self._listen_port,
        )
        sock = self._server.sockets[0]
        addr = sock.getsockname()
        self.address = (str(addr[0]), int(addr[1]))
        return self.address

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if (self._once and self._accepted) or self._busy:
            writer.close()
            return
        self._accepted = True
        self._busy = True
        self._active_task = asyncio.current_task()
        tunnel: ForwardTunnel | None = None
        try:
            tunnel = await open_forward_tunnel(
                gateway_url=self._gateway_url,
                gateway_token=self._gateway_token,
                session_id=self._session_id,
                export_name=self._export_name,
                client_ssl_context=self._client_ssl_context,
                trusted_hosts=self._trusted_hosts,
                expected_host_id=self._expected_host_id,
                gateway_ssl_context=self._gateway_ssl_context,
                timeout=self._timeout,
                allow_insecure_ws=self._allow_insecure_ws,
            )
            await tunnel.bridge(reader, writer)
        except (OSError, EOFError, TimeoutError, ssl.SSLError, ExportDeniedError, GatewayClientError):
            pass
        finally:
            self._busy = False
            if tunnel is not None:
                await tunnel.close()
            if not writer.is_closing():
                writer.close()
                try:
                    async with asyncio.timeout(1.0):
                        await writer.wait_closed()
                except (OSError, TimeoutError):
                    pass
            if self._once:
                self._done.set()

    async def wait_done(self) -> None:
        """Wait for the one-shot forwarded connection (or active connection) to complete."""
        if self._once:
            await self._done.wait()
        elif self._active_task is not None:
            await self._active_task

    async def close(self) -> None:
        """Stop listening and cancel any active bridge."""
        self._done.set()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self._active_task is not None and not self._active_task.done():
            self._active_task.cancel()
            await asyncio.gather(self._active_task, return_exceptions=True)

    async def __aenter__(self) -> ForwardListener:
        await self.start()
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()
