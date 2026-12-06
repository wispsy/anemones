"""Host agent terminating multiplexed mTLS gateway sessions onto authorized local exports."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
import logging
import ssl

from .bridge import bridge_stream_with_tcp
from .errors import ProtocolViolationError, SessionUnavailableError, StreamResetError
from .gateway_client import GatewayClosedError, SGW1Client
from .identity import AuthenticationError, HostPolicy, PeerIdentity
from .protocol import (
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_STREAMS,
)
from .reconnect import RetryPolicy
from .session import MuxSession
from .stream import MuxStream
from .tls_channel import PairedChannelCarrier, TLSChannel

logger = logging.getLogger(__name__)


class HostAgent:
    """Serves multiplexed AMX1 mTLS gateway sessions over paired SGW1 channels."""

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
        max_streams: int = DEFAULT_MAX_STREAMS,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        self._gateway_url = gateway_url
        self._gateway_token = gateway_token
        self._host_ssl_context = host_ssl_context
        self._trusted_clients = dict(trusted_clients)
        self._policy = policy
        self._gateway_ssl_context = gateway_ssl_context
        self._allow_insecure_ws = allow_insecure_ws
        self._max_streams = max_streams
        self._heartbeat_interval = heartbeat_interval
        self._heartbeat_timeout = heartbeat_timeout
        self._on_error = on_error

    def _report_error(self, exc: BaseException) -> None:
        logger.warning("HostAgent error: %s", type(exc).__name__)
        if self._on_error is not None:
            try:
                self._on_error(exc)
            except Exception:
                logger.exception("on_error callback failed")

    async def serve_session(
        self,
        session_id: str,
        *,
        expected_client_id: str | None = None,
        timeout: float = 10.0,
        stop_event: asyncio.Event | None = None,
        _on_mux_ready: asyncio.Event | None = None,
    ) -> None:
        """Connect, authenticate client mTLS, and serve multiplexed export streams until closed."""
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
        mux: MuxSession | None = None
        try:
            peer = await tls.handshake(
                self._trusted_clients,
                expected_device_id=expected_client_id,
                timeout=timeout,
            )

            async def handle_open(stream: MuxStream, export_name: str) -> None:
                target = self._policy.authorize_export(peer.device_id, export_name)
                if target is None:
                    await stream.reject("forbidden")
                    return
                tcp_writer: asyncio.StreamWriter | None = None
                stream.attach_task(asyncio.current_task())
                try:
                    async with asyncio.timeout(timeout):
                        tcp_reader, tcp_writer = await asyncio.open_connection(target.host, target.port)
                except (OSError, TimeoutError):
                    await stream.reject("connect_failed")
                    return
                finally:
                    stream.attach_task(None)

                try:
                    await stream.accept()
                    await bridge_stream_with_tcp(stream, tcp_reader, tcp_writer)
                except (
                    OSError,
                    EOFError,
                    TimeoutError,
                    StreamResetError,
                    ProtocolViolationError,
                    SessionUnavailableError,
                ) as exc:
                    logger.debug("Host stream %s ended: %s", export_name, type(exc).__name__)
                finally:
                    if not tcp_writer.is_closing():
                        tcp_writer.close()
                        try:
                            async with asyncio.timeout(1.0):
                                await tcp_writer.wait_closed()
                        except (OSError, TimeoutError):
                            pass

            mux = MuxSession(
                tls,
                server_side=True,
                on_open=handle_open,
                max_streams=self._max_streams,
                heartbeat_interval=self._heartbeat_interval,
                heartbeat_timeout=self._heartbeat_timeout,
            )
            await mux.start(timeout=timeout)
            if _on_mux_ready is not None:
                _on_mux_ready.set()

            if stop_event is None:
                await mux.wait_closed()
            else:
                closed_task = asyncio.create_task(mux.wait_closed())
                stop_task = asyncio.create_task(stop_event.wait())
                try:
                    await asyncio.wait([closed_task, stop_task], return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for t in (closed_task, stop_task):
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(closed_task, stop_task, return_exceptions=True)
        finally:
            if mux is not None:
                await mux.close(notify_peer=True)
            else:
                await tls.close(notify_peer=True)
            await client.close()

    async def serve_forever(
        self,
        session_id: str,
        *,
        expected_client_id: str | None = None,
        timeout: float = 10.0,
        stop_event: asyncio.Event | None = None,
        initial_backoff: float = 0.05,
        max_backoff: float = 5.0,
    ) -> None:
        """Persistently serve and reconnect multiplexed sessions until stop_event or cancellation."""
        retry = RetryPolicy(initial_backoff=initial_backoff, max_backoff=max_backoff)
        while stop_event is None or not stop_event.is_set():
            ready_flag = asyncio.Event()
            try:
                await self.serve_session(
                    session_id,
                    expected_client_id=expected_client_id,
                    timeout=timeout,
                    stop_event=stop_event,
                    _on_mux_ready=ready_flag,
                )
                if stop_event is not None and stop_event.is_set():
                    break
                if not await retry.wait_next(stop_event=stop_event, established=True):
                    break
            except (
                OSError,
                EOFError,
                TimeoutError,
                ssl.SSLError,
                AuthenticationError,
                GatewayClosedError,
                ProtocolViolationError,
                StreamResetError,
                SessionUnavailableError,
            ) as exc:
                self._report_error(exc)
                if stop_event is not None and stop_event.is_set():
                    break
                if not await retry.wait_next(stop_event=stop_event, established=ready_flag.is_set()):
                    break
