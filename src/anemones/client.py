"""Persistent multiplexed client and local TCP forward listeners."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import inspect
import logging
import ssl

from .bridge import bridge_stream_with_tcp
from .control.service import ControlPlaneClient
from .errors import (
    ExportDeniedError,
    ProtocolViolationError,
    SessionUnavailableError,
    StreamLimitError,
    StreamResetError,
)
from .gateway_client import GatewayClientError, GatewayClosedError, SGW1Client
from .identity import PeerIdentity, VersionedTLSContextProvider, validate_identifier
from .protocol import (
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_STREAMS,
)
from .reconnect import RetryPolicy
from .registry import DeviceRegistry
from .resources import ResourceDescriptor
from .session import MuxSession
from .stream import MuxStream
from .tls_channel import CarrierError, PairedChannelCarrier, TLSChannel

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ForwardSpec:
    """Mapping from a local TCP listen address to a named remote host export."""

    export_name: str
    listen_host: str = "127.0.0.1"
    listen_port: int = 0

    def __post_init__(self) -> None:
        validate_identifier(self.export_name, label="export_name")
        if not isinstance(self.listen_host, str) or not self.listen_host:
            raise ValueError("listen_host must be non-empty")
        if type(self.listen_port) is not int or not 0 <= self.listen_port <= 65535:
            raise ValueError("listen_port must be between 0 and 65535")


class ForwardClient:
    """Eager, auto-reconnecting multiplexed mTLS client over SGW1."""

    def __init__(
        self,
        *,
        gateway_url: str,
        gateway_token: str | None = None,
        session_id: str,
        client_ssl_context: ssl.SSLContext | None = None,
        trusted_hosts: Mapping[str, PeerIdentity] | None = None,
        expected_host_id: str,
        registry: DeviceRegistry | None = None,
        client_device_id: str | None = None,
        control_client: ControlPlaneClient | None = None,
        tls_context_provider: VersionedTLSContextProvider | None = None,
        token_provider: Callable[[str], Awaitable[str] | str] | None = None,
        gateway_ssl_context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
        allow_insecure_ws: bool = False,
        auto_reconnect: bool = True,
        max_streams: int = DEFAULT_MAX_STREAMS,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
        initial_backoff: float = 0.05,
        max_backoff: float = 5.0,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if registry is None and control_client is None and (
            (gateway_token is None and token_provider is None) or trusted_hosts is None
        ):
            raise ValueError(
                "ForwardClient requires registry, control_client, or (gateway_token/token_provider, trusted_hosts)"
            )
        if gateway_token is None and token_provider is None and ((registry is None and control_client is None) or client_device_id is None):
            raise ValueError("client_device_id is required when minting gateway tokens from registry/control_client")
        if client_ssl_context is None and tls_context_provider is None:
            raise ValueError("either client_ssl_context or tls_context_provider is required")
        self._gateway_url = gateway_url
        self._gateway_token = gateway_token
        self._session_id = session_id
        self._client_ssl_context = client_ssl_context
        self._tls_context_provider = tls_context_provider
        self._token_provider = token_provider
        self._trusted_hosts = dict(trusted_hosts) if trusted_hosts is not None else {}
        self._expected_host_id = expected_host_id
        self._registry = registry
        self._control_client = control_client
        self._client_device_id = client_device_id
        self._gateway_ssl_context = gateway_ssl_context
        self._timeout = timeout
        self._allow_insecure_ws = allow_insecure_ws
        self._auto_reconnect = auto_reconnect
        self._max_streams = max_streams
        self._heartbeat_interval = heartbeat_interval
        self._heartbeat_timeout = heartbeat_timeout
        self._retry = RetryPolicy(initial_backoff=initial_backoff, max_backoff=max_backoff)
        self._on_error = on_error

        self._sgw: SGW1Client | None = None
        self._tls: TLSChannel | None = None
        self._mux: MuxSession | None = None
        self._ready = asyncio.Event()
        self._stop = asyncio.Event()
        self._maintain_task: asyncio.Task[None] | None = None
        self._connect_error: BaseException | None = None

    def _report_error(self, exc: BaseException) -> None:
        logger.warning("ForwardClient error: %s", type(exc).__name__)
        if self._on_error is not None:
            try:
                self._on_error(exc)
            except Exception:
                logger.exception("on_error callback failed")

    async def _connect_once(self) -> MuxSession:
        if self._token_provider is not None:
            supplied = self._token_provider(self._session_id)
            token = await supplied if inspect.isawaitable(supplied) else supplied
        elif self._gateway_token is not None:
            token = self._gateway_token
        elif self._control_client is not None:
            token = await self._control_client.issue_gateway_token(self._client_device_id, self._session_id)  # type: ignore[arg-type]
        else:
            token = self._registry.issue_gateway_token(self._client_device_id, self._session_id)  # type: ignore[union-attr, arg-type]
        if self._control_client is not None:
            _, trusted_hosts = await self._control_client.fetch_trusted_peers(role="host")
            for did, peer in self._trusted_hosts.items():
                trusted_hosts.setdefault(did, peer)
        elif self._registry is not None:
            trusted_hosts = self._registry.trusted_peers(role="host")
            for did, peer in self._trusted_hosts.items():
                if self._registry.get_device(did) is None:
                    trusted_hosts.setdefault(did, peer)
        else:
            trusted_hosts = self._trusted_hosts
        sgw = await SGW1Client.connect(
            self._gateway_url,
            ssl_context=self._gateway_ssl_context,
            headers={"Authorization": f"Bearer {token}"},
            connect_timeout=self._timeout,
            allow_insecure_ws=self._allow_insecure_ws,
        )
        carrier = PairedChannelCarrier(
            sgw,
            send_channel=f"anem.{self._session_id}.c2h",
            recv_channel=f"anem.{self._session_id}.h2c",
        )
        client_ssl_ctx = (
            self._tls_context_provider.current_context()
            if self._tls_context_provider is not None
            else self._client_ssl_context
        )
        assert client_ssl_ctx is not None
        tls = TLSChannel(carrier, client_ssl_ctx, server_side=False)
        mux: MuxSession | None = None
        try:
            await tls.handshake(
                trusted_hosts,
                expected_device_id=self._expected_host_id,
                timeout=self._timeout,
            )
            mux = MuxSession(
                tls,
                server_side=False,
                max_streams=self._max_streams,
                heartbeat_interval=self._heartbeat_interval,
                heartbeat_timeout=self._heartbeat_timeout,
            )
            await mux.start(timeout=self._timeout)
        except BaseException:
            if mux is not None:
                await mux.close(notify_peer=True)
            else:
                await tls.close(notify_peer=True)
            await sgw.close()
            raise
        self._sgw = sgw
        self._tls = tls
        self._mux = mux
        self._connect_error = None
        self._retry.reset()
        self._ready.set()
        return mux

    async def _teardown_current(self) -> None:
        self._ready.clear()
        mux, tls, sgw = self._mux, self._tls, self._sgw
        self._mux = self._tls = self._sgw = None
        if mux is not None:
            await mux.close(notify_peer=True)
        elif tls is not None:
            await tls.close(notify_peer=True)
        if sgw is not None:
            await sgw.close()

    async def _maintain_loop(self) -> None:
        try:
            while not self._stop.is_set():
                was_established = False
                mux = self._mux
                if mux is not None and not mux.is_closed:
                    await mux.wait_closed()
                    was_established = True
                    if mux.close_error is not None:
                        self._connect_error = mux.close_error
                        self._report_error(mux.close_error)
                    await self._teardown_current()
                    if not self._auto_reconnect or self._stop.is_set():
                        return
                    if not await self._retry.wait_next(stop_event=self._stop, established=True):
                        return
                try:
                    await self._connect_once()
                except (
                    OSError,
                    EOFError,
                    TimeoutError,
                    ssl.SSLError,
                    PermissionError,
                    GatewayClientError,
                    ProtocolViolationError,
                    SessionUnavailableError,
                ) as exc:
                    self._connect_error = exc
                    self._report_error(exc)
                    if not self._auto_reconnect or self._stop.is_set():
                        self._ready.set()
                        return
                    if not await self._retry.wait_next(stop_event=self._stop, established=was_established):
                        return
                except BaseException as exc:
                    self._connect_error = exc
                    self._report_error(exc)
                    self._ready.set()
                    return
        except asyncio.CancelledError:
            raise

    async def start(self, *, wait_connected: bool = True, timeout: float | None = None) -> None:
        """Connect eagerly (or start background reconnect loop if wait_connected=False)."""
        effective_timeout = self._timeout if timeout is None else timeout
        if wait_connected or not self._auto_reconnect:
            await self._connect_once()
        if self._auto_reconnect and self._maintain_task is None:
            self._maintain_task = asyncio.create_task(self._maintain_loop())
        if wait_connected:
            async with asyncio.timeout(effective_timeout):
                await self._ready.wait()
            if self._mux is None and self._connect_error is not None:
                raise self._connect_error

    async def open_stream(self, export_name: str, *, timeout: float | None = None) -> MuxStream:
        """Open a multiplexed stream; retries only on session-level unavailability."""
        effective_timeout = self._timeout if timeout is None else timeout
        async with asyncio.timeout(effective_timeout):
            while not self._stop.is_set():
                mux = self._mux
                if mux is not None and not mux.is_closed:
                    try:
                        return await mux.open_stream(export_name, timeout=effective_timeout)
                    except SessionUnavailableError:
                        if not self._auto_reconnect:
                            raise
                        if mux.is_closed:
                            self._ready.clear()
                    except StreamResetError:
                        # Retry only if the underlying session itself dropped mid-open.
                        if not self._auto_reconnect or not mux.is_closed:
                            raise
                        self._ready.clear()
                if not self._auto_reconnect:
                    raise self._connect_error or CarrierError("forward_client_not_connected")
                if self._mux is None or self._mux.is_closed:
                    self._ready.clear()
                    await self._ready.wait()
                    if self._mux is None and self._connect_error is not None and not self._auto_reconnect:
                        raise self._connect_error
        raise CarrierError("forward_client_closed")

    async def discover_resources(self, *, timeout: float | None = None) -> tuple[ResourceDescriptor, ...]:
        """Discover named host resources authorized for this authenticated client."""
        effective_timeout = self._timeout if timeout is None else timeout
        async with asyncio.timeout(effective_timeout):
            while not self._stop.is_set():
                mux = self._mux
                if mux is not None and not mux.is_closed:
                    try:
                        return await mux.discover_resources(timeout=effective_timeout)
                    except SessionUnavailableError:
                        if not self._auto_reconnect:
                            raise
                        if mux.is_closed:
                            self._ready.clear()
                if not self._auto_reconnect:
                    raise self._connect_error or CarrierError("forward_client_not_connected")
                if self._mux is None or self._mux.is_closed:
                    self._ready.clear()
                    await self._ready.wait()
                    if self._mux is None and self._connect_error is not None and not self._auto_reconnect:
                        raise self._connect_error
        raise CarrierError("forward_client_closed")

    async def close(self) -> None:
        """Stop reconnection and close the active multiplexed tunnel."""
        self._stop.set()
        self._ready.set()
        if self._maintain_task is not None and not self._maintain_task.done():
            self._maintain_task.cancel()
            await asyncio.gather(self._maintain_task, return_exceptions=True)
        await self._teardown_current()


class ForwardTunnel:
    """Convenience handle for a single programmatic open_forward_tunnel() stream."""

    def __init__(self, client: ForwardClient, stream: MuxStream) -> None:
        self._client = client
        self.stream = stream

    async def bridge(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await bridge_stream_with_tcp(self.stream, reader, writer)

    async def close(self) -> None:
        await self.stream.close_write()
        await self._client.close()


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
    """Connect to the gateway, authenticate host mTLS, and open one named export stream."""
    client = ForwardClient(
        gateway_url=gateway_url,
        gateway_token=gateway_token,
        session_id=session_id,
        client_ssl_context=client_ssl_context,
        trusted_hosts=trusted_hosts,
        expected_host_id=expected_host_id,
        gateway_ssl_context=gateway_ssl_context,
        timeout=timeout,
        allow_insecure_ws=allow_insecure_ws,
        auto_reconnect=False,
        heartbeat_interval=None,
    )
    await client.start(timeout=timeout)
    try:
        stream = await client.open_stream(export_name, timeout=timeout)
        return ForwardTunnel(client, stream)
    except BaseException:
        await client.close()
        raise


class ForwardListener:
    """Local TCP listener(s) sharing one eager persistent multiplexed tunnel."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        export_name: str | None = None,
        forwards: Sequence[ForwardSpec] | None = None,
        gateway_url: str,
        gateway_token: str | None = None,
        session_id: str,
        client_ssl_context: ssl.SSLContext,
        trusted_hosts: Mapping[str, PeerIdentity] | None = None,
        expected_host_id: str,
        registry: DeviceRegistry | None = None,
        client_device_id: str | None = None,
        gateway_ssl_context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
        allow_insecure_ws: bool = False,
        once: bool = True,
        max_streams: int = DEFAULT_MAX_STREAMS,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if forwards is not None:
            if not forwards:
                raise ValueError("forwards must not be empty")
            self._specs = tuple(forwards)
        elif export_name is not None:
            self._specs = (ForwardSpec(export_name=export_name, listen_host=listen_host, listen_port=listen_port),)
        else:
            raise ValueError("either export_name or forwards must be provided")

        self._once = once
        self._max_streams = max_streams
        self._on_error = on_error
        self._client = ForwardClient(
            gateway_url=gateway_url,
            gateway_token=gateway_token,
            session_id=session_id,
            client_ssl_context=client_ssl_context,
            trusted_hosts=trusted_hosts,
            expected_host_id=expected_host_id,
            registry=registry,
            client_device_id=client_device_id,
            gateway_ssl_context=gateway_ssl_context,
            timeout=timeout,
            allow_insecure_ws=allow_insecure_ws,
            auto_reconnect=not once,
            max_streams=max_streams,
            heartbeat_interval=heartbeat_interval,
            heartbeat_timeout=heartbeat_timeout,
            on_error=on_error,
        )
        self._servers: list[asyncio.Server] = []
        self._stream_tasks: set[asyncio.Task[None]] = set()
        self._accepted = False
        self._done = asyncio.Event()
        self.addresses: tuple[tuple[str, int], ...] = ()
        self.address: tuple[str, int] | None = None

    @property
    def client(self) -> ForwardClient:
        """Expose the underlying persistent ForwardClient."""
        return self._client

    async def start(self, *, wait_connected: bool = True) -> tuple[str, int]:
        """Connect the persistent mTLS mux client eagerly and bind all local listeners."""
        await self._client.start(wait_connected=wait_connected)
        addrs: list[tuple[str, int]] = []
        try:
            for spec in self._specs:
                srv = await asyncio.start_server(
                    lambda r, w, sp=spec: self._on_accept(sp, r, w),
                    spec.listen_host,
                    spec.listen_port,
                )
                self._servers.append(srv)
                sock = srv.sockets[0]
                addr = sock.getsockname()
                addrs.append((str(addr[0]), int(addr[1])))
        except BaseException:
            await self.close()
            raise
        self.addresses = tuple(addrs)
        self.address = addrs[0]
        return self.address

    def _on_accept(self, spec: ForwardSpec, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if (self._once and self._accepted) or len(self._stream_tasks) >= self._max_streams:
            if not self._once and len(self._stream_tasks) >= self._max_streams:
                logger.warning("ForwardListener rejected connection: max_streams=%d reached", self._max_streams)
            writer.close()
            return
        self._accepted = True
        task = asyncio.create_task(self._handle_conn(spec, reader, writer))
        self._stream_tasks.add(task)
        task.add_done_callback(self._stream_tasks.discard)

    async def _handle_conn(
        self,
        spec: ForwardSpec,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        stream: MuxStream | None = None
        try:
            stream = await self._client.open_stream(spec.export_name)
            await bridge_stream_with_tcp(stream, reader, writer)
        except (
            OSError,
            EOFError,
            TimeoutError,
            ssl.SSLError,
            ExportDeniedError,
            GatewayClientError,
            StreamResetError,
            StreamLimitError,
            ProtocolViolationError,
            SessionUnavailableError,
        ) as exc:
            logger.debug("Forward stream %s ended: %s", spec.export_name, type(exc).__name__)
            if self._on_error is not None and not isinstance(exc, (EOFError, ConnectionResetError, BrokenPipeError)):
                try:
                    self._on_error(exc)
                except Exception:
                    logger.exception("on_error callback failed")
        finally:
            if stream is not None and not stream.is_closed:
                await stream.reset("local_closed")
            if not writer.is_closing():
                writer.close()
                try:
                    async with asyncio.timeout(1.0):
                        await writer.wait_closed()
                except (OSError, TimeoutError):
                    pass
            if self._once:
                await self._client.close()
                self._done.set()

    async def wait_done(self) -> None:
        """Wait for one-shot completion (or currently active streams in persistent mode)."""
        if self._once:
            await self._done.wait()
        elif self._stream_tasks:
            await asyncio.gather(*list(self._stream_tasks), return_exceptions=True)

    async def close(self) -> None:
        """Stop all listeners, cancel active stream tasks, and close the tunnel."""
        self._done.set()
        for srv in self._servers:
            srv.close()
            await srv.wait_closed()
        self._servers.clear()
        for task in list(self._stream_tasks):
            if not task.done():
                task.cancel()
        if self._stream_tasks:
            await asyncio.gather(*list(self._stream_tasks), return_exceptions=True)
        await self._client.close()

    async def __aenter__(self) -> ForwardListener:
        await self.start()
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()
