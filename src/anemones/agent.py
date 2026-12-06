"""Host agent terminating multiplexed mTLS gateway sessions onto authorized local exports."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
import inspect
import logging
import ssl
import time

from .bridge import bridge_stream_with_tcp
from .control.events import ControlEventBus, watch_events_loop
from .control.service import ControlPlaneClient
from .errors import ProtocolViolationError, SessionUnavailableError, StreamResetError
from .gateway_client import GatewayClientError, SGW1Client
from .identity import AuthenticationError, HostPolicy, PeerIdentity, VersionedTLSContextProvider
from .protocol import (
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_STREAMS,
)
from .reconnect import RetryPolicy
from .registry import DeviceRegistry
from .resources import DEFAULT_NAMESPACE, Resource, ResourceDescriptor
from .session import MuxSession
from .stream import MuxStream
from .tls_channel import CarrierError, PairedChannelCarrier, TLSChannel

logger = logging.getLogger(__name__)


class HostAgent:
    """Serves multiplexed AMX1 mTLS gateway sessions over paired SGW1 channels."""

    def __init__(
        self,
        *,
        gateway_url: str,
        gateway_token: str | None = None,
        host_ssl_context: ssl.SSLContext | None = None,
        trusted_clients: Mapping[str, PeerIdentity] | None = None,
        policy: HostPolicy | None = None,
        registry: DeviceRegistry | None = None,
        host_device_id: str | None = None,
        control_client: ControlPlaneClient | None = None,
        tls_context_provider: VersionedTLSContextProvider | None = None,
        token_provider: Callable[[str], Awaitable[str] | str] | None = None,
        gateway_ssl_context: ssl.SSLContext | None = None,
        allow_insecure_ws: bool = False,
        max_streams: int = DEFAULT_MAX_STREAMS,
        heartbeat_interval: float | None = DEFAULT_HEARTBEAT_INTERVAL,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if (registry is not None or control_client is not None) and not host_device_id:
            raise ValueError("host_device_id is required when registry or control_client is provided")
        if registry is None and control_client is None and (
            policy is None or trusted_clients is None or (gateway_token is None and token_provider is None)
        ):
            raise ValueError(
                "HostAgent requires registry, control_client, or (gateway_token/token_provider, trusted_clients, policy)"
            )
        if gateway_token is None and token_provider is None and ((registry is None and control_client is None) or host_device_id is None):
            raise ValueError("host_device_id is required when minting gateway tokens from registry/control_client")
        if host_ssl_context is None and tls_context_provider is None:
            raise ValueError("either host_ssl_context or tls_context_provider is required")
        self._gateway_url = gateway_url
        self._gateway_token = gateway_token
        self._host_ssl_context = host_ssl_context
        self._tls_context_provider = tls_context_provider
        self._token_provider = token_provider
        self._trusted_clients = dict(trusted_clients) if trusted_clients is not None else {}
        self._policy = policy
        self._registry = registry
        self._control_client = control_client
        self._host_device_id = host_device_id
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

    async def _resolve_gateway_token(self, session_id: str) -> str:
        if self._token_provider is not None:
            res = self._token_provider(session_id)
            return await res if inspect.isawaitable(res) else res
        if self._gateway_token is not None:
            return self._gateway_token
        assert self._host_device_id is not None
        if self._control_client is not None:
            return await self._control_client.issue_gateway_token(self._host_device_id, session_id)
        assert self._registry is not None
        return self._registry.issue_gateway_token(self._host_device_id, session_id)

    def _resolve_ssl_context(self) -> ssl.SSLContext:
        if self._tls_context_provider is not None:
            return self._tls_context_provider.current_context()
        assert self._host_ssl_context is not None
        return self._host_ssl_context

    async def _resolve_trusted_clients(self) -> dict[str, PeerIdentity]:
        if self._control_client is not None:
            _, peers = await self._control_client.fetch_trusted_peers(role="client")
            for did, peer in self._trusted_clients.items():
                peers.setdefault(did, peer)
            return peers
        if self._registry is not None:
            peers = self._registry.trusted_peers(role="client")
            for did, peer in self._trusted_clients.items():
                if self._registry.get_device(did) is None:
                    peers.setdefault(did, peer)
            return peers
        return dict(self._trusted_clients)

    def _static_descriptors(self, peer_device_id: str) -> tuple[ResourceDescriptor, ...]:
        if self._policy is None:
            return ()
        allowed = self._policy.peer_grants.get(peer_device_id, frozenset())
        owner = self._host_device_id or "host"
        descriptors: list[ResourceDescriptor] = []
        for export_name in sorted(allowed):
            target = self._policy.exports.get(export_name)
            if target is None:
                continue
            descriptors.append(
                Resource(
                    resource_id=target.name,
                    name=target.name,
                    owner_device_id=owner,
                    target_host=target.host,
                    target_port=target.port,
                    namespace=DEFAULT_NAMESPACE,
                ).to_descriptor()
            )
        return tuple(descriptors)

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
        token = await self._resolve_gateway_token(session_id)
        client = await SGW1Client.connect(
            self._gateway_url,
            ssl_context=self._gateway_ssl_context,
            headers={"Authorization": f"Bearer {token}"},
            connect_timeout=timeout,
            allow_insecure_ws=self._allow_insecure_ws,
        )
        carrier = PairedChannelCarrier(
            client,
            send_channel=f"anem.{session_id}.h2c",
            recv_channel=f"anem.{session_id}.c2h",
        )
        host_ssl_ctx = self._resolve_ssl_context()
        tls = TLSChannel(carrier, host_ssl_ctx, server_side=True)
        mux: MuxSession | None = None
        unsub_revocations: Callable[[], None] | None = None
        event_watch_task: asyncio.Task[None] | None = None
        try:
            trusted = await self._resolve_trusted_clients()
            try:
                peer = await tls.handshake(
                    trusted,
                    expected_device_id=expected_client_id,
                    timeout=timeout,
                )
            except AuthenticationError as exc:
                if self._registry is not None:
                    self._registry.audit_log.append(
                        actor=expected_client_id or "unknown",
                        action="session.denied",
                        target=session_id,
                        outcome="denied",
                        details={"reason": str(exc), "host_device_id": self._host_device_id},
                    )
                raise

            if self._registry is not None:
                self._registry.audit_log.append(
                    actor=peer.device_id,
                    action="session.admitted",
                    target=session_id,
                    details={"host_device_id": self._host_device_id},
                )

            active_grants: dict[int, str] = {}
            revocation_tasks: set[asyncio.Task[None]] = set()
            loop = asyncio.get_running_loop()

            async def _expire_stream_after(stream_id: int, delay: float) -> None:
                await asyncio.sleep(delay)
                if mux is not None and not mux.is_closed:
                    await mux.revoke_stream(stream_id, reason="grant_expired")

            async def handle_open(stream: MuxStream, export_name: str) -> None:
                grant_id: str | None = None
                remote_lease = False
                expiry_task: asyncio.Task[None] | None = None
                tcp_writer: asyncio.StreamWriter | None = None
                owner_tag = f"{self._host_device_id or 'host'}:{session_id}:{stream.stream_id}"
                try:
                    if self._control_client is not None:
                        auth = await self._control_client.authorize_access(
                            peer.device_id,
                            export_name,
                            host_device_id=self._host_device_id,
                            action="connect",
                        )
                        if auth is None:
                            await stream.reject("forbidden")
                            return
                        resource, grant = auth
                        acquired = await self._control_client.acquire_lease(
                            grant.grant_id,
                            grant.max_streams,
                            owner_tag,
                            expires_at=grant.expires_at,
                        )
                        if not acquired:
                            await stream.reject("stream_limit")
                            return
                        grant_id = grant.grant_id
                        remote_lease = True
                        active_grants[stream.stream_id] = grant_id
                        if grant.expires_at is not None:
                            remaining = max(0.0, grant.expires_at - time.time())
                            expiry_task = asyncio.create_task(_expire_stream_after(stream.stream_id, remaining))
                        target = resource.to_export_target()
                    elif self._registry is not None:
                        auth = self._registry.authorize_access(
                            peer.device_id,
                            export_name,
                            host_device_id=self._host_device_id,
                            action="connect",
                            record_audit=True,
                        )
                        if auth is None:
                            await stream.reject("forbidden")
                            return
                        resource, grant = auth
                        if not self._registry.lease_tracker.acquire(
                            grant.grant_id,
                            grant.max_streams,
                            expires_at=grant.expires_at,
                        ):
                            await stream.reject("stream_limit")
                            return
                        grant_id = grant.grant_id
                        active_grants[stream.stream_id] = grant_id
                        if grant.expires_at is not None:
                            remaining = max(0.0, grant.expires_at - time.time())
                            expiry_task = asyncio.create_task(_expire_stream_after(stream.stream_id, remaining))
                        target = resource.to_export_target()
                    else:
                        assert self._policy is not None
                        resolved = self._policy.authorize_export(peer.device_id, export_name)
                        if resolved is None:
                            await stream.reject("forbidden")
                            return
                        target = resolved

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
                    if expiry_task is not None and not expiry_task.done():
                        expiry_task.cancel()
                        await asyncio.gather(expiry_task, return_exceptions=True)
                    if grant_id is not None:
                        active_grants.pop(stream.stream_id, None)
                        if remote_lease and self._control_client is not None:
                            try:
                                await self._control_client.release_lease(grant_id, owner_tag)
                            except Exception:
                                pass
                        elif self._registry is not None:
                            self._registry.lease_tracker.release(grant_id)
                    if tcp_writer is not None and not tcp_writer.is_closing():
                        tcp_writer.close()
                        try:
                            async with asyncio.timeout(1.0):
                                await tcp_writer.wait_closed()
                        except (OSError, TimeoutError):
                            pass

            async def handle_discover() -> tuple[ResourceDescriptor, ...]:
                if self._control_client is not None:
                    return await self._control_client.discover_resources(
                        peer.device_id,
                        host_device_id=self._host_device_id,
                    )
                if self._registry is not None:
                    return self._registry.discover_resources(
                        peer.device_id,
                        host_device_id=self._host_device_id,
                    )
                return self._static_descriptors(peer.device_id)

            mux = MuxSession(
                tls,
                server_side=True,
                on_open=handle_open,
                on_discover=handle_discover,
                max_streams=self._max_streams,
                heartbeat_interval=self._heartbeat_interval,
                heartbeat_timeout=self._heartbeat_timeout,
            )

            if self._registry is not None or self._control_client is not None:
                def _on_revocation(kind: str, target_id: str, reason: str) -> None:
                    if mux is None or mux.is_closed:
                        return
                    if kind == "device" and (target_id == peer.device_id or target_id == self._host_device_id):
                        task = loop.create_task(
                            mux.close(notify_peer=True, error=CarrierError(f"device_revoked:{reason}"))
                        )
                        revocation_tasks.add(task)
                        task.add_done_callback(revocation_tasks.discard)
                    elif kind == "session" and target_id == session_id:
                        task = loop.create_task(
                            mux.close(notify_peer=True, error=CarrierError(f"session_revoked:{reason}"))
                        )
                        revocation_tasks.add(task)
                        task.add_done_callback(revocation_tasks.discard)
                    elif kind == "grant":
                        victim_ids = [sid for sid, gid in active_grants.items() if gid == target_id]
                        for sid in victim_ids:
                            task = loop.create_task(mux.revoke_stream(sid, reason=f"grant_revoked:{reason}"))
                            revocation_tasks.add(task)
                            task.add_done_callback(revocation_tasks.discard)

                if self._registry is not None:
                    unsub_revocations = self._registry.subscribe_revocations(_on_revocation)
                    if self._registry.state_dir is not None:
                        event_watch_task = asyncio.create_task(
                            watch_events_loop(
                                lambda _seq: self._registry.poll_events(),  # type: ignore[union-attr]
                                self._registry.event_bus,
                                poll_interval=0.05,
                                stop_event=stop_event,
                            )
                        )
                elif self._control_client is not None:
                    remote_bus = ControlEventBus()
                    unsub_revocations = remote_bus.subscribe(_on_revocation)
                    event_watch_task = asyncio.create_task(
                        watch_events_loop(
                            lambda seq: self._control_client.fetch_events(since_seq=seq),  # type: ignore[union-attr]
                            remote_bus,
                            poll_interval=0.05,
                            stop_event=stop_event,
                        )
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
            if revocation_tasks:
                await asyncio.gather(*list(revocation_tasks), return_exceptions=True)
        finally:
            if event_watch_task is not None and not event_watch_task.done():
                event_watch_task.cancel()
                await asyncio.gather(event_watch_task, return_exceptions=True)
            if unsub_revocations is not None:
                unsub_revocations()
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
                PermissionError,
                GatewayClientError,
                ProtocolViolationError,
                StreamResetError,
                SessionUnavailableError,
            ) as exc:
                self._report_error(exc)
                if stop_event is not None and stop_event.is_set():
                    break
                if not await retry.wait_next(stop_event=stop_event, established=ready_flag.is_set()):
                    break
