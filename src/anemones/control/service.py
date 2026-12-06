"""Authenticated ASGI control-plane HTTP API server and remote client."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import ssl
from typing import Any
from urllib.parse import parse_qs, urlparse

from auth_crypto import constant_time_equal
from serve_asgi import Config as AsgiConfig, Server as AsgiServer

from ..identity import PeerIdentity
from ..resources import AccessGrant, Resource, ResourceDescriptor
from .audit import AuditCheckpoint
from .credentials import GatewayTokenVerifier
from .devices import binding_from_dict
from .events import ControlEvent
from .registry import DeviceRegistry
from .store import reject_json_constant

_MAX_HTTP_BODY = 262_144


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


async def _send_json(send: Any, status: int, payload: Any) -> None:
    body = _json_bytes(payload)
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"cache-control", b"no-store"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _read_json_body(receive: Any) -> dict[str, Any]:
    buf = bytearray()
    while True:
        event = await receive()
        if event["type"] == "http.disconnect":
            raise ValueError("client disconnected")
        if event["type"] != "http.request":
            continue
        buf.extend(event.get("body", b""))
        if len(buf) > _MAX_HTTP_BODY:
            raise ValueError("request body too large")
        if not event.get("more_body", False):
            break
    if not buf:
        return {}
    raw = json.loads(buf.decode("utf-8"), parse_constant=reject_json_constant)
    if not isinstance(raw, dict):
        raise ValueError("JSON object required")
    return raw


@dataclass(frozen=True, slots=True)
class ControlPlaneServerConfig:
    """Configuration for the authenticated ControlPlaneServer."""

    admin_tokens: Mapping[str, str]
    device_tokens: Mapping[str, str] = ()  # type: ignore[assignment]
    host: str = "127.0.0.1"
    port: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "admin_tokens", dict(self.admin_tokens))
        object.__setattr__(self, "device_tokens", dict(self.device_tokens))


class ControlPlaneServer:
    """Managed serve-asgi HTTPS/HTTP control-plane API separating signing from edge peers."""

    def __init__(
        self,
        registry: DeviceRegistry,
        *,
        admin_tokens: Mapping[str, str],
        device_tokens: Mapping[str, str] | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        ssl_context: ssl.SSLContext | None = None,
        allow_insecure_http: bool = False,
        asgi_config: AsgiConfig | None = None,
    ) -> None:
        if ssl_context is None and not allow_insecure_http:
            raise ValueError(
                "ControlPlaneServer requires ssl_context for HTTPS (pass allow_insecure_http=True for dev http://)"
            )
        if not admin_tokens:
            raise ValueError("at least one admin token is required")
        self.registry = registry
        self._admin_tokens = [(tok.encode("utf-8"), actor) for tok, actor in admin_tokens.items()]
        self._device_tokens = [(tok.encode("utf-8"), did) for tok, did in (device_tokens or {}).items()]
        self.app = self._build_app()
        effective_asgi = asgi_config or AsgiConfig(host=host, port=port, lifespan="on")
        self._server = AsgiServer(self.app, effective_asgi, ssl_context=ssl_context)
        self._task: asyncio.Task[None] | None = None

    @property
    def address(self) -> tuple[str, int] | None:
        if isinstance(self._server.address, tuple) and len(self._server.address) >= 2:
            return (str(self._server.address[0]), int(self._server.address[1]))
        return None

    def _authenticate(self, scope: Mapping[str, Any]) -> tuple[str, str] | None:
        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        raw_auth = headers.get(b"authorization")
        if not raw_auth or not raw_auth.startswith(b"Bearer "):
            return None
        supplied = raw_auth[7:]
        matched_admin: str | None = None
        for expected, actor in self._admin_tokens:
            if constant_time_equal(supplied, expected):
                matched_admin = actor
        if matched_admin is not None:
            return ("admin", matched_admin)
        matched_device: str | None = None
        for expected, did in self._device_tokens:
            if constant_time_equal(supplied, expected):
                matched_device = did
        if matched_device is not None:
            if self.registry.is_device_revoked(matched_device):
                return None
            return ("device", matched_device)
        return None

    def _build_app(self) -> Any:
        reg = self.registry

        async def app(scope: Mapping[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        await send({"type": "lifespan.shutdown.complete"})
                        return
                return

            if scope["type"] != "http":
                return

            method = str(scope.get("method", "GET")).upper()
            path = str(scope.get("path", "/"))
            qs = parse_qs(bytes(scope.get("query_string", b"")).decode("latin1"))

            # Unauthenticated single-use token consumption endpoint.
            if method == "POST" and path == "/v1/enroll":
                try:
                    body = await _read_json_body(receive)
                    rec = reg.enroll_device(str(body["token"]), str(body["cert_pem"]), metadata=body.get("metadata"))
                    await _send_json(send, 200, {"device": rec.to_dict()})
                except KeyError as exc:
                    await _send_json(send, 404, {"error": str(exc)})
                except PermissionError as exc:
                    await _send_json(send, 403, {"error": str(exc)})
                except Exception as exc:
                    await _send_json(send, 400, {"error": str(exc)})
                return

            auth = self._authenticate(scope)
            if auth is None:
                await _send_json(send, 401, {"error": "unauthorized"})
                return
            role, actor = auth

            try:
                # Edge-consumable endpoints (device or admin).
                if method == "GET" and path == "/v1/events":
                    since = int(qs.get("since_seq", ["0"])[0])
                    events = reg.store.poll_events(since)
                    await _send_json(send, 200, {"events": [e.to_dict() for e in events]})
                    return

                if method == "GET" and path == "/v1/trust":
                    filter_role = qs.get("role", [None])[0]
                    peers = reg.trusted_peers(role=filter_role)
                    payload = {}
                    for did, p in peers.items():
                        dev = reg.get_device(did)
                        payload[did] = dev.to_dict() if dev is not None else {
                            "device_id": p.device_id,
                            "cert_sha256": p.cert_sha256,
                            "cert_pem": p.cert_pem,
                        }
                    await _send_json(send, 200, {"trust_version": reg.trust_version, "devices": payload})
                    return

                if method == "POST" and path == "/v1/tokens/gateway":
                    body = await _read_json_body(receive)
                    device_id = str(body["device_id"])
                    session_id = str(body["session_id"])
                    ttl = float(body.get("ttl_seconds", 300.0))
                    if role == "device" and actor != device_id:
                        await _send_json(send, 403, {"error": "cannot mint token for another device"})
                        return
                    tok = reg.issue_gateway_token(device_id, session_id, ttl_seconds=ttl, actor=actor)
                    await _send_json(send, 200, {"token": tok})
                    return

                if method == "POST" and path == "/v1/authorize":
                    body = await _read_json_body(receive)
                    host_id = body.get("host_device_id")
                    if role == "device" and host_id != actor:
                        await _send_json(send, 403, {"error": "device may only authorize its own hosted resources"})
                        return
                    res_grant = reg.authorize_access(
                        str(body["subject_device_id"]),
                        str(body["resource"]),
                        host_device_id=str(host_id) if host_id is not None else None,
                        action=str(body.get("action", "connect")),
                        record_audit=bool(body.get("record_audit", True)),
                    )
                    if res_grant is None:
                        await _send_json(send, 200, {"allowed": False})
                    else:
                        resource, grant = res_grant
                        await _send_json(
                            send,
                            200,
                            {"allowed": True, "resource": resource.to_dict(), "grant": grant.to_dict()},
                        )
                    return

                if method == "GET" and path == "/v1/discover":
                    subject_id = str(qs["subject_device_id"][0])
                    host_id = qs.get("host_device_id", [None])[0]
                    if role == "device" and actor not in (subject_id, host_id):
                        await _send_json(send, 403, {"error": "forbidden discovery scope"})
                        return
                    descs = reg.discover_resources(subject_id, host_device_id=host_id)
                    await _send_json(send, 200, {"resources": [d.to_dict() for d in descs]})
                    return

                if method == "POST" and path == "/v1/leases/acquire":
                    body = await _read_json_body(receive)
                    grant_id = str(body["grant_id"])
                    max_streams = body.get("max_streams")
                    owner_instance = str(body["owner_instance"])
                    expires_at = body.get("expires_at")
                    ok = reg.store.acquire_lease(
                        grant_id,
                        int(max_streams) if max_streams is not None else None,
                        owner_instance,
                        float(expires_at) if expires_at is not None else None,
                    )
                    await _send_json(send, 200, {"acquired": ok})
                    return

                if method == "POST" and path == "/v1/leases/release":
                    body = await _read_json_body(receive)
                    reg.store.release_lease(str(body["grant_id"]), str(body["owner_instance"]))
                    await _send_json(send, 200, {"released": True})
                    return

                # Admin-only endpoints.
                if role != "admin":
                    await _send_json(send, 403, {"error": "admin privileges required"})
                    return

                if method == "GET" and path == "/v1/verifier":
                    verifier = reg.export_jwt_verifier()
                    await _send_json(
                        send,
                        200,
                        {"jwt_keys": {kid: key.hex() for kid, key in verifier._jwt_keys.items()}},
                    )
                    return

                if method == "POST" and path == "/v1/devices/enroll-token":
                    body = await _read_json_body(receive)
                    tok = reg.create_enrollment_token(
                        str(body["device_id"]),
                        role=str(body.get("role", "peer")),
                        ttl_seconds=float(body.get("ttl_seconds", 900.0)),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"token": tok})
                    return

                if method == "POST" and path == "/v1/devices/register":
                    body = await _read_json_body(receive)
                    rec = reg.register_device(
                        str(body["device_id"]),
                        str(body["cert_pem"]),
                        role=str(body.get("role", "peer")),
                        metadata=body.get("metadata"),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"device": rec.to_dict()})
                    return

                if method == "POST" and path == "/v1/devices/rotate":
                    body = await _read_json_body(receive)
                    rec = reg.rotate_device_certificate(
                        str(body["device_id"]),
                        str(body["new_cert_pem"]),
                        grace_seconds=float(body.get("grace_seconds", 300.0)),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"device": rec.to_dict()})
                    return

                if method == "POST" and path == "/v1/devices/revoke":
                    body = await _read_json_body(receive)
                    rec = reg.revoke_device(
                        str(body["device_id"]),
                        reason=str(body.get("reason", "revoked")),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"device": rec.to_dict()})
                    return

                if method == "POST" and path == "/v1/resources":
                    body = await _read_json_body(receive)
                    res = reg.register_resource(
                        resource_id=str(body["resource_id"]),
                        name=str(body["name"]),
                        owner_device_id=str(body["owner_device_id"]),
                        target_host=str(body["target_host"]),
                        target_port=int(body["target_port"]),
                        description=str(body.get("description", "")),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"resource": res.to_dict()})
                    return

                if method == "POST" and path == "/v1/resources/rebind":
                    body = await _read_json_body(receive)
                    res = reg.rebind_resource(
                        str(body["ref"]),
                        owner_device_id=body.get("owner_device_id"),
                        target_host=body.get("target_host"),
                        target_port=int(body["target_port"]) if body.get("target_port") is not None else None,
                        actor=actor,
                    )
                    await _send_json(send, 200, {"resource": res.to_dict()})
                    return

                if method == "POST" and path == "/v1/grants":
                    body = await _read_json_body(receive)
                    grant = reg.grant_access(
                        subject_device_id=str(body["subject_device_id"]),
                        resource_ref=str(body["resource_ref"]),
                        actions=tuple(body.get("actions", ("discover", "connect"))),
                        ttl_seconds=float(body["ttl_seconds"]) if body.get("ttl_seconds") is not None else None,
                        grant_id=body.get("grant_id"),
                        max_streams=int(body["max_streams"]) if body.get("max_streams") is not None else None,
                        actor=actor,
                    )
                    await _send_json(send, 200, {"grant": grant.to_dict()})
                    return

                if method == "POST" and path == "/v1/grants/revoke":
                    body = await _read_json_body(receive)
                    grant = reg.revoke_grant(
                        str(body["grant_id"]),
                        reason=str(body.get("reason", "revoked")),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"grant": grant.to_dict()})
                    return

                if method == "POST" and path == "/v1/sessions":
                    body = await _read_json_body(receive)
                    sess = reg.register_session(
                        str(body["session_id"]),
                        str(body["client_device_id"]),
                        str(body["host_device_id"]),
                        ttl_seconds=float(body["ttl_seconds"]) if body.get("ttl_seconds") is not None else None,
                        actor=actor,
                    )
                    await _send_json(send, 200, {"session": sess.to_dict()})
                    return

                if method == "POST" and path == "/v1/sessions/revoke":
                    body = await _read_json_body(receive)
                    sess = reg.revoke_session(
                        str(body["session_id"]),
                        reason=str(body.get("reason", "revoked")),
                        actor=actor,
                    )
                    await _send_json(send, 200, {"session": sess.to_dict()})
                    return

                if method == "GET" and path == "/v1/audit/verify":
                    res = reg.verify_audit_log()
                    cp = reg.audit_log.checkpoint()
                    await _send_json(
                        send,
                        200,
                        {
                            "ok": res.ok,
                            "event_count": res.event_count,
                            "present_signatures": res.present_signatures,
                            "verified_signatures": res.verified_signatures,
                            "error": res.error,
                            "checkpoint": cp.to_dict(),
                        },
                    )
                    return

                await _send_json(send, 404, {"error": "not found"})
            except KeyError as exc:
                await _send_json(send, 404, {"error": str(exc)})
            except PermissionError as exc:
                await _send_json(send, 403, {"error": str(exc)})
            except ValueError as exc:
                await _send_json(send, 400, {"error": str(exc)})

        return app

    async def start(self, *, timeout: float = 5.0) -> tuple[str, int]:
        if self._task is not None:
            raise RuntimeError("ControlPlaneServer already started")
        self._task = asyncio.create_task(self._server.serve())
        try:
            async with asyncio.timeout(timeout):
                await self._server.started.wait()
        except BaseException:
            await self.close()
            raise
        addr = self.address
        if addr is None:
            raise RuntimeError("ControlPlaneServer started without bound address")
        return addr

    async def close(self) -> None:
        self._server.shutdown()
        if self._task is not None:
            try:
                async with asyncio.timeout(5.0):
                    await self._task
            except (TimeoutError, asyncio.CancelledError):
                self._task.cancel()
                await asyncio.gather(self._task, return_exceptions=True)

    async def __aenter__(self) -> ControlPlaneServer:
        await self.start()
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()


class ControlPlaneError(RuntimeError):
    """Raised when a remote ControlPlaneServer request fails."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"control plane HTTP {status}: {message}")
        self.status = status
        self.message = message


class ControlPlaneClient:
    """Zero-dependency async HTTP/1.1 client for the authenticated ControlPlaneServer."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        allow_insecure_http: bool = False,
        timeout: float = 5.0,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme == "http" and not allow_insecure_http:
            raise ValueError("ControlPlaneClient requires https:// (pass allow_insecure_http=True for dev http://)")
        if parsed.scheme not in ("https", "http"):
            raise ValueError("base_url must use https:// or http://")
        if not parsed.hostname:
            raise ValueError("base_url must contain a hostname")
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._use_tls = parsed.scheme == "https"
        self._base_path = parsed.path.rstrip("/")
        self._bearer_token = bearer_token
        self._ssl_context = (
            ssl_context if ssl_context is not None else (ssl.create_default_context() if self._use_tls else None)
        )
        self._timeout = timeout

    async def _request(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        full_path = f"{self._base_path}{path}"
        body_bytes = _json_bytes(body) if body is not None else b""
        lines = [
            f"{method} {full_path} HTTP/1.1",
            f"Host: {self._host}:{self._port}",
            "Connection: close",
            "Accept: application/json",
        ]
        if self._bearer_token is not None:
            lines.append(f"Authorization: Bearer {self._bearer_token}")
        if body is not None:
            lines.append("Content-Type: application/json")
            lines.append(f"Content-Length: {len(body_bytes)}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body_bytes

        async with asyncio.timeout(self._timeout):
            reader, writer = await asyncio.open_connection(
                self._host,
                self._port,
                ssl=self._ssl_context if self._use_tls else None,
            )
            try:
                writer.write(req)
                await writer.drain()
                chunks = bytearray()
                while True:
                    part = await reader.read(65_536)
                    if not part:
                        break
                    chunks.extend(part)
                    if len(chunks) > _MAX_HTTP_BODY + 16_384:
                        raise ControlPlaneError(502, "HTTP response too large")
                raw_resp = bytes(chunks)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        sep = raw_resp.find(b"\r\n\r\n")
        if sep < 0:
            raise ControlPlaneError(502, "malformed HTTP response")
        head_lines = raw_resp[:sep].decode("latin1").split("\r\n")
        status = int(head_lines[0].split(" ", 2)[1])
        body_raw = raw_resp[sep + 4 :]
        parsed = json.loads(body_raw.decode("utf-8"), parse_constant=reject_json_constant) if body_raw else {}
        if status >= 400:
            raise ControlPlaneError(status, str(parsed.get("error", "request failed")))
        return status, parsed

    async def enroll(self, enrollment_token: str, cert_pem: str) -> dict[str, Any]:
        _, data = await self._request("POST", "/v1/enroll", {"token": enrollment_token, "cert_pem": cert_pem})
        return dict(data["device"])

    async def issue_gateway_token(self, device_id: str, session_id: str, *, ttl_seconds: float = 300.0) -> str:
        _, data = await self._request(
            "POST",
            "/v1/tokens/gateway",
            {"device_id": device_id, "session_id": session_id, "ttl_seconds": ttl_seconds},
        )
        return str(data["token"])

    async def fetch_events(self, *, since_seq: int = 0) -> list[ControlEvent]:
        _, data = await self._request("GET", f"/v1/events?since_seq={since_seq}")
        return [ControlEvent.from_dict(ev) for ev in data.get("events", ())]

    async def fetch_trusted_peers(self, *, role: str | None = None) -> tuple[int, dict[str, PeerIdentity]]:
        suffix = f"?role={role}" if role else ""
        _, data = await self._request("GET", f"/v1/trust{suffix}")
        peers: dict[str, PeerIdentity] = {}
        for did, raw_dev in dict(data.get("devices", {})).items():
            if "active_binding" in raw_dev:
                active = binding_from_dict(raw_dev["active_binding"])
                prev = binding_from_dict(raw_dev["previous_binding"]) if raw_dev.get("previous_binding") else None
                alts = (prev,) if prev is not None and prev.is_valid() else ()
                peers[did] = PeerIdentity(
                    device_id=did,
                    cert_sha256=active.cert_sha256,
                    cert_pem=active.cert_pem,
                    alternate_fingerprints=alts,
                )
        return int(data["trust_version"]), peers

    async def fetch_jwt_verifier(self) -> GatewayTokenVerifier:
        _, data = await self._request("GET", "/v1/verifier")
        keys = {str(k): bytes.fromhex(str(v)) for k, v in dict(data["jwt_keys"]).items()}
        return GatewayTokenVerifier(jwt_keys=keys)

    async def authorize_access(
        self,
        subject_device_id: str,
        resource: str,
        *,
        host_device_id: str | None = None,
        action: str = "connect",
    ) -> tuple[Resource, AccessGrant] | None:
        _, data = await self._request(
            "POST",
            "/v1/authorize",
            {
                "subject_device_id": subject_device_id,
                "resource": resource,
                "host_device_id": host_device_id,
                "action": action,
            },
        )
        if not data.get("allowed"):
            return None
        return Resource.from_dict(data["resource"]), AccessGrant.from_dict(data["grant"])

    async def discover_resources(
        self,
        subject_device_id: str,
        *,
        host_device_id: str | None = None,
    ) -> tuple[ResourceDescriptor, ...]:
        q = f"subject_device_id={subject_device_id}"
        if host_device_id is not None:
            q += f"&host_device_id={host_device_id}"
        _, data = await self._request("GET", f"/v1/discover?{q}")
        return tuple(ResourceDescriptor.from_dict(r) for r in data.get("resources", ()))

    async def acquire_lease(
        self,
        grant_id: str,
        max_streams: int | None,
        owner_instance: str,
        *,
        expires_at: float | None = None,
    ) -> bool:
        _, data = await self._request(
            "POST",
            "/v1/leases/acquire",
            {
                "grant_id": grant_id,
                "max_streams": max_streams,
                "owner_instance": owner_instance,
                "expires_at": expires_at,
            },
        )
        return bool(data.get("acquired"))

    async def release_lease(self, grant_id: str, owner_instance: str) -> None:
        await self._request("POST", "/v1/leases/release", {"grant_id": grant_id, "owner_instance": owner_instance})

    async def create_enrollment_token(self, device_id: str, *, role: str = "peer", ttl_seconds: float = 900.0) -> str:
        _, data = await self._request(
            "POST",
            "/v1/devices/enroll-token",
            {"device_id": device_id, "role": role, "ttl_seconds": ttl_seconds},
        )
        return str(data["token"])

    async def revoke_device(self, device_id: str, *, reason: str = "revoked") -> dict[str, Any]:
        _, data = await self._request("POST", "/v1/devices/revoke", {"device_id": device_id, "reason": reason})
        return dict(data["device"])

    async def revoke_grant(self, grant_id: str, *, reason: str = "revoked") -> dict[str, Any]:
        _, data = await self._request("POST", "/v1/grants/revoke", {"grant_id": grant_id, "reason": reason})
        return dict(data["grant"])

    async def verify_audit(self) -> tuple[dict[str, Any], AuditCheckpoint]:
        _, data = await self._request("GET", "/v1/audit/verify")
        return data, AuditCheckpoint.from_dict(data["checkpoint"])
