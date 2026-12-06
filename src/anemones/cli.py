"""Command-line interface for anemones."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import ssl
import stat
import sys

from .agent import HostAgent
from .client import ForwardClient, ForwardListener, ForwardSpec
from .control.service import ControlPlaneServer
from .identity import (
    ExportTarget,
    HostPolicy,
    PeerIdentity,
    VersionedTLSContextProvider,
    build_mtls_context,
    load_cert_fingerprint,
)
from .mux import DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HEARTBEAT_TIMEOUT
from .registry import DeviceRegistry
from .server import GatewayServer, GatewayServerConfig, SessionGrant


def _parse_kv(items: list[str], *, label: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"{label} entry must use KEY=VALUE format")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def _read_private_secret_text(path_str: str) -> str:
    if path_str == "-":
        return sys.stdin.read()
    path = Path(path_str)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("secret file must be a regular non-symlink file")
    if info.st_mode & 0o077:
        raise PermissionError(f"secret file {path} must not be group/world accessible (chmod 600)")
    return path.read_text(encoding="utf-8")


def _resolve_gateway_token(args: argparse.Namespace) -> str:
    if args.token_file is not None:
        token = _read_private_secret_text(args.token_file).strip()
        if not token:
            raise ValueError("token file is empty")
        return token
    env_token = os.environ.get("ANEMONES_GATEWAY_TOKEN", "").strip()
    if env_token:
        return env_token
    if args.token:
        return args.token
    raise ValueError("gateway token required via --token-file, ANEMONES_GATEWAY_TOKEN, or --token")


def _load_server_tokens(args: argparse.Namespace) -> dict[str, str]:
    tokens = _parse_kv(args.token, label="token")
    if args.tokens_file is not None:
        raw = _read_private_secret_text(args.tokens_file)
        stripped = raw.strip()
        if stripped.startswith("{"):
            loaded = json.loads(stripped)
            if not isinstance(loaded, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in loaded.items()
            ):
                raise ValueError("tokens JSON file must map token strings to peer IDs")
            tokens.update(loaded)
        else:
            lines = [
                line.strip()
                for line in raw.splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            tokens.update(_parse_kv(lines, label="tokens-file"))
    if not tokens:
        raise ValueError("at least one token must be configured via --tokens-file or --token")
    return tokens


def _parse_agent_exports(args: argparse.Namespace) -> dict[str, ExportTarget]:
    exports: dict[str, ExportTarget] = {}
    if args.export_name or args.target:
        if not (args.export_name and args.target):
            raise ValueError("--export-name and --target must be supplied together")
        host, port_str = args.target.rsplit(":", 1)
        exports[args.export_name] = ExportTarget(args.export_name, host, int(port_str))
    for spec in args.export:
        if "=" not in spec:
            raise ValueError("--export must use NAME=HOST:PORT format")
        name, target = spec.split("=", 1)
        host, port_str = target.rsplit(":", 1)
        exports[name] = ExportTarget(name, host, int(port_str))
    if not exports:
        raise ValueError("at least one export must be supplied via --export or --export-name/--target")
    return exports


def _parse_client_forwards(args: argparse.Namespace) -> tuple[ForwardSpec, ...]:
    specs: list[ForwardSpec] = []
    if args.export_name:
        specs.append(
            ForwardSpec(
                export_name=args.export_name,
                listen_host=args.listen_host,
                listen_port=args.listen_port,
            )
        )
    for item in args.forward:
        if "=" not in item:
            raise ValueError("--forward must use EXPORT=PORT or EXPORT=HOST:PORT format")
        name, addr = item.split("=", 1)
        if ":" in addr:
            host, port_str = addr.rsplit(":", 1)
        else:
            host, port_str = args.listen_host, addr
        specs.append(ForwardSpec(export_name=name, listen_host=host, listen_port=int(port_str)))
    if not specs:
        raise ValueError("at least one forward must be supplied via --forward or --export-name")
    return tuple(specs)


def _gateway_client_ssl(cafile: str | None) -> ssl.SSLContext | None:
    return ssl.create_default_context(cafile=cafile) if cafile else None


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    print(load_cert_fingerprint(args.cert))
    return 0


async def _cmd_server(args: argparse.Namespace) -> int:
    registry = DeviceRegistry(state_dir=args.registry) if args.registry else None
    tokens: dict[str, str] = {}
    if args.tokens_file is not None or args.token:
        tokens = _load_server_tokens(args)
    elif registry is None:
        raise ValueError("at least one token must be configured via --tokens-file, --token, or --registry")
    sessions: dict[str, SessionGrant] = {}
    for spec in args.session:
        parts = spec.split(":")
        if len(parts) != 3:
            raise ValueError("session must use SESSION_ID:CLIENT_PEER:HOST_PEER")
        sid, client_peer, host_peer = parts
        sessions[sid] = SessionGrant(sid, client_peer, host_peer)
    ssl_ctx: ssl.SSLContext | None = None
    if args.cert and args.key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(args.cert, args.key)
    elif not args.allow_insecure_ws:
        raise ValueError("server requires --cert and --key for WSS (or --allow-insecure-ws for dev ws://)")
    cfg = GatewayServerConfig(
        host=args.host,
        port=args.port,
        tokens=tokens,
        sessions=sessions,
        registry=registry,
    )
    try:
        async with GatewayServer(cfg, ssl_context=ssl_ctx, allow_insecure_ws=args.allow_insecure_ws) as srv:
            addr = srv.address
            scheme = "wss" if ssl_ctx else "ws"
            print(f"anemones gateway listening on {scheme}://{addr[0]}:{addr[1]}/", flush=True)
            await asyncio.Event().wait()
    finally:
        if registry is not None:
            registry.close()
    return 0


async def _cmd_agent(args: argparse.Namespace) -> int:
    registry = DeviceRegistry(state_dir=args.registry) if args.registry else None
    token: str | None = None
    if args.token_file is not None or os.environ.get("ANEMONES_GATEWAY_TOKEN", "").strip() or args.token:
        token = _resolve_gateway_token(args)
    elif registry is None:
        raise ValueError("gateway token required via --token-file, ANEMONES_GATEWAY_TOKEN, --token, or --registry")

    trusted_clients: dict[str, PeerIdentity] = {}
    policy: HostPolicy | None = None
    if args.client_id and args.client_cert:
        client_peer = PeerIdentity.from_pem_file(args.client_id, args.client_cert)
        trusted_clients[args.client_id] = client_peer
    elif registry is None:
        raise ValueError("--client-id and --client-cert are required unless --registry is provided")

    if registry is None:
        exports = _parse_agent_exports(args)
        assert args.client_id is not None
        policy = HostPolicy(exports=exports, peer_grants={args.client_id: frozenset(exports)})
        host_ctx = build_mtls_context(
            server_side=True,
            certfile=args.cert,
            keyfile=args.key,
            trusted_peers=list(trusted_clients.values()),
        )
        tls_provider = None
    else:
        if args.export or args.export_name:
            exports = _parse_agent_exports(args)
            if args.client_id:
                policy = HostPolicy(exports=exports, peer_grants={args.client_id: frozenset(exports)})
        host_ctx = None
        tls_provider = VersionedTLSContextProvider(
            server_side=True,
            certfile=args.cert,
            keyfile=args.key,
            peers_provider=lambda: tuple(registry.trusted_peers(role="client").values()) or tuple(trusted_clients.values()),
        )

    hb_interval = None if args.heartbeat_interval <= 0 else args.heartbeat_interval
    agent = HostAgent(
        gateway_url=args.gateway,
        gateway_token=token,
        host_ssl_context=host_ctx,
        tls_context_provider=tls_provider,
        trusted_clients=trusted_clients or None,
        policy=policy,
        registry=registry,
        host_device_id=args.host_id,
        gateway_ssl_context=_gateway_client_ssl(args.gateway_ca),
        allow_insecure_ws=args.allow_insecure_ws,
        heartbeat_interval=hb_interval,
        heartbeat_timeout=args.heartbeat_timeout,
    )
    try:
        if args.persist:
            await agent.serve_forever(args.session, expected_client_id=args.client_id)
        else:
            await agent.serve_session(args.session, expected_client_id=args.client_id)
    finally:
        if registry is not None:
            registry.close()
    return 0


async def _cmd_discover(args: argparse.Namespace) -> int:
    token = _resolve_gateway_token(args)
    host_peer = PeerIdentity.from_pem_file(args.host_id, args.host_cert)
    client_ctx = build_mtls_context(
        server_side=False,
        certfile=args.cert,
        keyfile=args.key,
        trusted_peers=(host_peer,),
    )
    client = ForwardClient(
        gateway_url=args.gateway,
        gateway_token=token,
        session_id=args.session,
        client_ssl_context=client_ctx,
        trusted_hosts={args.host_id: host_peer},
        expected_host_id=args.host_id,
        gateway_ssl_context=_gateway_client_ssl(args.gateway_ca),
        allow_insecure_ws=args.allow_insecure_ws,
        auto_reconnect=False,
        heartbeat_interval=None,
    )
    await client.start()
    try:
        resources = await client.discover_resources()
    finally:
        await client.close()
    if args.json:
        print(json.dumps([r.to_dict() for r in resources], indent=2, sort_keys=True))
    else:
        for res in resources:
            print(f"{res.name}\t{res.reference}\towner={res.owner_device_id}\ttype={res.resource_type}")
    return 0


def _cmd_registry(args: argparse.Namespace) -> int:
    reg = DeviceRegistry(state_dir=args.state_dir)
    try:
        return _dispatch_registry(reg, args)
    finally:
        reg.close()


def _dispatch_registry(reg: DeviceRegistry, args: argparse.Namespace) -> int:
    sub = args.registry_command
    if sub == "init":
        print(f"initialized registry at {reg.state_dir}")
        return 0
    if sub == "enroll-token":
        tok = reg.create_enrollment_token(args.device_id, role=args.role, ttl_seconds=args.ttl)
        print(tok)
        return 0
    if sub == "enroll":
        cert_pem = Path(args.cert).read_text(encoding="utf-8")
        rec = reg.enroll_device(args.token, cert_pem)
        print(json.dumps(rec.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "register-device":
        cert_pem = Path(args.cert).read_text(encoding="utf-8")
        rec = reg.register_device(args.device_id, cert_pem, role=args.role)
        print(json.dumps(rec.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "rotate-cert":
        cert_pem = Path(args.cert).read_text(encoding="utf-8")
        rec = reg.rotate_device_certificate(args.device_id, cert_pem, grace_seconds=args.grace)
        print(json.dumps(rec.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "complete-rotation":
        rec = reg.complete_rotation(args.device_id)
        print(json.dumps(rec.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "revoke-device":
        rec = reg.revoke_device(args.device_id, reason=args.reason)
        print(json.dumps(rec.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "resource-add":
        host, port_str = args.target.rsplit(":", 1)
        res = reg.register_resource(
            resource_id=args.resource_id,
            name=args.name,
            owner_device_id=args.owner,
            target_host=host,
            target_port=int(port_str),
            description=args.description,
        )
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "resource-rebind":
        target_host: str | None = None
        target_port: int | None = None
        if args.target is not None:
            target_host, port_str = args.target.rsplit(":", 1)
            target_port = int(port_str)
        res = reg.rebind_resource(args.ref, owner_device_id=args.owner, target_host=target_host, target_port=target_port)
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "grant":
        grant = reg.grant_access(
            subject_device_id=args.subject,
            resource_ref=args.ref,
            ttl_seconds=args.ttl,
            max_streams=args.max_streams,
            grant_id=args.grant_id,
        )
        print(json.dumps(grant.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "revoke-grant":
        grant = reg.revoke_grant(args.grant_id, reason=args.reason)
        print(json.dumps(grant.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "session-add":
        sess = reg.register_session(args.session_id, args.client, args.host, ttl_seconds=args.ttl)
        print(json.dumps(sess.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "revoke-session":
        sess = reg.revoke_session(args.session_id, reason=args.reason)
        print(json.dumps(sess.to_dict(), indent=2, sort_keys=True))
        return 0
    if sub == "issue-token":
        print(reg.issue_gateway_token(args.device_id, args.session_id, ttl_seconds=args.ttl))
        return 0
    if sub == "audit-verify":
        res = reg.verify_audit_log()
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "event_count": res.event_count,
                    "present_signatures": res.present_signatures,
                    "verified_signatures": res.verified_signatures,
                    "error": res.error,
                },
                sort_keys=True,
            )
        )
        return 0 if res.ok else 2
    return 1


async def _cmd_forward(args: argparse.Namespace) -> int:
    token = _resolve_gateway_token(args)
    forwards = _parse_client_forwards(args)
    host_peer = PeerIdentity.from_pem_file(args.host_id, args.host_cert)
    client_ctx = build_mtls_context(
        server_side=False,
        certfile=args.cert,
        keyfile=args.key,
        trusted_peers=(host_peer,),
    )
    hb_interval = None if args.heartbeat_interval <= 0 else args.heartbeat_interval
    async with ForwardListener(
        forwards=forwards,
        gateway_url=args.gateway,
        gateway_token=token,
        session_id=args.session,
        client_ssl_context=client_ctx,
        trusted_hosts={args.host_id: host_peer},
        expected_host_id=args.host_id,
        gateway_ssl_context=_gateway_client_ssl(args.gateway_ca),
        allow_insecure_ws=args.allow_insecure_ws,
        once=not args.persist,
        heartbeat_interval=hb_interval,
        heartbeat_timeout=args.heartbeat_timeout,
    ) as listener:
        for spec, addr in zip(forwards, listener.addresses):
            print(f"anemones forwarding {addr[0]}:{addr[1]} -> {args.host_id}:{spec.export_name}", flush=True)
        if args.persist:
            await asyncio.Event().wait()
        else:
            await listener.wait_done()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="anemones", description="First-party mTLS remote access over SGW1.")
    sub = parser.add_subparsers(dest="command", required=True)

    fp = sub.add_parser("fingerprint", help="Print SHA-256 DER fingerprint of a PEM certificate.")
    fp.add_argument("cert", type=Path)

    srv = sub.add_parser("server", help="Run the reference GatewayApp serve-asgi server.")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8443)
    srv.add_argument("--cert", default=None)
    srv.add_argument("--key", default=None)
    srv.add_argument("--registry", default=None, help="Path to persistent DeviceRegistry directory")
    srv.add_argument("--tokens-file", default=None, help="Private file (0600) or '-' with TOKEN=PEER lines or JSON")
    srv.add_argument("--token", action="append", default=[], help="TOKEN=PEER mapping (prefer --tokens-file)")
    srv.add_argument("--session", action="append", default=[], help="SESSION_ID:CLIENT_PEER:HOST_PEER")
    srv.add_argument("--allow-insecure-ws", action="store_true", help="Allow plaintext ws:// server without TLS")

    ag = sub.add_parser("agent", help="Run a host agent serving multiplexed named TCP exports.")
    ag.add_argument("--gateway", required=True)
    ag.add_argument("--gateway-ca", default=None)
    ag.add_argument("--registry", default=None, help="Path to persistent DeviceRegistry directory")
    ag.add_argument("--host-id", default=None, help="Host device ID when using --registry")
    ag.add_argument("--token-file", default=None, help="Private file (0600) or '-' for stdin token")
    ag.add_argument("--token", default=None, help="Gateway Bearer token (prefer --token-file or ANEMONES_GATEWAY_TOKEN)")
    ag.add_argument("--session", required=True)
    ag.add_argument("--cert", required=True)
    ag.add_argument("--key", required=True)
    ag.add_argument("--client-id", default=None)
    ag.add_argument("--client-cert", default=None)
    ag.add_argument("--export", action="append", default=[], help="NAME=HOST:PORT export mapping (repeatable)")
    ag.add_argument("--export-name", default=None, help="Single export name (pair with --target)")
    ag.add_argument("--target", default=None, help="Single export HOST:PORT (pair with --export-name)")
    ag.add_argument("--heartbeat-interval", type=float, default=DEFAULT_HEARTBEAT_INTERVAL)
    ag.add_argument("--heartbeat-timeout", type=float, default=DEFAULT_HEARTBEAT_TIMEOUT)
    ag.add_argument("--allow-insecure-ws", action="store_true", help="Allow plaintext ws:// gateway URL")
    ag_mode = ag.add_mutually_exclusive_group()
    ag_mode.add_argument("--once", action="store_true", help="Serve one session and exit (default)")
    ag_mode.add_argument("--persist", action="store_true", help="Keep serving and reconnecting across sessions")

    fw = sub.add_parser("forward", help="Listen locally and multiplex TCP connections to host export(s).")
    fw.add_argument("--gateway", required=True)
    fw.add_argument("--gateway-ca", default=None)
    fw.add_argument("--token-file", default=None, help="Private file (0600) or '-' for stdin token")
    fw.add_argument("--token", default=None, help="Gateway Bearer token (prefer --token-file or ANEMONES_GATEWAY_TOKEN)")
    fw.add_argument("--session", required=True)
    fw.add_argument("--cert", required=True)
    fw.add_argument("--key", required=True)
    fw.add_argument("--host-id", required=True)
    fw.add_argument("--host-cert", required=True)
    fw.add_argument("--forward", action="append", default=[], help="EXPORT=PORT or EXPORT=HOST:PORT (repeatable)")
    fw.add_argument("--export-name", default=None, help="Single export name")
    fw.add_argument("--listen-host", default="127.0.0.1")
    fw.add_argument("--listen-port", type=int, default=0)
    fw.add_argument("--heartbeat-interval", type=float, default=DEFAULT_HEARTBEAT_INTERVAL)
    fw.add_argument("--heartbeat-timeout", type=float, default=DEFAULT_HEARTBEAT_TIMEOUT)
    fw.add_argument("--allow-insecure-ws", action="store_true", help="Allow plaintext ws:// gateway URL")
    fw_mode = fw.add_mutually_exclusive_group()
    fw_mode.add_argument("--once", action="store_true", help="Forward one TCP connection and exit (default)")
    fw_mode.add_argument("--persist", action="store_true", help="Keep persistent multiplexed tunnel with auto-reconnect")

    disc = sub.add_parser("discover", help="Discover named resources authorized for this client over AMX1.")
    disc.add_argument("--gateway", required=True)
    disc.add_argument("--gateway-ca", default=None)
    disc.add_argument("--token-file", default=None)
    disc.add_argument("--token", default=None)
    disc.add_argument("--session", required=True)
    disc.add_argument("--cert", required=True)
    disc.add_argument("--key", required=True)
    disc.add_argument("--host-id", required=True)
    disc.add_argument("--host-cert", required=True)
    disc.add_argument("--json", action="store_true")
    disc.add_argument("--allow-insecure-ws", action="store_true")

    reg = sub.add_parser("registry", help="Manage persistent DeviceRegistry devices, resources, grants, and audit log.")
    reg.add_argument("--state-dir", required=True, help="Registry state directory")
    reg_sub = reg.add_subparsers(dest="registry_command", required=True)

    reg_sub.add_parser("init", help="Initialize an empty registry state directory.")

    et = reg_sub.add_parser("enroll-token", help="Issue a single-use device enrollment token.")
    et.add_argument("--device-id", required=True)
    et.add_argument("--role", default="peer", choices=("client", "host", "peer"))
    et.add_argument("--ttl", type=float, default=900.0)

    en = reg_sub.add_parser("enroll", help="Consume an enrollment token with a device PEM cert.")
    en.add_argument("--token", required=True)
    en.add_argument("--cert", required=True)

    rd = reg_sub.add_parser("register-device", help="Directly register a device PEM certificate.")
    rd.add_argument("--device-id", required=True)
    rd.add_argument("--cert", required=True)
    rd.add_argument("--role", default="peer", choices=("client", "host", "peer"))

    rc = reg_sub.add_parser("rotate-cert", help="Rotate a device certificate with an optional grace window.")
    rc.add_argument("--device-id", required=True)
    rc.add_argument("--cert", required=True)
    rc.add_argument("--grace", type=float, default=300.0)

    cr = reg_sub.add_parser("complete-rotation", help="Expire grace-period certificate for a device.")
    cr.add_argument("--device-id", required=True)

    rvd = reg_sub.add_parser("revoke-device", help="Revoke a device immediately.")
    rvd.add_argument("--device-id", required=True)
    rvd.add_argument("--reason", default="revoked")

    ra = reg_sub.add_parser("resource-add", help="Register a named resource.")
    ra.add_argument("--resource-id", required=True)
    ra.add_argument("--name", required=True)
    ra.add_argument("--owner", required=True)
    ra.add_argument("--target", required=True, help="HOST:PORT")
    ra.add_argument("--description", default="")

    rr = reg_sub.add_parser("resource-rebind", help="Rebind a resource reference to a new owner/target.")
    rr.add_argument("--ref", required=True)
    rr.add_argument("--owner", default=None)
    rr.add_argument("--target", default=None, help="HOST:PORT")

    gr = reg_sub.add_parser("grant", help="Grant access to a ResourceReference.")
    gr.add_argument("--subject", required=True)
    gr.add_argument("--ref", required=True)
    gr.add_argument("--ttl", type=float, default=None)
    gr.add_argument("--max-streams", type=int, default=None)
    gr.add_argument("--grant-id", default=None)

    rg = reg_sub.add_parser("revoke-grant", help="Revoke an access grant.")
    rg.add_argument("--grant-id", required=True)
    rg.add_argument("--reason", default="revoked")

    sa = reg_sub.add_parser("session-add", help="Register a paired client/host gateway session.")
    sa.add_argument("--session-id", required=True)
    sa.add_argument("--client", required=True)
    sa.add_argument("--host", required=True)
    sa.add_argument("--ttl", type=float, default=None)

    rs = reg_sub.add_parser("revoke-session", help="Revoke a paired gateway session.")
    rs.add_argument("--session-id", required=True)
    rs.add_argument("--reason", default="revoked")

    it = reg_sub.add_parser("issue-token", help="Issue a short-lived signed gateway admission JWT.")
    it.add_argument("--device-id", required=True)
    it.add_argument("--session-id", required=True)
    it.add_argument("--ttl", type=float, default=300.0)

    reg_sub.add_parser("audit-verify", help="Verify hash chain and HMAC signatures of audit records.")

    cs = sub.add_parser("control-server", help="Run the authenticated ControlPlaneServer HTTPS API.")
    cs.add_argument("--state-dir", required=True)
    cs.add_argument("--host", default="127.0.0.1")
    cs.add_argument("--port", type=int, default=8444)
    cs.add_argument("--cert", default=None)
    cs.add_argument("--key", default=None)
    cs.add_argument("--admin-tokens-file", default=None)
    cs.add_argument("--admin-token", action="append", default=[])
    cs.add_argument("--device-tokens-file", default=None)
    cs.add_argument("--allow-insecure-http", action="store_true")

    return parser


async def _cmd_control_server(args: argparse.Namespace) -> int:
    admin_tokens = _parse_kv(args.admin_token, label="admin-token")
    if args.admin_tokens_file is not None:
        raw = _read_private_secret_text(args.admin_tokens_file)
        lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        admin_tokens.update(_parse_kv(lines, label="admin-tokens-file"))
    if not admin_tokens:
        raise ValueError("at least one admin token is required")

    device_tokens: dict[str, str] = {}
    if args.device_tokens_file is not None:
        raw_dev = _read_private_secret_text(args.device_tokens_file)
        dlines = [line.strip() for line in raw_dev.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        device_tokens.update(_parse_kv(dlines, label="device-tokens-file"))

    ssl_ctx: ssl.SSLContext | None = None
    if args.cert and args.key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(args.cert, args.key)
    elif not args.allow_insecure_http:
        raise ValueError("control-server requires --cert and --key for HTTPS (or --allow-insecure-http)")

    reg = DeviceRegistry(state_dir=args.state_dir)
    try:
        async with ControlPlaneServer(
            reg,
            admin_tokens=admin_tokens,
            device_tokens=device_tokens,
            host=args.host,
            port=args.port,
            ssl_context=ssl_ctx,
            allow_insecure_http=args.allow_insecure_http,
        ) as srv:
            addr = srv.address
            scheme = "https" if ssl_ctx else "http"
            print(f"anemones control-plane listening on {scheme}://{addr[0]}:{addr[1]}/", flush=True)
            await asyncio.Event().wait()
    finally:
        reg.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "fingerprint":
            return _cmd_fingerprint(args)
        if args.command == "server":
            return asyncio.run(_cmd_server(args))
        if args.command == "agent":
            return asyncio.run(_cmd_agent(args))
        if args.command == "forward":
            return asyncio.run(_cmd_forward(args))
        if args.command == "discover":
            return asyncio.run(_cmd_discover(args))
        if args.command == "registry":
            return _cmd_registry(args)
        if args.command == "control-server":
            return asyncio.run(_cmd_control_server(args))
    except KeyboardInterrupt:
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
