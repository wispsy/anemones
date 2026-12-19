<table>
  <tr>
    <td valign="middle">
      <img src="https://raw.githubusercontent.com/wispsy/anemones/main/docs/assets/anemones-avatar.png" width="75" alt="anemones mark" />
    </td>
    <td valign="middle">
      <h1>anemones</h1>
      <a href="https://github.com/wispsy/anemones/actions/workflows/checks.yaml"><img src="https://img.shields.io/badge/CI%20%F0%9F%8D%91-private-blue" alt="CI 🍑 | private" /></a>
      <a href="https://pypi.org/project/anemones/"><img src="https://img.shields.io/pypi/v/anemones" alt="pypi | version" /></a>
      <a href="#quickstart"><img src="https://img.shields.io/badge/python-3.14%2B-blue" alt="python | 3.14+" /></a>
    </td>
  </tr>
</table>

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway), [serve-asgi](https://github.com/wispsy/serve-asgi), and [auth-crypto](https://github.com/wispsy/auth-crypto).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`, `auth-crypto`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Quickstart

```sh
python -m pip install anemones
anemones --help
```

Or in a compatible [Evok](https://github.com/wispsy/evok) project:

```sh
ev add anemones
ev install
```

For local development, see [verification](https://github.com/wispsy/anemones/blob/main/docs/native-toolchain.md).

## Current Release (v0.3.2)

- **Distributed Control Plane & Transactional SQLite WAL** (`anemones.control.ControlStore`, `DeviceRegistry`, `ControlEventBus`): modular `anemones.control/` architecture (`store`, `devices`, `credentials`, `resources`, `policy`, `events`, `audit`, `service`) with compatibility facades (`anemones.registry`, `anemones.resources`, `anemones.audit`). State mutations, `audit_events`, cross-process `grant_leases`, and monotonic `control_events` commit atomically inside `sqlite3` `BEGIN IMMEDIATE` WAL transactions.
- **Authenticated Control-Plane Service & Live Cross-Process Sync** (`ControlPlaneServer`, `ControlPlaneClient`, `anemones control-server`): HTTPS ASGI control-plane API separating admin/keyring authority from edge `GatewayServer`, `HostAgent`, and `ForwardClient` processes via scoped device tokens, remote `/v1/events` polling, `/v1/leases/*`, and derived-key `GatewayTokenVerifier`s.
- **Multi-Process Qualification & Hardened Data Plane**: qualified across independent gateway, host-agent, CLI, and concurrent-writer OS processes covering live cross-process revocation, certificate rotation within grace windows, SQLite rollback recovery, `anemref://` lineage, `MUX_DISCOVER`, DRR fair egress, and mTLS 1.3 over `SGW1`.

## Roadmap

- **0.1.x — Protocol hardening:** WSS default, consumption-coupled credits, receive-window validation, half-close deadlines, protected token inputs, WebSocket conformance. *(Done)*
- **0.2.0 — Persistent remote access:** `AMX1` multi-stream multiplexing, concurrent multi-export forwarding, `PING`/`PONG` heartbeats, eager persistent tunnels with auto-reconnect. *(Done)*
- **0.2.1 — Concurrency & lifecycle hardening:** Modular `protocol`/`session`/`stream`/`flow`/`bridge`/`reconnect` layout, `BoundedQueue` EOF/close wakeups, typed `StreamLimitError`/`SessionUnavailableError`, activity-aware half-close, `GatewayServer` WSS enforcement. *(Done)*
- **0.2.2 — Performance & fair scheduling:** Deficit round-robin stream scheduling, `MUX_SETTINGS` limits negotiation, extended WebSocket conformance, strict JSON decoding, and sustained stress qualification. *(Done)*
- **0.3.0 — Device & resource management:** Persistent device registry, single-use enrollment/grace cert rotation, live revocation, stable `ResourceReference` & scoped `AccessGrant`s, `AMX1` resource discovery, signed gateway JWTs, and HMAC/hash-chained audit records. *(Done)*
- **0.3.1 — Control-plane correctness:** Scoped `GatewayPrincipal` enforcement, derived-key edge `GatewayTokenVerifier`, `VersionedTLSContextProvider`, cross-session `GrantLeaseTracker` with active TTL expiration, unique fingerprint ownership, resource revision history, and `AuditCheckpoint` verification separation. *(Done)*
- **0.3.2 — Distributed control plane:** Modular `control/` package, transactional SQLite WAL storage + atomic audit/event logging, authenticated control-plane HTTPS API (`ControlPlaneServer` / `ControlPlaneClient`), live cross-process event propagation, and multi-process qualification. *(Current)*
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](https://github.com/wispsy/anemones/blob/main/docs/README.md)
- [Architecture and Security Boundaries](https://github.com/wispsy/anemones/blob/main/docs/architecture.md)
