# anemones

[![CI](https://github.com/wispsy/anemones/actions/workflows/ci.yaml/badge.svg)](https://github.com/wispsy/anemones/actions/workflows/ci.yaml)
[![PyPI](https://img.shields.io/pypi/v/anemones.svg)](https://pypi.org/project/anemones/)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Third-Party Deps](https://img.shields.io/badge/third--party%20deps-none-brightgreen.svg)](pyproject.toml)

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway), [serve-asgi](https://github.com/wispsy/serve-asgi), and [auth-crypto](https://github.com/wispsy/auth-crypto).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`, `auth-crypto`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Current Release (v0.3.0)

- **Persistent Device Registry & Cryptographic Lifecycle** (`anemones.registry.DeviceRegistry`, `anemones.identity.CertBinding`): file-backed atomic registry state (`0700`/`0600`) powered by `auth_crypto.Keyring` rotation, single-use JTI-tracked signed enrollment tokens, grace-window X.509 certificate rotation, short-lived `HS256` gateway admission JWTs, and immediate device/grant/session revocation propagating live into active `GatewayServer` channels, `MuxSession`s, and streams.
- **Stable Resource References & Redacted Discovery** (`anemones.resources.Resource`, `ResourceReference`, `AccessGrant`, `MUX_DISCOVER`): `anemref://namespace/resource_id` references survive host/target rebinding (`predecessor_digest` / `revision_digest` lineage), scoped time-bounded `AccessGrant`s constrain allowed actions and concurrency, and authenticated `client.discover_resources()` queries expose only authorized capabilities without leaking internal targets.
- **Tamper-Evident Audit Records & Fair Multiplexing** (`anemones.audit.AuditLog`, `anemones.scheduler.DRRScheduler`, `anemones.session.MuxSession`): append-only hash-chained + `Keyring` HMAC-signed `audit.jsonl` logs verified via `anemones registry audit-verify`, alongside DRR fair scheduling, 1-RTT `MUX_SETTINGS` negotiation, persistent auto-reconnecting tunnels, and hardened `SGW1` + mTLS 1.3.

## Install & Development

```sh
python -m pip install anemones==0.3.0
```

For source development:

```sh
uv sync --locked
uv run --locked anemones --help
uv run --locked python -W error -m unittest discover -s tests -v
```

## Roadmap

- **0.1.x — Protocol hardening:** WSS default, consumption-coupled credits, receive-window validation, half-close deadlines, protected token inputs, WebSocket conformance. *(Done)*
- **0.2.0 — Persistent remote access:** `AMX1` multi-stream multiplexing, concurrent multi-export forwarding, `PING`/`PONG` heartbeats, eager persistent tunnels with auto-reconnect. *(Done)*
- **0.2.1 — Concurrency & lifecycle hardening:** Modular `protocol`/`session`/`stream`/`flow`/`bridge`/`reconnect` layout, `BoundedQueue` EOF/close wakeups, typed `StreamLimitError`/`SessionUnavailableError`, activity-aware half-close, `GatewayServer` WSS enforcement. *(Done)*
- **0.2.2 — Performance & fair scheduling:** Deficit round-robin stream scheduling, `MUX_SETTINGS` limits negotiation, extended WebSocket conformance, strict JSON decoding, and sustained stress qualification. *(Done)*
- **0.3.0 — Device & resource management:** Persistent device registry, single-use enrollment/grace cert rotation, live revocation, stable `ResourceReference` & scoped `AccessGrant`s, `AMX1` resource discovery, signed gateway JWTs, and HMAC/hash-chained audit records. *(Current)*
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
