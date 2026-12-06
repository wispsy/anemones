# anemones

[![CI](https://github.com/wispsy/anemones/actions/workflows/ci.yaml/badge.svg)](https://github.com/wispsy/anemones/actions/workflows/ci.yaml)
[![PyPI](https://img.shields.io/pypi/v/anemones.svg)](https://pypi.org/project/anemones/)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Third-Party Deps](https://img.shields.io/badge/third--party%20deps-none-brightgreen.svg)](pyproject.toml)

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway) and [serve-asgi](https://github.com/wispsy/serve-asgi).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Current Release (v0.2.1)

- **Multiplexed `AMX1` sessions** (`anemones.session.MuxSession`, `anemones.stream.MuxStream`, facade `anemones.mux`): concurrent independent streams with monotonic stream IDs, bounded `BoundedQueue` EOF/close wakeups, per-stream receive-window enforcement, activity-aware half-close, and concurrent-safe `PING`/`PONG` heartbeats.
- **Persistent auto-reconnecting client & host agent** (`anemones.client.ForwardClient`, `anemones.client.ForwardListener`, `anemones.agent.HostAgent`): eager or background-retried (`wait_connected=False`) persistent tunnels using shared `RetryPolicy` exponential backoff + jitter, typed error separation (`StreamLimitError` vs `SessionUnavailableError`), admission-bounded listeners, and immediate target-dial cancellation on reset.
- **Multi-export forwarding & hardened `SGW1` + mTLS 1.3** (`--export NAME=HOST:PORT`, `--forward EXPORT=PORT`): `wss://` required by default on both `SGW1Client` and `GatewayServer`, consumption-coupled carrier credits, and pre-provisioned DER SHA-256 certificate fingerprint pinning.

## Install & Development

```sh
python -m pip install anemones==0.2.1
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
- **0.2.1 — Concurrency & lifecycle hardening:** Modular `protocol`/`session`/`stream`/`flow`/`bridge`/`reconnect` layout, `BoundedQueue` EOF/close wakeups, typed `StreamLimitError`/`SessionUnavailableError`, activity-aware half-close, `GatewayServer` WSS enforcement. *(Current)*
- **0.2.2 — Performance & fair scheduling:** Deficit round-robin stream scheduling, limits negotiation, extended WebSocket conformance, and sustained stress qualification.
- **0.3.0 — Device & resource management:** Persistent device registry, enrollment/rotation, revocation, named resource discovery, audit records.
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
