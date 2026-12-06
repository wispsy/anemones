# anemones

[![CI](https://github.com/wispsy/anemones/actions/workflows/ci.yaml/badge.svg)](https://github.com/wispsy/anemones/actions/workflows/ci.yaml)
[![PyPI](https://img.shields.io/pypi/v/anemones.svg)](https://pypi.org/project/anemones/)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Third-Party Deps](https://img.shields.io/badge/third--party%20deps-none-brightgreen.svg)](pyproject.toml)

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway) and [serve-asgi](https://github.com/wispsy/serve-asgi).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Current Release (v0.2.2)

- **Fair DRR scheduling & `AMX1` limits negotiation** (`anemones.scheduler.DRRScheduler`, `anemones.protocol.SessionSettings`, `anemones.session.MuxSession`): byte-fair deficit round-robin stream egress prevents bulk transfers from starving interactive streams, and 1-RTT `MUX_SETTINGS` negotiation aligns `max_streams` (`min(local, peer)`) and per-direction receive windows at session startup.
- **Multiplexed `AMX1` sessions & persistent tunnels** (`anemones.client.ForwardClient`, `anemones.client.ForwardListener`, `anemones.agent.HostAgent`): concurrent independent streams with monotonic stream IDs, bounded `BoundedQueue` EOF/close wakeups, activity-aware half-close, shared `RetryPolicy` exponential backoff + jitter, typed error separation (`StreamLimitError` vs `SessionUnavailableError`), and immediate target-dial cancellation on reset.
- **Hardened `SGW1` + mTLS 1.3 & sustained qualification** (`--export NAME=HOST:PORT`, `--forward EXPORT=PORT`): `wss://` required by default on both `SGW1Client` and `GatewayServer`, strict JSON constant rejection in `SGW1`, consumption-coupled carrier credits, pre-provisioned DER SHA-256 certificate fingerprint pinning, extended WebSocket conformance, and sustained WSS/memory/latency qualification (`scripts/qualify_stress.py`).

## Install & Development

```sh
python -m pip install anemones==0.2.2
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
- **0.2.2 — Performance & fair scheduling:** Deficit round-robin stream scheduling, `MUX_SETTINGS` limits negotiation, extended WebSocket conformance, strict JSON decoding, and sustained stress qualification. *(Current)*
- **0.3.0 — Device & resource management:** Persistent device registry, enrollment/rotation, revocation, named resource discovery, audit records.
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
