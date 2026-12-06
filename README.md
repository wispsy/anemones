# anemones

[![CI](https://github.com/wispsy/anemones/actions/workflows/ci.yaml/badge.svg)](https://github.com/wispsy/anemones/actions/workflows/ci.yaml)
[![PyPI](https://img.shields.io/pypi/v/anemones.svg)](https://pypi.org/project/anemones/)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Third-Party Deps](https://img.shields.io/badge/third--party%20deps-none-brightgreen.svg)](pyproject.toml)

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway) and [serve-asgi](https://github.com/wispsy/serve-asgi).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Current Release (v0.2.0)

- **Multiplexed `AMX1` sessions** (`anemones.mux.MuxSession`, `anemones.mux.MuxStream`): concurrent independent streams (`OPEN`, `OPEN_OK`, `OPEN_ERR`, `DATA`, `CREDIT`, `CLOSE`, `RESET`) over one mTLS session, with bounded stream limits, per-stream receive-window enforcement, and `PING`/`PONG` heartbeats.
- **Persistent auto-reconnecting client & host agent** (`anemones.client.ForwardClient`, `anemones.client.ForwardListener`, `anemones.agent.HostAgent`): eager persistent tunnels with bounded exponential backoff + jitter reconnection, closing active TCP streams on drop while transparently re-establishing new sessions.
- **Multi-export forwarding** (`--export NAME=HOST:PORT`, `--forward EXPORT=PORT`): share one mTLS + `SGW1` gateway session across multiple named local ports and concurrent TCP connections.
- **Hardened `SGW1` + mTLS 1.3 transport** (`anemones.gateway_client.SGW1Client`, `anemones.tls_channel.TLSChannel`, `anemones.identity`): `wss://` required by default, consumption-coupled carrier credits, and pre-provisioned DER SHA-256 certificate fingerprint pinning.

## Install & Development

```sh
python -m pip install anemones==0.2.0
```

For source development:

```sh
uv sync --locked
uv run --locked anemones --help
uv run --locked python -W error -m unittest discover -s tests -v
```

## Roadmap

- **0.1.x — Protocol hardening:** WSS default, consumption-coupled credits, receive-window validation, half-close deadlines, protected token inputs, WebSocket conformance. *(Done)*
- **0.2.0 — Persistent remote access:** `AMX1` multi-stream multiplexing, concurrent multi-export forwarding, `PING`/`PONG` heartbeats, eager persistent tunnels with auto-reconnect. *(Current)*
- **0.3.0 — Device & resource management:** Persistent device registry, enrollment/rotation, revocation, named resource discovery, audit records.
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
