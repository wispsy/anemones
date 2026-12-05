# anemones

[![CI](https://github.com/wispsy/anemones/actions/workflows/ci.yaml/badge.svg)](https://github.com/wispsy/anemones/actions/workflows/ci.yaml)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Third-Party Deps](https://img.shields.io/badge/third--party%20deps-none-brightgreen.svg)](pyproject.toml)

First-party, self-hosted, peer-authenticated remote access and resource connectivity for Python, built on [serve-gateway](https://github.com/wispsy/serve-gateway) and [serve-asgi](https://github.com/wispsy/serve-asgi).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`), with **zero third-party runtime dependencies**.

## Current Slice (v0.1.1)

- **First-party `SGW1` WebSocket client** (`anemones.gateway_client.SGW1Client`): RFC 6455 client requiring `wss://` by default (explicit `allow_insecure_ws=True` opt-in for plaintext dev `ws://`), negotiating `serve-gateway.v1.binary`.
- **Pre-TLS readiness & consumption-coupled carrier** (`anemones.tls_channel.PairedChannelCarrier`): paired directional channels (`anem.<session>.c2h`, `anem.<session>.h2c`), explicit `READY` synchronization before TLS handshake bytes, sequence verification, carrier credits replenished on consumption, and fail-closed teardown on overflow/timeout/disconnect.
- **Mutual TLS 1.3 with device fingerprint pinning** (`anemones.identity`, `anemones.tls_channel.TLSChannel`): `ssl.SSLObject` + `MemoryBIO` verifying pre-provisioned peer certificates via SHA-256 of DER `getpeercert(binary_form=True)`.
- **Host-authorized named TCP forward** (`anemones.stream`, `anemones.agent.HostAgent`, `anemones.client.ForwardListener`, `anemones.server.GatewayServer`): receive-window-enforced single-stream TCP forwarding over `serve-asgi` WSS with bounded half-close deadlines and both one-shot (`--once`) and persistent (`--persist`) CLI modes.

## Install & Development

```sh
python -m pip install anemones==0.1.1
```

For source development:

```sh
uv sync --locked
uv run --locked anemones --help
uv run --locked python -W error -m unittest discover -s tests -v
```

## Roadmap

- **0.1.x — Protocol hardening:** WSS default, consumption-coupled credits, receive-window validation, half-close deadlines, protected token inputs, WebSocket conformance.
- **0.2.0 — Persistent remote access:** Multi-stream multiplexing, concurrent local connections, heartbeats, reconnection handling.
- **0.3.0 — Device & resource management:** Persistent device registry, enrollment/rotation, revocation, named resource discovery, audit records.
- **0.4.0 — Multi-mode connectivity:** Direct connections, TURN relay fallback, WebRTC/ICE (`SignalingApp` + `TurnServer`), optional authorized SOCKS5.
- **0.5.0 — Native Wispsy integrations:** `clownfish` remote terminals, `hidden-moves` capability access, `serve-runner` supervision, `hypnosis` workers.
- **1.0.0 — Qualified platform:** Stable protocol specification, compatibility guarantees, independent security review, cross-platform benchmarks.

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
