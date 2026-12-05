# anemones

First-party, self-hosted remote access built on [serve-gateway](https://github.com/wispsy/serve-gateway) and [serve-asgi](https://github.com/wispsy/serve-asgi).

Requires Python >=3.14. Runtime dependencies are strictly first-party Wispsy packages (`serve-gateway`, `serve-asgi`) and Python's standard library / platform TLS (`ssl.SSLObject` + `MemoryBIO`).

## Current Slice (v0.1.0)

- **First-party `SGW1` WebSocket client** (`anemones.gateway_client.SGW1Client`): RFC 6455 client over `ws://`/`wss://` negotiating `serve-gateway.v1.binary`.
- **Pre-TLS readiness & bounded carrier** (`anemones.tls_channel.PairedChannelCarrier`): paired directional channels (`anem.<session>.c2h`, `anem.<session>.h2c`), explicit `READY` synchronization before TLS handshake bytes, sequence verification, and credit windows inside `Gateway` queue bounds.
- **Mutual TLS 1.3 with device fingerprint pinning** (`anemones.identity`, `anemones.tls_channel.TLSChannel`): `ssl.SSLObject` + `MemoryBIO` verifying pre-provisioned peer certificates via SHA-256 of DER `getpeercert(binary_form=True)`.
- **Host-authorized named TCP forward** (`anemones.stream`, `anemones.agent.HostAgent`, `anemones.client.ForwardListener`, `anemones.server.GatewayServer`): credit-bounded single-stream TCP forwarding over `serve-asgi` WSS.

## Install & Development

```sh
python -m pip install anemones==0.1.0
```

For source development:

```sh
uv sync --locked
uv run --locked anemones --help
uv run --locked python -W error -m unittest discover -s tests -v
```

## Documentation

- [Overview and Usage](docs/README.md)
- [Architecture and Security Boundaries](docs/architecture.md)
