# Architecture & Security Boundaries

## Layered Design

```text
Local TCP Socket <--> ForwardListener / HostAgent (Named Export Grant)
                          │
                      FrameCodec (OPEN, OPEN_OK/ERR, DATA, CREDIT, CLOSE)
                          │
                      TLSChannel (TLS 1.3 mTLS via ssl.SSLObject + MemoryBIO)
                          │
                      PairedChannelCarrier (READY barrier, seq, carrier credits)
                          │
                      SGW1Client (RFC 6455 WSS + serve-gateway.v1.binary)
                          │
                      GatewayServer (serve-asgi + serve-gateway.GatewayApp)
```

## Key Invariants

1. **Three independent authorization checks:**
   - *Gateway transport admission:* Bearer token in `authenticate(scope)` plus directional channel authorization (`c2h` vs `h2c`) in `GatewayApp.authorize`.
   - *Peer mTLS identity:* TLS 1.3 `CERT_REQUIRED` verified against pre-provisioned peer certificates and pinned by SHA-256 of `getpeercert(binary_form=True)`.
   - *Host export grant:* `HostPolicy.authorize_export(device_id, export_name)` resolves an explicit local `(host, port)` target only when `device_id` is granted `export_name`.

2. **Pre-TLS readiness & fail-closed carrier:**
   `GatewayApp` reports `published` with `overflow: false` even when no subscriber is attached yet. `PairedChannelCarrier.wait_ready()` confirms both subscriptions and exchanges `READY` beacons before feeding TLS handshake bytes. Any sequence gap, carrier overflow, or WebSocket disconnect tears down the TLS session and closes the local TCP stream immediately.

3. **Two-level flow control:**
   - *Carrier credits* bound unacknowledged `SGW1` frames per direction (`window_frames = 6`) well below `Gateway`'s default `queue_size = 16`.
   - *Stream byte credits* (`CREDIT` frames) propagate backpressure from slow local TCP writers back to the remote TCP reader.

## Roadmap

- **Multi-stream multiplexing & SOCKS5:** Layer stream IDs on top of the qualified single-stream framing once multi-session needs require it.
- **Clownfish terminal bridge:** Expose a named `terminal` export backed by `clownfish.TerminalSession` snapshots/diffs or raw PTY bytes.
- **Native WebRTC / ICE mode:** Use `serve_gateway.signaling.SignalingApp` and `serve_gateway.turn_server.TurnServer` behind the same carrier/identity boundary.
