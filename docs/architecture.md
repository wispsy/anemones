# Architecture & Security Boundaries

## Layered Design

```text
Local TCP Socket(s) <--> ForwardListener / HostAgent (Named Export Grants)
                             │
                         MuxSession + MuxStream (AMX1)
                         (stream_id mux, PING/PONG heartbeats,
                          per-stream recv_window & half-close deadlines)
                             │
                         TLSChannel (TLS 1.3 mTLS via ssl.SSLObject + MemoryBIO)
                             │
                         PairedChannelCarrier
                         (READY barrier, seq, consumption-coupled credits)
                             │
                         SGW1Client (RFC 6455 WSS-by-default + serve-gateway.v1.binary)
                             │
                         GatewayServer (serve-asgi Server + serve-gateway.GatewayApp)
```

## Key Invariants

1. **Three independent authorization checks:**
   - *Gateway transport admission:* Bearer token in `authenticate(scope)` plus directional channel authorization (`c2h` vs `h2c`) in `GatewayApp.authorize`.
   - *Peer mTLS identity:* TLS 1.3 `CERT_REQUIRED` verified against pre-provisioned peer certificates and pinned by SHA-256 of `getpeercert(binary_form=True)`.
   - *Host export grant:* `HostPolicy.authorize_export(device_id, export_name)` resolves an explicit local `(host, port)` target only when `device_id` is granted `export_name`. Denying one stream sends `MUX_OPEN_ERR` without tearing down sibling streams or the session.

2. **Transport security defaults:**
   `SGW1Client.connect` and `anemones server` require TLS (`wss://` / `--cert` + `--key`) by default. Plaintext `ws://` requires an explicit `allow_insecure_ws=True` / `--allow-insecure-ws` development opt-in.

3. **Pre-TLS readiness & fail-closed carrier:**
   `GatewayApp` reports `published` with `overflow: false` even when no subscriber is attached yet. `PairedChannelCarrier.wait_ready()` confirms both subscriptions and exchanges `READY` beacons before feeding TLS handshake bytes. Any sequence gap, carrier overflow, uncredited frame overrun, pump error/timeout, or WebSocket disconnect fails closed and wakes all blocked readers and writers.

4. **Two-level backpressure & stream isolation:**
   - *Carrier credits* are replenished only when `recv_tls()` consumes ciphertext from the bounded inbox (`window_frames = 6`), keeping `Gateway` queue pressure well below `queue_size = 16`.
   - *Per-stream windows* (`MuxStream`) validate both sender and receiver windows (`StreamProtocolError` + `MUX_RESET` on overrun) and buffer into bounded per-stream queues so a slow local TCP socket never blocks `MuxSession._reader_loop` or sibling streams.

5. **Heartbeats & reconnection semantics:**
   `MuxSession` sends periodic `MUX_PING` nonces and aborts if `MUX_PONG` misses `heartbeat_timeout`. In persistent mode, `ForwardClient` and `HostAgent.serve_forever` reconnect automatically with bounded exponential backoff + jitter; active TCP streams close cleanly on drop rather than replaying mid-stream bytes across sessions.
