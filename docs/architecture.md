# Architecture & Security Boundaries

## Layered Design

```text
Local TCP Socket <--> ForwardListener / HostAgent (Named Export Grant)
                          │
                      FrameCodec + bridge_tcp_over_tls
                      (OPEN, OPEN_OK/ERR, DATA, CREDIT, CLOSE;
                       recv_window enforcement & half-close deadlines)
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
   - *Host export grant:* `HostPolicy.authorize_export(device_id, export_name)` resolves an explicit local `(host, port)` target only when `device_id` is granted `export_name`.

2. **Transport security defaults:**
   `SGW1Client.connect` and `anemones server` require TLS (`wss://` / `--cert` + `--key`) by default. Plaintext `ws://` requires an explicit `allow_insecure_ws=True` / `--allow-insecure-ws` development opt-in.

3. **Pre-TLS readiness & fail-closed carrier:**
   `GatewayApp` reports `published` with `overflow: false` even when no subscriber is attached yet. `PairedChannelCarrier.wait_ready()` confirms both subscriptions and exchanges `READY` beacons before feeding TLS handshake bytes. Any sequence gap, carrier overflow, uncredited frame overrun, pump error/timeout, or WebSocket disconnect fails closed and wakes all blocked readers and writers.

4. **Two-level backpressure & half-close bounds:**
   - *Carrier credits* are replenished only when `recv_tls()` actually consumes ciphertext from the bounded inbox (`window_frames = 6`), keeping `Gateway` queue pressure well below `queue_size = 16`.
   - *Stream byte credits* (`CREDIT` frames) enforce both sender-side windows and receiver-side `recv_window` validation (`StreamProtocolError` on overrun), while `half_close_timeout` bounds half-closed TCP teardown.
