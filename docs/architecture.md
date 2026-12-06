# Architecture & Security Boundaries

## Package Layout

- `transport/`: Structural `ChannelClient` / `ByteStream` contracts plus `SGW1Client` (`gateway_client.py`) and `PairedChannelCarrier` / `TLSChannel` (`tls_channel.py`).
- `errors.py`: Typed exception separation (`SessionUnavailableError`, `StreamLimitError`, `StreamResetError`, `ExportDeniedError`, `ProtocolViolationError`).
- `flow.py`: Close-aware `BoundedQueue` supporting durable EOF after buffered reads and immediate wakeup of blocked producers/consumers on failure.
- `protocol.py` & `scheduler.py` & `stream.py` & `session.py`: `AMX1` framing + `MUX_SETTINGS` negotiation, deficit round-robin egress (`DRRScheduler`), monotonic stream IDs, concurrent `PING`/`PONG` tracking, and `MuxSession` / `MuxStream` (`anemones.mux` retained as compatibility facade).
- `bridge.py`: Activity-aware half-close and lifetime-bounded TCP-over-`MuxStream` bridging.
- `reconnect.py`: Shared `RetryPolicy` exponential backoff + jitter used by `ForwardClient` and `HostAgent`.
- `identity.py`, `client.py`, `agent.py`, `server.py`, `cli.py`: Device fingerprint pinning, authorization policy, and application composition.

## Key Invariants

1. **Three independent authorization checks:**
   - *Gateway transport admission:* Bearer token in `authenticate(scope)` plus directional channel authorization (`c2h` vs `h2c`) in `GatewayApp.authorize`.
   - *Peer mTLS identity:* TLS 1.3 `CERT_REQUIRED` verified against pre-provisioned peer certificates and pinned by SHA-256 of `getpeercert(binary_form=True)`.
   - *Host export grant:* `HostPolicy.authorize_export(device_id, export_name)` resolves an explicit local `(host, port)` target only when `device_id` is granted `export_name`. Denying one stream sends `MUX_OPEN_ERR` without tearing down sibling streams or the session.

2. **Transport security defaults:**
   `SGW1Client.connect`, `GatewayServer`, and `anemones server` require TLS (`wss://` / `ssl_context`) by default. Plaintext `ws://` requires explicit `allow_insecure_ws=True` / `--allow-insecure-ws`.

3. **Pre-TLS readiness, durable EOF, & fail-closed carrier:**
   `GatewayApp` reports `published` with `overflow: false` even when no subscriber is attached yet. `PairedChannelCarrier.wait_ready()` confirms both subscriptions and exchanges `READY` beacons before feeding TLS handshake bytes. `BoundedQueue` ensures remote EOF (`MUX_CLOSE`) is preserved durably even when the receive queue is full, and session termination immediately wakes all blocked senders and readers.

4. **Two-level backpressure, fair egress, limits negotiation, & activity-aware half-close:**
   - *Carrier credits* replenish only when `recv_tls()` consumes ciphertext (`window_frames = 6`).
   - *DRR fair scheduling & `MUX_SETTINGS` negotiation* align `max_streams` (`min(local, peer)`) and per-direction receive windows over a 1-RTT startup exchange, while `DRRScheduler` interleaves per-stream transmit queues fairly so bulk transfers cannot starve interactive streams.
   - *Stream admission & windows* enforce negotiated `max_streams` at both `ForwardListener` accept and `MuxSession`, separate `StreamLimitError` from `SessionUnavailableError` so stream capacity exhaustion never triggers reconnect loops, and reset streams whose `recv_window` is overrun.
   - *Active half-close* keeps a half-closed transfer alive as long as bytes continue moving within `half_close_idle_timeout`.
