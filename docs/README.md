# Anemones Documentation

Anemones layers peer-authenticated, end-to-end encrypted, multiplexed remote access on top of `serve-gateway` and `serve-asgi`.

## CLI Quickstart

Compute a pre-provisioned device certificate fingerprint (`SHA-256` of DER):

```sh
anemones fingerprint device.crt
```

Create `0600` secret files instead of passing Bearer tokens directly in shell commands (or set `ANEMONES_GATEWAY_TOKEN` for `agent` and `forward`):

```sh
install -m 600 /dev/null gateway-tokens.txt
printf 'token-host=host-a\ntoken-client=client-a\n' > gateway-tokens.txt

install -m 600 /dev/null host-token.txt
printf 'token-host\n' > host-token.txt

install -m 600 /dev/null client-token.txt
printf 'token-client\n' > client-token.txt
```

Run the reference `serve-asgi` WSS gateway (requires `--cert` and `--key` unless `--allow-insecure-ws` is passed for local dev):

```sh
anemones server \
  --host 127.0.0.1 --port 8443 \
  --cert server.crt --key server.key \
  --tokens-file gateway-tokens.txt \
  --session s1:client-a:host-a
```

Run a persistent host agent exporting multiple named local TCP targets over one multiplexed session:

```sh
anemones agent \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token-file host-token.txt --session s1 \
  --cert host.crt --key host.key \
  --client-id client-a --client-cert client.crt \
  --export echo=127.0.0.1:9001 \
  --export notes=127.0.0.1:9002 \
  --persist
```

Forward local ports over one eager, auto-reconnecting persistent mTLS session (`--once` exits after one connection; `--persist` serves concurrent connections and reconnects automatically):

```sh
anemones forward \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token-file client-token.txt --session s1 \
  --cert client.crt --key client.key \
  --host-id host-a --host-cert host.crt \
  --forward echo=19001 \
  --forward notes=19002 \
  --persist
```

Heartbeats default to `--heartbeat-interval 15.0` and `--heartbeat-timeout 5.0` (pass `--heartbeat-interval 0` to disable `PING`/`PONG` probes).

## Further Reading

- [Architecture and Security Boundaries](architecture.md)
