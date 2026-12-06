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

## Persistent Registry & Discovery CLI

Initialize a `DeviceRegistry` state directory, enroll devices via single-use signed tokens, register named resources, grant scoped access, and audit everything:

```sh
anemones registry --state-dir ./state init
anemones registry --state-dir ./state enroll-token --device-id host-a --role host
anemones registry --state-dir ./state enroll --token <ENROLL_TOKEN> --cert host.crt
anemones registry --state-dir ./state resource-add --resource-id notes-1 --name notes --owner host-a --target 127.0.0.1:9002
anemones registry --state-dir ./state grant --subject client-a --ref anemref://anemones/notes-1
anemones registry --state-dir ./state session-add --session-id s1 --client client-a --host host-a
anemones registry --state-dir ./state audit-verify
```

Point `server` and `agent` directly at `--registry ./state` so signed JWT admission, live certificate rotation, scoped grant enforcement, and immediate revocation run dynamically, or query authorized resources from a client:

```sh
anemones server --cert server.crt --key server.key --registry ./state
anemones agent --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt --registry ./state --host-id host-a --session s1 --cert host.crt --key host.key --persist
anemones discover --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt --token-file client-token.txt --session s1 --cert client.crt --key client.key --host-id host-a --host-cert host.crt --json
```

Or run the authenticated control-plane HTTPS API (`serve-asgi`) so edge peers authenticate via device tokens without holding signing keys locally:

```sh
anemones control-server --state-dir ./state --cert server.crt --key server.key --admin-tokens-file admin-tokens.txt --device-tokens-file device-tokens.txt
```

## Further Reading

- [Architecture and Security Boundaries](architecture.md)
