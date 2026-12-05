# Anemones Documentation

Anemones layers peer-authenticated, end-to-end encrypted remote access on top of `serve-gateway` and `serve-asgi`.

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

Run a host agent exporting a single named local TCP target (defaults to `--once`; pass `--persist` to keep serving sequential sessions):

```sh
anemones agent \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token-file host-token.txt --session s1 \
  --cert host.crt --key host.key \
  --client-id client-a --client-cert client.crt \
  --export-name echo --target 127.0.0.1:9001 \
  --persist
```

Forward a local client port to that named export (`--once` exits after the connection finishes; pass `--persist` for sequential re-connections):

```sh
anemones forward \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token-file client-token.txt --session s1 \
  --cert client.crt --key client.key \
  --host-id host-a --host-cert host.crt \
  --export-name echo --listen-port 19001 \
  --once
```

## Further Reading

- [Architecture and Security Boundaries](architecture.md)
