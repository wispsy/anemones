# Anemones Documentation

Anemones layers peer-authenticated, end-to-end encrypted remote access on top of `serve-gateway` and `serve-asgi`.

## CLI Quickstart

Compute a pre-provisioned device certificate fingerprint (`SHA-256` of DER):

```sh
anemones fingerprint device.crt
```

Run the reference `serve-asgi` WSS gateway:

```sh
anemones server \
  --host 127.0.0.1 --port 8443 \
  --cert server.crt --key server.key \
  --token token-host=host-a \
  --token token-client=client-a \
  --session s1:client-a:host-a
```

Run a host agent exporting a single named local TCP target:

```sh
anemones agent \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token token-host --session s1 \
  --cert host.crt --key host.key \
  --client-id client-a --client-cert client.crt \
  --export-name echo --target 127.0.0.1:9001
```

Forward a local client port to that named export:

```sh
anemones forward \
  --gateway wss://127.0.0.1:8443/ --gateway-ca server.crt \
  --token token-client --session s1 \
  --cert client.crt --key client.key \
  --host-id host-a --host-cert host.crt \
  --export-name echo --listen-port 19001
```

## Further Reading

- [Architecture and Security Boundaries](architecture.md)
