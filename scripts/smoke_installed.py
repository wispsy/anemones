"""Smoke test verifying an isolated installation of anemones."""

from __future__ import annotations

import anemones

assert hasattr(anemones, "SGW1Client")
assert hasattr(anemones, "TLSChannel")
assert hasattr(anemones, "MuxSession")
assert hasattr(anemones, "MuxStream")
assert hasattr(anemones, "HostAgent")
assert hasattr(anemones, "ForwardClient")
assert hasattr(anemones, "ForwardListener")
assert hasattr(anemones, "ForwardSpec")
assert hasattr(anemones, "GatewayServer")
assert hasattr(anemones, "BoundedQueue")
assert hasattr(anemones, "DRRScheduler")
assert hasattr(anemones, "SessionSettings")
assert hasattr(anemones, "RetryPolicy")
assert hasattr(anemones, "StreamLimitError")
assert hasattr(anemones, "SessionUnavailableError")
print("anemones installed smoke OK")
