"""Device certificate identity, fingerprint pinning, and export authorization."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import hmac
from pathlib import Path
import ssl

_ALLOWED_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_HEX_CHARS = frozenset("0123456789abcdef")


class AuthenticationError(PermissionError):
    """Raised when a peer fails mutual TLS or fingerprint verification."""


def validate_identifier(value: str, *, label: str = "identifier", max_length: int = 64) -> str:
    """Validate an ASCII identifier without whitespace or control characters."""
    if not isinstance(value, str) or not 1 <= len(value) <= max_length:
        raise ValueError(f"{label} must be 1..{max_length} characters")
    if any(ch not in _ALLOWED_ID_CHARS for ch in value):
        raise ValueError(f"{label} contains unsupported characters")
    return value


def cert_fingerprint(der_bytes: bytes) -> str:
    """Return the lowercase SHA-256 hex fingerprint of a DER-encoded X.509 certificate."""
    if not isinstance(der_bytes, (bytes, bytearray)) or not der_bytes:
        raise ValueError("certificate DER bytes must be non-empty")
    return hashlib.sha256(der_bytes).hexdigest()


def pem_cert_fingerprint(pem_text: str) -> str:
    """Return the lowercase SHA-256 hex fingerprint of a PEM-encoded X.509 certificate."""
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_text)
    return cert_fingerprint(der_bytes)


def load_cert_fingerprint(path: str | Path) -> str:
    """Read a PEM certificate file and return its SHA-256 DER fingerprint."""
    pem_text = Path(path).read_text(encoding="utf-8")
    return pem_cert_fingerprint(pem_text)


@dataclass(frozen=True, slots=True)
class PeerIdentity:
    """Pre-provisioned device identity bound to an X.509 certificate fingerprint."""

    device_id: str
    cert_sha256: str
    cert_pem: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        validate_identifier(self.device_id, label="device_id")
        normalized = self.cert_sha256.lower()
        if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
            raise ValueError("cert_sha256 must be a 64-character SHA-256 hex digest")
        object.__setattr__(self, "cert_sha256", normalized)
        if self.cert_pem is not None:
            actual = pem_cert_fingerprint(self.cert_pem)
            if not hmac.compare_digest(actual, normalized):
                raise ValueError("cert_pem does not match cert_sha256")

    @classmethod
    def from_pem_file(cls, device_id: str, cert_path: str | Path) -> PeerIdentity:
        """Load a paired peer identity from a PEM certificate file."""
        pem_text = Path(cert_path).read_text(encoding="utf-8")
        return cls(
            device_id=device_id,
            cert_sha256=pem_cert_fingerprint(pem_text),
            cert_pem=pem_text,
        )


@dataclass(frozen=True, slots=True)
class ExportTarget:
    """Named local TCP target exported by a host agent."""

    name: str
    host: str
    port: int

    def __post_init__(self) -> None:
        validate_identifier(self.name, label="export name")
        if not isinstance(self.host, str) or not self.host:
            raise ValueError("export host must be non-empty")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("export port must be between 1 and 65535")


@dataclass(frozen=True, slots=True)
class HostPolicy:
    """Host-side authorization mapping device IDs to allowed named TCP exports."""

    exports: Mapping[str, ExportTarget]
    peer_grants: Mapping[str, frozenset[str]]

    def authorize_export(self, device_id: str, export_name: str) -> ExportTarget | None:
        """Return the resolved ExportTarget only if device_id is granted export_name."""
        allowed = self.peer_grants.get(device_id)
        if not allowed or export_name not in allowed:
            return None
        return self.exports.get(export_name)


def build_mtls_context(
    *,
    server_side: bool,
    certfile: str | Path,
    keyfile: str | Path,
    trusted_peers: Sequence[PeerIdentity],
) -> ssl.SSLContext:
    """Create a TLS 1.3 SSLContext pinning pre-provisioned peer certificates."""
    pem_blocks = [peer.cert_pem for peer in trusted_peers if peer.cert_pem]
    if not pem_blocks:
        raise ValueError("at least one trusted peer with cert_pem is required")

    protocol = ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(protocol)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    ctx.load_verify_locations(cadata="\n".join(pem_blocks))
    return ctx


def authenticate_peer(
    ssl_obj: ssl.SSLObject,
    trusted_peers: Mapping[str, PeerIdentity],
    *,
    expected_device_id: str | None = None,
) -> PeerIdentity:
    """Verify the completed TLS session's peer DER certificate SHA-256 fingerprint."""
    der = ssl_obj.getpeercert(binary_form=True)
    if not der:
        raise AuthenticationError("missing_peer_certificate")
    actual_fp = cert_fingerprint(der)

    if expected_device_id is not None:
        expected = trusted_peers.get(expected_device_id)
        if expected is None or not hmac.compare_digest(actual_fp, expected.cert_sha256):
            raise AuthenticationError("untrusted_peer_certificate")
        return expected

    matched: PeerIdentity | None = None
    for peer in trusted_peers.values():
        if hmac.compare_digest(actual_fp, peer.cert_sha256):
            matched = peer
    if matched is None:
        raise AuthenticationError("untrusted_peer_certificate")
    return matched
