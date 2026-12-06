"""Device certificate identity, fingerprint pinning, and export authorization."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import ssl
import time

from auth_crypto import constant_time_equal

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
class CertBinding:
    """Certificate fingerprint binding with optional PEM material and validity window."""

    cert_sha256: str
    cert_pem: str | None = field(default=None, repr=False)
    activated_at: float | None = None
    expires_at: float | None = None

    def __post_init__(self) -> None:
        normalized = self.cert_sha256.lower()
        if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
            raise ValueError("cert_sha256 must be a 64-character SHA-256 hex digest")
        object.__setattr__(self, "cert_sha256", normalized)
        if self.cert_pem is not None:
            actual = pem_cert_fingerprint(self.cert_pem)
            if not constant_time_equal(actual, normalized):
                raise ValueError("cert_pem does not match cert_sha256")
        if self.expires_at is not None and self.activated_at is not None and self.expires_at <= self.activated_at:
            raise ValueError("expires_at must be greater than activated_at")

    def is_valid(self, now: float | None = None) -> bool:
        check_time = time.time() if now is None else now
        if self.activated_at is not None and check_time < self.activated_at:
            return False
        if self.expires_at is not None and check_time >= self.expires_at:
            return False
        return True


@dataclass(frozen=True, slots=True)
class PeerIdentity:
    """Provisioned device identity bound to one or more X.509 certificate fingerprints."""

    device_id: str
    cert_sha256: str
    cert_pem: str | None = field(default=None, repr=False)
    alternate_fingerprints: tuple[CertBinding, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        validate_identifier(self.device_id, label="device_id")
        normalized = self.cert_sha256.lower()
        if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
            raise ValueError("cert_sha256 must be a 64-character SHA-256 hex digest")
        object.__setattr__(self, "cert_sha256", normalized)
        if self.cert_pem is not None:
            actual = pem_cert_fingerprint(self.cert_pem)
            if not constant_time_equal(actual, normalized):
                raise ValueError("cert_pem does not match cert_sha256")
        object.__setattr__(self, "alternate_fingerprints", tuple(self.alternate_fingerprints))

    def valid_cert_pems(self, *, now: float | None = None) -> tuple[str, ...]:
        """Return all currently valid PEM certificates (primary + rotating grace certs)."""
        pems: list[str] = []
        if self.cert_pem:
            pems.append(self.cert_pem)
        for binding in self.alternate_fingerprints:
            if binding.cert_pem and binding.is_valid(now=now) and binding.cert_pem not in pems:
                pems.append(binding.cert_pem)
        return tuple(pems)

    def matches_fingerprint(self, actual_fp: str, *, now: float | None = None) -> bool:
        """Check whether actual_fp matches the primary fingerprint or a non-expired alternate."""
        matched = constant_time_equal(actual_fp, self.cert_sha256)
        for binding in self.alternate_fingerprints:
            if binding.is_valid(now=now) and constant_time_equal(actual_fp, binding.cert_sha256):
                matched = True
        return matched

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
    pem_blocks: list[str] = []
    for peer in trusted_peers:
        pem_blocks.extend(peer.valid_cert_pems())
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
        if expected is None or not expected.matches_fingerprint(actual_fp):
            raise AuthenticationError("untrusted_peer_certificate")
        return expected

    matched: PeerIdentity | None = None
    for peer in trusted_peers.values():
        if peer.matches_fingerprint(actual_fp):
            matched = peer
    if matched is None:
        raise AuthenticationError("untrusted_peer_certificate")
    return matched


class VersionedTLSContextProvider:
    """Maintains a versioned TLS 1.3 SSLContext refreshed when peer trust material changes."""

    def __init__(
        self,
        *,
        server_side: bool,
        certfile: str | Path,
        keyfile: str | Path,
        peers_provider: Callable[[], Sequence[PeerIdentity]],
    ) -> None:
        self._server_side = server_side
        self._certfile = Path(certfile)
        self._keyfile = Path(keyfile)
        self._peers_provider = peers_provider
        self._version_key: tuple[object, ...] | None = None
        self._cached_ctx: ssl.SSLContext | None = None
        self.version = 0

    def current_context(self, *, now: float | None = None) -> ssl.SSLContext:
        """Return a current TLS 1.3 SSLContext, rebuilding when local or trusted certs change."""
        peers = tuple(sorted(self._peers_provider(), key=lambda p: p.device_id))
        local_fp = load_cert_fingerprint(self._certfile)
        trust_key: list[object] = [local_fp]
        valid_peers: list[PeerIdentity] = []
        for peer in peers:
            pems = peer.valid_cert_pems(now=now)
            if not pems:
                continue
            valid_peers.append(peer)
            alt_fps = tuple(
                b.cert_sha256 for b in peer.alternate_fingerprints if b.cert_pem and b.is_valid(now=now)
            )
            trust_key.append((peer.device_id, peer.cert_sha256, alt_fps))
        if not valid_peers:
            self._version_key = None
            self._cached_ctx = None
            raise AuthenticationError("no_trusted_peers")

        key_tuple = tuple(trust_key)
        if self._cached_ctx is None or key_tuple != self._version_key:
            self._cached_ctx = build_mtls_context(
                server_side=self._server_side,
                certfile=self._certfile,
                keyfile=self._keyfile,
                trusted_peers=valid_peers,
            )
            self._version_key = key_tuple
            self.version += 1
        return self._cached_ctx
