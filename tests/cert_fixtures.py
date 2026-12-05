"""Helper fixtures for pre-provisioned self-signed device and server certificates."""

from __future__ import annotations

from pathlib import Path
import subprocess


def generate_device_cert(directory: Path, name: str) -> tuple[Path, Path]:
    """Generate a short-lived EC P-256 self-signed certificate for tests."""
    cert = directory / f"{name}.crt"
    key = directory / f"{name}.key"
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            f"/CN={name}",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"failed to generate device certificate for {name}")
    key.chmod(0o600)
    return cert, key


def generate_server_cert(directory: Path) -> tuple[Path, Path]:
    """Generate a short-lived loopback TLS server certificate for serve-asgi tests."""
    cert = directory / "server.crt"
    key = directory / "server.key"
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("failed to generate server certificate")
    key.chmod(0o600)
    return cert, key
