"""Enrollment/admission JWT minting, derived edge verifiers, and keyring storage."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from auth_crypto import AuthCryptoError, Keyring, decode_jwt, encode_jwt, peek_jwt_header, random_token

JWT_ISSUER = "anemones"
GATEWAY_JWT_AUDIENCE = "anemones-gateway"
ENROLL_JWT_AUDIENCE = "anemones-enroll"


@dataclass(frozen=True, slots=True)
class GatewayTokenClaims:
    """Verified claims from a registry-issued gateway admission JWT."""

    device_id: str
    session_id: str
    jti: str
    issued_at: int
    expires_at: int
    key_id: str


class GatewayTokenVerifier:
    """Edge-safe JWT verifier holding only derived 'jwt' verification keys, never master signing keys."""

    def __init__(
        self,
        *,
        jwt_keys: Mapping[str, bytes],
        revoked_check: Callable[[str, str, str], bool] | None = None,
    ) -> None:
        self._jwt_keys = dict(jwt_keys)
        self._revoked_check = revoked_check

    def update_keys(self, jwt_keys: Mapping[str, bytes]) -> None:
        self._jwt_keys = dict(jwt_keys)

    def verify(self, token: str, *, session_id: str | None = None) -> GatewayTokenClaims | None:
        """Verify JWT signature/claims without access to master, enrollment, or audit keys."""
        try:
            header = peek_jwt_header(token)
        except AuthCryptoError:
            return None
        kid = str(header.get("kid", ""))
        key = self._jwt_keys.get(kid)
        if key is None:
            return None
        try:
            claims = decode_jwt(
                token,
                key,
                issuer=JWT_ISSUER,
                audience=GATEWAY_JWT_AUDIENCE,
                require=("exp", "sub", "sid", "jti", "iat"),
                leeway=5,
            )
        except AuthCryptoError:
            return None
        device_id = str(claims["sub"])
        tok_sid = str(claims["sid"])
        jti = str(claims["jti"])
        if session_id is not None and tok_sid != session_id:
            return None
        if self._revoked_check is not None and self._revoked_check(device_id, tok_sid, jti):
            return None
        return GatewayTokenClaims(
            device_id=device_id,
            session_id=tok_sid,
            jti=jti,
            issued_at=int(claims["iat"]),
            expires_at=int(claims["exp"]),
            key_id=kid,
        )


def keyring_to_dict(keyring: Keyring) -> dict[str, Any]:
    return {
        "active_id": keyring.active_id,
        "keys": {kid: secret.hex() for kid, secret in keyring.keys.items()},
    }


def keyring_from_dict(data: Mapping[str, Any]) -> Keyring:
    raw_keys = data.get("keys")
    if not isinstance(raw_keys, Mapping):
        raise ValueError("keyring JSON keys must be an object")
    keys = {str(k): bytes.fromhex(str(v)) for k, v in raw_keys.items()}
    return Keyring(active_id=str(data["active_id"]), keys=keys)


def mint_enrollment_jwt(
    keyring: Keyring,
    *,
    device_id: str,
    role: str,
    issued_at: int,
    expires_at: int,
) -> tuple[str, str]:
    jti = random_token(12)
    claims = {
        "iss": JWT_ISSUER,
        "aud": ENROLL_JWT_AUDIENCE,
        "sub": device_id,
        "role": role,
        "jti": jti,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
    }
    token = encode_jwt(claims, keyring.derive("enroll"), kid=keyring.active_id)
    return token, jti


def mint_gateway_jwt(
    keyring: Keyring,
    *,
    device_id: str,
    session_id: str,
    issued_at: int,
    expires_at: int,
) -> tuple[str, str]:
    jti = random_token(12)
    claims = {
        "iss": JWT_ISSUER,
        "aud": GATEWAY_JWT_AUDIENCE,
        "sub": device_id,
        "sid": session_id,
        "jti": jti,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
    }
    token = encode_jwt(claims, keyring.derive("jwt"), kid=keyring.active_id)
    return token, jti
