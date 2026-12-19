"""Check 1: verify identity. Every request needs a valid OIDC access token. No token, no answer."""
from __future__ import annotations

from dataclasses import dataclass, field

import jwt
from fastapi import HTTPException, Request, status

from .config import Settings

CLEARANCE_ROLES = ("clearance-restricted", "clearance-confidential", "clearance-internal")
STRONG_AMR = {"otp", "mfa", "hwk", "webauthn"}


@dataclass
class Identity:
    sub: str
    username: str
    roles: list[str] = field(default_factory=list)
    department: str | None = None
    clearance: str = "public"
    mfa: bool = False

    def as_policy_input(self) -> dict:
        return {
            "sub": self.sub,
            "username": self.username,
            "roles": self.roles,
            "department": self.department,
            "clearance": self.clearance,
            "mfa": self.mfa,
        }


def identity_from_claims(claims: dict) -> Identity:
    """Map token claims to an identity. Department and clearance come from realm roles."""
    roles = sorted(set(claims.get("realm_access", {}).get("roles", [])))
    department = next((r.removeprefix("dept-") for r in roles if r.startswith("dept-")), None)
    clearance = next((r.removeprefix("clearance-") for r in CLEARANCE_ROLES if r in roles), "public")
    amr = set(claims.get("amr", []) or [])
    mfa = bool(amr & STRONG_AMR) or str(claims.get("acr", "")) in {"2", "3", "mfa"}
    return Identity(
        sub=claims["sub"],
        username=claims.get("preferred_username", claims["sub"]),
        roles=roles,
        department=department,
        clearance=clearance,
        mfa=mfa,
    )


class TokenVerifier:
    """Validates RS256 tokens against the issuer's published keys (cached by PyJWKClient)."""

    def __init__(self, settings: Settings, jwk_client: jwt.PyJWKClient | None = None):
        self.settings = settings
        self.jwk_client = jwk_client or jwt.PyJWKClient(settings.jwks_url, cache_keys=True, lifespan=300)

    def verify(self, token: str) -> Identity:
        try:
            key = self.jwk_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],  # never accept "none" or HMAC confusion
                audience=self.settings.oidc_audience,
                issuer=self.settings.oidc_issuer,
                options={"require": ["exp", "iat", "iss", "sub"]},
                leeway=10,
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"invalid token: {type(exc).__name__}") from exc
        return identity_from_claims(claims)


def bearer_token(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "missing bearer token", headers={"WWW-Authenticate": "Bearer"}
        )
    return token
