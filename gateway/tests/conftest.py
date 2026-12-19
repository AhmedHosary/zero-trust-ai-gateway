"""Test fixtures: a local RSA signing key, a fake OPA that mirrors policies/authz.rego, and the app."""
from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import TokenVerifier
from app.config import Settings
from app.main import create_app
from app.policy import PolicyClient

ROOT = Path(__file__).resolve().parents[2]
ISSUER = "http://localhost:8080/realms/ztg"
AUDIENCE = "ai-assistant"
LEVELS = ["public", "internal", "confidential", "restricted"]

USERS = {
    "alice": ["assistant-user", "dept-hr", "clearance-confidential"],
    "bob": ["assistant-user", "dept-engineering", "clearance-internal"],
    "eve": ["assistant-user", "contractor", "dept-engineering", "clearance-confidential"],
    "dana": ["assistant-user", "dept-security", "clearance-restricted"],
    "mallory": ["dept-engineering"],
}


def fake_opa(policy_input: dict) -> dict:
    """Python mirror of policies/authz.rego, so gateway tests run without OPA. Rego has its own tests."""
    u, dev, req = policy_input.get("user", {}), policy_input.get("device", {}), policy_input.get("request", {})
    reasons = []
    if "assistant-user" not in u.get("roles", []):
        reasons.append("missing role assistant-user")
    if req.get("model") not in {"mock", "llama3.2:1b", "qwen2.5:0.5b"}:
        reasons.append("model is not approved")
    if not dev.get("known"):
        reasons.append("unknown device")
    caps = [LEVELS.index(u["clearance"]) if u.get("clearance") in LEVELS else 0]
    if "contractor" in u.get("roles", []):
        caps.append(1)
    if not dev.get("trusted"):
        caps.append(1)
    if not u.get("mfa"):
        caps.append(2)
    depts = sorted({"all"} | ({u["department"]} if u.get("department") else set()))
    return {"allow": not reasons, "reasons": sorted(reasons), "max_classification": LEVELS[min(caps)],
            "departments": depts, "limits": []}


class StaticJWKClient:
    def __init__(self, public_key):
        self.public_key = public_key

    def get_signing_key_from_jwt(self, token):
        return type("K", (), {"key": self.public_key})()


@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def make_token(rsa_key):
    def _make(username: str, *, roles=None, amr=None, iss=ISSUER, aud=AUDIENCE, exp_in=300, key=None, alg="RS256"):
        now = int(time.time())
        claims = {"sub": f"id-{username}", "preferred_username": username, "iss": iss, "aud": aud,
                  "iat": now, "exp": now + exp_in, "realm_access": {"roles": roles if roles is not None else USERS[username]}}
        if amr:
            claims["amr"] = amr
        return jwt.encode(claims, key or rsa_key, algorithm=alg)
    return _make


@pytest.fixture
def settings(tmp_path):
    return Settings(docs_dir=str(ROOT / "data" / "docs"), devices_file=str(ROOT / "data" / "devices.yaml"),
                    audit_log_path=str(tmp_path / "audit.jsonl"), opa_url="http://opa.test/decision",
                    rate_limit_per_minute=50)


@pytest.fixture
def opa_handler():
    return {"fn": lambda req: httpx.Response(200, json={"result": fake_opa(json.loads(req.content)["input"])})}


@pytest.fixture
def client(settings, rsa_key, opa_handler):
    transport = httpx.MockTransport(lambda req: opa_handler["fn"](req))
    app = create_app(settings=settings,
                     verifier=TokenVerifier(settings, jwk_client=StaticJWKClient(rsa_key.public_key())),
                     policy=PolicyClient(settings, transport=transport))
    return TestClient(app)


@pytest.fixture
def ask(client, make_token):
    def _ask(user: str, message: str, device: str | None = None, **token_kw):
        headers = {"Authorization": f"Bearer {make_token(user, **token_kw)}"}
        headers["X-Device-Id"] = device or f"laptop-{user}"
        return client.post("/v1/chat", json={"message": message}, headers=headers)
    return _ask
