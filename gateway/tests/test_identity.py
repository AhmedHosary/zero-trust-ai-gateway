def test_no_token_is_rejected(client):
    r = client.post("/v1/chat", json={"message": "hello"})
    assert r.status_code == 401


def test_wrong_issuer_is_rejected(ask):
    assert ask("alice", "hello", iss="https://evil.example/realms/ztg").status_code == 401


def test_wrong_audience_is_rejected(ask):
    assert ask("alice", "hello", aud="some-other-app").status_code == 401


def test_expired_token_is_rejected(ask):
    assert ask("alice", "hello", exp_in=-120).status_code == 401


def test_token_signed_by_another_key_is_rejected(ask):
    from cryptography.hazmat.primitives.asymmetric import rsa
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert ask("alice", "hello", key=other).status_code == 401


def test_hmac_token_is_rejected(ask):
    # algorithm confusion: an HS256 token must never be accepted
    assert ask("alice", "hello", key="a-shared-secret-of-sufficient-len", alg="HS256").status_code == 401


def test_security_headers(client):
    r = client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
