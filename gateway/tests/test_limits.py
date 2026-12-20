import asyncio
import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.main import MAX_BODY_BYTES, BodyLimit


def test_prompt_too_long(ask):
    assert ask("bob", "x " * 1500).status_code == 413


def test_rate_limit(ask, settings):
    codes = [ask("bob", "office hours?").status_code for _ in range(settings.rate_limit_per_minute + 1)]
    assert codes[-1] == 429 and codes[0] == 200


def audit_events(settings):
    path = Path(settings.audit_log_path)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def test_oversized_chunked_body_is_rejected_and_audited(client, settings):
    """Chunked requests carry no Content-Length, so the limit must count the bytes that arrive."""
    r = client.post("/v1/chat", content=(b"a" * 10_000 for _ in range(50)))
    assert r.status_code == 413
    [event] = audit_events(settings)
    assert event["status"] == 413 and event["request_id"] == r.json()["request_id"]


def test_body_limit_stops_reading(settings):
    """The server must stop pulling data from the client once the limit is passed."""
    pulled = 0

    async def endless_client():
        nonlocal pulled
        pulled += 1
        assert pulled < 10, "kept reading past the limit"
        return {"type": "http.request", "body": b"a" * 10_000, "more_body": True}

    async def app(scope, receive, send):
        while True:
            await receive()

    with pytest.raises(HTTPException) as exc:
        asyncio.run(BodyLimit(app, MAX_BODY_BYTES)({"type": "http"}, endless_client, None))
    assert exc.value.status_code == 413 and pulled == 2


@pytest.mark.parametrize("length", ["abc", "-1", "1"])
def test_content_length_header_is_not_trusted(client, make_token, length):
    headers = {"Authorization": f"Bearer {make_token('bob')}", "X-Device-Id": "laptop-bob", "Content-Length": length}
    assert client.post("/v1/chat", json={"message": "a" * 20_000}, headers=headers).status_code == 413
    assert client.post("/v1/chat", json={"message": "office hours?"}, headers=headers).status_code == 200


def test_rejected_body_is_audited_without_its_content(client, settings):
    r = client.post("/v1/chat", json={"message": ["my-private-text"]})
    assert r.status_code == 422
    [event] = audit_events(settings)
    assert event["outcome"] == "denied" and event["status"] == 422
    assert event["request_id"] == r.json()["request_id"]
    assert "my-private-text" not in json.dumps(event)
