import httpx


def test_user_without_role_is_denied(ask):
    r = ask("mallory", "what is the deploy process?", device="laptop-bob")
    assert r.status_code == 403
    assert "missing role" in r.json()["reason"]


def test_unknown_device_is_denied(ask):
    assert ask("alice", "office hours?", device="random-device").status_code == 403


def test_policy_engine_down_fails_closed(ask, opa_handler):
    def boom(req):
        raise httpx.ConnectError("opa down")
    opa_handler["fn"] = boom
    r = ask("alice", "office hours?")
    assert r.status_code == 403
    assert "fail closed" in r.json()["reason"]


def test_policy_garbage_fails_closed(ask, opa_handler):
    opa_handler["fn"] = lambda req: httpx.Response(200, json={"result": "yes"})
    assert ask("alice", "office hours?").status_code == 403
