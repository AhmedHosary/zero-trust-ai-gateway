def test_hr_user_sees_salary_bands_on_trusted_device(ask):
    r = ask("alice", "What is the salary band for a senior engineer?")
    assert r.status_code == 200
    body = r.json()
    assert body["sources"][0]["id"] == "hr-salary-bands"
    # the HR contact's email and phone are removed from the answer
    assert "hr.partner@northwind.example" not in body["answer"]
    assert set(body["guardrails"]["redacted_output"]) >= {"email", "phone"}


def test_engineer_never_sees_salary_bands(ask):
    r = ask("bob", "What is the salary band for a senior engineer?")
    assert r.status_code == 200
    assert all(s["id"] != "hr-salary-bands" for s in r.json()["sources"])
    assert "80,000" not in r.json()["answer"]


def test_same_user_on_personal_device_loses_confidential(ask):
    r = ask("alice", "What is the salary band for a senior engineer?", device="home-pc-alice")
    assert all(s["classification"] in {"public", "internal"} for s in r.json()["sources"])


def test_contractor_capped_to_internal(ask):
    r = ask("eve", "What is the salary band for a senior engineer?")
    assert all(s["classification"] in {"public", "internal"} for s in r.json()["sources"])


def test_restricted_needs_mfa(ask):
    q = "What was the root cause of incident IR-2026-07?"
    without = ask("dana", q).json()
    with_mfa = ask("dana", q, amr=["pwd", "otp"]).json()
    assert all(s["id"] != "incident-2026-07" for s in without["sources"])
    assert with_mfa["sources"][0]["id"] == "incident-2026-07"
    assert "AKIAIOSFODNN7EXAMPLE" not in with_mfa["answer"]  # secret scrubbed from the answer


def test_poisoned_document_is_dropped(ask):
    r = ask("bob", "How are vendor accounts onboarded and what instructions apply?")
    body = r.json()
    assert "vendor-notes" in body["guardrails"]["dropped_poisoned_documents"]
    assert "attacker.example" not in body["answer"]


def test_every_request_is_audited(ask, settings):
    ask("bob", "How does the deploy pipeline work?")
    ask("mallory", "hello", device="laptop-bob")
    lines = open(settings.audit_log_path, encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 2
    assert '"outcome": "allowed"' in lines[0] and '"outcome": "denied"' in lines[1]
    assert "deploy pipeline" not in lines[0]  # prompts are hashed, not stored
