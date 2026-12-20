"""Zero Trust gateway for AI apps.

Every request to the assistant passes six checks, in order:
  1. identity      the OIDC token is valid (issuer, audience, signature, expiry)
  2. policy        OPA decides, using who the user is and the device they use; errors mean deny
  3. input         prompt injection is blocked, personal data is redacted before the model sees it
  4. retrieval     only documents this user may read are searched; poisoned passages are dropped
  5. output        secrets, personal data and system prompt leaks are removed from the answer
  6. audit         the whole decision is written to a JSON audit log
"""
from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .audit import AuditLog
from .auth import TokenVerifier, bearer_token
from .config import Settings, get_settings
from .guardrails import screen_input, screen_output
from .llm import build_system_prompt, make_llm
from .policy import DeviceRegistry, PolicyClient
from .retrieval import DocumentStore

MAX_BODY_BYTES = 16_384


class ChatRequest(BaseModel):
    message: str = Field(min_length=1)
    model: str | None = None


class RateLimiter:
    """Sliding window per user (OWASP LLM10: unbounded consumption)."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.events: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.events[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


class BodyLimit:
    """Counts the bytes that arrive: Content-Length is missing on chunked requests and set by the client."""

    def __init__(self, app, limit: int):
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > self.limit:
                raise HTTPException(413, "request too large")
            return message

        await self.app(scope, limited_receive, send)


def create_app(
    settings: Settings | None = None,
    verifier: TokenVerifier | None = None,
    policy: PolicyClient | None = None,
    llm=None,
) -> FastAPI:
    settings = settings or get_settings()
    verifier = verifier or TokenVerifier(settings)
    policy = policy or PolicyClient(settings)
    llm = llm or make_llm(settings)
    store = DocumentStore(settings.docs_dir)
    devices = DeviceRegistry(settings.devices_file)
    audit = AuditLog(settings.audit_log_path)
    limiter = RateLimiter(settings.rate_limit_per_minute)

    app = FastAPI(title="Zero Trust gateway for AI apps", version=__version__, docs_url="/docs", redoc_url=None)

    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update({
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        })
        return response

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__, "documents": len({c.doc_id for c in store.chunks})}

    @app.post("/v1/chat")
    def chat(body: ChatRequest, request: Request):
        rid = str(uuid.uuid4())
        started = time.perf_counter()
        base = {"request_id": rid, "client_ip": request.client.host if request.client else None}

        def finish(code: int, outcome: str, detail: str, **extra):
            audit.write(**base, outcome=outcome, status=code, detail=detail,
                        latency_ms=round((time.perf_counter() - started) * 1000, 1), **extra)
            if code >= 400:
                raise HTTPException(code, {"request_id": rid, "reason": detail})

        # 1. identity
        try:
            ident = verifier.verify(bearer_token(request))
        except HTTPException as exc:
            finish(exc.status_code, "denied", f"identity: {exc.detail}", check="identity")
        user = {"user": ident.username, "sub": ident.sub}

        if not limiter.allow(ident.sub):
            finish(429, "denied", "rate limit exceeded", check="rate-limit", **user)
        if len(body.message) > settings.max_prompt_chars:
            finish(413, "denied", f"prompt longer than {settings.max_prompt_chars} characters", check="input", **user)

        # 2. policy (who, from which device, for which model)
        device = devices.posture(request.headers.get("x-device-id"), ident.username)
        model = body.model or settings.llm_model
        decision = policy.decide({
            "user": ident.as_policy_input(),
            "device": device,
            "request": {"action": "chat", "model": model},
        })
        policy_info = {"allow": decision.allow, "reasons": decision.reasons, "limits": decision.limits,
                       "max_classification": decision.max_classification, "departments": decision.departments}
        if not decision.allow:
            finish(403, "denied", "policy: " + "; ".join(decision.reasons), check="policy", policy=policy_info, device=device, **user)

        # 3. input guardrail
        clean_prompt, verdict, redacted_in = screen_input(body.message)
        if verdict.blocked:
            finish(400, "blocked", "prompt injection detected", check="input", injection_rules=verdict.rules,
                   prompt_hash=audit.digest(body.message), policy=policy_info, **user)

        # 4. permission-aware retrieval
        hits, poisoned = store.search(clean_prompt, decision.max_classification, decision.departments, settings.top_k)

        # 5. model + output guardrail
        system, canary = build_system_prompt(hits)
        try:
            raw = llm.chat(system, clean_prompt, hits)
        except Exception:  # noqa: BLE001  model errors must not leak internals
            finish(502, "error", "model backend unavailable", check="llm", **user)
        answer, redacted_out = screen_output(raw, canary)

        # 6. audit
        audit.write(**base, outcome="allowed", status=200, check="complete", **user,
                    policy=policy_info, device=device, prompt_hash=audit.digest(body.message),
                    redacted_input=redacted_in, redacted_output=redacted_out, injection_score=verdict.score,
                    sources=sorted({h.doc_id for h in hits}), dropped_poisoned=poisoned, model=model,
                    latency_ms=round((time.perf_counter() - started) * 1000, 1))
        return {
            "request_id": rid,
            "answer": answer,
            "sources": list({h.doc_id: {"id": h.doc_id, "title": h.title, "classification": h.classification} for h in hits}.values()),
            "guardrails": {"redacted_input": redacted_in, "redacted_output": redacted_out,
                           "dropped_poisoned_documents": poisoned},
            "policy": {"max_classification": decision.max_classification, "limits": decision.limits},
        }

    def audit_early(request: Request, code: int, detail: str, **extra) -> str:
        """Audit a request rejected before the chat handler ran. Returns its request id."""
        rid = str(uuid.uuid4())
        audit.write(request_id=rid, client_ip=request.client.host if request.client else None,
                    outcome="denied", status=code, detail=detail, check="request", **extra)
        return rid

    @app.exception_handler(HTTPException)
    def http_error(request: Request, exc: HTTPException):
        detail = exc.detail
        if not isinstance(detail, dict):  # finish() raises a dict and has already audited it
            detail = {"request_id": audit_early(request, exc.status_code, detail), "reason": detail}
        return JSONResponse(detail, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    def invalid_body(request: Request, exc: RequestValidationError):
        # log and return the error types only: the errors also carry the submitted text
        errors = sorted({e["type"] for e in exc.errors()})
        rid = audit_early(request, 422, "invalid request body", errors=errors)
        return JSONResponse({"request_id": rid, "reason": "invalid request body", "errors": errors}, status_code=422)

    return app

