"""Check 2: ask the policy engine (Open Policy Agent) for a decision. Any error means deny."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import httpx
import yaml

from .config import Settings

LEVELS = ["public", "internal", "confidential", "restricted"]


@dataclass
class Decision:
    allow: bool
    reasons: list[str] = field(default_factory=list)
    max_classification: str = "public"
    departments: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)

    @classmethod
    def deny(cls, reason: str) -> Decision:
        return cls(allow=False, reasons=[reason], max_classification="public", departments=[])


class PolicyClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.settings = settings
        self.client = httpx.Client(timeout=settings.opa_timeout_s, transport=transport)

    def decide(self, policy_input: dict) -> Decision:
        try:
            resp = self.client.post(self.settings.opa_url, json={"input": policy_input})
            resp.raise_for_status()
            result = resp.json().get("result")
        except (httpx.HTTPError, ValueError):
            return Decision.deny("policy engine unavailable (fail closed)")
        if not isinstance(result, dict):
            return Decision.deny("policy returned no decision (fail closed)")
        max_cls = result.get("max_classification")
        return Decision(
            allow=result.get("allow") is True,
            reasons=list(result.get("reasons", [])),
            max_classification=max_cls if max_cls in LEVELS else "public",
            departments=list(result.get("departments", [])),
            limits=list(result.get("limits", [])),
        )


class DeviceRegistry:
    """Known managed devices. In production this is device certificates (mTLS) or an MDM posture API."""

    def __init__(self, path: str):
        self.devices: dict[str, dict] = {}
        p = Path(path)
        if p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            self.devices = {d["id"]: d for d in data.get("devices", []) if "id" in d}

    def posture(self, device_id: str | None, username: str) -> dict:
        d = self.devices.get(device_id or "")
        trusted = bool(d and d.get("managed") and d.get("owner") == username and d.get("patched"))
        return {"id": device_id, "known": d is not None, "trusted": trusted}
