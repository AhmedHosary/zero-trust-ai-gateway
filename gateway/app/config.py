"""Runtime settings, read from environment variables (see .env.example)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ZTG_", env_file=".env", extra="ignore")

    # Identity: tokens must be issued by this issuer, for this audience, signed with RS256.
    oidc_issuer: str = "http://localhost:8080/realms/ztg"
    oidc_audience: str = "ai-assistant"
    # Where the gateway fetches the signing keys (inside Docker this is the internal hostname).
    jwks_url: str = "http://keycloak:8080/realms/ztg/protocol/openid-connect/certs"

    # Policy decision point.
    opa_url: str = "http://opa:8181/v1/data/ztg/authz/decision"
    opa_timeout_s: float = 2.0

    # LLM backend: "mock" (no model needed) or "ollama".
    llm_backend: str = "mock"
    llm_model: str = "mock"
    ollama_url: str = "http://ollama:11434"

    # Data and logs.
    docs_dir: str = "/data/docs"
    devices_file: str = "/data/devices.yaml"
    audit_log_path: str = "/var/log/ztg/audit.jsonl"

    # Abuse limits (OWASP LLM10: unbounded consumption).
    max_prompt_chars: int = 2000
    rate_limit_per_minute: int = 20
    top_k: int = 3


@lru_cache
def get_settings() -> Settings:
    return Settings()
