"""Runtime settings for the API, read once from the environment."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


def load_dotenv(path: Path = Path(__file__).resolve().parents[1] / ".env") -> None:
    """
    Read backend/.env for runs outside Docker (uvicorn, the eval scripts). Docker compose
    already passes the same file as env_file, and real environment variables always win.
    Skipped under pytest, so a developer's key is never used by the offline tests.
    """
    if "pytest" in sys.modules or os.environ.get("CIPHER_NO_DOTENV") or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip().removeprefix("export ").strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv()


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


# LLM providers. "anthropic" uses the Anthropic SDK; the others speak the OpenAI-compatible
# chat-completions API (several have free tiers). Each entry: (base URL, default model).
LLM_PROVIDERS: dict[str, tuple[str, str]] = {
    "anthropic": ("", "claude-opus-5-5"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.8-flash"),
    "groq": ("https://api.groq.com/openai/v1", "openai/gpt-oss-120b"),
    "openrouter": ("https://openrouter.ai/api/v1", ""),
    "openai": ("https://api.openai.com/v1", ""),
}


# Tried in order when the main model is overloaded, out of quota or too slow (free tiers).
LLM_FALLBACKS: dict[str, tuple[str, ...]] = {
    "gemini": ("gemini-3.5-flash-lite", "gemini-flash-lite-latest"),
}


def _fallbacks() -> tuple[str, ...]:
    raw = os.environ.get("LLM_FALLBACK_MODELS")
    if raw is not None:
        return tuple(m.strip() for m in raw.split(",") if m.strip())
    return LLM_FALLBACKS.get(_provider(), ())


def _provider() -> str:
    name = (os.environ.get("LLM_PROVIDER") or "anthropic").strip().lower()
    return name if name in LLM_PROVIDERS or os.environ.get("LLM_BASE_URL") else "anthropic"


@dataclass(frozen=True)
class Settings:
    vulndb_path: str = field(default_factory=lambda: os.environ.get("VULNDB_PATH", "/app/data/vulnerabilities.db"))
    cors_origins: tuple[str, ...] = field(default_factory=lambda: tuple(
        o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()))
    # Whole-scan wall clock limit (crt.sh alone can take a minute on big domains).
    scan_timeout_seconds: float = field(default_factory=lambda: _float("SCAN_TIMEOUT_SECONDS", 240.0))
    # Scans running at once; keeps us inside crt.sh / InternetDB free-tier limits.
    max_concurrent_scans: int = field(default_factory=lambda: _int("MAX_CONCURRENT_SCANS", 2))
    # Finished scans kept in memory for GET /api/scans/{id}.
    scan_cache_size: int = field(default_factory=lambda: _int("SCAN_CACHE_SIZE", 20))
    # LLM (executive summary). Empty key -> deterministic template summary.
    llm_api_key: str = field(
        default_factory=lambda: os.environ.get("LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY", ""))
    llm_provider: str = field(default_factory=_provider)
    llm_model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL")
                           or LLM_PROVIDERS.get(_provider(), ("", ""))[1])
    llm_fallback_models: tuple[str, ...] = field(default_factory=_fallbacks)
    llm_base_url: str = field(default_factory=lambda: (os.environ.get("LLM_BASE_URL")
                              or LLM_PROVIDERS.get(_provider(), ("", ""))[0]).rstrip("/"))
    llm_effort: str = field(default_factory=lambda: os.environ.get("LLM_EFFORT", "medium"))
    llm_timeout_seconds: float = field(default_factory=lambda: _float("LLM_TIMEOUT_SECONDS", 120.0))
    # Proposal, scope: "up to 500 subdomains per target (a configurable cap)". Values are
    # clamped to 1..500 because 500 is what the free InternetDB tier comfortably handles.
    max_subdomains: int = field(default_factory=lambda: max(1, min(500, _int("MAX_SUBDOMAINS", 500))))
    # Ranking method: "weighted" (proposal's main method) or "combined" (weighted + KEV model).
    risk_mode: str = field(default_factory=lambda: (os.environ.get("RISK_MODE") or "weighted").strip().lower())
    # Authorised targets (proposal, section 3). Path to a file with one domain per line;
    # a domain and all its subdomains may then be scanned, nothing else (HTTP 403).
    # Empty = no restriction (development and tests). docker-compose points it at
    # eval/targets.txt.
    scan_allowlist_file: str = field(default_factory=lambda: os.environ.get("SCAN_ALLOWLIST_FILE", "").strip())


settings = Settings()
