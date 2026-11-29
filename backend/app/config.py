"""Runtime settings for the API, read once from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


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
    llm_model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL") or "claude-opus-5-5")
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
