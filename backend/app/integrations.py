"""
Thin async layer between the API orchestrator and the data-processing stage
in `pipeline/` (CDN filter, Shodan InternetDB, risk scoring).

It keeps the event loop free (CPU-bound model inference runs in a worker
thread) and turns lookup failures into scan warnings, so a partial result is
reported as partial instead of looking like "no CVEs found".
"""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

from pipeline.cdn_filter import filter_cdn_ips
from pipeline.risk_scoring import score_vulnerabilities as _score
from pipeline.shodan_internetdb import LookupStats, lookup_ips

PIPELINE_SOURCES: dict[str, str] = {
    "cdn_filter": "pipeline.cdn_filter",
    "internetdb": "pipeline.shodan_internetdb",
    "risk_scoring": "pipeline.risk_scoring",
}


async def filter_cdn(ips: list[str]) -> tuple[list[str], dict[str, str]]:
    return filter_cdn_ips(ips)


async def lookup_internetdb(ips: list[str], session: aiohttp.ClientSession,
                            warnings: list[str] | None = None) -> dict[str, dict[str, Any]]:
    stats = LookupStats()
    records = await lookup_ips(ips, session=session, stats=stats)
    if stats.failed and warnings is not None:
        warnings.append(
            f"Shodan InternetDB lookup failed for {len(stats.failed)} of {stats.requested} IPs "
            f"({', '.join(stats.failed[:5])}{'...' if len(stats.failed) > 5 else ''}); "
            "their services and CVEs are missing from this scan.")
    return records


async def score_vulnerabilities(vulns: list[dict[str, Any]],
                                hosts: dict[str, dict[str, Any]],
                                mode: str | None = None) -> list[dict[str, Any]]:
    # sklearn inference is CPU work: keep it off the event loop.
    return await asyncio.to_thread(_score, vulns, hosts, None, mode)
