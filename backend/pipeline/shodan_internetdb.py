"""
Asynchronous Shodan InternetDB client.

InternetDB (https://internetdb.shodan.io/<ip>) is Shodan's free, key-less,
weekly-refreshed view of an IP: open ports, hostnames, CPE software
identifiers, tags and the CVE IDs Shodan matched to that software. It is a
passive lookup: the request goes to Shodan, never to the target.

    from pipeline.shodan_internetdb import lookup_ips
    records = await lookup_ips(["45.33.32.156"], session=session)
    records["45.33.32.156"]["vulns"]  # ["CVE-2021-44790", ...]

Behaviour
  * Up to `concurrency` requests in flight (asyncio semaphore).
  * 404 = Shodan has no data for the IP. Not an error: the IP is just absent
    from the result.
  * 429 = rate limited. Every worker pauses until the Retry-After time (or an
    exponential backoff), then the request is retried.
  * 5xx, timeouts, connection errors and non-JSON bodies are retried with
    exponential backoff and jitter, up to `max_retries` attempts.
  * An IP that still fails is left out of the result and counted in `stats`,
    so the scan can say "N lookups failed" instead of reporting "no CVEs".
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import aiohttp

logger = logging.getLogger("pipeline.internetdb")

INTERNETDB_URL = "https://internetdb.shodan.io/"
FIELDS = ("ports", "hostnames", "cpes", "vulns", "tags")
USER_AGENT = "CipherEclipse/1.0 (passive OSINT research; CS3002 university project)"
MAX_RETRY_AFTER = 30.0


@dataclass
class LookupStats:
    requested: int = 0
    found: int = 0
    not_found: int = 0
    failed: list[str] = field(default_factory=list)
    rate_limited: int = 0
    retries: int = 0
    duration_seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested, "found": self.found, "not_found": self.not_found,
            "failed": len(self.failed), "failed_ips": self.failed, "rate_limited": self.rate_limited,
            "retries": self.retries, "duration_seconds": round(self.duration_seconds, 3),
        }


class _RateGate:
    """Shared pause so one 429 slows every worker, not just the one that saw it."""

    def __init__(self) -> None:
        self._until = 0.0

    def block_for(self, seconds: float) -> None:
        self._until = max(self._until, time.monotonic() + seconds)

    async def wait(self) -> None:
        delay = self._until - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)


def normalise_record(data: dict[str, Any]) -> dict[str, list]:
    """Clean one InternetDB JSON body into the shape the rest of the pipeline expects."""
    ports = sorted({int(p) for p in data.get("ports") or [] if str(p).isdigit()})
    return {
        "ports": ports,
        "hostnames": sorted({str(h).lower().rstrip(".") for h in data.get("hostnames") or [] if h}),
        "cpes": list(dict.fromkeys(str(c) for c in data.get("cpes") or [] if c)),
        "vulns": sorted({str(v).upper() for v in data.get("vulns") or [] if str(v).upper().startswith("CVE-")}),
        "tags": sorted({str(t) for t in data.get("tags") or [] if t}),
    }


def _retry_after(resp: aiohttp.ClientResponse, attempt: int) -> float:
    try:
        value = float(resp.headers.get("Retry-After", ""))
        return min(MAX_RETRY_AFTER, max(0.0, value))
    except ValueError:
        return min(MAX_RETRY_AFTER, 1.0 * 2 ** attempt)


def _backoff(attempt: int, base: float) -> float:
    return base * 2 ** attempt + random.uniform(0, base)


async def _lookup_one(ip: str, session: aiohttp.ClientSession, *, base_url: str, timeout: float,
                      max_retries: int, backoff_base: float, gate: _RateGate,
                      stats: LookupStats) -> dict[str, list] | None:
    url = base_url.rstrip("/") + "/" + ip
    for attempt in range(max_retries):
        if attempt:
            stats.retries += 1
        await gate.wait()
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
                if resp.status == 404:
                    stats.not_found += 1
                    return None
                if resp.status == 429:
                    stats.rate_limited += 1
                    gate.block_for(_retry_after(resp, attempt))
                    continue
                if resp.status >= 500:
                    logger.info("InternetDB %s: HTTP %d (attempt %d)", ip, resp.status, attempt + 1)
                    await asyncio.sleep(_backoff(attempt, backoff_base))
                    continue
                if resp.status != 200:
                    logger.warning("InternetDB %s: unexpected HTTP %d", ip, resp.status)
                    break
                try:
                    data = await resp.json(content_type=None)
                except (ValueError, aiohttp.ContentTypeError):
                    logger.info("InternetDB %s: invalid JSON (attempt %d)", ip, attempt + 1)
                    await asyncio.sleep(_backoff(attempt, backoff_base))
                    continue
                if not isinstance(data, dict):
                    break
                stats.found += 1
                return normalise_record(data)
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            logger.info("InternetDB %s: %s (attempt %d)", ip, type(exc).__name__, attempt + 1)
            await asyncio.sleep(_backoff(attempt, backoff_base))
    stats.failed.append(ip)
    logger.warning("InternetDB lookup failed for %s after %d attempts", ip, max_retries)
    return None


async def lookup_ips(
    ips: Iterable[str],
    session: aiohttp.ClientSession | None = None,
    *,
    concurrency: int = 8,
    max_retries: int = 4,
    timeout: float = 15.0,
    backoff_base: float = 0.5,
    base_url: str = INTERNETDB_URL,
    stats: LookupStats | None = None,
) -> dict[str, dict[str, list]]:
    """
    Look up many IPv4 addresses concurrently.

    Returns {ip: {"ports", "hostnames", "cpes", "vulns", "tags"}} for every IP
    Shodan has data on. Pass a LookupStats to learn how many were missing or failed.
    """
    stats = stats if stats is not None else LookupStats()
    unique: list[str] = []
    for raw in ips:
        try:
            ip = str(ipaddress.IPv4Address(str(raw).strip()))
        except ValueError:
            continue
        if ip not in unique:
            unique.append(ip)
    stats.requested = len(unique)
    if not unique:
        return {}

    started = time.perf_counter()
    owns = session is None
    if owns:
        session = aiohttp.ClientSession(headers={"User-Agent": USER_AGENT})
    sem = asyncio.Semaphore(max(1, concurrency))
    gate = _RateGate()

    async def worker(ip: str) -> tuple[str, dict | None]:
        async with sem:
            return ip, await _lookup_one(ip, session, base_url=base_url, timeout=timeout,
                                         max_retries=max_retries, backoff_base=backoff_base,
                                         gate=gate, stats=stats)

    try:
        results = await asyncio.gather(*(worker(ip) for ip in unique))
    finally:
        if owns:
            await session.close()
    stats.duration_seconds = time.perf_counter() - started
    return {ip: rec for ip, rec in results if rec is not None}
