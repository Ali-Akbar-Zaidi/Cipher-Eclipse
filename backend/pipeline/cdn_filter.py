"""
CDN / WAF edge filter: tag IPs that belong to a CDN as "origin hidden".

Why: if api.example.com resolves to a Cloudflare edge address, Shodan's data
for that IP describes Cloudflare's servers, not the target's. Looking it up
would attach the CDN's ports and CVEs to the organisation, so these IPs are
removed from the scanning queue and shown as "Origin hidden" instead.

Ranges come from the providers' own published lists:
  * Cloudflare  https://www.cloudflare.com/ips-v4
  * Fastly      https://api.fastly.com/public-ip-list            ("addresses")
  * CloudFront  https://ip-ranges.amazonaws.com/ip-ranges.json   (service == "CLOUDFRONT")

A snapshot ships in pipeline/data/cdn_ranges.json so scans never depend on
those endpoints being up. Refresh it with:

    python -m pipeline.cdn_filter --refresh

Lookups use a sorted array of merged integer ranges and binary search, so
filtering 500 IPs against ~250 ranges costs microseconds.

CDNs without a published list (Akamai, Azure, Imperva, ...) are caught by a
second pass on the InternetDB data: `cdn_from_internetdb()`.
"""

from __future__ import annotations

import argparse
import asyncio
import bisect
import datetime as dt
import ipaddress
import json
import logging
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

logger = logging.getLogger("pipeline.cdn")

DEFAULT_RANGES_PATH = Path(__file__).resolve().parent / "data" / "cdn_ranges.json"

SOURCES = {
    "cloudflare": "https://www.cloudflare.com/ips-v4",
    "fastly": "https://api.fastly.com/public-ip-list",
    "cloudfront": "https://ip-ranges.amazonaws.com/ip-ranges.json",
}


@dataclass(frozen=True)
class CdnIndex:
    starts: tuple[int, ...]
    ends: tuple[int, ...]
    providers: tuple[str, ...]
    generated_at: str | None = None

    def provider_for(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return None
        if addr.version != 4:
            return None
        n = int(addr)
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0 and n <= self.ends[i]:
            return self.providers[i]
        return None

    def __len__(self) -> int:
        return len(self.starts)


def build_index(ranges: dict[str, Iterable[str]], generated_at: str | None = None) -> CdnIndex:
    """Turn {provider: [cidr, ...]} into a non-overlapping sorted index."""
    spans: list[tuple[int, int, str]] = []
    for provider, cidrs in ranges.items():
        for cidr in cidrs:
            try:
                net = ipaddress.IPv4Network(cidr.strip(), strict=False)
            except ValueError:
                logger.warning("Skipping invalid %s range %r", provider, cidr)
                continue
            spans.append((int(net.network_address), int(net.broadcast_address), provider))
    spans.sort()
    merged: list[list] = []
    for start, end, provider in spans:
        # Merge adjacent/overlapping ranges of the same provider; on a clash
        # between providers the earlier range keeps its addresses.
        if merged and start <= merged[-1][1] + 1:
            if merged[-1][2] == provider:
                merged[-1][1] = max(merged[-1][1], end)
                continue
            if end <= merged[-1][1]:
                continue
            start = merged[-1][1] + 1
        merged.append([start, end, provider])
    return CdnIndex(
        starts=tuple(m[0] for m in merged),
        ends=tuple(m[1] for m in merged),
        providers=tuple(m[2] for m in merged),
        generated_at=generated_at,
    )


def load_ranges(path: Path | None = None) -> dict:
    path = Path(path or os.environ.get("CDN_RANGES_PATH") or DEFAULT_RANGES_PATH)
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=4)
def get_index(path: str | None = None) -> CdnIndex:
    data = load_ranges(Path(path) if path else None)
    index = build_index(data["providers"], data.get("generated_at"))
    logger.info("Loaded %d CDN ranges (snapshot %s)", len(index), index.generated_at)
    return index


def filter_cdn_ips(ips: Iterable[str], index: CdnIndex | None = None) -> tuple[list[str], dict[str, str]]:
    """
    Split IPv4 addresses into (scannable, hidden).

    Returns:
        scannable: IPs to send to Shodan InternetDB, in input order, de-duplicated.
        hidden:    {ip: provider} for IPs inside a CDN range ("Origin hidden").
    Malformed and non-IPv4 entries are dropped (ingestion only produces IPv4).
    """
    index = index or get_index()
    scannable: list[str] = []
    hidden: dict[str, str] = {}
    seen: set[str] = set()
    for raw in ips:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            logger.debug("Ignoring invalid IP %r", raw)
            continue
        if addr.version != 4:
            continue
        ip = str(addr)
        if ip in seen:
            continue
        seen.add(ip)
        provider = index.provider_for(ip)
        if provider:
            hidden[ip] = provider
        else:
            scannable.append(ip)
    return scannable, hidden


# --------------------------------------------------------------------------- second pass
# Many CDNs (Akamai, Azure Front Door, Imperva, ...) publish no usable IP list,
# so the range filter above cannot catch them. Shodan's own data can: it tags
# CDN edge addresses with "cdn", and their reverse-DNS names give the provider
# away. Hosts caught here have already been looked up in InternetDB (that
# lookup is how we learn they are CDN edges), but their ports and CVEs describe
# the CDN, not the organisation, so the scan drops them and shows the host as
# "origin hidden", exactly like a range match.
CDN_HOSTNAME_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("akamaitechnologies.com", "akamai"), ("akamaiedge.net", "akamai"), ("akamai.net", "akamai"),
    ("edgekey.net", "akamai"), ("edgesuite.net", "akamai"), ("akamaized.net", "akamai"),
    ("cloudfront.net", "cloudfront"), ("fastly.net", "fastly"), ("fastlylb.net", "fastly"),
    ("cloudflare.com", "cloudflare"), ("cloudflare.net", "cloudflare"),
    ("azureedge.net", "azure-cdn"), ("azurefd.net", "azure-front-door"), ("msedge.net", "azure-front-door"),
    ("incapdns.net", "imperva"), ("impervadns.net", "imperva"), ("sucuri.net", "sucuri"),
    ("stackpathdns.com", "stackpath"), ("cdn77.org", "cdn77"), ("edgecastcdn.net", "edgecast"),
    ("llnwd.net", "edgio"), ("b-cdn.net", "bunnycdn"), ("1e100.net", "google-front-end"),
)


# Sites published as a subdomain of a shared hosting platform (myname.netlify.app,
# user.github.io, ...) resolve to the platform's own edge addresses, shared with
# thousands of other sites. Their ports and software belong to the platform, so
# the scan treats them like CDN edges ("origin hidden") instead of reporting them
# as the target's. Custom domains pointed at these platforms are not caught here;
# the IP-range and Shodan passes above handle the ones that publish their ranges.
SHARED_PLATFORM_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("netlify.app", "Netlify"), ("netlify.com", "Netlify"), ("vercel.app", "Vercel"), ("now.sh", "Vercel"),
    ("github.io", "GitHub Pages"), ("gitlab.io", "GitLab Pages"), ("pages.dev", "Cloudflare Pages"),
    ("workers.dev", "Cloudflare Workers"), ("herokuapp.com", "Heroku"), ("web.app", "Firebase Hosting"),
    ("firebaseapp.com", "Firebase Hosting"), ("appspot.com", "Google App Engine"),
    ("azurewebsites.net", "Azure App Service"), ("azurestaticapps.net", "Azure Static Web Apps"),
    ("onrender.com", "Render"), ("fly.dev", "Fly.io"), ("railway.app", "Railway"), ("surge.sh", "Surge"),
    ("glitch.me", "Glitch"), ("repl.co", "Replit"), ("replit.app", "Replit"), ("blogspot.com", "Blogger"),
    ("wordpress.com", "WordPress.com"), ("wixsite.com", "Wix"), ("myshopify.com", "Shopify"),
    ("webflow.io", "Webflow"), ("framer.website", "Framer"), ("squarespace.com", "Squarespace"),
)


def shared_platform(domain: str) -> str | None:
    """Platform name when `domain` is a site hosted under a shared platform's own domain, else None."""
    d = domain.lower().rstrip(".")
    for suffix, platform in SHARED_PLATFORM_SUFFIXES:
        if d.endswith("." + suffix):  # the platform's own apex (netlify.app) is not a tenant site
            return platform
    return None


def cdn_from_internetdb(record: dict | None) -> str | None:
    """
    Provider name if an InternetDB record describes a CDN edge, else None.
    Hostname matches name the provider; the bare "cdn" tag gives "cdn (Shodan tag)".
    """
    if not record:
        return None
    for name in record.get("hostnames") or []:
        n = str(name).lower().rstrip(".")
        for suffix, provider in CDN_HOSTNAME_SUFFIXES:
            if n == suffix or n.endswith("." + suffix):
                return provider
    if "cdn" in {str(t).lower() for t in record.get("tags") or []}:
        return "cdn (Shodan tag)"
    return None


# --------------------------------------------------------------------------- refresh
def parse_sources(cloudflare_txt: str, fastly_json: dict, aws_json: dict) -> dict[str, list[str]]:
    cloudflare = [line.strip() for line in cloudflare_txt.splitlines() if line.strip() and not line.startswith("#")]
    fastly = list(fastly_json.get("addresses") or [])
    cloudfront = sorted({p["ip_prefix"] for p in aws_json.get("prefixes") or [] if p.get("service") == "CLOUDFRONT"})
    out = {"cloudflare": cloudflare, "fastly": fastly, "cloudfront": cloudfront}
    for name, cidrs in out.items():
        if not cidrs:
            raise ValueError(f"{name} list came back empty; refusing to write a partial snapshot")
    return out


async def fetch_sources() -> dict[str, list[str]]:
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=60)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async def get(url: str, as_json: bool):
            async with session.get(url) as resp:
                resp.raise_for_status()
                return await (resp.json(content_type=None) if as_json else resp.text())

        cf, fastly, aws = await asyncio.gather(
            get(SOURCES["cloudflare"], False), get(SOURCES["fastly"], True), get(SOURCES["cloudfront"], True))
    return parse_sources(cf, fastly, aws)


def refresh(path: Path = DEFAULT_RANGES_PATH) -> dict:
    providers = asyncio.run(fetch_sources())
    data = {
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "sources": SOURCES,
        "providers": providers,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    tmp.replace(path)
    get_index.cache_clear()
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="CDN edge filter")
    p.add_argument("--refresh", action="store_true", help="Download current ranges into the snapshot")
    p.add_argument("ips", nargs="*", help="IPs to classify")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.refresh:
        data = refresh()
        print(json.dumps({k: len(v) for k, v in data["providers"].items()}), data["generated_at"])
    if args.ips:
        keep, hidden = filter_cdn_ips(args.ips)
        print(json.dumps({"scannable": keep, "origin_hidden": hidden}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
