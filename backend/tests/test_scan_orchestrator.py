"""
app.scan.run_scan called directly with every network stage faked: the second CDN
pass, the configurable subdomain cap, the ranking mode and the authorised-target
check. (tests/test_scan_api.py covers the same pipeline through FastAPI.)
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import app.scan as scan_mod
from app.config import Settings
from app.scope import NotAuthorised, check_authorised, is_authorised, load_allowlist, parse_allowlist

INGEST = {
    "domain": "example.com",
    "subdomains": {"example.com": ["93.184.216.34"], "www.example.com": ["23.1.2.3"],
                   "cf.example.com": ["104.16.5.5"], "trap.example.com": ["198.51.100.20"]},
    "unique_ips": ["23.1.2.3", "93.184.216.34", "104.16.5.5", "198.51.100.20"],
    "unresolved": {},
    "skipped": [],
    "stats": {"certificates_seen": 9, "wildcard_zones": 0, "cap_reached": False, "cap": 50},
}
IDB = {
    "93.184.216.34": {"ports": [22, 443], "hostnames": ["www.example.com"], "cpes": ["cpe:/a:apache:http_server:2.4.7"],
                      "vulns": ["CVE-2021-44228"], "tags": []},
    # Akamai edge: no published IP list, recognised from Shodan's reverse DNS
    "23.1.2.3": {"ports": [80, 443], "hostnames": ["a23-1-2-3.deploy.static.akamaitechnologies.com"],
                 "cpes": ["cpe:/a:akamai:ghost"], "vulns": ["CVE-2014-0160"], "tags": ["cdn"]},
    "198.51.100.20": {"ports": [23], "hostnames": [], "cpes": [], "vulns": [], "tags": ["honeypot"]},
}
ROWS = {
    "CVE-2021-44228": {"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "epss_score": 0.94, "severity": "CRITICAL"},
    "CVE-2014-0160": {"cve_id": "CVE-2014-0160", "cvss_score": 7.5, "epss_score": 0.9, "severity": "HIGH"},
}


class FakeDB:
    async def aget_many(self, ids):
        return {i: ROWS[i] for i in ids if i in ROWS}


@pytest.fixture
def faked(monkeypatch):
    seen: dict = {}

    async def fake_ingest(domain, session=None, max_resolved=500, **_):
        seen["max_resolved"] = max_resolved
        return dict(INGEST)

    async def fake_lookup(ips, session, warnings=None):
        seen["looked_up"] = list(ips)
        return {ip: dict(IDB[ip]) for ip in ips if ip in IDB}

    monkeypatch.setattr(scan_mod, "run_ingestion", fake_ingest)
    monkeypatch.setattr(scan_mod, "lookup_internetdb", fake_lookup)
    return seen


def _run(**settings_kw):
    scan_mod.settings = Settings(**settings_kw)
    try:
        return asyncio.run(scan_mod.run_scan("example.com", session=None, vulndb=FakeDB(), use_llm=False))
    finally:
        scan_mod.settings = Settings()


def test_second_cdn_pass_drops_cdn_services_and_cves(faked):
    body = _run()
    assert "104.16.5.5" not in faked["looked_up"]               # range match: never looked up
    akamai = next(h for h in body["hosts"] if h["ip"] == "23.1.2.3")
    assert akamai["origin_hidden"] and akamai["cdn"] == "akamai" and akamai["cdn_detection"] == "internetdb"
    assert akamai["ports"] == [] and akamai["cves"] == []
    cf = next(h for h in body["hosts"] if h["ip"] == "104.16.5.5")
    assert cf["cdn_detection"] == "ip-range"
    # Heartbleed was only on the Akamai edge, so it is not blamed on example.com
    assert [v["cve_id"] for v in body["vulnerabilities"]] == ["CVE-2021-44228"]
    assert body["stats"]["origin_hidden"] == 2 and body["stats"]["cdn_detected_from_internetdb"] == 1
    assert any("CDN edges from Shodan data (akamai)" in w for w in body["warnings"])
    assert any("honeypot" in w for w in body["warnings"])


def test_subdomain_cap_is_configurable(faked):
    _run(max_subdomains=50)
    assert faked["max_resolved"] == 50
    assert Settings(max_subdomains=500).max_subdomains == 500


def test_cap_is_clamped(monkeypatch):
    monkeypatch.setenv("MAX_SUBDOMAINS", "5000")
    assert Settings().max_subdomains == 500
    monkeypatch.setenv("MAX_SUBDOMAINS", "0")
    assert Settings().max_subdomains == 1


def test_ranking_mode_is_reported_and_applied(faked):
    body = _run()
    assert body["ranking"]["mode"] == "weighted"
    v = body["vulnerabilities"][0]
    assert v["risk_score"] == v["weighted_score"] and v["combined_score"] is not None
    body = _run(risk_mode="combined")
    v = body["vulnerabilities"][0]
    assert body["ranking"]["mode"] == "combined" and v["risk_score"] == v["combined_score"]


# --------------------------------------------------------------------------- authorised targets
def test_allowlist_parsing_and_matching(tmp_path: Path):
    allow = parse_allowlist("# header\nnmap.org\n*.vulnweb.com  # Acunetix\n\n")
    assert allow == {"nmap.org", "vulnweb.com"}
    assert is_authorised("scanme.nmap.org", allow) and is_authorised("vulnweb.com", allow)
    assert not is_authorised("evilnmap.org", allow) and not is_authorised("example.com", allow)
    assert is_authorised("anything.com", None)                     # not configured: no restriction


def test_missing_allowlist_file_fails_closed(tmp_path: Path):
    assert load_allowlist(str(tmp_path / "missing.txt")) == frozenset()
    with pytest.raises(NotAuthorised):
        check_authorised("nmap.org", str(tmp_path / "missing.txt"))


def test_allowlist_file_changes_are_picked_up(tmp_path: Path):
    f = tmp_path / "targets.txt"
    f.write_text("nmap.org\n")
    check_authorised("scanme.nmap.org", str(f))
    with pytest.raises(NotAuthorised, match="not an authorised target"):
        check_authorised("example.com", str(f))
    import os
    f.write_text("nmap.org\nexample.com\n")
    os.utime(f, (f.stat().st_atime, f.stat().st_mtime + 5))
    check_authorised("example.com", str(f))


def test_site_on_shared_platform_is_not_blamed_for_the_platform(monkeypatch, faked):
    """myname.netlify.app resolves to Netlify's shared edge: its ports/CPEs are Netlify's, not the site's."""
    async def fake_ingest(domain, session=None, max_resolved=500, **_):
        return {**INGEST, "domain": "me.netlify.app", "subdomains": {"me.netlify.app": ["93.184.216.34"]},
                "unique_ips": ["93.184.216.34"]}

    monkeypatch.setattr(scan_mod, "run_ingestion", fake_ingest)
    body = asyncio.run(scan_mod.run_scan("me.netlify.app", session=None, vulndb=FakeDB(), use_llm=False))
    host = body["hosts"][0]
    assert host["origin_hidden"] and host["cdn"] == "Netlify" and host["cdn_detection"] == "platform-domain"
    assert host["ports"] == [] and body["vulnerabilities"] == []
    assert faked["looked_up"] == []  # the platform's IPs are not even looked up
    assert any("shared hosting" in w for w in body["warnings"])
    assert body["stats"]["origin_hidden"] == 1
    assert body["summary"]["limitations"][0].startswith("The site is hosted on Netlify's shared platform")


@pytest.mark.parametrize("domain, platform", [
    ("ali.netlify.app", "Netlify"), ("user.github.io", "GitHub Pages"), ("x.y.vercel.app", "Vercel"),
    ("netlify.app", None), ("example.com", None), ("notnetlify.app", None),
])
def test_shared_platform(domain, platform):
    from pipeline.cdn_filter import shared_platform
    assert shared_platform(domain) == platform
