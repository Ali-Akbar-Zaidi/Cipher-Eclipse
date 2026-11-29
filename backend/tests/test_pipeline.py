"""Offline tests for the CDN filter, the InternetDB client and the risk scoring engine."""

from __future__ import annotations

import numpy as np
import pytest
from aiohttp import web

from pipeline import cdn_filter, risk_scoring
from pipeline.cdn_filter import build_index, filter_cdn_ips, parse_sources
from pipeline.shodan_internetdb import LookupStats, lookup_ips, normalise_record


# ------------------------------------------------------------------ CDN filter --
@pytest.fixture
def index():
    return build_index({
        "cloudflare": ["104.16.0.0/13", "104.24.0.0/14"],
        "fastly": ["151.101.0.0/16", "151.101.64.0/18"],  # nested range is merged
        "cloudfront": ["13.32.0.0/15"],
    })


def test_ranges_are_merged_and_sorted(index):
    assert list(index.starts) == sorted(index.starts)
    assert len(index) == 3  # 104.16/13 + 104.24/14 are adjacent; fastly /18 is inside /16


@pytest.mark.parametrize("ip,provider", [
    ("104.16.0.0", "cloudflare"),        # first address
    ("104.27.255.255", "cloudflare"),    # last address of the merged block
    ("104.28.0.0", None),                # one past it
    ("151.101.65.1", "fastly"),
    ("13.33.255.255", "cloudfront"),
    ("8.8.8.8", None),
])
def test_provider_boundaries(index, ip, provider):
    assert index.provider_for(ip) == provider


def test_filter_splits_dedupes_and_drops_junk(index):
    keep, hidden = filter_cdn_ips(
        ["8.8.8.8", "104.16.5.5", " 8.8.8.8 ", "not-an-ip", "2606:4700::1", "13.32.1.1", "1.1.1.1"], index)
    assert keep == ["8.8.8.8", "1.1.1.1"]
    assert hidden == {"104.16.5.5": "cloudflare", "13.32.1.1": "cloudfront"}


def test_bundled_snapshot_covers_all_three_providers():
    data = cdn_filter.load_ranges()
    assert {"cloudflare", "fastly", "cloudfront"} <= set(data["providers"])
    keep, hidden = filter_cdn_ips(["104.16.1.1", "151.101.1.1", "8.8.8.8"])
    assert keep == ["8.8.8.8"] and set(hidden.values()) == {"cloudflare", "fastly"}


def test_refresh_parser_rejects_empty_lists():
    aws = {"prefixes": [{"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
                        {"ip_prefix": "3.0.0.0/15", "service": "EC2"}]}
    out = parse_sources("173.245.48.0/20\n", {"addresses": ["151.101.0.0/16"]}, aws)
    assert out["cloudfront"] == ["13.32.0.0/15"]  # EC2 is not a CDN
    with pytest.raises(ValueError):
        parse_sources("", {"addresses": []}, aws)


# ------------------------------------------------------------- InternetDB client --
RECORD = {"ip": "1.1.1.1", "ports": [443, 22, "80"], "hostnames": ["A.Example.com."],
          "cpes": ["cpe:/a:openbsd:openssh:7.4", "cpe:/a:openbsd:openssh:7.4"],
          "vulns": ["cve-2023-48795", "CVE-2018-15473"], "tags": ["cloud"]}


@pytest.fixture
async def fake_idb(aiohttp_server):
    calls: dict[str, int] = {}

    async def handler(request):
        ip = request.match_info["ip"]
        n = calls[ip] = calls.get(ip, 0) + 1
        if ip == "2.2.2.2":
            return web.json_response({"detail": "No information available"}, status=404)
        if ip == "3.3.3.3" and n == 1:
            return web.Response(status=429, headers={"Retry-After": "0"})
        if ip == "4.4.4.4":
            return web.Response(status=503)
        if ip == "5.5.5.5" and n == 1:
            return web.Response(text="<html>oops</html>", content_type="text/html")
        return web.json_response({**RECORD, "ip": ip})

    app = web.Application()
    app.router.add_get("/{ip}", handler)
    server = await aiohttp_server(app)
    return str(server.make_url("/")), calls


async def test_lookup_handles_404_429_5xx_and_bad_json(fake_idb):
    base, calls = fake_idb
    stats = LookupStats()
    out = await lookup_ips(["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "1.1.1.1", "junk"],
                           base_url=base, stats=stats, max_retries=3, backoff_base=0.001)
    assert set(out) == {"1.1.1.1", "3.3.3.3", "5.5.5.5"}
    assert out["1.1.1.1"]["ports"] == [22, 80, 443]
    assert out["1.1.1.1"]["vulns"] == ["CVE-2018-15473", "CVE-2023-48795"]
    assert stats.requested == 5 and stats.not_found == 1 and stats.rate_limited == 1
    assert stats.failed == ["4.4.4.4"] and calls["4.4.4.4"] == 3
    assert calls["1.1.1.1"] == 1  # duplicates are looked up once


async def test_empty_input_makes_no_requests():
    assert await lookup_ips([]) == {}


def test_normalise_record_cleans_fields():
    rec = normalise_record(RECORD)
    assert rec["hostnames"] == ["a.example.com"]
    assert rec["cpes"] == ["cpe:/a:openbsd:openssh:7.4"]
    assert set(rec) == {"ports", "hostnames", "cpes", "vulns", "tags"}


# ---------------------------------------------------------------- risk scoring --
class FakeModel:
    n_features_in_ = 2

    def predict_proba(self, X):
        p = np.nan_to_num(X[:, 1], nan=0.0)  # pretend p_KEV == EPSS
        return np.column_stack([1 - p, p])


def _vuln(cve, cvss, epss, hosts=("1.1.1.1",)):
    return {"cve_id": cve, "cvss_score": cvss, "epss_score": epss, "hosts": list(hosts)}


@pytest.mark.parametrize("host,level", [
    ({"ports": [22, 80]}, 1.0),
    ({"ports": [443]}, 0.7),
    ({"ports": [9929]}, 0.5),
    ({"ports": [443], "tags": ["eol-product"]}, 0.8),
    (None, 0.5),
])
def test_host_exposure(host, level):
    assert risk_scoring.host_exposure(host) == pytest.approx(level)


def test_scores_are_bounded_and_factors_add_up():
    hosts = {"1.1.1.1": {"ports": [3389]}, "2.2.2.2": {"ports": [443]}}
    vulns = [_vuln("CVE-A", 10.0, 1.0), _vuln("CVE-B", 4.0, 0.001, ["2.2.2.2"]),
             _vuln("CVE-C", None, None)]
    out = risk_scoring.score_vulnerabilities(vulns, hosts, model=FakeModel(), mode="combined")
    for v in out:
        assert 0 <= v["risk_score"] <= 100 and 0 <= v["weighted_score"] <= 100
        f = v["risk_factors"]
        assert v["risk_score"] == pytest.approx(f["cvss"] + f["epss"] + f["exposure"] + f["model"], abs=0.1)
        assert v["risk_score"] == v["combined_score"]
    assert out[0]["risk_score"] == pytest.approx(100.0)
    assert out[0]["risk_score"] > out[1]["risk_score"] > 0


def test_default_ranking_is_the_weighted_score(monkeypatch):
    """Proposal, objective 3: the transparent weighted score is the main method."""
    monkeypatch.delenv("RISK_MODE", raising=False)
    hosts = {"1.1.1.1": {"ports": [3389]}}
    v = risk_scoring.score_vulnerabilities([_vuln("CVE-A", 7.5, 0.3)], hosts, model=FakeModel())[0]
    assert v["risk_mode"] == "weighted" and v["risk_score"] == v["weighted_score"]
    f = v["risk_factors"]
    assert f["model"] is None
    assert v["risk_score"] == pytest.approx(f["cvss"] + f["epss"] + f["exposure"], abs=0.1)
    # the classifier is still computed and reported next to it
    assert v["kev_probability"] == pytest.approx(0.3) and v["combined_score"] is not None


def test_risk_mode_from_environment(monkeypatch):
    monkeypatch.setenv("RISK_MODE", "combined")
    v = risk_scoring.score_vulnerabilities([_vuln("CVE-A", 7.5, 0.3)], {}, model=FakeModel())[0]
    assert v["risk_mode"] == "combined" and v["risk_score"] == v["combined_score"]
    monkeypatch.setenv("RISK_MODE", "nonsense")
    assert risk_scoring.risk_mode() == "weighted"


@pytest.mark.parametrize("record,provider", [
    ({"hostnames": ["a23-1-2-3.deploy.static.akamaitechnologies.com"], "tags": []}, "akamai"),
    ({"hostnames": ["x.azurefd.net."], "tags": []}, "azure-front-door"),
    ({"hostnames": [], "tags": ["cdn"]}, "cdn (Shodan tag)"),
    ({"hostnames": ["mail.example.com"], "tags": ["cloud"]}, None),
    ({"hostnames": ["notakamai.net"], "tags": []}, None),   # suffix must match a whole label
    (None, None),
])
def test_cdn_from_internetdb(record, provider):
    assert cdn_filter.cdn_from_internetdb(record) == provider


def test_more_exposed_host_ranks_higher():
    a = risk_scoring.score_vulnerabilities([_vuln("X", 7.5, 0.2, ["1.1.1.1"])], {"1.1.1.1": {"ports": [22]}},
                                           model=FakeModel())[0]
    b = risk_scoring.score_vulnerabilities([_vuln("X", 7.5, 0.2, ["1.1.1.1"])], {"1.1.1.1": {"ports": [443]}},
                                           model=FakeModel())[0]
    assert a["risk_score"] > b["risk_score"]


def test_without_model_risk_equals_weighted(monkeypatch):
    monkeypatch.setattr(risk_scoring, "load_model", lambda *a, **k: None)
    v = risk_scoring.score_vulnerabilities([_vuln("X", 9.8, 0.9)], {"1.1.1.1": {"ports": [22]}})[0]
    assert v["kev_probability"] is None and v["risk_score"] == v["weighted_score"]


def test_real_model_ranks_exploited_profile_above_noise():
    if risk_scoring.load_model() is None:
        pytest.skip("trained model not present")
    out = risk_scoring.score_vulnerabilities(
        [_vuln("HOT", 9.8, 0.97), _vuln("COLD", 9.8, 0.0005), _vuln("NO-CVSS", None, 0.5)],
        {"1.1.1.1": {"ports": [443]}})
    hot, cold, missing = out
    assert hot["kev_probability"] > cold["kev_probability"]
    assert hot["risk_score"] > cold["risk_score"]
    assert 0 <= missing["kev_probability"] <= 1
