"""
Offline tests for the objective-6 evaluation scripts: ranking quality vs KEV,
LLM hallucination rate, the scan runner (run time per domain) and the final
report. Synchronous tests driving coroutines with asyncio.run, so they need no
network and no pytest plugin.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
from pathlib import Path

import numpy as np
import pytest
from sklearn.metrics import average_precision_score, roc_auc_score

from app.llm.summary import LLMUnavailable, template_summary
from app.llm.validator import EvidenceIndex, validate_summary
from eval import common
from eval import llm_hallucination as lh
from eval import ranking_quality as rq
from eval import report
from eval import run_scans as rs


# --------------------------------------------------------------------------- fixtures
@pytest.fixture
def kev_db(tmp_path: Path) -> Path:
    """Small vulnerabilities.db: KEV membership driven mostly by EPSS, a bit by CVSS."""
    rng = np.random.default_rng(7)
    db = tmp_path / "v.db"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE vulnerabilities (cve_id TEXT PRIMARY KEY, cvss_score REAL, epss_score REAL,
            description TEXT, cvss_version TEXT, cvss_vector TEXT, severity TEXT, epss_percentile REAL,
            published TEXT, last_modified TEXT, vuln_status TEXT);
        CREATE TABLE kev (cve_id TEXT PRIMARY KEY);
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);
    """)
    rows, kev = [], []
    for i in range(3000):
        cvss = round(float(rng.uniform(2, 10)), 1)
        epss = float(rng.beta(0.3, 8))
        cid = f"CVE-2021-{10000 + i}"
        if rng.random() < 0.004 + 2.5 * epss + 0.02 * (cvss > 9):
            kev.append((cid,))
        rows.append((cid, cvss, epss, "", "3.1", "", "", None, None, None, None))
    conn.executemany("INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.executemany("INSERT INTO kev VALUES (?)", kev)
    conn.executemany("INSERT INTO metadata VALUES (?,?)",
                     [("epss_score_date", "2026-11-20"), ("kev_catalog_version", "2026.11.19")])
    conn.commit()
    conn.close()
    return db


def _db_rows(db: Path, ids: list[str]) -> dict[str, tuple[float, float]]:
    conn = sqlite3.connect(db)
    try:
        q = f"SELECT cve_id, cvss_score, epss_score FROM vulnerabilities WHERE cve_id IN ({','.join('?' * len(ids))})"
        return {r[0]: (r[1], r[2]) for r in conn.execute(q, ids)}
    finally:
        conn.close()


def make_scan(domain: str, cves: list[str], db: Path | None = None, *, ip: str = "203.0.113.10",
              timings: dict | None = None) -> dict:
    scores = _db_rows(db, cves) if db else {}
    vulns = []
    for i, c in enumerate(cves):
        cvss, epss = scores.get(c, (7.5, 0.01 * (i + 1)))
        vulns.append({"cve_id": c, "cvss_score": cvss, "epss_score": epss, "severity": "HIGH",
                      "hosts": [ip], "in_vulndb": True, "backport_suspect": i % 2 == 0,
                      "weighted_score": 50.0, "kev_probability": 0.05, "combined_score": 40.0,
                      "risk_score": 50.0})
    scan = {
        "scan_id": "abc", "domain": domain, "started_at": "2026-11-25T10:00:00+00:00",
        "stats": {"subdomains": 2, "unresolved": 1, "unique_ips": 2, "origin_hidden": 1, "scanned_ips": 1,
                  "hosts_with_data": 1, "vulnerabilities": len(vulns), "critical": 0, "high": len(vulns),
                  "medium": 0, "low": 0, "kev_likely": 0, "wildcard_zones": 1, "cap_reached": False},
        "subdomains": [{"name": f"www.{domain}", "ips": [ip]}, {"name": f"cdn.{domain}", "ips": ["104.16.1.1"]}],
        "unresolved": {f"old.{domain}": "NXDOMAIN"},
        "hosts": [
            {"ip": ip, "subdomains": [f"www.{domain}"], "origin_hidden": False, "cdn": None, "internetdb": True,
             "ports": [22, 443], "hostnames": [f"www.{domain}"], "cpes": ["cpe:/a:openbsd:openssh:7.4",
                                                                       "cpe:/o:canonical:ubuntu_linux"],
             "tags": [], "cves": list(cves), "max_risk": 40.0},
            {"ip": "104.16.1.1", "subdomains": [f"cdn.{domain}"], "origin_hidden": True, "cdn": "cloudflare",
             "internetdb": False, "ports": [], "hostnames": [], "cpes": [], "tags": [], "cves": [], "max_risk": None},
        ],
        "vulnerabilities": vulns,
        "warnings": [],
        "timings": timings or {"ingestion": 10.0, "cdn_filter": 0.01, "internetdb": 0.5, "vulndb": 0.02,
                               "risk_scoring": 0.1, "summary": 4.0, "total": 14.63},
    }
    return scan


def with_summary(scan: dict, *, generator: str = "template", llm_validation: dict | None = None) -> dict:
    evidence = EvidenceIndex.from_scan(scan)
    res = validate_summary(template_summary(scan), evidence)
    assert res.summary is not None
    scan["summary"] = {"generator": generator, "model": "claude-test" if generator == "llm" else None,
                       **res.summary, "validation": res.report(), "llm_validation": llm_validation}
    return scan


# --------------------------------------------------------------------------- common metrics
def test_tie_aware_metrics_match_sklearn():
    rng = np.random.default_rng(0)
    for _ in range(50):
        y = rng.integers(0, 2, 40)
        if y.sum() in (0, 40):
            continue
        s = rng.integers(0, 5, 40).astype(float)
        assert common.average_precision(y, s) == pytest.approx(average_precision_score(y, s), abs=1e-3)
        assert common.roc_auc(y, s) == pytest.approx(roc_auc_score(y, s), abs=1e-3)


def test_ties_are_not_resolved_by_input_order():
    # Ten CVEs with the same CVSS, the KEV one listed first. A naive top-1 would say 100%.
    y = [1] + [0] * 9
    s = [9.8] * 10
    assert common.precision_at_k(y, s, 1) == pytest.approx(0.1)
    assert common.expected_first_hit_rank(y, s) == pytest.approx(5.5)
    assert common.expected_first_hit_rank([0, 1, 1], [3, 2, 2]) == pytest.approx(2.0)
    assert common.expected_first_hit_rank([0, 0], [1, 2]) is None


def test_missing_scores_rank_last():
    assert common.precision_at_k([0, 1], [None, 0.1], 1) == 1.0
    assert common.ranking_metrics([0, 0], [1, 2])["average_precision"] is None


def test_anonymiser_is_stable_and_keeps_public_targets():
    a = common.Anonymiser().prime(["zeta.example", "acme.example", "vulnweb.com"])
    assert a("acme.example") == "Target A" and a("zeta.example") == "Target B"
    assert a("testphp.vulnweb.com") == "testphp.vulnweb.com"
    assert common.Anonymiser(enabled=False)("acme.example") == "acme.example"


def test_load_scans_skips_non_scan_json(tmp_path: Path):
    (tmp_path / "a.json").write_text(json.dumps(make_scan("nmap.org", ["CVE-2021-1"])))
    (tmp_path / "runtime.json").write_text(json.dumps({"attempts": 1}))
    (tmp_path / "broken.json").write_text("{")
    scans = common.load_scans([tmp_path])
    assert [s["domain"] for s in scans] == ["nmap.org"]


# --------------------------------------------------------------------------- ranking quality
def _rq_args(tmp_path: Path, db: Path, **kw) -> argparse.Namespace:
    base = dict(scans=None, population=False, db=db, model="logistic_regression", no_refit=False,
                bootstrap=200, test_size=0.25, seed=0, out_dir=tmp_path / "results", no_anonymise=False)
    base.update(kw)
    return argparse.Namespace(**base)


def test_ranking_scans_uses_holdout_model_and_kev_only_as_label(kev_db, tmp_path, monkeypatch):
    conn = sqlite3.connect(kev_db)
    kev_ids = [r[0] for r in conn.execute("SELECT cve_id FROM kev ORDER BY cve_id LIMIT 6")]
    non_kev = [r[0] for r in conn.execute(
        "SELECT cve_id FROM vulnerabilities WHERE cve_id NOT IN (SELECT cve_id FROM kev) ORDER BY cve_id LIMIT 60")]
    conn.close()
    scans_dir = tmp_path / "scans"
    scans_dir.mkdir()
    (scans_dir / "nmap.org.json").write_text(json.dumps(make_scan("nmap.org", kev_ids[:3] + non_kev[:30], kev_db)))
    (scans_dir / "acme.json").write_text(json.dumps(make_scan("acme.example", kev_ids[3:] + non_kev[30:], kev_db)))

    seen: dict[str, int] = {}
    real_fit = rq.fit_model

    def spy(X, y, **kw):
        seen["rows"] = len(y)
        return real_fit(X, y, **kw)

    monkeypatch.setattr(rq, "fit_model", spy)
    args = _rq_args(tmp_path, kev_db, scans=[scans_dir])
    result = rq.run(args)
    assert seen["rows"] == 3000 - 66  # every evaluated CVE was held out of training

    s = result["scans"]
    assert s["scans"] == 2 and s["cves"] == 66 and s["kev_positives"] == 6
    assert s["classifier_scores"] == "held-out refit"
    assert set(s["pooled"]) == set(rq.RANKERS)
    assert s["bootstrap"]["resampling"] == "scan"
    # Classifier scores were recomputed. The fixture stores a constant 0.05, which would make
    # every CVE a tie and the AP exactly the positive rate (6/66).
    assert s["pooled"]["classifier"]["average_precision"] != pytest.approx(6 / 66, abs=1e-3)
    assert s["pooled"]["combined_score"]["average_precision"] != pytest.approx(6 / 66, abs=1e-3)

    anon = common.Anonymiser().prime(["acme.example", "nmap.org"])
    rq.write_reports(result, args.out_dir, anon)
    md = (args.out_dir / "ranking_quality.md").read_text()
    js = (args.out_dir / "ranking_quality.json").read_text()
    assert "acme.example" not in md and "acme.example" not in js
    assert "Target A" in md and "nmap.org" in md
    assert "Plain CVSS sorting" in md


def test_ranking_scan_rows_recompute_scores_with_model(kev_db):
    from ml.train_kev_classifier import load_dataset

    X, y, _ = load_dataset(kev_db)
    model = rq.fit_model(X, y, model_name="logistic_regression", seed=0)
    scan = make_scan("nmap.org", ["CVE-2021-10001", "CVE-2021-10002"], kev_db)
    rows = rq.scan_rows(scan, model)
    assert {r["cve_id"] for r in rows} == {"CVE-2021-10001", "CVE-2021-10002"}
    assert all(r["classifier"] != 0.05 for r in rows)          # recomputed, not the stored value
    assert all(r["weighted_score"] != 50.0 for r in rows)      # shipped formula, incl. exposure
    assert rq.scan_rows(scan, None)[0]["classifier"] == 0.05   # --no-refit keeps stored values


def test_ranking_population_view(kev_db, tmp_path):
    result = rq.run(_rq_args(tmp_path, kev_db, population=True, bootstrap=50))
    p = result["population"]
    assert p["train_rows"] + p["test_rows"] == 3000
    m = p["metrics"]
    assert set(m) == set(rq.RANKERS)
    # EPSS drives the synthetic labels, so every EPSS-aware ranker beats plain CVSS
    for name in ("epss_only", "weighted_score", "classifier", "combined_score"):
        assert m[name]["average_precision"] > m["cvss_only"]["average_precision"]
    assert result["vulndb"]["kev_catalog_version"] == "2026.11.19"
    assert rq._verdict(result)


# --------------------------------------------------------------------------- hallucination
def test_collect_from_scan_variants():
    clean = with_summary(make_scan("nmap.org", ["CVE-2021-10001"]), generator="llm")
    rec = lh.collect_from_scan(clean)
    assert rec["source"] == "scan" and rec["unknown"] == 0 and rec["shown_unknown"] == 0

    rejected_report = {"status": "rejected", "entities_checked": 4, "hallucination_rate": 0.5,
                       "unknown_entities": [{"type": "cve", "value": "CVE-2099-0001", "where": "x"},
                                            {"type": "ip", "value": "198.51.100.7", "where": "y"}],
                       "removed_items": [], "reasons": ["too many"]}
    fallback = with_summary(make_scan("vulnweb.com", ["CVE-2021-10001"]), llm_validation=rejected_report)
    rec = lh.collect_from_scan(fallback)
    assert rec["status"] == "rejected" and rec["unknown"] == 2 and rec["generator_shown"] == "template"
    assert rec["unknown_by_type"] == {"cve": 1, "ip": 1}

    no_llm = with_summary(make_scan("nmap.org", ["CVE-2021-10001"]))
    assert lh.collect_from_scan(no_llm) is None


def test_shown_summary_is_rechecked_independently():
    scan = with_summary(make_scan("nmap.org", ["CVE-2021-10001"]), generator="llm")
    scan["summary"]["executive_summary"] += " Patch CVE-2099-9999 on 198.51.100.200 now."
    assert lh.shown_unknowns(scan, scan["summary"]) == 2


def test_rerun_with_fake_llm_counts_hallucinations():
    scan = make_scan("nmap.org", ["CVE-2021-10001", "CVE-2021-10002"])
    good = template_summary(scan)
    bad = json.loads(json.dumps(good))
    bad["key_findings"].append({"title": "Fake", "detail": "CVE-2099-0001 on 198.51.100.9", "severity": "high",
                                "cve_ids": ["CVE-2099-0001"], "hosts": [], "ips": ["198.51.100.9"]})
    answers = iter([good, bad])

    async def fake_call(context):
        assert context["target_domain"] == "nmap.org"
        return next(answers), "claude-test"

    runs = asyncio.run(lh.rerun_scan(scan, 2, call=fake_call))
    assert [r["status"] for r in runs] == ["accepted", "sanitized"]
    assert runs[1]["unknown"] >= 2 and runs[1]["shown_unknown"] == 0

    async def no_key(context):
        raise LLMUnavailable("no LLM_API_KEY configured")

    runs_err = asyncio.run(lh.rerun_scan(scan, 3, call=no_key))
    assert len(runs_err) == 1 and runs_err[0]["error"]  # stops early without a key

    agg = lh.aggregate(runs + runs_err)
    assert agg["runs"] == 3 and agg["errors"] == 1 and agg["graded_runs"] == 2
    assert agg["runs_with_hallucination"] == 1
    assert agg["micro_rate"] == pytest.approx(agg["unknown_entities"] / agg["entities_checked"], abs=1e-4)
    assert agg["shown_to_user"]["unknown_entities"] == 0
    assert agg["guard_outcome"] == {"accepted": 1, "sanitized": 1}


def test_hallucination_cli_collect_and_score(tmp_path):
    scans = tmp_path / "scans"
    scans.mkdir()
    (scans / "a.json").write_text(json.dumps(with_summary(make_scan("acme.example", ["CVE-2021-1"]),
                                                          generator="llm")))
    out = tmp_path / "results"
    assert asyncio.run(lh.amain(argparse.Namespace(cmd="collect", scans=[scans], out_dir=out,
                                                   no_anonymise=False))) == 0
    assert asyncio.run(lh.amain(argparse.Namespace(cmd="collect", scans=[scans], out_dir=out,
                                                   no_anonymise=False))) == 0
    assert len(lh.read_runs(out / lh.RUNS_FILE)) == 1  # re-collecting does not duplicate
    md = (out / "llm_hallucination.md").read_text()
    assert "Target A" in md and "acme.example" not in md
    assert "acme.example" not in (out / "llm_hallucination.json").read_text()


# --------------------------------------------------------------------------- scan runner
def test_run_targets_times_and_saves_scans(tmp_path):
    calls = []

    async def fake_scan(domain):
        calls.append(domain)
        if domain == "down.example":
            raise RuntimeError("HTTP 502: crt.sh unavailable")
        return make_scan(domain, ["CVE-2021-1"], timings={"ingestion": 8.0 + len(calls), "internetdb": 0.4,
                                                          "summary": 2.0, "total": 10.4 + len(calls)})

    records = asyncio.run(rs.run_targets(["nmap.org", "down.example"], fake_scan, repeats=2,
                                         scans_dir=tmp_path / "scans"))
    assert calls == ["nmap.org", "nmap.org", "down.example", "down.example"]
    assert [r["ok"] for r in records] == [True, True, False, False]
    assert (tmp_path / "scans" / "nmap.org.json").exists()
    assert not (tmp_path / "scans" / "down.example.json").exists()

    summary = rs.write_reports(records, tmp_path / "results", common.Anonymiser())
    assert summary["succeeded"] == 2 and summary["failed"] == 2
    assert summary["per_domain"]["nmap.org"]["total_seconds"]["mean"] == pytest.approx(11.9)
    assert summary["stages"]["ingestion"]["n"] == 2
    md = (tmp_path / "results" / "runtime.md").read_text()
    assert "down.example" not in md and "Target A" in md and "crt.sh unavailable" in md


def test_load_targets_strips_comments(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("# header\nnmap.org\n\nVulnweb.com  # Acunetix\nnmap.org\n")
    assert rs.load_targets(["extra.example"], f) == ["extra.example", "nmap.org", "vulnweb.com"]


# --------------------------------------------------------------------------- final report
def test_report_combines_results_and_lists_missing(tmp_path):
    scans, results = tmp_path / "scans", tmp_path / "results"
    scans.mkdir()
    s1 = with_summary(make_scan("vulnweb.com", ["CVE-2021-1", "CVE-2021-2"]), generator="llm")
    s2 = with_summary(make_scan("acme.example", ["CVE-2021-3"]))
    for s in (s1, s2):
        (scans / f"{s['domain']}.json").write_text(json.dumps(s))
    rs.write_reports([{"domain": "vulnweb.com", "attempt": 1, "ok": True, "wall_seconds": 15, "scan_id": "x",
                       "timings": s1["timings"], "subdomains": 2, "unique_ips": 2, "vulnerabilities": 2,
                       "summary_generator": "llm", "warnings": 0}], results, common.Anonymiser())
    (results / "subdomain_recall.json").write_text(json.dumps({
        "summary": {"macro_recall": 0.8, "micro_recall": 0.75, "macro_live_recall": 0.95, "micro_live_recall": 0.9},
        "targets": [{"target": "acme.example", "ours_count": 8, "baseline_count": 10, "overlap": 8,
                     "recall": 0.8, "live_recall": 0.95, "jaccard": 0.8}]}))

    text = report.build_report(results, scans, ml_metrics=tmp_path / "missing.json")
    assert "acme.example" not in text and "Target A" in text and "vulnweb.com" in text
    assert "## 2. Accuracy" in text and "## 3. Speed" in text and "## 4. Limitations" in text
    assert "macro 80.0%" in text
    assert "Run time per domain: mean 14.6s" in text
    assert "python -m eval.cve_precision" in text and "python -m eval.ranking_quality" in text
    assert "2 of 4 IPs" in text  # origin hidden, measured from the scans
    assert "Status: 2 of 5 evaluations present" in text

    internal = report.build_report(results, scans, anonymise=False, ml_metrics=tmp_path / "missing.json")
    assert "acme.example" in internal


def test_scan_coverage_counts():
    c = report.scan_coverage(make_scan("nmap.org", ["CVE-2021-1", "CVE-2021-2", "CVE-2021-3"]))
    assert c["origin_hidden"] == 1 and c["scanned_ips"] == 1 and c["ips_without_internetdb_data"] == 0
    assert c["cves"] == 3 and c["backport_suspects"] == 2 and c["wildcard_zones"] == 1
