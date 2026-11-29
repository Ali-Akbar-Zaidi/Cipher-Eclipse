"""
Final evaluation report (objective 6): accuracy, speed and limitations in one place.

Reads whatever the individual evaluation scripts have produced and writes
eval/results/evaluation_report.md. Missing pieces are listed with the command
that produces them, so the report can be regenerated as results come in.

    eval/scans/*.json                    eval.run_scans          (coverage, limitations)
    eval/results/runtime.json            eval.run_scans          (speed)
    eval/results/subdomain_recall.json   eval.subdomain_recall   (discovery coverage)
    eval/results/cve_precision.json      eval.cve_precision      (CVE mapping precision)
    eval/results/ranking_quality.json    eval.ranking_quality    (ranking vs KEV)
    eval/results/llm_hallucination.json  eval.llm_hallucination  (report accuracy)
    ml/artifacts/kev_classifier_metrics.json                     (classifier training)
    ml/artifacts/temporal/kev_temporal_metrics.json  ml.temporal (out-of-time, leakage-free)

Real organisations are shown as "Target A", "Target B", ...; only the public
test sites keep their names (proposal, section 3). Pass --no-anonymise for an
internal copy.

Usage (from backend/):
    python -m eval.report
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from ml.features import METRICS_PATH
from ml.temporal import ARTIFACT_DIR as TEMPORAL_DIR, leak_summary

from .common import DEFAULT_RESULTS, DEFAULT_SCANS, Anonymiser, load_scans, num, pct

COMMANDS = {
    "runtime": "python -m eval.run_scans --targets-file eval/targets.txt",
    "subdomain_recall": "python -m eval.subdomain_recall --targets-file eval/targets.txt --baseline-dir baselines/ "
                        "--run-subfinder --run-amass --resolve-baseline",
    "cve_precision": "python -m eval.cve_precision template --scan eval/scans/<target>.json --out eval/labels.csv, "
                     "label the rows, then python -m eval.cve_precision score --labels eval/labels.csv",
    "ranking_quality": "python -m eval.ranking_quality --scans eval/scans/ --population",
    "llm_hallucination": "python -m eval.llm_hallucination collect (and optionally rerun --repeats 5)",
    "temporal": "python -m ml.temporal --download --train-date 2024-05-15 --test-date 2025-05-15 "
                "--horizon-days 365 (or run notebooks/kev_temporal_training.ipynb on Kaggle / Colab)",
}
TEMPORAL_METRICS = TEMPORAL_DIR / "kev_temporal_metrics.json"


def _load(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _missing(key: str) -> list[str]:
    return [f"_Not run yet._ Produce it with: `{COMMANDS[key]}`", ""]


# --------------------------------------------------------------------------- coverage
def scan_coverage(scan: dict[str, Any]) -> dict[str, Any]:
    """Visibility numbers for one scan: what the passive sources could and could not see."""
    st = scan.get("stats") or {}
    hosts = scan.get("hosts") or []
    vulns = scan.get("vulnerabilities") or []
    scanned = [h for h in hosts if not h.get("origin_hidden")]
    with_data = [h for h in scanned if h.get("internetdb")]
    return {
        "domain": scan.get("domain"),
        "subdomains_resolved": st.get("subdomains", len(scan.get("subdomains") or [])),
        "unresolved": st.get("unresolved", len(scan.get("unresolved") or {})),
        "wildcard_zones": st.get("wildcard_zones"),
        "cap_reached": bool(st.get("cap_reached")),
        "unique_ips": st.get("unique_ips", len(hosts)),
        "origin_hidden": st.get("origin_hidden", sum(1 for h in hosts if h.get("origin_hidden"))),
        "cdn_detected_from_internetdb": st.get("cdn_detected_from_internetdb",
                                               sum(1 for h in hosts if h.get("cdn_detection") == "internetdb")),
        "scanned_ips": len(scanned),
        "ips_with_internetdb_data": len(with_data),
        "ips_without_internetdb_data": len(scanned) - len(with_data),
        "open_ports": sum(len(h.get("ports") or []) for h in hosts),
        "cves": len(vulns),
        "cves_missing_from_nvd_cache": sum(1 for v in vulns if not v.get("in_vulndb", True)),
        "cves_without_cvss": sum(1 for v in vulns if v.get("cvss_score") is None),
        "cves_without_epss": sum(1 for v in vulns if v.get("epss_score") is None),
        "backport_suspects": sum(1 for v in vulns if v.get("backport_suspect")),
        "warnings": len(scan.get("warnings") or []),
    }


def _ratio(n: int, d: int) -> float | None:
    return n / d if d else None


# --------------------------------------------------------------------------- sections
def section_overview(scans: list[dict[str, Any]], anon: Anonymiser, ml: dict[str, Any] | None,
                     ranking: dict[str, Any] | None) -> list[str]:
    lines = ["## 1. Setup", ""]
    if scans:
        dates = sorted(s.get("started_at", "")[:10] for s in scans if s.get("started_at"))
        lines.append(f"- Targets scanned: {len(scans)} ("
                     + ", ".join(anon(s.get('domain', '?')) for s in scans)
                     + (")" if not dates else f"), on {dates[0]}" if dates[0] == dates[-1]
                        else f"), between {dates[0]} and {dates[-1]}"))
    else:
        lines.append("- No saved scans yet (`eval/scans/`). " + COMMANDS["runtime"])
    lines.append("- Sources (all passive): crt.sh Certificate Transparency, public DNS resolvers, "
                 "Shodan InternetDB, NVD, FIRST EPSS; CISA KEV used only as the evaluation label.")
    meta = (ranking or {}).get("vulndb") or {}
    data = (ml or {}).get("data") or {}
    epss = meta.get("epss_score_date") or data.get("epss_score_date")
    kev = meta.get("kev_catalog_version") or data.get("kev_catalog_version")
    if epss or kev:
        lines.append(f"- Vulnerability cache: EPSS scores of {epss or 'unknown date'}, "
                     f"KEV catalogue version {kev or 'unknown'}.")
    lines.append("- Real organisations are anonymised; public test sites are named.")
    return lines + [""]


def section_recall(recall: dict[str, Any] | None, anon: Anonymiser) -> list[str]:
    lines = ["### 2.1 Discovery coverage: subdomain recall vs subfinder + Amass", ""]
    if not recall:
        return lines + _missing("subdomain_recall")
    s = recall.get("summary") or {}
    targets = recall.get("targets") or []
    anon.prime(t["target"] for t in targets)

    def wild(t: dict[str, Any]) -> str:
        w = t.get("wildcard_dns")
        return "n/a" if w is None else "no" if not w else "yes" if t.get("wildcard_method") == "probe" else "likely"

    def cons(t: dict[str, Any]) -> str:
        return "n/a" if t.get("consensus_count") is None else str(t["consensus_count"])

    lines += ["| Target | Ours | Baseline (union) | Overlap | Recall | Consensus baseline | Consensus recall "
              "| Live recall | Wildcard DNS | Jaccard |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
    for t in targets:
        lines.append(f"| {anon(t['target'])} | {t['ours_count']} | {t['baseline_count']} | {t['overlap']} | "
                     f"{pct(t.get('recall'))} | {cons(t)} | {pct(t.get('consensus_recall'))} | "
                     f"{pct(t.get('live_recall'))} | {wild(t)} | {pct(t.get('jaccard'))} |")
    lines += ["", f"**Recall:** macro {pct(s.get('macro_recall'))}, micro {pct(s.get('micro_recall'))}."]
    if "macro_consensus_recall" in s:
        lines[-1] += (f" **Consensus recall** (names at least two tools agree on): macro "
                      f"{pct(s['macro_consensus_recall'])}, micro {pct(s.get('micro_consensus_recall'))}.")
    if "macro_live_recall" in s:
        lines[-1] += (f" **Live recall** (baseline names that currently resolve): macro "
                      f"{pct(s['macro_live_recall'])}, micro {pct(s.get('micro_live_recall'))}.")
    lines += ["", "Cipher Eclipse uses Certificate Transparency only, while subfinder and Amass aggregate many "
              "sources, so names without a TLS certificate (or hidden behind wildcard certificates) are the "
              "expected misses. The union baseline also contains passive-DNS noise (typo and spam names seen "
              "once), which is why the consensus baseline is reported too. Live recall is the number that "
              "matters for attack surface, because names that no longer resolve are not exposed; under "
              "wildcard DNS every name resolves, so it is computed only over names on non-wildcard addresses "
              "or left out.", ""]
    return lines


def section_precision(prec: dict[str, Any] | None) -> list[str]:
    lines = ["### 2.2 Vulnerability mapping precision", ""]
    if not prec:
        return lines + _missing("cve_precision")
    d, u = prec.get("distro_packaged") or {}, prec.get("upstream_or_unknown_build") or {}
    lines += [
        f"- Findings labelled against the distribution security tracker: {prec.get('labelled')} of {prec.get('findings_total')} "
        f"across {prec.get('unique_hosts')} hosts ({prec.get('unknown')} could not be decided).",
        f"- **Precision: {pct(prec.get('precision'))}** (TP {prec.get('tp')}, FP {prec.get('fp')}).",
        f"- False positives caused by distribution back-ports: {prec.get('backport_fp')} "
        f"({pct(prec.get('backport_share_of_fp'))} of all false positives); precision if those were "
        f"filtered: {pct(prec.get('precision_without_backport_fp'))}.",
        f"- Distro-packaged builds: precision {pct(d.get('precision'))} over {d.get('findings')} findings; "
        f"upstream / unknown builds: {pct(u.get('precision'))} over {u.get('findings')}.",
        f"- The back-port heuristic (the dashboard's \"backport suspect\" flag): flag precision "
        f"{pct((prec.get('heuristic') or {}).get('flag_precision'))}, catches "
        f"{pct((prec.get('heuristic') or {}).get('backport_fp_recall'))} of back-port false positives.",
        "",
    ]
    return lines


def section_temporal(temporal: dict[str, Any] | None) -> list[str]:
    """Leakage-free numbers: EPSS takes KEV membership as an input, so current-EPSS results are optimistic."""
    lines = ["#### Out-of-time check (no KEV leakage through EPSS)", "",
             "EPSS uses membership of exploited-vulnerability lists, CISA KEV included, as a model input, so "
             "evaluating current-EPSS rankers against KEV overstates them. The out-of-time run takes every feature "
             "as of a past date, drops CVEs already in KEV on that date and asks which CVEs were added to KEV "
             "afterwards.", ""]
    if not temporal:
        return lines + _missing("temporal")
    tr, te = temporal["train"], temporal["test"]
    lines += [f"Train snapshot {tr['date']} ({tr['cves']:,} CVEs, {tr['future_kev']:,} added to KEV later); "
              f"test snapshot {te['date']} ({te['cves']:,} CVEs, {te['future_kev']:,} added to KEV within "
              f"{temporal['horizon_days']} days).", "",
              "| Ranker | AP | ROC-AUC | P@100 | ΔAP vs weighted [95% CI] |", "|---|---:|---:|---:|---|"]
    for name, m in temporal["test_metrics"].items():
        d = (temporal.get("delta_ap_vs_weighted") or {}).get(name)
        dt_ = "reference" if name == "weighted_score" else (
            f"{d['mean']:+.3f} [{d['ci_low']:+.3f}, {d['ci_high']:+.3f}]" if d else "n/a")
        lines.append(f"| {name} | {num(m.get('average_precision'))} | {num(m.get('roc_auc'))} | "
                     f"{num(m.get('precision_at_100'), 2)} | {dt_} |")
    rate = te.get("positive_rate")
    lines += ["", (f"Chance AP on the test snapshot is its positive rate, {rate:.3%}. " if rate else "")
              + "`epss_today_LEAKY` is the same test set ranked by today's EPSS. "
              + leak_summary(temporal["test_metrics"])
              + " Full report: `ml/artifacts/temporal/kev_temporal_report.md`.", ""]
    return lines


def section_ranking(ranking: dict[str, Any] | None, ml: dict[str, Any] | None, anon: Anonymiser,
                    temporal: dict[str, Any] | None = None) -> list[str]:
    lines = ["### 2.3 Ranking quality (label: CISA KEV)", ""]
    if ml and ml.get("test_metrics"):
        sel = ml.get("selected_model")
        tm = ml["test_metrics"]
        lines.append(f"Classifier training (held-out split of {ml['split']['test_rows']:,} CVEs, "
                     f"{ml['split'].get('test_positives', '?')} in KEV): selected `{sel}` by cross-validation.")
        lines += ["", "| Ranker | AP | ROC-AUC | P@100 |", "|---|---:|---:|---:|"]
        for name, m in tm.items():
            lines.append(f"| {name} | {num(m.get('average_precision'))} | {num(m.get('roc_auc'))} | "
                         f"{num(m.get('precision_at_100'), 2)} |")
        lines.append("")
    if not ranking:
        return lines + _missing("ranking_quality") + section_temporal(temporal)
    from .ranking_quality import LABELS, _verdict

    lines += _verdict(ranking) + [""]
    s = ranking.get("scans")
    if s and s.get("pooled"):
        lines += [f"On the scanned targets ({s['cves']} CVE findings, {s['kev_positives']} in KEV):", "",
                  "| Ranker | AP | P@10 | R@10 | First KEV rank |", "|---|---:|---:|---:|---:|"]
        for name, m in s["pooled"].items():
            lines.append(f"| {LABELS.get(name, name)} | {num(m.get('average_precision'))} | "
                         f"{num(m.get('precision_at_10'))} | {num(m.get('recall_at_10'))} | "
                         f"{num(m.get('first_kev_rank'), 1)} |")
        lines.append("")
    elif s:
        lines += [f"The scanned targets contain {s.get('kev_positives', 0)} KEV CVEs, too few to rank-evaluate; "
                  "the population view below carries the comparison.", ""]
    p = ranking.get("population")
    if p:
        lines += [f"Held-out CVE population ({p['test_rows']:,} CVEs, {p['test_positives']:,} in KEV):", "",
                  "| Ranker | AP | ROC-AUC | P@100 | KEV recall, top 10% |", "|---|---:|---:|---:|---:|"]
        for name, m in p["metrics"].items():
            lines.append(f"| {LABELS.get(name, name)} | {num(m.get('average_precision'))} | {num(m.get('roc_auc'))} | "
                         f"{num(m.get('precision_at_100'))} | {num(m.get('recall_at_top_10pct'))} |")
        lines.append("")
    lines += ["Full tables, per-scan numbers and bootstrap intervals: `eval/results/ranking_quality.md`.", ""]
    return lines + section_temporal(temporal)


def section_llm(llm: dict[str, Any] | None) -> list[str]:
    lines = ["### 2.4 Report accuracy: LLM hallucination rate", ""]
    if not llm:
        return lines + _missing("llm_hallucination")
    shown = llm.get("shown_to_user") or {}
    lines += [
        f"- Runs: {llm.get('runs')} ({llm.get('errors')} failed); entities checked: {llm.get('entities_checked')}.",
        f"- **Claim-level hallucination rate before the guard: {pct(llm.get('micro_rate'), 2)}**; "
        f"runs with any hallucinated entity: {pct(llm.get('share_runs_with_hallucination'))}.",
        "- Guard outcome: " + (", ".join(f"{k} {v}" for k, v in (llm.get("guard_outcome") or {}).items()) or "n/a")
        + ".",
        f"- **Hallucinated entities left in summaries shown to users: {shown.get('unknown_entities', 'n/a')}** "
        f"(re-checked over {shown.get('checked_summaries', 0)} displayed summaries).",
    ]
    if llm.get("unknown_by_type"):
        lines.append("- What was hallucinated: " + ", ".join(f"{k} {v}" for k, v in llm["unknown_by_type"].items())
                     + " (an *association* is a real IP paired with a CVE Shodan never reported on it).")
    return lines + [""]


def section_speed(runtime: dict[str, Any] | None, anon: Anonymiser) -> list[str]:
    lines = ["## 3. Speed", ""]
    if not runtime:
        return lines + _missing("runtime")
    tot = runtime.get("total_seconds")
    if tot:
        lines.append(f"**Run time per domain: mean {tot['mean']:.1f}s, median {tot['median']:.1f}s, "
                     f"range {tot['min']:.1f}–{tot['max']:.1f}s** over {tot['n']} successful scans "
                     f"({runtime.get('failed', 0)} failed attempts).")
    share = runtime.get("stage_share_of_total") or {}
    if share:
        lines += ["", "Where the time goes: " + ", ".join(f"{k} {v * 100:.0f}%" for k, v in share.items() if v)
                  + ". Ingestion is dominated by crt.sh response time, the LLM summary by model latency; "
                    "the local CVE lookups and scoring take well under a second."]
    stages = runtime.get("stages") or {}
    lines += ["", "| Stage | Mean | Median | Max |", "|---|---:|---:|---:|"]
    for name, st in stages.items():
        if st:
            lines.append(f"| {name} | {st['mean']:.2f}s | {st['median']:.2f}s | {st['max']:.2f}s |")
    lines.append("")
    per = runtime.get("per_domain") or {}
    if per:
        lines += ["| Target | Subdomains | IPs | CVEs | Mean total |", "|---|---:|---:|---:|---:|"]
        for d, r in per.items():
            t = r.get("total_seconds")
            mean = "n/a" if not t else f"{t['mean']:.1f}s"
            name = anon(d) if "." in d else d  # runtime.json is already anonymised unless --no-anonymise
            lines.append(f"| {name} | {r.get('subdomains', 'n/a')} | {r.get('unique_ips', 'n/a')} | "
                         f"{r.get('vulnerabilities', 'n/a')} | {mean} |")
        lines.append("")
    if runtime.get("failures"):
        lines += ["Failed attempts (mostly upstream availability, e.g. crt.sh 502/503): "
                  + "; ".join(f"{f['domain']}: {f['error'][:80]}" for f in runtime["failures"][:5]), ""]
    return lines


def section_limitations(scans: list[dict[str, Any]], anon: Anonymiser) -> list[str]:
    lines = ["## 4. Limitations", ""]
    if scans:
        cov = [scan_coverage(s) for s in scans]
        tot = {k: sum(c[k] or 0 for c in cov) for k in cov[0] if k not in ("domain", "cap_reached")}
        lines += [
            "### Measured on the evaluation scans", "",
            "| Target | Resolved | Unresolved | Wildcard zones | IPs | Origin hidden | No InternetDB data | "
            "CVEs | Not in NVD cache | Backport suspects |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for c in cov:
            lines.append(f"| {anon(c['domain'])} | {c['subdomains_resolved']}{' (cap)' if c['cap_reached'] else ''} | "
                         f"{c['unresolved']} | {c['wildcard_zones'] if c['wildcard_zones'] is not None else 'n/a'} | "
                         f"{c['unique_ips']} | {c['origin_hidden']} | {c['ips_without_internetdb_data']} | "
                         f"{c['cves']} | {c['cves_missing_from_nvd_cache']} | {c['backport_suspects']} |")
        lines += [
            "",
            f"- **CDN / origin hidden:** {tot['origin_hidden']} of {tot['unique_ips']} IPs "
            f"({pct(_ratio(tot['origin_hidden'], tot['unique_ips']))}) belong to a CDN, so the real servers behind "
            "them were not assessed"
            + (f"; {tot['cdn_detected_from_internetdb']} of these were CDNs without a published IP list, "
               "recognised only from Shodan's data." if tot["cdn_detected_from_internetdb"] else "."),
            f"- **InternetDB coverage:** {tot['ips_without_internetdb_data']} of {tot['scanned_ips']} non-CDN IPs "
            f"({pct(_ratio(tot['ips_without_internetdb_data'], tot['scanned_ips']))}) had no Shodan data. Absence of "
            "data is not absence of services: Shodan may simply not have scanned the address in its weekly cycle.",
            f"- **Certificate Transparency gaps:** {tot['wildcard_zones']} zones were seen only through wildcard "
            f"certificates (hosts under them are invisible to CT), and {tot['unresolved']} CT names no longer "
            "resolve.",
            f"- **Potential, not confirmed, CVEs:** {tot['backport_suspects']} of {tot['cves']} CVE findings "
            f"({pct(_ratio(tot['backport_suspects'], tot['cves']))}) come from distribution-packaged software "
            "and may already be fixed by a back-port (see 2.2).",
        ]
        if tot["cves_missing_from_nvd_cache"]:
            lines.append(f"- **Cache freshness:** {tot['cves_missing_from_nvd_cache']} CVEs reported by Shodan were "
                         "not in the local NVD cache, so they have no CVSS/EPSS and rank low until the cache is "
                         "rebuilt.")
        capped = [anon(c["domain"]) for c in cov if c["cap_reached"]]
        if capped:
            lines.append(f"- **500-subdomain cap** reached for {', '.join(capped)}; the rest were not resolved.")
        lines.append("")
    lines += [
        "### By design",
        "",
        "- Passive only: no port scans, banner grabs or exploitation, so exploitability is never confirmed and "
        "services Shodan has not seen are invisible.",
        "- IPv4 A records only. IPv6 hosts and short-lived cloud addresses are not covered by the current pipeline "
        "or are often missing from InternetDB.",
        "- InternetDB returns ports, CPEs and CVE IDs but no service banners, so a CVE is tied to a service only by "
        "inference: to the CPE its NVD description names, and that product to its usual open port. Where neither "
        "works, the host's most exposed port is used for the exposure score and the dashboard shows the CVE under "
        "\"unattributed software\".",
        "- KEV is a conservative label: a CVE that is exploited but not (yet) catalogued counts as a negative, so "
        "the ranking metrics are lower bounds.",
        "- The classifier sees only CVSS and EPSS. EPSS already incorporates exploitation evidence, which is why "
        "most of the ranking signal comes from EPSS. EPSS also uses KEV membership as an input, so random-split "
        "results against KEV are optimistic; the out-of-time check in 2.3 avoids this.",
        "- The LLM guard checks entities (CVE IDs, IPs, hostnames), not every sentence: a wrong qualitative claim "
        "about a real CVE would pass the check.",
        "",
    ]
    return lines


# --------------------------------------------------------------------------- main
def build_report(results_dir: Path, scans_dir: Path, *, anonymise: bool = True,
                 ml_metrics: Path = METRICS_PATH, temporal_metrics: Path = TEMPORAL_METRICS) -> str:
    scans = load_scans([scans_dir]) if scans_dir.exists() else []
    anon = Anonymiser(enabled=anonymise).prime(s.get("domain", "") for s in scans)
    runtime = _load(results_dir / "runtime.json")
    recall = _load(results_dir / "subdomain_recall.json")
    prec = _load(results_dir / "cve_precision.json")
    ranking = _load(results_dir / "ranking_quality.json")
    llm = _load(results_dir / "llm_hallucination.json")
    ml = _load(ml_metrics)
    temporal = _load(temporal_metrics)

    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Cipher Eclipse: evaluation report",
        "",
        f"Generated {stamp} by `python -m eval.report`. This covers objective 6 of the proposal: the tool's "
        "accuracy, speed and limitations.",
        "",
    ]
    done = {"runtime": runtime, "subdomain_recall": recall, "cve_precision": prec,
            "ranking_quality": ranking, "llm_hallucination": llm}
    missing = [k for k, v in done.items() if not v]
    if missing:
        lines += [f"Status: {len(done) - len(missing)} of {len(done)} evaluations present; missing: "
                  + ", ".join(missing) + ".", ""]
    lines += section_overview(scans, anon, ml, ranking)
    lines += ["## 2. Accuracy", ""]
    lines += section_recall(recall, anon)
    lines += section_precision(prec)
    lines += section_ranking(ranking, ml, anon, temporal)
    lines += section_llm(llm)
    lines += section_speed(runtime, anon)
    lines += section_limitations(scans, anon)
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Combine all evaluation results into one report.")
    p.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS)
    p.add_argument("--scans-dir", type=Path, default=DEFAULT_SCANS)
    p.add_argument("--out", type=Path, help="Default: <results-dir>/evaluation_report.md")
    p.add_argument("--no-anonymise", action="store_true")
    args = p.parse_args(argv)
    text = build_report(args.results_dir, args.scans_dir, anonymise=not args.no_anonymise)
    out = args.out or args.results_dir / "evaluation_report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"wrote {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
