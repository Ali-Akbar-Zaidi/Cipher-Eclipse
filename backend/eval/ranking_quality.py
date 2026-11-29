"""
Evaluation metric 3: Ranking quality, with CISA KEV membership as the label.

Proposal (section 5, planned evaluation): "ranking quality using the KEV
catalogue as the label, comparing the weighted score, the classifier (on a
held-out test split) and plain CVSS sorting, with KEV never used as an input".

Rankers compared
----------------
  cvss_only       plain CVSS sorting (what most tools do)
  epss_only       FIRST EPSS probability
  weighted_score  the proposal's transparent score: CVSS + EPSS + service exposure
                  (pipeline.risk_scoring, exactly as shipped)
  classifier      p(KEV) from the CVSS + EPSS model, refitted WITHOUT the CVEs
                  under evaluation, so its scores are genuinely held out
  combined_score  0.5 weighted + 0.5 model score (RISK_MODE=combined),
                  recomputed with the held-out classifier

The dashboard ranks by the weighted score by default (proposal, objective 3:
"a transparent weighted score as the main method"); this script answers the
proposal's follow-up question, whether the classifier improves on it, and so
whether RISK_MODE=combined is worth switching on.

KEV labels are read from the separate `kev` table through VulnDB.kev_labels()
and are only ever compared against the rankings, never fed into them.

Two views (run either or both)
------------------------------
  scans        the CVEs Cipher Eclipse actually reported on the evaluation
               targets (eval/scans/*.json from eval.run_scans). This is the
               defender's view: within one scan, which ordering puts the
               exploited CVEs at the top of the to-do list? Metrics are given
               per scan, macro-averaged over scans that contain a KEV CVE, and
               pooled with paired bootstrap 95% confidence intervals.
  population   every scored CVE in the local NVD/EPSS cache, using the same
               stratified 80/20 split as ml.train_kev_classifier. This repeats
               the training report's comparison, adding the shipped weighted
               formula and the combined risk score, which the training report
               did not cover.

All "top k" metrics are tie-aware (expected value over random tie-breaks), see
eval/common.py.

Usage (from backend/)
---------------------
    python -m eval.ranking_quality --scans eval/scans/ --db data/vulnerabilities.db
    python -m eval.ranking_quality --population --db data/vulnerabilities.db
    python -m eval.ranking_quality --scans eval/scans/ --population

Outputs: eval/results/ranking_quality.{json,md}
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np

from ml.features import METRICS_PATH
from pipeline.risk_scoring import score_vulnerabilities
from vulndb import VulnDB

from .common import (DEFAULT_RESULTS, DEFAULT_SCANS, Anonymiser, _clean_scores, average_precision, load_scans,
                     num, ranking_metrics)

logger = logging.getLogger("eval.ranking")

RANKERS: tuple[str, ...] = ("cvss_only", "epss_only", "weighted_score", "classifier", "combined_score")
REFERENCE = "weighted_score"  # the proposal's main method; deltas are reported against it
LABELS = {
    "cvss_only": "Plain CVSS sorting",
    "epss_only": "EPSS only",
    "weighted_score": "Weighted score (CVSS + EPSS + exposure)",
    "classifier": "KEV classifier (held out)",
    "combined_score": "Combined score (weighted + classifier)",
}


# --------------------------------------------------------------------------- model
def selected_model_name(metrics_path: Path = METRICS_PATH) -> str:
    """The model family the training script picked by cross-validation."""
    try:
        return json.loads(metrics_path.read_text(encoding="utf-8"))["selected_model"]
    except (OSError, KeyError, json.JSONDecodeError):
        return "logistic_regression"


def fit_model(X: np.ndarray, y: np.ndarray, *, model_name: str, seed: int):
    from sklearn.base import clone

    from ml.train_kev_classifier import candidate_models

    models = candidate_models(seed)
    if model_name not in models:
        raise ValueError(f"unknown model {model_name!r}; expected one of {sorted(models)}")
    return clone(models[model_name]).fit(X, y)


def fit_holdout_model(db_path: Path, exclude: set[str], *, model_name: str, seed: int):
    """Train on every labelled CVE in the cache except `exclude` (the CVEs being evaluated)."""
    from ml.train_kev_classifier import load_dataset

    X, y, ids = load_dataset(db_path)
    keep = np.array([cid not in exclude for cid in ids], dtype=bool)
    logger.info("Hold-out model: training on %d CVEs (%d excluded, %d KEV positives kept)",
                int(keep.sum()), int((~keep).sum()), int(y[keep].sum()))
    if y[keep].sum() < 2:
        raise SystemExit("Not enough KEV positives left to train a hold-out model.")
    return fit_model(X[keep], y[keep], model_name=model_name, seed=seed)


# --------------------------------------------------------------------------- rows
def scan_rows(scan: dict[str, Any], model) -> list[dict[str, Any]]:
    """
    One row per CVE of one scan with every ranker's score. The weighted score is
    recomputed with the shipped formula (it does not depend on the model); the
    classifier and risk scores come from `model` (None = use the stored values).
    """
    vulns = [copy.deepcopy(v) for v in scan.get("vulnerabilities") or [] if v.get("cve_id")]
    if not vulns:
        return []
    host_map = {h["ip"]: h for h in scan.get("hosts") or [] if h.get("ip")}
    if model is not None:
        vulns = score_vulnerabilities(vulns, host_map, model=model)
    rows = []
    for v in vulns:
        rows.append({
            "scan": scan.get("domain"),
            "cve_id": str(v["cve_id"]).upper(),
            "cvss_only": v.get("cvss_score"),
            "epss_only": v.get("epss_score"),
            "weighted_score": v.get("weighted_score"),
            "classifier": v.get("kev_probability"),
            # Scans saved before RISK_MODE existed carry the combined score in risk_score.
            "combined_score": v.get("combined_score", v.get("risk_score")),
        })
    return rows


def attach_labels(rows: list[dict[str, Any]], labels: dict[str, bool]) -> list[dict[str, Any]]:
    for r in rows:
        r["kev"] = int(bool(labels.get(r["cve_id"], False)))
    return rows


def evaluate_rows(rows: list[dict[str, Any]], rankers: Sequence[str] = RANKERS) -> dict[str, dict[str, Any]]:
    y = [r["kev"] for r in rows]
    return {name: ranking_metrics(y, [r[name] for r in rows]) for name in rankers
            if any(r[name] is not None for r in rows)}


def bootstrap_ap(rows: list[dict[str, Any]], rankers: Sequence[str], *, reference: str = REFERENCE,
                 n_boot: int = 1000, seed: int = 0, groups: Sequence[str] | None = None) -> dict[str, Any]:
    """
    Paired bootstrap of average precision: 95% CI of each ranker's AP and of its
    difference to `reference`. With `groups` (the scan of each row) whole scans
    are resampled, which respects the fact that rows of one scan are correlated.
    """
    y = np.array([r["kev"] for r in rows], dtype=int)
    if y.sum() == 0 or len(rows) < 2 or n_boot <= 0:
        return {}
    scores = {n: _clean_scores([r[n] for r in rows]) for n in rankers if any(r[n] is not None for r in rows)}
    rng = np.random.default_rng(seed)
    if groups is not None:
        uniq = sorted(set(groups))
        members = {g: [i for i, gg in enumerate(groups) if gg == g] for g in uniq}
    samples: dict[str, list[float]] = {n: [] for n in scores}
    deltas: dict[str, list[float]] = {n: [] for n in scores if n != reference}
    for _ in range(n_boot):
        if groups is not None and len(uniq) > 1:
            picked = rng.choice(len(uniq), size=len(uniq), replace=True)
            idx = np.array([i for g in picked for i in members[uniq[g]]], dtype=int)
        else:
            idx = rng.integers(0, len(rows), size=len(rows))
        yb = y[idx]
        if yb.sum() == 0:
            continue
        ap = {n: average_precision(yb, s[idx]) for n, s in scores.items()}
        for n, v in ap.items():
            samples[n].append(v)
        if reference in ap:
            for n in deltas:
                deltas[n].append(ap[n] - ap[reference])

    def ci(xs: list[float]) -> list[float] | None:
        return [round(float(np.percentile(xs, 2.5)), 4), round(float(np.percentile(xs, 97.5)), 4)] if xs else None

    return {
        "n_boot": n_boot,
        "resampling": "scan" if groups is not None and len(set(groups)) > 1 else "cve",
        "ap_ci95": {n: ci(v) for n, v in samples.items()},
        f"ap_delta_vs_{reference}_ci95": {n: ci(v) for n, v in deltas.items()},
        f"p_better_than_{reference}": {n: round(float(np.mean(np.array(v) > 0)), 3) if v else None
                                       for n, v in deltas.items()},
    }


# --------------------------------------------------------------------------- views
def evaluate_scans(scans: list[dict[str, Any]], labels: dict[str, bool], model, *,
                   n_boot: int, seed: int) -> dict[str, Any]:
    per_scan: list[dict[str, Any]] = []
    pooled: list[dict[str, Any]] = []
    for scan in scans:
        rows = attach_labels(scan_rows(scan, model), labels)
        pooled.extend(rows)
        positives = sum(r["kev"] for r in rows)
        per_scan.append({
            "domain": scan.get("domain"),
            "cves": len(rows),
            "kev_positives": positives,
            "metrics": evaluate_rows(rows) if rows and positives else {},
        })

    with_pos = [s for s in per_scan if s["kev_positives"]]
    macro: dict[str, dict[str, float | None]] = {}
    for name in RANKERS:
        vals = [s["metrics"].get(name) for s in with_pos if s["metrics"].get(name)]
        if not vals:
            continue
        macro[name] = {}
        for metric in ("average_precision", "precision_at_10", "recall_at_10", "first_kev_rank"):
            xs = [v[metric] for v in vals if v.get(metric) is not None]
            macro[name][metric] = round(float(np.mean(xs)), 4) if xs else None

    groups = [r["scan"] for r in pooled]
    return {
        "scans": len(scans),
        "scans_with_kev": len(with_pos),
        "cves": len(pooled),
        "kev_positives": sum(r["kev"] for r in pooled),
        "per_scan": per_scan,
        "macro": macro,
        "pooled": evaluate_rows(pooled) if pooled and any(r["kev"] for r in pooled) else {},
        "bootstrap": bootstrap_ap(pooled, RANKERS, n_boot=n_boot, seed=seed, groups=groups),
        "classifier_scores": "held-out refit" if model is not None else "as stored in the scan (in-sample)",
    }


def evaluate_population(db_path: Path, *, model_name: str, test_size: float, seed: int,
                        n_boot: int) -> dict[str, Any]:
    """Same split as the training script; the model never sees the test split."""
    from sklearn.model_selection import train_test_split

    from ml.train_kev_classifier import load_dataset

    X, y, ids = load_dataset(db_path)
    X_tr, X_te, y_tr, y_te, _, ids_te = train_test_split(
        X, y, ids, test_size=test_size, stratify=y, random_state=seed)
    model = fit_model(X_tr, y_tr, model_name=model_name, seed=seed)
    vulns = [{"cve_id": cid,
              "cvss_score": None if np.isnan(c) else float(c),
              "epss_score": None if np.isnan(e) else float(e),
              "hosts": []} for cid, (c, e) in zip(ids_te, X_te)]
    # Exposure is host-level and unknown here; the shipped default (0.5) is a
    # constant shift, so it does not change any ranking.
    vulns = score_vulnerabilities(vulns, {}, model=model)
    rows = [{"scan": "population", "cve_id": v["cve_id"], "kev": int(lbl),
             "cvss_only": v["cvss_score"], "epss_only": v["epss_score"],
             "weighted_score": v["weighted_score"], "classifier": v["kev_probability"],
             "combined_score": v["combined_score"]} for v, lbl in zip(vulns, y_te)]
    metrics = {name: ranking_metrics([r["kev"] for r in rows], [r[name] for r in rows], ks=(50, 100, 500))
               for name in RANKERS}
    # Bootstrap over 81k rows is slow; a smaller number of resamples is plenty here.
    boot = bootstrap_ap(rows, RANKERS, n_boot=max(50, n_boot // 10), seed=seed)
    return {
        "model": model_name,
        "train_rows": int(len(y_tr)),
        "test_rows": int(len(y_te)),
        "test_positives": int(y_te.sum()),
        "metrics": metrics,
        "bootstrap": boot,
    }


# --------------------------------------------------------------------------- report
def _verdict(result: dict[str, Any]) -> list[str]:
    """Plain-language reading of the numbers for the write-up."""
    lines = []
    for view in ("scans", "population"):
        r = result.get(view)
        if not r:
            continue
        metrics = r.get("pooled") if view == "scans" else r.get("metrics")
        if not metrics:
            continue
        ap = {n: m.get("average_precision") for n, m in metrics.items() if m.get("average_precision") is not None}
        if not ap:
            continue
        best = max(ap, key=ap.get)
        ref = ap.get(REFERENCE)
        boot = (r.get("bootstrap") or {}).get(f"ap_delta_vs_{REFERENCE}_ci95") or {}
        where = "On the scanned targets" if view == "scans" else "On the held-out CVE population"
        lines.append(f"- {where}, the best ranker by average precision is "
                     f"**{LABELS.get(best, best)}** (AP {num(ap[best])}).")
        if ref is not None and "cvss_only" in ap:
            lines.append(f"  Plain CVSS sorting reaches AP {num(ap['cvss_only'])} against "
                         f"{num(ref)} for the weighted score (the dashboard's default ranking).")
        for name in ("classifier", "combined_score"):
            ci = boot.get(name)
            if ci is None or name not in ap or ref is None:
                continue
            delta = ap[name] - ref
            sig = ("a real improvement" if ci[0] > 0 else "worse" if ci[1] < 0
                   else "not distinguishable from zero")
            lines.append(f"  {LABELS[name]} vs weighted score: ΔAP {delta:+.3f}, 95% CI "
                         f"[{ci[0]:+.3f}, {ci[1]:+.3f}], {sig}.")
    return lines


def render_markdown(result: dict[str, Any], anon: Anonymiser) -> str:
    cols = ["average_precision", "roc_auc", "precision_at_10", "recall_at_10", "first_kev_rank",
            "recall_at_top_10pct"]
    hdr = "| Ranker | AP | ROC-AUC | P@10 | R@10 | First KEV rank | KEV recall, top 10% |"
    sep = "|---|---:|---:|---:|---:|---:|---:|"

    def fmt(metric: str, v: Any) -> str:
        if v is None:
            return "n/a"
        return f"{v:.1f}" if metric == "first_kev_rank" else f"{v:.3f}"

    lines = [f"# Ranking quality (label: CISA KEV) ({result['generated_at']})", ""]
    lines += [
        "KEV membership is used only as the evaluation label. The classifier is refitted "
        "without the CVEs being evaluated, so its scores are held out. Top-k metrics are "
        "expected values over random tie-breaks (CVSS has many ties).",
        "",
    ]
    verdict = _verdict(result)
    if verdict:
        lines += ["## Summary", "", *verdict, ""]

    s = result.get("scans")
    if s:
        lines += [
            "## Scanned targets",
            "",
            f"{s['scans']} scans, {s['cves']} CVE findings, {s['kev_positives']} in KEV "
            f"({s['scans_with_kev']} scans contain at least one KEV CVE). "
            f"Classifier scores: {s['classifier_scores']}.",
            "",
        ]
        if s["pooled"]:
            lines += ["### Pooled over all scans", "", hdr, sep]
            for name, m in s["pooled"].items():
                lines.append(f"| {LABELS.get(name, name)} | " + " | ".join(fmt(c, m.get(c)) for c in cols) + " |")
            boot = s.get("bootstrap") or {}
            if boot.get("ap_ci95"):
                lines += ["", f"Paired bootstrap ({boot['n_boot']} resamples by {boot['resampling']}):", "",
                          "| Ranker | AP 95% CI | ΔAP vs weighted score, 95% CI | P(better) |", "|---|---|---|---:|"]
                deltas = boot.get(f"ap_delta_vs_{REFERENCE}_ci95") or {}
                pb = boot.get(f"p_better_than_{REFERENCE}") or {}
                for name, ci in boot["ap_ci95"].items():
                    d = deltas.get(name)
                    lines.append(f"| {LABELS.get(name, name)} | "
                                 f"{'n/a' if not ci else f'[{ci[0]:.3f}, {ci[1]:.3f}]'} | "
                                 f"{'reference' if name == REFERENCE else 'n/a' if not d else f'[{d[0]:+.3f}, {d[1]:+.3f}]'} | "
                                 f"{'' if name == REFERENCE else num(pb.get(name), 2)} |")
        if s["macro"]:
            lines += ["", "### Mean over scans with a KEV CVE (what one defender sees per scan)", "",
                      "| Ranker | AP | P@10 | R@10 | First KEV rank |", "|---|---:|---:|---:|---:|"]
            for name, m in s["macro"].items():
                lines.append(f"| {LABELS.get(name, name)} | {fmt('a', m['average_precision'])} | "
                             f"{fmt('a', m['precision_at_10'])} | {fmt('a', m['recall_at_10'])} | "
                             f"{fmt('first_kev_rank', m['first_kev_rank'])} |")
        lines += ["", "### Per scan (average precision)", "",
                  "| Target | CVEs | KEV | " + " | ".join(LABELS[n].split(" (")[0] for n in RANKERS) + " |",
                  "|---|---:|---:|" + "---:|" * len(RANKERS)]
        for ps in s["per_scan"]:
            aps = [fmt("a", (ps["metrics"].get(n) or {}).get("average_precision")) for n in RANKERS]
            lines.append(f"| {anon(ps['domain'])} | {ps['cves']} | {ps['kev_positives']} | " + " | ".join(aps) + " |")
        lines.append("")

    p = result.get("population")
    if p:
        pcols = ["average_precision", "roc_auc", "precision_at_100", "recall_at_100", "first_kev_rank",
                 "recall_at_top_10pct"]
        lines += [
            "## Held-out CVE population",
            "",
            f"Model `{p['model']}` trained on {p['train_rows']:,} CVEs; tested on {p['test_rows']:,} "
            f"({p['test_positives']:,} in KEV). Same split and seed as the training report.",
            "",
            "| Ranker | AP | ROC-AUC | P@100 | R@100 | First KEV rank | KEV recall, top 10% |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for name, m in p["metrics"].items():
            lines.append(f"| {LABELS.get(name, name)} | " + " | ".join(fmt(c, m.get(c)) for c in pcols) + " |")
        deltas = (p.get("bootstrap") or {}).get(f"ap_delta_vs_{REFERENCE}_ci95") or {}
        if deltas:
            lines += ["", "ΔAP vs weighted score (bootstrap 95% CI): " + "; ".join(
                f"{LABELS[n]} [{d[0]:+.3f}, {d[1]:+.3f}]" for n, d in deltas.items() if d)]
        lines += ["", "**Read these numbers as optimistic.** EPSS v3 and later use CISA KEV membership as one "
                  "of their inputs (arXiv:2302.14172), so today's EPSS score of a CVE already in KEV partly "
                  "encodes the label. The leakage-free, out-of-time numbers are in "
                  "`ml/artifacts/temporal/kev_temporal_report.md` (`python -m ml.temporal`)."]
        lines.append("")
    return "\n".join(lines)


def write_reports(result: dict[str, Any], out_dir: Path, anon: Anonymiser) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    public = copy.deepcopy(result)
    for ps in (public.get("scans") or {}).get("per_scan", []):
        ps["domain"] = anon(ps["domain"])
    (out_dir / "ranking_quality.json").write_text(json.dumps(public, indent=2), encoding="utf-8")
    (out_dir / "ranking_quality.md").write_text(render_markdown(result, anon), encoding="utf-8")


# --------------------------------------------------------------------------- CLI
def run(args: argparse.Namespace, *, label_source: Callable[[list[str]], dict[str, bool]] | None = None
        ) -> dict[str, Any]:
    result: dict[str, Any] = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "label": "in CISA KEV catalogue",
        "rankers": list(RANKERS),
    }
    model_name = args.model or selected_model_name()
    db = VulnDB(args.db)
    if label_source is None:
        label_source = db.kev_labels
    try:
        result["vulndb"] = {k: v for k, v in db.metadata().items()
                            if k in ("built_at", "epss_score_date", "kev_catalog_version")}
    except Exception:  # metadata is informative only
        result["vulndb"] = {}

    if args.scans:
        scans = load_scans(args.scans)
        if not scans:
            raise SystemExit(f"No scan payloads found in {', '.join(map(str, args.scans))}")
        cve_ids = sorted({str(v["cve_id"]).upper() for s in scans for v in s.get("vulnerabilities") or []
                          if v.get("cve_id")})
        labels = label_source(cve_ids)
        model = None
        if not args.no_refit:
            model = fit_holdout_model(args.db, set(cve_ids), model_name=model_name, seed=args.seed)
        result["scans"] = evaluate_scans(scans, labels, model, n_boot=args.bootstrap, seed=args.seed)

    if args.population:
        result["population"] = evaluate_population(args.db, model_name=model_name, test_size=args.test_size,
                                                   seed=args.seed, n_boot=args.bootstrap)
    return result


def main(argv: list[str] | None = None) -> int:
    default_db = Path(os.environ.get("VULNDB_PATH", "data/vulnerabilities.db"))
    p = argparse.ArgumentParser(description="Ranking quality vs CISA KEV: CVSS, EPSS, weighted score, classifier.")
    p.add_argument("--scans", type=Path, nargs="*", default=None,
                   help=f"Scan JSON files or directories (default if neither view is chosen: {DEFAULT_SCANS})")
    p.add_argument("--population", action="store_true", help="Also evaluate on the held-out CVE population")
    p.add_argument("--db", type=Path, default=default_db)
    p.add_argument("--model", choices=["logistic_regression", "hist_gradient_boosting"],
                   help="Model family for the hold-out refit (default: the one the training report selected)")
    p.add_argument("--no-refit", action="store_true",
                   help="Use the kev_probability stored in the scans (in-sample; not recommended)")
    p.add_argument("--bootstrap", type=int, default=1000, help="Bootstrap resamples (0 disables)")
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out-dir", type=Path, default=DEFAULT_RESULTS)
    p.add_argument("--no-anonymise", action="store_true", help="Show real target names in the report")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    if args.scans is None and not args.population:
        args.scans = [DEFAULT_SCANS]
    if not args.db.exists():
        print(f"error: {args.db} not found; build it with: python -m vulndb.build_db", file=sys.stderr)
        return 1

    result = run(args)
    anon = Anonymiser(enabled=not args.no_anonymise)
    anon.prime(ps["domain"] for ps in (result.get("scans") or {}).get("per_scan", []))
    write_reports(result, args.out_dir, anon)
    print((args.out_dir / "ranking_quality.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
