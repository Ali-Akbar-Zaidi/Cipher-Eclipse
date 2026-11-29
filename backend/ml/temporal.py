"""
Out-of-time (leakage-free) KEV evaluation and training.

Why this exists
---------------
The proposal evaluates ranking quality "using the KEV catalogue as the label
... with KEV never used as an input". EPSS breaks that rule indirectly: EPSS v3
and later use membership of curated exploited-vulnerability lists, CISA KEV
included, as model features (Jacobs et al., "Enhancing Vulnerability
Prioritization", arXiv:2302.14172). Today's EPSS score of a CVE that is already
in KEV therefore partly encodes the label, and any ranker that uses current
EPSS (epss_only, the weighted score, the CVSS+EPSS classifier) looks better
against KEV than it really is.

The fix is a prospective, out-of-time design:

  snapshot date T       EPSS scores as published on day T (historical file),
                        CVSS from NVD, CVEs published before T
  excluded              CVEs already in KEV on day T (date_added <= T):
                        their EPSS can contain the label, and a defender
                        already knows about them
  label                 CVE added to KEV in (T, T + horizon]
  question              "on day T, which ranking would have put the CVEs that
                        CISA confirmed as exploited LATER at the top?"

Two snapshots give a train/test split in time: the classifier is fitted on
the earlier snapshot only (model choice by cross-validation inside it) and
scored once on the later snapshot. Nothing about the test period is seen
during training, and KEV never reaches a feature.

Feature sets
------------
  basic      [cvss_score, epss_score]  (the shipped model's inputs)
  extended   basic + CVSS v3 vector one-hots, CVE age on day T, and
             description keyword flags (remote code execution, injection,
             auth bypass, ...). Tests whether richer public CVE data adds
             anything on top of EPSS.

Usage (from backend/, after `python -m vulndb.build_db`)
--------------------------------------------------------
    python -m ml.temporal --download \
        --train-date 2024-05-15 --test-date 2025-05-15 --horizon-days 365
    python -m ml.temporal --train-epss data/raw/epss_scores-2024-05-15.csv.gz \
        --test-epss data/raw/epss_scores-2025-05-15.csv.gz \
        --train-date 2024-05-15 --test-date 2025-05-15

Outputs: ml/artifacts/temporal/kev_temporal_{metrics.json,report.md} and, with
--export, the out-of-time model kev_classifier_temporal.pkl.

Needs internet only for --download (historical EPSS files). CPU only: a run on
~250k CVEs takes a few minutes on a laptop or a free Kaggle / Colab CPU.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import math
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np

logger = logging.getLogger("ml.temporal")

ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts" / "temporal"

# Historical daily EPSS files. The first pattern is the current official host;
# the second is the older Cyentia host that still serves the archive for many
# dates. If both fail, download the file by hand (see the error message).
EPSS_URL_PATTERNS = (
    "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz",
    "https://epss.cyentia.com/epss_scores-{date}.csv.gz",
)

# Transparent baseline used in the training report: CVSS + EPSS part of the
# proposal's weighted score (service exposure is per scan, not per CVE).
W_CVSS, W_EPSS = 0.4, 0.6

VECTOR_KEYS: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
KEYWORDS: dict[str, str] = {
    "rce": r"remote code execution|execute arbitrary (?:code|commands)|arbitrary code execution",
    "cmd_injection": r"command injection|os command|shell metacharacters",
    "sqli": r"sql injection",
    "auth_bypass": r"authentication bypass|bypass (?:the )?authentication|unauthenticated|without authentication",
    "deserialization": r"deserializ",
    "path_traversal": r"path traversal|directory traversal|\.\./",
    "memory": r"buffer overflow|heap overflow|stack overflow|out-of-bounds write|use-after-free|memory corruption",
    "priv_esc": r"privilege escalation|escalate privileges|gain (?:root|elevated|administrator) privileges",
    "file_upload": r"file upload|upload arbitrary",
    "ssrf": r"server-side request forgery|\bssrf\b",
    "xss": r"cross-site scripting|\bxss\b",
    "dos": r"denial of service",
    "info_leak": r"information disclosure|sensitive information",
    "remote": r"\bremote attackers?\b|\bremotely\b",
}
_KW = {k: re.compile(v, re.I) for k, v in KEYWORDS.items()}
_EPS = 1e-5


def extended_feature_names() -> list[str]:
    names = ["cvss01", "epss_logit", "cvss_missing", "epss_missing", "age_years"]
    names += [f"{k}_{v}" for k, vals in VECTOR_KEYS.items() for v in vals]
    names += [f"kw_{k}" for k in KEYWORDS]
    return names


# --------------------------------------------------------------------------- data
@dataclass
class Snapshot:
    """Every eligible CVE on one snapshot date with its features and label."""

    date: dt.date
    horizon_end: dt.date
    cve_ids: list[str]
    X_basic: np.ndarray          # (n, 2) [cvss, epss_at_T], NaN = missing
    X_ext: np.ndarray            # (n, len(extended_feature_names()))
    y: np.ndarray                # 1 = added to KEV in (T, horizon_end]
    epss_now: np.ndarray         # today's EPSS from the cache (for the leakage comparison)
    excluded_already_kev: int
    horizon_truncated: bool

    @property
    def positives(self) -> int:
        return int(self.y.sum())


def parse_date(value: str | None) -> dt.date | None:
    if not value:
        return None
    try:
        return dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def load_epss_scores(path: Path) -> tuple[dict[str, float], dict[str, str | None]]:
    """{cve_id: epss} plus the file's model_version / score_date header."""
    from vulndb.build_db import load_epss

    data = load_epss(Path(path))
    return {k: v[0] for k, v in data.scores.items()}, {"model_version": data.model_version,
                                                       "score_date": data.score_date}


def fetch_epss_snapshot(date: dt.date, dest_dir: Path, *, timeout: float = 120.0) -> Path:
    """Download the historical EPSS file for `date` into dest_dir (cached)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"epss_scores-{date.isoformat()}.csv.gz"
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    errors = []
    for pattern in EPSS_URL_PATTERNS:
        url = pattern.format(date=date.isoformat())
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "CipherEclipse/1.0 (CS3002 research)"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
            if body[:2] != b"\x1f\x8b":
                raise ValueError("not a gzip file")
            tmp = dest.with_suffix(".part")
            tmp.write_bytes(body)
            tmp.replace(dest)
            logger.info("Downloaded %s (%.1f MB)", url, len(body) / 1e6)
            return dest
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            errors.append(f"{url}: {exc}")
    raise SystemExit(
        "Could not download the EPSS snapshot for " + date.isoformat() + ".\n  " + "\n  ".join(errors)
        + "\nDownload it by hand from the archive (https://github.com/empiricalsec/epss_scores, files back to "
          "2021-04-14) and pass it with --train-epss / --test-epss.")


def _vector_parts(vector: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (vector or "").split("/"):
        k, sep, v = part.partition(":")
        if sep:
            out[k] = v
    return out


def extended_row(cvss: float | None, epss: float | None, vector: str | None, description: str | None,
                 age_years: float) -> list[float]:
    cvss_v = float(cvss) if cvss is not None else math.nan
    if epss is None:
        epss_logit = math.nan
    else:
        p = min(max(float(epss), _EPS), 1 - _EPS)
        epss_logit = math.log(p / (1 - p))
    row = [cvss_v / 10.0, epss_logit, float(cvss is None), float(epss is None), age_years]
    parts = _vector_parts(vector) if (vector or "").startswith("CVSS:3") else {}
    for k, vals in VECTOR_KEYS.items():
        row += [1.0 if parts.get(k) == v else 0.0 for v in vals]
    desc = description or ""
    row += [1.0 if rx.search(desc) else 0.0 for rx in _KW.values()]
    return row


def build_snapshot(db_path: Path, epss_at_t: dict[str, float], date: dt.date, horizon_days: int) -> Snapshot:
    """
    Eligible CVEs on `date`: published before it, scored by EPSS on that day, not
    yet in KEV. Label: KEV date_added inside (date, date + horizon].
    """
    horizon_end = date + dt.timedelta(days=horizon_days)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kev" not in tables:
            raise SystemExit("The database has no `kev` table; rebuild it with the KEV feed available.")
        kev = {}
        for cve_id, added in conn.execute("SELECT cve_id, date_added FROM kev"):
            d = parse_date(added)
            if d is not None:
                kev[cve_id] = d
        latest_kev = max(kev.values()) if kev else None
        rows = conn.execute(
            "SELECT cve_id, cvss_score, epss_score, cvss_vector, description, published FROM vulnerabilities"
        ).fetchall()
    finally:
        conn.close()

    ids, xb, xe, ys, now = [], [], [], [], []
    excluded = 0
    for cve_id, cvss, epss_now, vector, desc, published in rows:
        pub = parse_date(published)
        if pub is None or pub >= date or cve_id not in epss_at_t:
            continue
        added = kev.get(cve_id)
        if added is not None and added <= date:
            excluded += 1
            continue
        epss_t = epss_at_t[cve_id]
        age = (date - pub).days / 365.25
        ids.append(cve_id)
        xb.append([math.nan if cvss is None else float(cvss), epss_t])
        xe.append(extended_row(cvss, epss_t, vector, desc, age))
        ys.append(1 if added is not None and date < added <= horizon_end else 0)
        now.append(math.nan if epss_now is None else float(epss_now))
    if not ids:
        raise SystemExit(f"No eligible CVEs for snapshot {date}; is the EPSS file for the right date?")
    return Snapshot(
        date=date, horizon_end=horizon_end, cve_ids=ids,
        X_basic=np.array(xb, dtype=float), X_ext=np.array(xe, dtype=float),
        y=np.array(ys, dtype=int), epss_now=np.array(now, dtype=float),
        excluded_already_kev=excluded,
        horizon_truncated=bool(latest_kev and latest_kev < horizon_end),
    )


# --------------------------------------------------------------------------- models
def extended_models(seed: int) -> dict[str, Any]:
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    n = len(extended_feature_names())
    mono = [0] * n
    mono[0] = mono[1] = 1  # never lower risk when CVSS or EPSS rises
    return {
        "logistic_regression": Pipeline([
            ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(max_iter=3000, C=0.5)),
        ]),
        "hist_gradient_boosting": Pipeline([
            ("clf", HistGradientBoostingClassifier(
                learning_rate=0.05, max_iter=500, max_leaf_nodes=31, min_samples_leaf=40,
                l2_regularization=1.0, monotonic_cst=mono, early_stopping=True,
                validation_fraction=0.1, n_iter_no_change=30, random_state=seed)),
        ]),
    }


def select_and_fit(models: dict[str, Any], X: np.ndarray, y: np.ndarray, *, folds: int, seed: int):
    """Choose by stratified CV average precision on the TRAIN snapshot, refit on all of it."""
    from sklearn.base import clone
    from sklearn.model_selection import StratifiedKFold, cross_val_score

    folds = max(2, min(folds, int(y.sum())))
    cv = StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed)
    results = {}
    for name, model in models.items():
        scores = cross_val_score(model, X, y, cv=cv, scoring="average_precision", n_jobs=-1)
        results[name] = {"mean_average_precision": round(float(scores.mean()), 5),
                         "std": round(float(scores.std()), 5)}
        logger.info("CV %-24s AP %.4f +/- %.4f", name, scores.mean(), scores.std())
    best = max(results, key=lambda n: results[n]["mean_average_precision"])
    return best, clone(models[best]).fit(X, y), results


# --------------------------------------------------------------------------- metrics
def _fill(x: np.ndarray, value: float = 0.0) -> np.ndarray:
    return np.where(np.isnan(x), value, x)


def bootstrap_delta_ap(y: np.ndarray, a: np.ndarray, b: np.ndarray, *, n: int, seed: int) -> dict[str, float] | None:
    """Paired bootstrap 95% CI of AP(a) - AP(b), resampling CVEs."""
    from sklearn.metrics import average_precision_score

    if n <= 0 or y.sum() == 0:
        return None
    rng = np.random.default_rng(seed)
    deltas = []
    idx_all = np.arange(len(y))
    for _ in range(n):
        idx = rng.choice(idx_all, size=len(y), replace=True)
        if y[idx].sum() == 0:
            continue
        deltas.append(average_precision_score(y[idx], a[idx]) - average_precision_score(y[idx], b[idx]))
    if not deltas:
        return None
    d = np.array(deltas)
    return {"mean": round(float(d.mean()), 4), "ci_low": round(float(np.percentile(d, 2.5)), 4),
            "ci_high": round(float(np.percentile(d, 97.5)), 4), "resamples": len(deltas)}


def metrics_for(y: np.ndarray, score: np.ndarray) -> dict[str, Any]:
    from eval.common import ranking_metrics, recall_at_fraction

    m = ranking_metrics(y, score, ks=(10, 50, 100, 500))
    m["recall_at_top_1pct"] = recall_at_fraction(y, score, 0.01)
    m["recall_at_top_5pct"] = recall_at_fraction(y, score, 0.05)
    return m


# --------------------------------------------------------------------------- experiment
def run(db_path: Path, train_epss: Path, test_epss: Path, *, train_date: dt.date, test_date: dt.date,
        horizon_days: int, folds: int, seed: int, bootstrap: int, out_dir: Path,
        export: bool = False) -> dict[str, Any]:
    if test_date <= train_date:
        raise SystemExit("--test-date must be after --train-date")
    if train_date + dt.timedelta(days=horizon_days) > test_date:
        logger.warning("Train horizon ends after the test date: some train labels come from the test period. "
                       "Use --horizon-days <= %d for a strict split.", (test_date - train_date).days)
    t0 = time.perf_counter()
    e_train, meta_train = load_epss_scores(train_epss)
    e_test, meta_test = load_epss_scores(test_epss)
    train = build_snapshot(db_path, e_train, train_date, horizon_days)
    test = build_snapshot(db_path, e_test, test_date, horizon_days)
    for name, snap in (("train", train), ("test", test)):
        logger.info("%s snapshot %s: %d CVEs, %d later added to KEV, %d excluded (already KEV)%s",
                    name, snap.date, len(snap.y), snap.positives, snap.excluded_already_kev,
                    " [horizon truncated by catalogue date]" if snap.horizon_truncated else "")
    if train.positives < 10 or test.positives < 5:
        raise SystemExit("Too few future-KEV CVEs in a snapshot; pick earlier dates or a longer horizon.")

    from ml.train_kev_classifier import candidate_models

    basic_name, basic_model, basic_cv = select_and_fit(candidate_models(seed), train.X_basic, train.y,
                                                       folds=folds, seed=seed)
    ext_name, ext_model, ext_cv = select_and_fit(extended_models(seed), train.X_ext, train.y,
                                                 folds=folds, seed=seed)

    cvss = _fill(test.X_basic[:, 0]) / 10.0
    epss_t = _fill(test.X_basic[:, 1])
    rankers: dict[str, np.ndarray] = {
        "cvss_only": cvss,
        "epss_only": epss_t,
        "weighted_score": W_CVSS * cvss + W_EPSS * epss_t,
        f"classifier_basic:{basic_name}": basic_model.predict_proba(test.X_basic)[:, 1],
        f"classifier_extended:{ext_name}": ext_model.predict_proba(test.X_ext)[:, 1],
    }
    leaky = {
        # Same CVEs and labels, ranked by TODAY's EPSS: the gap to epss_only is the
        # optimism a current-EPSS evaluation against KEV would report.
        "epss_today_LEAKY": _fill(test.epss_now),
    }
    metrics = {name: metrics_for(test.y, s) for name, s in {**rankers, **leaky}.items()}
    ref = rankers["weighted_score"]
    deltas = {name: bootstrap_delta_ap(test.y, s, ref, n=bootstrap, seed=seed)
              for name, s in rankers.items() if name != "weighted_score"}

    summary: dict[str, Any] = {
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "design": "out-of-time: features as of snapshot date, label = added to CISA KEV after it",
        "horizon_days": horizon_days,
        "train": _snap_info(train, meta_train, train_epss),
        "test": _snap_info(test, meta_test, test_epss),
        "model_selection": {"basic": {"selected": basic_name, "cv": basic_cv},
                            "extended": {"selected": ext_name, "cv": ext_cv,
                                         "features": extended_feature_names()}},
        "test_metrics": metrics,
        "delta_ap_vs_weighted": deltas,
        "baseline_weights": {"cvss": W_CVSS, "epss": W_EPSS},
        "duration_seconds": round(time.perf_counter() - t0, 1),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "kev_temporal_metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "kev_temporal_report.md").write_text(render_report(summary), encoding="utf-8")
    if export:
        import joblib

        joblib.dump(basic_model, out_dir / "kev_classifier_temporal.pkl", compress=3)
    return summary


def _snap_info(s: Snapshot, meta: dict, path: Path) -> dict[str, Any]:
    return {
        "date": s.date.isoformat(), "horizon_end": s.horizon_end.isoformat(),
        "epss_file": Path(path).name, "epss_model_version": meta.get("model_version"),
        "epss_score_date": meta.get("score_date"),
        "cves": int(len(s.y)), "future_kev": s.positives,
        "positive_rate": round(float(s.y.mean()), 6),
        "excluded_already_in_kev": s.excluded_already_kev,
        "horizon_truncated": s.horizon_truncated,
    }


# --------------------------------------------------------------------------- report
def _f(v: Any, d: int = 3) -> str:
    return "n/a" if v is None else f"{v:.{d}f}"


def render_report(s: dict[str, Any]) -> str:
    tr, te = s["train"], s["test"]
    cols = [("average_precision", "AP"), ("roc_auc", "ROC-AUC"), ("precision_at_100", "P@100"),
            ("recall_at_top_1pct", "KEV recall top 1%"), ("recall_at_top_5pct", "top 5%"),
            ("first_kev_rank", "1st KEV rank")]
    lines = [
        "# Out-of-time KEV evaluation (leakage-free)",
        "",
        f"Generated {s['generated_at']}.",
        "",
        "EPSS uses membership of exploited-vulnerability lists, CISA KEV included, as an input, so ranking "
        "CVEs that are already in KEV by today's EPSS leaks the label. Here every feature is taken as of a past "
        "snapshot date, CVEs already in KEV on that date are excluded, and the label is being added to KEV "
        f"within {s['horizon_days']} days after it.",
        "",
        "| Split | Snapshot | EPSS file (model) | CVEs | Added to KEV later | Excluded (already KEV) |",
        "|---|---|---|---|---|---|",
    ]
    for name, x in (("train", tr), ("test", te)):
        trunc = " (horizon truncated)" if x["horizon_truncated"] else ""
        lines.append(f"| {name} | {x['date']} to {x['horizon_end']}{trunc} | {x['epss_file']} "
                     f"({x['epss_model_version'] or 'n/a'}) | {x['cves']:,} | {x['future_kev']:,} "
                     f"({x['positive_rate']:.3%}) | {x['excluded_already_in_kev']:,} |")
    ms = s["model_selection"]
    lines += [
        "",
        "Model choice by stratified cross-validation on the train snapshot only: basic features -> "
        f"**{ms['basic']['selected']}**, extended features -> **{ms['extended']['selected']}**.",
        "",
        "## Test snapshot",
        "",
        "| Ranker | " + " | ".join(c[1] for c in cols) + " | ΔAP vs weighted (95% CI) |",
        "|---|" + "---|" * (len(cols) + 1),
    ]
    for name, m in s["test_metrics"].items():
        d = s["delta_ap_vs_weighted"].get(name)
        dtxt = "reference" if name == "weighted_score" else (
            f"{d['mean']:+.3f} [{d['ci_low']:+.3f}, {d['ci_high']:+.3f}]" if d else "n/a")
        lines.append(f"| {name} | " + " | ".join(
            _f(m.get(c), 1 if c == "first_kev_rank" else 3) for c, _ in cols) + f" | {dtxt} |")
    lines += [
        "",
        f"Chance level: a random ranking has AP equal to the positive rate ({te['positive_rate']:.3%} on the "
        "test snapshot), so compare APs here with that, not with the random-split report, whose positive rate "
        "is over ten times higher.",
        "",
        "`epss_today_LEAKY` ranks the same CVEs by today's EPSS, which can already reflect the later KEV "
        "additions. " + leak_summary(s["test_metrics"]),
        "",
        "A classifier improves on the weighted score only if its ΔAP interval lies above zero.",
        "",
        "Caveats: CVSS comes from today's NVD record (NVD rarely rescores after exploitation, but it can "
        "happen); KEV is a conservative label (exploited CVEs CISA has not catalogued count as negatives); "
        "the EPSS model version can differ between the two snapshots (see the table).",
        "",
    ]
    return "\n".join(lines)


LEAK_METRICS = (("average_precision", "AP"), ("roc_auc", "ROC-AUC"), ("recall_at_top_5pct", "KEV recall in the top 5%"))


def leak_summary(test_metrics: dict[str, dict[str, Any]]) -> str:
    """One honest sentence on what today's (leaky) EPSS does to each metric, whichever way it goes."""
    leaky, honest = test_metrics.get("epss_today_LEAKY") or {}, test_metrics.get("epss_only") or {}
    up, down = [], []
    for key, label in LEAK_METRICS:
        a, b = leaky.get(key), honest.get(key)
        if a is None or b is None or a == b:
            continue
        (up if a > b else down).append(f"{label} {_f(a)} vs {_f(b)}")
    if not up and not down:
        return ""
    if not down:
        return ("Compared with the snapshot EPSS it looks better on every metric (" + "; ".join(up)
                + "), which is how much a current-EPSS evaluation overstates performance.")
    if not up:
        return ("Here it does not look better than the snapshot EPSS (" + "; ".join(down) + "), so on this "
                "split the leak does not inflate the numbers; the out-of-time design is still the valid one.")
    return ("Compared with the snapshot EPSS it looks better on " + "; ".join(up) + " but worse on "
            + "; ".join(down) + ". The leak inflates those metrics, and the out-of-time numbers are the ones "
            "to report.")


# --------------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    import os

    p = argparse.ArgumentParser(description="Out-of-time KEV evaluation (no label leakage through EPSS).")
    p.add_argument("--db", type=Path, default=Path(os.environ.get("VULNDB_PATH", "data/vulnerabilities.db")))
    p.add_argument("--train-date", required=True, type=dt.date.fromisoformat)
    p.add_argument("--test-date", required=True, type=dt.date.fromisoformat)
    p.add_argument("--train-epss", type=Path, help="EPSS CSV(.gz) published on --train-date")
    p.add_argument("--test-epss", type=Path, help="EPSS CSV(.gz) published on --test-date")
    p.add_argument("--download", action="store_true", help="fetch missing EPSS snapshots into --epss-dir")
    p.add_argument("--epss-dir", type=Path, default=Path("data/raw"))
    p.add_argument("--horizon-days", type=int, default=365)
    p.add_argument("--folds", type=int, default=5)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--bootstrap", type=int, default=200)
    p.add_argument("--out-dir", type=Path, default=ARTIFACT_DIR)
    p.add_argument("--export", action="store_true", help="also save the out-of-time basic model")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    def resolve(path: Path | None, date: dt.date, flag: str) -> Path:
        if path:
            return path
        if args.download:
            return fetch_epss_snapshot(date, args.epss_dir)
        raise SystemExit(f"{flag} is required (or pass --download)")

    train_epss = resolve(args.train_epss, args.train_date, "--train-epss")
    test_epss = resolve(args.test_epss, args.test_date, "--test-epss")
    summary = run(args.db, train_epss, test_epss, train_date=args.train_date, test_date=args.test_date,
                  horizon_days=args.horizon_days, folds=args.folds, seed=args.seed,
                  bootstrap=args.bootstrap, out_dir=args.out_dir, export=args.export)
    print(render_report(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
