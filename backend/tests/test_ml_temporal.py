"""Out-of-time KEV evaluation (ml.temporal) on a synthetic database and EPSS snapshots."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import sqlite3

import numpy as np
import pytest

from ml import temporal
from vulndb.build_db import SCHEMA_SQL

T_TRAIN = dt.date(2024, 5, 15)
T_TEST = dt.date(2025, 5, 15)


def _write_epss(path, scores, date):
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write(f"#model_version:v2023.03.01,score_date:{date}T00:00:00Z\n")
        fh.write("cve,epss,percentile\n")
        for cid, s in scores.items():
            fh.write(f"{cid},{s:.5f},0.5\n")


@pytest.fixture
def world(tmp_path):
    """
    3000 CVEs published 2019-2025. A hidden 'exploitability' drives both EPSS and
    later KEV additions. Today's EPSS (in the DB) is pushed to ~1 for CVEs already
    in KEV, mimicking EPSS using KEV as a feature (the leak the module removes).
    """
    rng = np.random.default_rng(7)
    db = tmp_path / "v.db"
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA_SQL)
    e_train, e_test, rows, kev = {}, {}, [], []
    for i in range(3000):
        cid = f"CVE-{2019 + i % 6}-{10000 + i}"
        pub = dt.date(2019 + i % 6, 1 + i % 12, 1 + i % 28)
        x = rng.beta(0.4, 6)
        cvss = round(float(np.clip(rng.normal(6 + 3 * x, 1.2), 1, 10)), 1)
        added = None
        if rng.random() < 0.01 + 1.5 * x:
            added = pub + dt.timedelta(days=int(rng.integers(30, 1200)))
        if pub < T_TRAIN:
            e_train[cid] = float(np.clip(x + rng.normal(0, 0.05), 0, 1))
        if pub < T_TEST:
            e_test[cid] = float(np.clip(x + rng.normal(0, 0.05), 0, 1))
        epss_now = 0.97 if added and added <= dt.date(2026, 11, 1) else float(np.clip(x, 0, 1))
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if x > 0.2 else "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
        desc = "Remote code execution via crafted request." if x > 0.25 else "A minor issue."
        rows.append((cid, cvss, epss_now, desc, "3.1", vector, "HIGH", 0.5, pub.isoformat() + "T00:00:00"))
        if added and added <= dt.date(2026, 11, 1):
            kev.append((cid, added.isoformat()))
    conn.executemany(
        "INSERT INTO vulnerabilities (cve_id, cvss_score, epss_score, description, cvss_version, cvss_vector, "
        "severity, epss_percentile, published) VALUES (?,?,?,?,?,?,?,?,?)", rows)
    conn.executemany("INSERT INTO kev (cve_id, date_added) VALUES (?,?)", kev)
    conn.commit()
    conn.close()
    tr, te = tmp_path / "epss_train.csv.gz", tmp_path / "epss_test.csv.gz"
    _write_epss(tr, e_train, T_TRAIN)
    _write_epss(te, e_test, T_TEST)
    return db, tr, te


def test_snapshot_excludes_known_kev_and_future_cves(world):
    db, tr, _ = world
    scores, meta = temporal.load_epss_scores(tr)
    assert meta["score_date"].startswith("2024-05-15")
    snap = temporal.build_snapshot(db, scores, T_TRAIN, 365)
    conn = sqlite3.connect(db)
    kev = {c: dt.date.fromisoformat(d) for c, d in conn.execute("SELECT cve_id, date_added FROM kev")}
    pub = {c: dt.date.fromisoformat(p[:10]) for c, p in conn.execute("SELECT cve_id, published FROM vulnerabilities")}
    conn.close()
    for cid, label in zip(snap.cve_ids, snap.y):
        assert pub[cid] < T_TRAIN                        # nothing from the future
        assert not (cid in kev and kev[cid] <= T_TRAIN)  # already-known KEV removed
        assert label == int(cid in kev and T_TRAIN < kev[cid] <= T_TRAIN + dt.timedelta(days=365))
    assert snap.excluded_already_kev > 0 and snap.positives > 10
    assert snap.X_ext.shape[1] == len(temporal.extended_feature_names())
    # features use the snapshot EPSS, not today's (leaky) value
    i = snap.cve_ids.index(next(c for c in snap.cve_ids))
    assert snap.X_basic[i, 1] == pytest.approx(scores[snap.cve_ids[i]])


def test_extended_row_encodes_vector_and_keywords():
    row = temporal.extended_row(9.8, 0.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "Unauthenticated remote code execution", 2.0)
    names = temporal.extended_feature_names()
    d = dict(zip(names, row))
    assert d["cvss01"] == pytest.approx(0.98) and d["epss_logit"] == pytest.approx(0.0)
    assert d["AV_N"] == 1 and d["AV_L"] == 0 and d["kw_rce"] == 1 and d["kw_auth_bypass"] == 1
    missing = dict(zip(names, temporal.extended_row(None, None, None, None, 0.0)))
    assert missing["cvss_missing"] == 1 and missing["epss_missing"] == 1 and np.isnan(missing["cvss01"])


def test_run_writes_report_and_shows_leak(world, tmp_path):
    db, tr, te = world
    out = tmp_path / "out"
    s = temporal.run(db, tr, te, train_date=T_TRAIN, test_date=T_TEST, horizon_days=365, folds=3,
                     seed=0, bootstrap=30, out_dir=out, export=True)
    assert (out / "kev_temporal_report.md").exists() and (out / "kev_classifier_temporal.pkl").exists()
    saved = json.loads((out / "kev_temporal_metrics.json").read_text())
    assert saved["test"]["future_kev"] > 0
    m = s["test_metrics"]
    assert {"cvss_only", "epss_only", "weighted_score", "epss_today_LEAKY"} <= set(m)
    assert any(k.startswith("classifier_basic:") for k in m) and any(k.startswith("classifier_extended:") for k in m)
    # today's EPSS (which "knows" about later KEV additions) looks better than the honest snapshot
    assert m["epss_today_LEAKY"]["average_precision"] > m["epss_only"]["average_precision"]
    assert "Out-of-time KEV evaluation" in (out / "kev_temporal_report.md").read_text()

    # the combined evaluation report picks the out-of-time numbers up
    from eval.report import build_report
    text = build_report(tmp_path / "no-results", tmp_path / "no-scans", ml_metrics=tmp_path / "none.json",
                        temporal_metrics=out / "kev_temporal_metrics.json")
    assert "Out-of-time check" in text and "epss_today_LEAKY" in text
    missing = build_report(tmp_path / "no-results", tmp_path / "no-scans", ml_metrics=tmp_path / "none.json",
                           temporal_metrics=tmp_path / "none.json")
    assert "python -m ml.temporal" in missing


def test_rejects_test_date_before_train(world, tmp_path):
    db, tr, te = world
    with pytest.raises(SystemExit):
        temporal.run(db, tr, te, train_date=T_TEST, test_date=T_TRAIN, horizon_days=365, folds=3,
                     seed=0, bootstrap=0, out_dir=tmp_path)


def test_leak_summary_follows_the_data():
    def m(ap, auc, r5):
        return {"average_precision": ap, "roc_auc": auc, "recall_at_top_5pct": r5}

    better = temporal.leak_summary({"epss_today_LEAKY": m(0.5, 0.9, 0.8), "epss_only": m(0.1, 0.8, 0.5)})
    assert "better on every metric" in better
    worse = temporal.leak_summary({"epss_today_LEAKY": m(0.1, 0.7, 0.4), "epss_only": m(0.2, 0.8, 0.5)})
    assert "does not look better" in worse
    mixed = temporal.leak_summary({"epss_today_LEAKY": m(0.028, 0.912, 0.697), "epss_only": m(0.046, 0.782, 0.517)})
    assert "better on ROC-AUC" in mixed and "worse on AP" in mixed
    assert temporal.leak_summary({}) == ""
