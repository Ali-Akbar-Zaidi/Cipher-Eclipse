"""
Risk scoring engine: live inference on the KEV classifier + a transparent
weighted score, combined into one 0-100 Risk Priority Score per CVE.

Inputs (from the scan orchestrator)
    vulns: [{"cve_id", "cvss_score", "epss_score", "hosts": [ip, ...], ...}]
           CVSS/EPSS already filled from the local NVD/EPSS SQLite cache.
    hosts: {ip: {"ports": [...], "tags": [...], ...}}  (Shodan InternetDB data)

Output: the same dicts, each gaining
    kev_probability   model estimate (0-1) that the CVE is in CISA KEV
    weighted_score    transparent score (0-100) from CVSS, EPSS and exposure
    combined_score    0.5 x weighted_score + 0.5 x model_score (None without a model)
    risk_score        final Risk Priority Score (0-100) used for ranking:
                      weighted_score (mode "weighted", the default) or
                      combined_score (mode "combined")
    risk_factors      the parts that add up to risk_score, for the dashboard

Formulas
    exposure        = exposure of the SERVICE the CVE belongs to (proposal:
                      "service exposure"). pipeline.attribution links the CVE
                      to a CPE named in its NVD description and that CPE to
                      the open port it listens on; the port then scores
                           1.0  remote-admin / database / file-sharing / cleartext
                                (SSH, RDP, SMB, MySQL, Redis, ...)
                           0.7  web
                           0.5  anything else
                      Unattributed CVEs fall back to the host's most exposed
                      open port (conservative). +0.1, capped at 1.0, if
                      InternetDB tags the product or OS end-of-life. The
                      highest value over the CVE's hosts is used.
    weighted_score  = 100 x (0.32 x CVSS/10 + 0.48 x EPSS + 0.20 x exposure)
    model_score     = 100 x min(1, p_KEV / 0.5)
    combined_score  = 0.5 x weighted_score + 0.5 x model_score

Ranking mode (RISK_MODE environment variable, or the `mode` argument)
    weighted  (default) risk_score = weighted_score. The proposal makes the
              transparent weighted score the MAIN ranking method and the
              classifier an experiment tested against it (objective 3).
    combined  risk_score = combined_score. Switch to this only if the ranking
              evaluation (python -m eval.ranking_quality) shows the classifier
              really improves on the weighted score.
Both scores and p_KEV are always computed and returned, so the dashboard and
the evaluation can compare them whatever the mode. KEV membership itself is
never an input. Without a model file, combined mode falls back to weighted.
"""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from ml.features import FEATURES, MODEL_PATH, to_matrix

from .attribution import attribute

logger = logging.getLogger("pipeline.risk")

W_CVSS, W_EPSS, W_EXPOSURE = 0.32, 0.48, 0.20
P_SATURATE = 0.5          # p_KEV at which the model component maxes out
MODEL_WEIGHT = 0.5
RISK_MODES = ("weighted", "combined")
DEFAULT_RISK_MODE = "weighted"


def risk_mode(mode: str | None = None) -> str:
    """Validated ranking mode: explicit argument, else $RISK_MODE, else 'weighted'."""
    value = (mode or os.environ.get("RISK_MODE") or DEFAULT_RISK_MODE).strip().lower()
    if value not in RISK_MODES:
        logger.warning("Unknown RISK_MODE %r; using %r", value, DEFAULT_RISK_MODE)
        return DEFAULT_RISK_MODE
    return value

# Services that should essentially never face the internet.
HIGH_EXPOSURE_PORTS = frozenset({
    21, 22, 23, 25, 110, 111, 135, 139, 143, 445, 1433, 1521, 2049, 2375, 2376, 3306,
    3389, 5432, 5900, 5984, 6379, 7001, 9042, 9200, 11211, 27017,
})
WEB_PORTS = frozenset({80, 443, 8000, 8008, 8080, 8443, 8888})


@lru_cache(maxsize=2)
def load_model(path: str | None = None):
    """Load the pickled sklearn pipeline once per process; None if unavailable."""
    import joblib

    model_path = Path(path or os.environ.get("KEV_MODEL_PATH") or MODEL_PATH)
    if not model_path.exists():
        logger.warning("KEV model not found at %s; risk_score = weighted_score", model_path)
        return None
    model = joblib.load(model_path)
    n = getattr(model, "n_features_in_", len(FEATURES))
    if not hasattr(model, "predict_proba") or n != len(FEATURES):
        raise ValueError(f"{model_path} is not a {len(FEATURES)}-feature classifier")
    return model


def port_exposure(ports: set[int] | list[int]) -> float:
    ports = set(ports)
    if ports & HIGH_EXPOSURE_PORTS:
        return 1.0
    if ports & WEB_PORTS:
        return 0.7
    return 0.5


def _eol(host: dict[str, Any]) -> bool:
    tags = host.get("tags") or []
    return "eol-product" in tags or "eol-os" in tags


def host_exposure(host: dict[str, Any] | None) -> float:
    """Exposure of a host's most exposed open port (used when a CVE cannot be attributed)."""
    if not host:
        return 0.5
    level = port_exposure(host.get("ports") or [])
    return min(1.0, level + 0.1) if _eol(host) else level


def service_exposure(vuln: dict[str, Any], ip: str, host: dict[str, Any] | None) -> tuple[float, dict[str, Any]]:
    """Exposure of the service a CVE sits on, on one host, plus the attribution behind it."""
    attr = attribute(ip, host, vuln.get("description"))
    if not host:
        return 0.5, attr.as_dict()
    level = port_exposure([attr.port]) if attr.port is not None else port_exposure(host.get("ports") or [])
    return (min(1.0, level + 0.1) if _eol(host) else level), attr.as_dict()


def predict_kev(vulns: list[dict[str, Any]], model=None) -> np.ndarray | None:
    model = model if model is not None else load_model()
    if model is None or not vulns:
        return None
    return model.predict_proba(to_matrix(vulns))[:, 1]


def _clip01(x: float | None) -> float:
    if x is None:
        return 0.0
    try:
        x = float(x)
    except (TypeError, ValueError):
        return 0.0
    return 0.0 if np.isnan(x) else min(1.0, max(0.0, x))


def score_vulnerabilities(vulns: list[dict[str, Any]], hosts: dict[str, dict[str, Any]],
                          model=None, mode: str | None = None) -> list[dict[str, Any]]:
    mode = risk_mode(mode)
    probs = predict_kev(vulns, model)
    for i, v in enumerate(vulns):
        cvss = _clip01((v.get("cvss_score") or 0) / 10.0)
        epss = _clip01(v.get("epss_score"))
        per_host = [service_exposure(v, ip, hosts.get(ip)) for ip in v.get("hosts") or []]
        exposure = max((e for e, _ in per_host), default=0.5)
        v["services"] = [a for _, a in per_host]

        parts = {
            "cvss": round(100 * W_CVSS * cvss, 2),
            "epss": round(100 * W_EPSS * epss, 2),
            "exposure": round(100 * W_EXPOSURE * exposure, 2),
        }
        weighted = sum(parts.values())
        v["weighted_score"] = round(weighted, 1)
        v["risk_mode"] = mode

        if probs is None:
            v["kev_probability"] = None
            v["combined_score"] = None
            v["risk_score"] = round(weighted, 1)
            v["risk_factors"] = {**parts, "model": None, "exposure_level": exposure}
            continue

        p = float(probs[i])
        model_score = 100 * min(1.0, p / P_SATURATE)
        v["kev_probability"] = round(p, 4)
        v["combined_score"] = round((1 - MODEL_WEIGHT) * weighted + MODEL_WEIGHT * model_score, 1)
        if mode == "weighted":
            v["risk_score"] = v["weighted_score"]
            v["risk_factors"] = {**parts, "model": None, "exposure_level": exposure}
            continue
        v["risk_score"] = v["combined_score"]
        v["risk_factors"] = {
            "cvss": round(parts["cvss"] * (1 - MODEL_WEIGHT), 2),
            "epss": round(parts["epss"] * (1 - MODEL_WEIGHT), 2),
            "exposure": round(parts["exposure"] * (1 - MODEL_WEIGHT), 2),
            "model": round(model_score * MODEL_WEIGHT, 2),
            "exposure_level": exposure,
        }
    return vulns
