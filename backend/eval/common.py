"""
Shared helpers for the evaluation scripts (objective 6 of the proposal).

* `load_scans()`      reads saved `POST /api/scan` payloads (eval/scans/*.json).
* tie-aware ranking metrics: many CVEs share a CVSS score, so a "top 10"
  computed with an arbitrary tie-break would favour whichever ranker happens
  to list KEV entries first. These functions return the *expected* value over
  all orderings of tied items instead, so every ranker is judged fairly.
* `Anonymiser`         replaces real organisation names with "Target A", ...
  in anything written to the report (proposal, section 3: real organisations
  are anonymised; only the public test sites are shown by name).
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parents[1]
DEFAULT_RESULTS = EVAL_DIR / "results"
DEFAULT_SCANS = EVAL_DIR / "scans"


# --------------------------------------------------------------------------- safety
def _allowed_roots() -> tuple[Path, ...]:
    roots = [REPO_ROOT, Path(tempfile.gettempdir()).resolve()]
    roots += [Path(r).resolve() for r in os.environ.get("EVAL_ALLOWED_ROOTS", "").split(os.pathsep) if r.strip()]
    return tuple(roots)


def safe_path(p: str | Path) -> Path:
    """
    Resolve a path given on the command line and refuse anything outside the
    project folder or the system temp folder (tests). The scripts read scans and
    write reports; they never need to touch the rest of the file system.
    Extra roots can be allowed with EVAL_ALLOWED_ROOTS (os.pathsep-separated).
    """
    resolved = Path(p).expanduser().resolve()
    for root in _allowed_roots():
        if resolved == root or resolved.is_relative_to(root):
            return resolved
    raise ValueError(f"{p} is outside the project and temp folders; refusing to use it "
                     "(set EVAL_ALLOWED_ROOTS to allow another folder)")


def utf8_stdout() -> None:
    """Print reports as UTF-8 even on a Windows console (cp1252 cannot show e.g. the delta sign)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def log_safe(value: Any, limit: int = 200) -> str:
    """Text from scan files, safe to put in a log line (no newlines or control characters)."""
    return _CONTROL.sub("?", str(value))[:limit]

# Public hosts provided for testing security tools (proposal, section 3).
PUBLIC_TEST_DOMAINS = frozenset({
    "nmap.org", "scanme.nmap.org", "vulnweb.com", "testphp.vulnweb.com",
    "testhtml5.vulnweb.com", "testasp.vulnweb.com", "testaspnet.vulnweb.com",
})


# --------------------------------------------------------------------------- scans
def load_scans(paths: Iterable[Path]) -> list[dict[str, Any]]:
    """
    Load scan payloads from files and/or directories (every *.json inside).
    Files that are not scan payloads (no `domain` + `vulnerabilities`) are skipped,
    so a results directory can be passed without filtering it first.
    """
    files: list[Path] = []
    for p in paths:
        p = safe_path(p)
        if p.is_dir():
            files.extend(sorted(p.glob("*.json")))
        elif p.exists():
            files.append(p)
        else:
            raise FileNotFoundError(p)
    scans = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and "domain" in data and "vulnerabilities" in data:
            data.setdefault("_source_file", f.name)
            scans.append(data)
    return scans


def pct(v: float | None, digits: int = 1) -> str:
    return "n/a" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v * 100:.{digits}f}%"


def num(v: float | None, digits: int = 3) -> str:
    return "n/a" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.{digits}f}"


# --------------------------------------------------------------------------- tie-aware ranking metrics
def _clean_scores(score: Sequence[float | None]) -> np.ndarray:
    if isinstance(score, np.ndarray) and score.dtype.kind == "f":
        s = score
    else:
        s = np.array([np.nan if v is None else float(v) for v in score], dtype=float)
    return np.where(np.isnan(s), -np.inf, s)  # missing scores rank last


def tie_groups(y: Sequence[int], score: Sequence[float | None]) -> list[tuple[int, int]]:
    """[(group_size, positives_in_group), ...] from the highest score down."""
    y = np.asarray(y, dtype=int)
    s = _clean_scores(score)
    if len(y) != len(s):
        raise ValueError("labels and scores differ in length")
    if not len(s):
        return []
    _, inverse = np.unique(s, return_inverse=True)       # ascending unique scores
    sizes = np.bincount(inverse)
    positives = np.bincount(inverse, weights=y).astype(int)
    return [(int(g), int(p)) for g, p in zip(sizes[::-1], positives[::-1])]


def expected_hits_at_k(y: Sequence[int], score: Sequence[float | None], k: int) -> float:
    """Expected number of positives in the top k when ties are broken uniformly at random."""
    taken, hits = 0, 0.0
    for size, pos in tie_groups(y, score):
        if taken >= k:
            break
        slots = min(size, k - taken)
        hits += pos * slots / size
        taken += slots
    return hits


def precision_at_k(y: Sequence[int], score: Sequence[float | None], k: int) -> float | None:
    k = min(k, len(y))
    return round(expected_hits_at_k(y, score, k) / k, 4) if k else None


def recall_at_k(y: Sequence[int], score: Sequence[float | None], k: int) -> float | None:
    total = int(np.sum(y))
    return round(expected_hits_at_k(y, score, min(k, len(y))) / total, 4) if total else None


def recall_at_fraction(y: Sequence[int], score: Sequence[float | None], frac: float) -> float | None:
    k = max(1, int(round(len(y) * frac)))
    return recall_at_k(y, score, k)


def expected_first_hit_rank(y: Sequence[int], score: Sequence[float | None]) -> float | None:
    """
    Expected 1-based rank of the first KEV CVE: "how far down the to-do list
    does a defender read before reaching one that is known to be exploited".
    Inside a tie group of size g with p positives the expected position of the
    first positive is (g + 1) / (p + 1).
    """
    before = 0
    for size, pos in tie_groups(y, score):
        if pos:
            return round(before + (size + 1) / (pos + 1), 2)
        before += size
    return None


def average_precision(y: Sequence[int], score: Sequence[float | None]) -> float | None:
    """
    Tie-aware average precision: the mean over positives of the expected
    precision at the positive's rank, computed per tie group (equivalent to
    sklearn's step-wise AP, which also treats a tie group as one threshold).
    """
    total = int(np.sum(y))
    if not total:
        return None
    ap, seen, hits = 0.0, 0, 0
    for size, pos in tie_groups(y, score):
        seen += size
        hits += pos
        ap += pos * (hits / seen)
    return round(ap / total, 4)


def roc_auc(y: Sequence[int], score: Sequence[float | None]) -> float | None:
    """Mann-Whitney AUC with ties counted as half; None if only one class is present."""
    y = np.asarray(y, dtype=int)
    s = _clean_scores(score)
    pos, neg = s[y == 1], s[y == 0]
    if not len(pos) or not len(neg):
        return None
    neg_sorted = np.sort(neg)
    lower = np.searchsorted(neg_sorted, pos, side="left")
    upper = np.searchsorted(neg_sorted, pos, side="right")
    wins = lower + 0.5 * (upper - lower)
    return round(float(wins.sum() / (len(pos) * len(neg))), 4)


def ranking_metrics(y: Sequence[int], score: Sequence[float | None], *, ks: Sequence[int] = (5, 10, 25)) -> dict[str, Any]:
    out: dict[str, Any] = {
        "average_precision": average_precision(y, score),
        "roc_auc": roc_auc(y, score),
        "first_kev_rank": expected_first_hit_rank(y, score),
        "recall_at_top_10pct": recall_at_fraction(y, score, 0.10),
        "recall_at_top_20pct": recall_at_fraction(y, score, 0.20),
    }
    for k in ks:
        out[f"precision_at_{k}"] = precision_at_k(y, score, k)
        out[f"recall_at_{k}"] = recall_at_k(y, score, k)
    return out


# --------------------------------------------------------------------------- anonymisation
@dataclass
class Anonymiser:
    """Stable 'Target A', 'Target B', ... labels for non-public domains."""

    public: frozenset[str] = PUBLIC_TEST_DOMAINS
    enabled: bool = True
    _names: dict[str, str] = field(default_factory=dict)

    def is_public(self, domain: str) -> bool:
        d = (domain or "").lower().rstrip(".")
        return any(d == p or d.endswith("." + p) for p in self.public)

    def __call__(self, domain: str) -> str:
        d = (domain or "").lower().rstrip(".")
        if not self.enabled or self.is_public(d):
            return d
        if d not in self._names:
            i = len(self._names)
            label = ""
            while True:
                label = chr(ord("A") + i % 26) + label
                i = i // 26 - 1
                if i < 0:
                    break
            self._names[d] = f"Target {label}"
        return self._names[d]

    def prime(self, domains: Iterable[str]) -> "Anonymiser":
        """Assign labels in sorted order so the mapping does not depend on file order."""
        for d in sorted({(x or "").lower().rstrip(".") for x in domains}):
            self(d)
        return self
