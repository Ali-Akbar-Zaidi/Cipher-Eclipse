"""
Evaluation metric 4: LLM hallucination rate of the executive summary.

What is measured
----------------
The LLM must return JSON (SUMMARY_SCHEMA). The validator (app/llm/validator.py)
extracts every CVE ID, IPv4 address and hostname it mentions, in list fields
and in free text, and checks each one against the data the scan collected. An
entity that is not in the scan, or an IP paired with a CVE that Shodan never
reported on it, is a hallucination.

  claim-level rate (micro)  unknown entities / entities checked, over all runs
  run-level rate (macro)    mean of the per-run rates
  runs with any hallucination
  outcome of the guard      accepted (clean) / sanitized (bad parts removed) /
                            rejected (template used instead)
  shown to the user         hallucinated entities left in the summary that the
                            dashboard actually displays, re-checked here
                            independently. The design target is zero.

Two sources of runs
-------------------
  collect   the summaries already stored in scan payloads (eval/scans/*.json).
            Each scan gives one LLM run (its raw validation report is kept in
            `summary.validation`, or `summary.llm_validation` when the LLM
            output was rejected and the template was shown instead).
  rerun     calls the LLM again N times per saved scan (needs LLM_API_KEY). The
            model is not deterministic, so repeated runs give a far better
            estimate than one run per target. Only the LLM API is contacted;
            the targets are not touched.

Usage (from backend/)
---------------------
    python -m eval.llm_hallucination collect --scans eval/scans/
    LLM_API_KEY=... python -m eval.llm_hallucination rerun --scans eval/scans/ --repeats 5
    python -m eval.llm_hallucination score            # re-aggregate saved runs

Outputs: eval/results/llm_runs.jsonl (one line per run) and
         eval/results/llm_hallucination.{json,md}
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import datetime as dt
import json
import logging
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Awaitable, Callable

from app.llm.validator import EvidenceIndex, validate_summary

from .common import DEFAULT_RESULTS, DEFAULT_SCANS, Anonymiser, load_scans, num, pct

logger = logging.getLogger("eval.llm")

RUNS_FILE = "llm_runs.jsonl"
SUMMARY_KEYS = ("headline", "overall_risk", "executive_summary", "key_findings", "recommendations", "limitations")


# --------------------------------------------------------------------------- run records
def _record(domain: str, source: str, report: dict[str, Any] | None, *, generator: str | None = None,
            model: str | None = None, shown_unknown: int | None = None, error: str | None = None,
            latency: float | None = None) -> dict[str, Any]:
    report = report or {}
    unknown = report.get("unknown_entities") or []
    return {
        "domain": domain,
        "source": source,
        "model": model,
        "generator_shown": generator,
        "status": report.get("status") if report else None,
        "entities_checked": int(report.get("entities_checked") or 0),
        "unknown": len(unknown),
        "unknown_by_type": dict(Counter(u.get("type", "?") for u in unknown)),
        "unknown_entities": unknown,
        "removed_items": len(report.get("removed_items") or []),
        "rate": report.get("hallucination_rate"),
        "reasons": report.get("reasons") or [],
        "shown_unknown": shown_unknown,
        "error": error,
        "latency_seconds": latency,
    }


def shown_unknowns(scan: dict[str, Any], summary: dict[str, Any] | None) -> int | None:
    """
    Independent re-check of what the user actually sees: validate the displayed
    summary against the scan again. Returns the number of unknown entities left
    (None if there is no summary to check).
    """
    if not summary or any(k not in summary for k in SUMMARY_KEYS):
        return None
    payload = {k: copy.deepcopy(summary[k]) for k in SUMMARY_KEYS}
    res = validate_summary(payload, EvidenceIndex.from_scan(scan))
    if res.status == "rejected" and not res.unknown:
        return None  # schema problem, not a grounding problem
    return len(res.unknown)


def collect_from_scan(scan: dict[str, Any]) -> dict[str, Any] | None:
    """The LLM run stored in one scan payload, or None if the LLM was not used."""
    summary = scan.get("summary") or {}
    generator = summary.get("generator")
    if summary.get("llm_attempts"):
        # A corrective retry happened: score the model's FIRST answer, i.e. the raw
        # hallucination rate before the guard's feedback.
        report = summary["llm_attempts"][0]
    elif generator == "llm":
        report = summary.get("validation")
    else:
        report = summary.get("llm_validation")  # set only when the LLM answered but was rejected
    if not report:
        return None
    return _record(scan.get("domain", "?"), "scan", report, generator=generator, model=summary.get("model"),
                   shown_unknown=shown_unknowns(scan, summary))


LLMCall = Callable[[dict[str, Any]], Awaitable[tuple[dict[str, Any], str]]]


async def rerun_scan(scan: dict[str, Any], repeats: int, *, call: LLMCall | None = None,
                     pause: float = 0.0) -> list[dict[str, Any]]:
    """Ask the LLM for the summary `repeats` times and validate every answer."""
    from app.llm.summary import LLMUnavailable, build_context, call_llm

    call = call or call_llm
    evidence = EvidenceIndex.from_scan(scan)
    context = build_context(scan)
    domain = scan.get("domain", "?")
    runs = []
    for i in range(repeats):
        t0 = time.perf_counter()
        try:
            raw, model = await call(context)
        except LLMUnavailable as exc:
            runs.append(_record(domain, "rerun", None, error=str(exc),
                                latency=round(time.perf_counter() - t0, 2)))
            logger.warning("[%s] run %d: %s", domain, i + 1, exc)
            if "key" in str(exc).lower():
                break  # no point repeating without a working key
            continue
        latency = round(time.perf_counter() - t0, 2)
        res = validate_summary(raw, evidence)
        shown = len(validate_summary(res.summary, evidence).unknown) if res.summary else None
        runs.append(_record(domain, "rerun", res.report(), model=model,
                            generator="llm" if res.summary else "template",
                            shown_unknown=shown, latency=latency))
        logger.info("[%s] run %d: %s, %d/%d unknown", domain, i + 1, res.status,
                    len(res.unknown), res.entities_checked)
        if pause and i + 1 < repeats:
            await asyncio.sleep(pause)
    return runs


# --------------------------------------------------------------------------- aggregation
def aggregate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    answered = [r for r in runs if not r.get("error")]
    graded = [r for r in answered if r["entities_checked"] > 0]
    checked = sum(r["entities_checked"] for r in graded)
    unknown = sum(r["unknown"] for r in graded)
    rates = [r["unknown"] / r["entities_checked"] for r in graded]
    by_type: Counter[str] = Counter()
    for r in answered:
        by_type.update(r.get("unknown_by_type") or {})
    statuses = Counter(r.get("status") or "unknown" for r in answered)
    shown = [r["shown_unknown"] for r in answered if r.get("shown_unknown") is not None]
    latencies = [r["latency_seconds"] for r in answered if r.get("latency_seconds") is not None]

    per_domain: dict[str, dict[str, Any]] = {}
    for d in sorted({r["domain"] for r in runs}):
        rs = [r for r in graded if r["domain"] == d]
        c = sum(r["entities_checked"] for r in rs)
        u = sum(r["unknown"] for r in rs)
        per_domain[d] = {
            "runs": sum(1 for r in runs if r["domain"] == d),
            "graded_runs": len(rs),
            "entities_checked": c,
            "unknown": u,
            "rate": round(u / c, 4) if c else None,
            "runs_with_hallucination": sum(1 for r in rs if r["unknown"]),
        }

    return {
        "runs": len(runs),
        "answered": len(answered),
        "errors": len(runs) - len(answered),
        "error_messages": dict(Counter(r["error"] for r in runs if r.get("error"))),
        "graded_runs": len(graded),
        "entities_checked": checked,
        "unknown_entities": unknown,
        "micro_rate": round(unknown / checked, 4) if checked else None,
        "macro_rate": round(statistics.fmean(rates), 4) if rates else None,
        "median_rate": round(statistics.median(rates), 4) if rates else None,
        "max_rate": round(max(rates), 4) if rates else None,
        "runs_with_hallucination": sum(1 for r in graded if r["unknown"]),
        "share_runs_with_hallucination": round(sum(1 for r in graded if r["unknown"]) / len(graded), 4)
        if graded else None,
        "unknown_by_type": dict(sorted(by_type.items())),
        "guard_outcome": dict(sorted(statuses.items())),
        "shown_to_user": {"checked_summaries": len(shown), "unknown_entities": sum(shown)},
        "latency_seconds": {"mean": round(statistics.fmean(latencies), 2), "max": max(latencies)}
        if latencies else None,
        "models": dict(Counter(r["model"] for r in answered if r.get("model"))),
        "per_domain": per_domain,
    }


def render_markdown(summary: dict[str, Any], anon: Anonymiser, stamp: str) -> str:
    s = summary
    lines = [f"# LLM hallucination rate ({stamp})", ""]
    if not s["graded_runs"]:
        lines += ["No LLM runs with checkable entities were found. Run the scans with an LLM key, or use "
                  "`python -m eval.llm_hallucination rerun`.", ""]
    shown = s["shown_to_user"]
    lines += [
        f"- LLM runs: {s['runs']} ({s['answered']} answered, {s['errors']} failed); "
        f"models: {', '.join(f'{m} ({n})' for m, n in s['models'].items()) or 'n/a'}",
        f"- Entities checked (CVE IDs, IPs, hostnames): {s['entities_checked']}",
        f"- **Claim-level hallucination rate: {pct(s['micro_rate'], 2)}** "
        f"({s['unknown_entities']} unknown of {s['entities_checked']})",
        f"- Per-run rate: mean {pct(s['macro_rate'], 2)}, median {pct(s['median_rate'], 2)}, "
        f"worst {pct(s['max_rate'], 2)}",
        f"- Runs with at least one hallucinated entity: {s['runs_with_hallucination']} of {s['graded_runs']} "
        f"({pct(s['share_runs_with_hallucination'])})",
        f"- Guard outcome: " + (", ".join(f"{k} {v}" for k, v in s["guard_outcome"].items()) or "n/a"),
        f"- **Hallucinated entities in summaries shown to the user: {shown['unknown_entities']}** "
        f"(independent re-check of {shown['checked_summaries']} displayed summaries)",
    ]
    if s["unknown_by_type"]:
        lines.append("- Unknown entities by type: " + ", ".join(f"{k} {v}" for k, v in s["unknown_by_type"].items()))
    if s["latency_seconds"]:
        lines.append(f"- LLM latency per summary: mean {s['latency_seconds']['mean']}s, "
                     f"max {s['latency_seconds']['max']}s")
    if s["error_messages"]:
        lines.append("- Failures: " + "; ".join(f"{k} ({v})" for k, v in s["error_messages"].items()))
    lines += ["", "| Target | Runs | Entities checked | Unknown | Rate | Runs with hallucination |",
              "|---|---:|---:|---:|---:|---:|"]
    for d, r in s["per_domain"].items():
        lines.append(f"| {anon(d)} | {r['runs']} | {r['entities_checked']} | {r['unknown']} | "
                     f"{pct(r['rate'], 2)} | {r['runs_with_hallucination']} |")
    lines += ["", "Rate = unknown / checked, where an entity is unknown if it is not in the scan data "
              "(or an IP is paired with a CVE that Shodan never reported on it)."]
    return "\n".join(lines) + "\n"


def write_reports(runs: list[dict[str, Any]], out_dir: Path, anon: Anonymiser) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    anon.prime(r["domain"] for r in runs)
    summary = aggregate(runs)
    public = copy.deepcopy(summary)
    public["per_domain"] = {anon(d): v for d, v in summary["per_domain"].items()}
    (out_dir / "llm_hallucination.json").write_text(json.dumps({"generated_at": stamp, **public}, indent=2),
                                                    encoding="utf-8")
    (out_dir / "llm_hallucination.md").write_text(render_markdown(summary, anon, stamp), encoding="utf-8")
    return summary


def read_runs(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def append_runs(path: Path, runs: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for r in runs:
            fh.write(json.dumps(r) + "\n")


# --------------------------------------------------------------------------- CLI
async def amain(args: argparse.Namespace) -> int:
    runs_path = args.out_dir / RUNS_FILE
    if args.cmd in ("collect", "rerun"):
        scans = load_scans(args.scans or [DEFAULT_SCANS])
        if not scans:
            print("error: no scan payloads found", file=sys.stderr)
            return 1
        new: list[dict[str, Any]] = []
        if args.cmd == "collect":
            for scan in scans:
                rec = collect_from_scan(scan)
                if rec is None:
                    logger.info("[%s] summary was not produced by the LLM; skipped", scan.get("domain"))
                else:
                    new.append(rec)
            # Stored runs are re-collected every time: drop older 'scan' records first.
            kept = [r for r in read_runs(runs_path) if r.get("source") != "scan"]
            runs_path.parent.mkdir(parents=True, exist_ok=True)
            runs_path.write_text("", encoding="utf-8")
            append_runs(runs_path, kept + new)
        else:
            for scan in scans:
                runs = await rerun_scan(scan, args.repeats, pause=args.pause)
                append_runs(runs_path, runs)  # write as we go: LLM calls cost money
                new.extend(runs)
                if runs and all(r.get("error") and "key" in r["error"].lower() for r in runs):
                    print(f"error: {runs[0]['error']}", file=sys.stderr)
                    return 1
        logger.info("%d new run records", len(new))

    runs = read_runs(runs_path)
    if not runs:
        print(f"error: no runs in {runs_path}; use 'collect' or 'rerun' first", file=sys.stderr)
        return 1
    write_reports(runs, args.out_dir, Anonymiser(enabled=not args.no_anonymise))
    print((args.out_dir / "llm_hallucination.md").read_text(encoding="utf-8"))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Hallucination rate of the LLM executive summary.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, help_ in (("collect", "Use the LLM runs stored in scan payloads"),
                        ("rerun", "Call the LLM again N times per saved scan (needs LLM_API_KEY)"),
                        ("score", "Re-aggregate the runs already saved")):
        sp = sub.add_parser(name, help=help_)
        if name != "score":
            sp.add_argument("--scans", type=Path, nargs="*", help=f"Scan JSON files/dirs (default {DEFAULT_SCANS})")
        if name == "rerun":
            sp.add_argument("--repeats", type=int, default=3)
            sp.add_argument("--pause", type=float, default=1.0, help="Seconds between LLM calls")
        sp.add_argument("--out-dir", type=Path, default=DEFAULT_RESULTS)
        sp.add_argument("--no-anonymise", action="store_true")
        sp.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    return asyncio.run(amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
