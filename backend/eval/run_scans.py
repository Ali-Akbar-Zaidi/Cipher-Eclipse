"""
Evaluation runner: scan every authorised target, keep the payloads, time each stage.

This produces the inputs for the other evaluation scripts and measures the
proposal's "run time per domain":

    eval/scans/<domain>.json          full POST /api/scan payload (latest successful run)
    eval/results/runtime.{json,md}    per-stage timings, per domain and overall

Two ways to run a scan
----------------------
  in-process (default)  imports app.scan.run_scan; needs the backend dependencies
                        and the local vulnerabilities.db (VULNDB_PATH)
  --api URL             POSTs to a running backend, e.g. http://localhost:8000
                        (`docker compose up`), using only the standard library

Scope: run this only on the targets the proposal allows (public test hosts and
bug-bounty / VDP domains that permit OSINT research), listed in eval/targets.txt.
Everything is passive: crt.sh, public DNS resolvers, Shodan InternetDB and the
LLM API. No packet is sent to the targets themselves.

Usage (from backend/)
---------------------
    python -m eval.run_scans --targets-file eval/targets.txt
    python -m eval.run_scans nmap.org vulnweb.com --repeats 3 --pause 20
    python -m eval.run_scans --targets-file eval/targets.txt --api http://localhost:8000 --no-llm
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import logging
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Awaitable, Callable

from .common import DEFAULT_RESULTS, DEFAULT_SCANS, EVAL_DIR, Anonymiser, safe_path

logger = logging.getLogger("eval.run_scans")

STAGES = ("ingestion", "cdn_filter", "internetdb", "vulndb", "risk_scoring", "summary", "total")

ScanFn = Callable[[str], Awaitable[dict[str, Any]]]


# --------------------------------------------------------------------------- scanners
def make_api_scanner(base_url: str, *, use_llm: bool, timeout: float) -> ScanFn:
    url = base_url.rstrip("/") + "/api/scan"

    def _post(domain: str) -> dict[str, Any]:
        body = json.dumps({"domain": domain, "include_summary": True, "use_llm": use_llm}).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc

    async def scan(domain: str) -> dict[str, Any]:
        return await asyncio.to_thread(_post, domain)

    return scan


def make_inprocess_scanner(*, use_llm: bool, db_path: str | None) -> tuple[ScanFn, Callable[[], Awaitable[None]]]:
    import aiohttp

    from app.scan import run_scan
    from ingestion.pipeline import USER_AGENT
    from vulndb import VulnDB

    state: dict[str, Any] = {}
    vulndb = VulnDB(db_path or os.environ.get("VULNDB_PATH", "data/vulnerabilities.db"))

    async def scan(domain: str) -> dict[str, Any]:
        if "session" not in state:
            state["session"] = aiohttp.ClientSession(headers={"User-Agent": USER_AGENT})
        return await run_scan(domain, session=state["session"], vulndb=vulndb,
                              include_summary=True, use_llm=use_llm)

    async def close() -> None:
        if "session" in state:
            await state["session"].close()

    return scan, close


# --------------------------------------------------------------------------- core
def load_targets(targets: list[str], targets_file: Path | None) -> list[str]:
    out = list(targets)
    if targets_file:
        for line in safe_path(targets_file).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
    return list(dict.fromkeys(t.strip().lower() for t in out if t.strip()))


async def run_targets(targets: list[str], scan: ScanFn, *, repeats: int = 1, pause: float = 0.0,
                      scans_dir: Path | None = None) -> list[dict[str, Any]]:
    """Run every target `repeats` times; one record per attempt (failures included)."""
    records: list[dict[str, Any]] = []
    first = True
    for domain in targets:
        for attempt in range(1, repeats + 1):
            if not first and pause:
                await asyncio.sleep(pause)  # be gentle with crt.sh's free service
            first = False
            t0 = time.perf_counter()
            try:
                result = await scan(domain)
            except Exception as exc:  # one failing target must not lose the rest
                wall = round(time.perf_counter() - t0, 3)
                logger.error("[%s] attempt %d failed after %.1fs: %s", domain, attempt, wall, exc)
                records.append({"domain": domain, "attempt": attempt, "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"[:300], "wall_seconds": wall})
                continue
            wall = round(time.perf_counter() - t0, 3)
            stats = result.get("stats") or {}
            summary = result.get("summary") or {}
            records.append({
                "domain": domain,
                "attempt": attempt,
                "ok": True,
                "scan_id": result.get("scan_id"),
                "wall_seconds": wall,
                "timings": result.get("timings") or {},
                "subdomains": stats.get("subdomains"),
                "unique_ips": stats.get("unique_ips"),
                "vulnerabilities": stats.get("vulnerabilities"),
                "summary_generator": summary.get("generator"),
                "warnings": len(result.get("warnings") or []),
            })
            logger.info("[%s] attempt %d: %.1fs, %s subdomains, %s IPs, %s CVEs", domain, attempt, wall,
                        stats.get("subdomains"), stats.get("unique_ips"), stats.get("vulnerabilities"))
            if scans_dir is not None:
                scans_dir = safe_path(scans_dir)
                scans_dir.mkdir(parents=True, exist_ok=True)
                (scans_dir / f"{domain}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return records


def _stat(xs: list[float]) -> dict[str, float] | None:
    if not xs:
        return None
    return {"mean": round(statistics.fmean(xs), 2), "median": round(statistics.median(xs), 2),
            "min": round(min(xs), 2), "max": round(max(xs), 2), "n": len(xs)}


def aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [r for r in records if r["ok"]]
    per_domain: dict[str, dict[str, Any]] = {}
    for d in dict.fromkeys(r["domain"] for r in records):
        rs = [r for r in ok if r["domain"] == d]
        per_domain[d] = {
            "attempts": sum(1 for r in records if r["domain"] == d),
            "succeeded": len(rs),
            "total_seconds": _stat([r["timings"].get("total", r["wall_seconds"]) for r in rs]),
            "stages": {s: _stat([r["timings"][s] for r in rs if s in r["timings"]]) for s in STAGES},
            "subdomains": rs[-1]["subdomains"] if rs else None,
            "unique_ips": rs[-1]["unique_ips"] if rs else None,
            "vulnerabilities": rs[-1]["vulnerabilities"] if rs else None,
        }
    stage_share: dict[str, float] = {}
    totals = sum(r["timings"].get("total", 0) for r in ok)
    if totals:
        for s in STAGES[:-1]:
            stage_share[s] = round(sum(r["timings"].get(s, 0) for r in ok) / totals, 4)
    return {
        "attempts": len(records),
        "succeeded": len(ok),
        "failed": len(records) - len(ok),
        "failures": [{"domain": r["domain"], "attempt": r["attempt"], "error": r["error"]}
                     for r in records if not r["ok"]],
        "total_seconds": _stat([r["timings"].get("total", r["wall_seconds"]) for r in ok]),
        "stages": {s: _stat([r["timings"][s] for r in ok if s in r["timings"]]) for s in STAGES},
        "stage_share_of_total": stage_share,
        "per_domain": per_domain,
    }


def render_markdown(summary: dict[str, Any], anon: Anonymiser, stamp: str) -> str:
    def cell(st: dict[str, float] | None) -> str:
        return "n/a" if not st else f"{st['mean']:.1f}s" + (f" (±{st['max'] - st['min']:.1f})" if st["n"] > 1 else "")

    lines = [f"# Run time per domain ({stamp})", "",
             f"{summary['succeeded']} of {summary['attempts']} scans succeeded.", ""]
    tot = summary["total_seconds"]
    if tot:
        lines += [f"**Mean end-to-end scan time: {tot['mean']:.1f}s** (median {tot['median']:.1f}s, "
                  f"range {tot['min']:.1f}–{tot['max']:.1f}s, {tot['n']} scans)", ""]
    shown = [s for s in STAGES if s != "total"]
    lines += ["| Target | Subdomains | IPs | CVEs | Runs | " + " | ".join(shown) + " | Total |",
              "|---|---:|---:|---:|---:|" + "---:|" * (len(shown) + 1)]
    for d, r in summary["per_domain"].items():
        lines.append(f"| {anon(d)} | {r['subdomains'] if r['subdomains'] is not None else 'n/a'} | "
                     f"{r['unique_ips'] if r['unique_ips'] is not None else 'n/a'} | "
                     f"{r['vulnerabilities'] if r['vulnerabilities'] is not None else 'n/a'} | "
                     f"{r['succeeded']}/{r['attempts']} | "
                     + " | ".join(cell(r["stages"].get(s)) for s in shown) + f" | {cell(r['total_seconds'])} |")
    if summary["stage_share_of_total"]:
        lines += ["", "Share of total time by stage: " + ", ".join(
            f"{s} {v * 100:.0f}%" for s, v in summary["stage_share_of_total"].items() if v)]
    if summary["failures"]:
        lines += ["", "Failed attempts:", ""]
        lines += [f"- {anon(f['domain'])} (attempt {f['attempt']}): {f['error']}" for f in summary["failures"]]
    return "\n".join(lines) + "\n"


def write_reports(records: list[dict[str, Any]], out_dir: Path, anon: Anonymiser) -> dict[str, Any]:
    out_dir = safe_path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    anon.prime(r["domain"] for r in records)
    summary = aggregate(records)
    public = json.loads(json.dumps(summary))
    public["per_domain"] = {anon(d): v for d, v in summary["per_domain"].items()}
    for f in public["failures"]:
        f["domain"] = anon(f["domain"])
    (out_dir / "runtime.json").write_text(json.dumps({"generated_at": stamp, **public}, indent=2), encoding="utf-8")
    (out_dir / "runtime.md").write_text(render_markdown(summary, anon, stamp), encoding="utf-8")
    return summary


# --------------------------------------------------------------------------- CLI
async def amain(args: argparse.Namespace) -> int:
    targets = load_targets(args.targets, args.targets_file)
    if not targets:
        print("error: no targets (pass domains or --targets-file)", file=sys.stderr)
        return 1
    print("Scanning (passive sources only): " + ", ".join(targets), file=sys.stderr)
    print("Only scan public test hosts and domains whose disclosure programme permits OSINT research.",
          file=sys.stderr)
    close = None
    if args.api:
        scan = make_api_scanner(args.api, use_llm=not args.no_llm, timeout=args.timeout)
    else:
        scan, close = make_inprocess_scanner(use_llm=not args.no_llm, db_path=args.db)
    try:
        records = await run_targets(targets, scan, repeats=args.repeats, pause=args.pause,
                                    scans_dir=args.scans_dir)
    finally:
        if close:
            await close()
    write_reports(records, args.out_dir, Anonymiser(enabled=not args.no_anonymise))
    print((args.out_dir / "runtime.md").read_text(encoding="utf-8"))
    return 0 if any(r["ok"] for r in records) else 1


def main(argv: list[str] | None = None) -> int:
    from .common import utf8_stdout
    utf8_stdout()
    p = argparse.ArgumentParser(description="Scan evaluation targets, save payloads and time each stage.")
    p.add_argument("targets", nargs="*")
    p.add_argument("--targets-file", type=Path, help=f"e.g. {EVAL_DIR / 'targets.txt'}")
    p.add_argument("--api", help="Base URL of a running backend (default: run the pipeline in-process)")
    p.add_argument("--db", help="vulnerabilities.db for in-process runs (default $VULNDB_PATH)")
    p.add_argument("--no-llm", action="store_true", help="Use the template summary instead of the LLM")
    p.add_argument("--repeats", type=int, default=1, help="Scans per target (for timing variance)")
    p.add_argument("--pause", type=float, default=10.0, help="Seconds between scans (crt.sh is a free service)")
    p.add_argument("--timeout", type=float, default=300.0, help="HTTP timeout with --api")
    p.add_argument("--scans-dir", type=Path, default=DEFAULT_SCANS)
    p.add_argument("--out-dir", type=Path, default=DEFAULT_RESULTS)
    p.add_argument("--no-anonymise", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    return asyncio.run(amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
