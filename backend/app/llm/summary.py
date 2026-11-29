"""
Executive risk summary: LLM call with a forced JSON schema, then validation.

Flow
  1. build_context()  - compact, factual JSON of the scan (top CVEs by risk,
                         affected hosts, exposure stats). This is the ONLY thing
                         the model sees, and the validator checks against the
                         full scan, which is a superset of it.
  2. call_llm()       - Claude Messages API with `output_config.format`
                         (json_schema), so the reply is guaranteed to parse
                         into SUMMARY_SCHEMA rather than conversational text.
                         LLM_PROVIDER=gemini|groq|openrouter|openai (free tiers
                         exist) uses the OpenAI-compatible API instead, with
                         strict json_schema output where supported.
  3. validate_summary() strips or rejects anything not in the hard data.
  4. If the answer had to be sanitised or was rejected, ONE corrective retry
     tells the model which entities were not found; the better attempt wins.
  5. If there is no API key, the call fails, the model refuses, or the
     validator rejects both attempts, a deterministic template summary built
     straight from the data is used instead (it passes the same validator).
"""

from __future__ import annotations

import json
import logging
from typing import Any

from ..config import settings
from .validator import PRIORITIES, SEVERITIES, EvidenceIndex, ValidationResult, validate_summary

logger = logging.getLogger("cipher.llm")

MAX_CONTEXT_CVES = 25
MAX_CONTEXT_HOSTS = 40

_STR_LIST = {"type": "array", "items": {"type": "string"}}

SUMMARY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["headline", "overall_risk", "executive_summary", "key_findings", "recommendations", "limitations"],
    "properties": {
        "headline": {"type": "string"},
        "overall_risk": {"type": "string", "enum": list(SEVERITIES)},
        "executive_summary": {"type": "string"},
        "key_findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["title", "detail", "severity", "cve_ids", "hosts", "ips"],
                "properties": {
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "severity": {"type": "string", "enum": list(SEVERITIES)},
                    "cve_ids": _STR_LIST,
                    "hosts": _STR_LIST,
                    "ips": _STR_LIST,
                },
            },
        },
        "recommendations": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["action", "priority", "cve_ids", "hosts", "ips"],
                "properties": {
                    "action": {"type": "string"},
                    "priority": {"type": "string", "enum": list(PRIORITIES)},
                    "cve_ids": _STR_LIST,
                    "hosts": _STR_LIST,
                    "ips": _STR_LIST,
                },
            },
        },
        "limitations": _STR_LIST,
    },
}

SYSTEM_PROMPT = """\
You write the executive risk summary for Cipher Eclipse, a passive external attack-surface \
mapping tool used by defenders. The reader is a security manager deciding what to fix first.

Ground rules:
- The scan data in the user message is the only source of truth. Mention a CVE ID, IP address \
or hostname only if it appears in that data, spelled exactly as given. Every mention is checked \
automatically against the data, and findings that cite anything else are deleted.
- When you list cve_ids, hosts or ips on a finding or recommendation, list only entities from \
the data that the finding is actually about. Only pair an IP with a CVE if the data shows that \
CVE on that IP.
- Rank by the provided risk_score and kev_probability, not by CVSS alone. A high-CVSS CVE with \
a tiny EPSS is usually less urgent than a medium-CVSS CVE that is likely to be exploited.
- The CVEs come from Shodan InternetDB version matching, so they are potential, not confirmed: \
say so where it matters, and note that distribution back-ports can make some of them false positives.
- Hosts marked origin_hidden sit behind a CDN or a shared hosting platform; their real servers were \
not assessed. Take scan_warnings into account; they explain such cases.
- Write plain English for a non-specialist: 3 to 6 key findings, 3 to 6 concrete recommendations, \
an executive_summary of at most 120 words, and a one-sentence headline.
- If the scan found nothing exploitable, say that plainly and keep overall_risk low or informational.
- Read data_coverage before concluding anything from an absence. An IP in \
ips_without_internetdb_data has NO record in Shodan InternetDB: its open ports, software and CVEs \
are UNKNOWN, not zero. Never say such a host has "no open ports" or "no vulnerabilities", and never \
call the security posture strong, secure or clean because nothing was found. Say that passive \
coverage was limited and recommend an authorised active assessment to confirm.
- If the data has previous_attempt_feedback, your last answer cited the entities listed there, which \
are not in the scan data. Do not mention them again; everything else in the rules still applies."""


# --------------------------------------------------------------------------- context
def build_context(scan: dict[str, Any]) -> dict[str, Any]:
    vulns = sorted(scan.get("vulnerabilities") or [], key=lambda v: v.get("risk_score") or 0, reverse=True)
    top = vulns[:MAX_CONTEXT_CVES]
    cited_ips = {ip for v in top for ip in v.get("hosts") or []}
    hosts = [h for h in scan.get("hosts") or [] if h["ip"] in cited_ips or h.get("ports")]
    hosts.sort(key=lambda h: (h["ip"] not in cited_ips, -(h.get("max_risk") or 0)))
    return {
        "target_domain": scan.get("domain"),
        "stats": scan.get("stats"),
        "top_vulnerabilities": [
            {
                "cve_id": v["cve_id"],
                "risk_score": v.get("risk_score"),
                "kev_probability": v.get("kev_probability"),
                "cvss_score": v.get("cvss_score"),
                "epss_score": v.get("epss_score"),
                "severity": v.get("severity"),
                "affected_ips": v.get("hosts"),
                "description": (v.get("description") or "")[:300],
            }
            for v in top
        ],
        "hosts": [
            {
                "ip": h["ip"],
                "subdomains": (h.get("subdomains") or [])[:10],
                "open_ports": h.get("ports"),
                "software_cpes": (h.get("cpes") or [])[:10],
                "cve_count": len(h.get("cves") or []),
                "origin_hidden": h.get("origin_hidden", False),
                "cdn": h.get("cdn"),
            }
            for h in hosts[:MAX_CONTEXT_HOSTS]
        ],
        "more_vulnerabilities_not_shown": max(0, len(vulns) - len(top)),
        "data_coverage": coverage(scan),
        "scan_warnings": (scan.get("warnings") or [])[:5],
    }


def _has_data(host: dict[str, Any]) -> bool:
    """InternetDB returned a record for this IP (older payloads without the flag: it had ports or CVEs)."""
    flag = host.get("internetdb")
    return bool(flag) if flag is not None else bool(host.get("ports") or host.get("cves"))


def coverage(scan: dict[str, Any]) -> dict[str, Any]:
    """What the passive sources could and could not see. No data is not the same as no exposure."""
    scannable = [h for h in scan.get("hosts") or [] if not h.get("origin_hidden")]
    missing = sorted(h["ip"] for h in scannable if not _has_data(h))
    stats = scan.get("stats") or {}
    return {
        "ips_scanned": len(scannable),
        "ips_with_internetdb_data": len(scannable) - len(missing),
        "ips_without_internetdb_data": missing[:MAX_CONTEXT_HOSTS],
        "certificates_seen": stats.get("certificates_seen"),
        "meaning": "Shodan InternetDB had no record for the IPs in ips_without_internetdb_data, so their "
                   "ports, software and CVEs are unknown, not absent. Passive sources only show what has "
                   "already been indexed publicly.",
    }


def coverage_limitation(scan: dict[str, Any]) -> str | None:
    """A fixed limitation sentence when some scanned IPs had no InternetDB data, else None."""
    cov = coverage(scan)
    n_missing = cov["ips_scanned"] - cov["ips_with_internetdb_data"]
    if not n_missing:
        return None
    total = cov["ips_scanned"]
    if n_missing < total:
        which = f"{n_missing} of the {total} scanned IP addresses"
    elif total == 1:
        which = "the one scanned IP address"
    else:
        which = f"any of the {total} scanned IP addresses"
    return (f"Shodan InternetDB had no data for {which}, so the open "
            "ports, software and CVEs are unknown, not absent. A clean result here does not mean the hosts "
            "are secure; confirm with an authorised active scan.")


def _with_coverage_limitation(summary: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    """Always state the coverage gap, whatever the model wrote (deterministic guard)."""
    platform = next((h.get("cdn") for h in scan.get("hosts") or [] if h.get("cdn_detection") == "platform-domain"), None)
    if platform:
        note = (f"The site is hosted on {platform}'s shared platform, whose IP addresses serve many other sites; "
                "they were not assessed, so this scan says nothing about the site's own software.")
        if note not in summary.get("limitations", []):
            summary = {**summary, "limitations": [note, *summary.get("limitations", [])]}
    text = coverage_limitation(scan)
    if not text:
        return summary
    # Drop the model's own restatement of the same gap so the box does not say it twice.
    others = [x for x in summary.get("limitations", [])
              if x != text and not ("internetdb" in x.lower() and ("no record" in x.lower() or "no data" in x.lower()))]
    return {**summary, "limitations": [text, *others]}


# --------------------------------------------------------------------------- LLM
# Models that accept server-side refusal fallbacks.
_FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-1", "claude-fable-5-2"}


class LLMUnavailable(RuntimeError):
    pass


def _user_message(context: dict[str, Any]) -> str:
    return ("Scan data (JSON):\n" + json.dumps(context, indent=1, sort_keys=True)
            + "\n\nWrite the executive risk summary for this scan.")


async def call_llm(context: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Return (parsed JSON summary, model that answered). Raises LLMUnavailable."""
    if not settings.llm_api_key:
        raise LLMUnavailable("no LLM_API_KEY configured")
    if not settings.llm_model:
        raise LLMUnavailable(f"set LLM_MODEL for provider {settings.llm_provider}")
    if settings.llm_provider != "anthropic":
        return await _call_openai_compatible(context)
    return await _call_anthropic(context)


def _parse_json(text: str | None) -> dict[str, Any]:
    text = (text or "").strip()
    if text.startswith("```"):  # some models wrap JSON in a code fence despite JSON mode
        text = text.split("\n", 1)[1] if "\n" in text else ""
        text = text.rsplit("```", 1)[0]
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMUnavailable("model returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise LLMUnavailable("model returned JSON that is not an object")
    return data


async def _call_openai_compatible(context: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """
    Gemini, Groq, OpenRouter, OpenAI and other OpenAI-compatible chat-completions APIs.
    Asks for strict json_schema output; if the model or provider does not support it
    (HTTP 400), retries once in plain JSON mode with the schema in the prompt. Either
    way the answer then goes through the same validator as Claude's.
    """
    import aiohttp

    url = f"{settings.llm_base_url}/chat/completions"
    headers = {"Authorization": f"Bearer {settings.llm_api_key}", "Content-Type": "application/json"}
    base = {
        "model": settings.llm_model,
        "max_tokens": 16000,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": _user_message(context)}],
    }
    strict = {**base, "response_format": {"type": "json_schema", "json_schema": {
        "name": "executive_summary", "strict": True, "schema": SUMMARY_SCHEMA}}}
    plain = {**base, "response_format": {"type": "json_object"}, "messages": [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\nReply with one JSON object that matches this JSON "
                                                      "schema exactly:\n" + json.dumps(SUMMARY_SCHEMA)},
        {"role": "user", "content": _user_message(context)}]}

    models = [settings.llm_model] + [m for m in settings.llm_fallback_models if m != settings.llm_model]
    # Free tiers often answer "high demand" (503), queue for minutes, or have per-model
    # quotas (429), so a busy model hands over to the next one within the time budget.
    per_model = aiohttp.ClientTimeout(total=max(30.0, settings.llm_timeout_seconds / len(models)))
    data, answered_by, failures = None, None, []
    async with aiohttp.ClientSession(timeout=per_model, trust_env=True) as session:
        for model in models:
            try:
                for attempt, body in enumerate((strict, plain)):
                    async with session.post(url, json={**body, "model": model}, headers=headers) as resp:
                        if resp.status == 400 and attempt == 0:
                            logger.info("%s rejected json_schema output (HTTP 400); retrying in JSON mode", model)
                            continue
                        if resp.status in (401, 403):
                            raise LLMUnavailable("LLM API key rejected")
                        if resp.status >= 400:
                            failures.append(f"{model}: " + ("rate limited" if resp.status == 429
                                                             else f"HTTP {resp.status}"))
                            break
                        try:
                            data, answered_by = await resp.json(content_type=None), model
                        except (ValueError, aiohttp.ContentTypeError):
                            failures.append(f"{model}: non-JSON response")
                        break
            except (aiohttp.ClientError, TimeoutError):
                failures.append(f"{model}: no answer in time")
            if data is not None:
                break
            logger.info("LLM model unavailable (%s)%s", failures[-1] if failures else model,
                        "; trying the next one" if model != models[-1] else "")
    if data is None:
        reason = "; ".join(failures) or "no answer"
        if failures and all("rate limited" in f for f in failures):
            raise LLMUnavailable(f"LLM rate limited ({reason})")
        if failures and all("no answer in time" in f for f in failures):
            raise LLMUnavailable(f"could not reach the LLM API ({reason})")
        raise LLMUnavailable(f"LLM API error ({reason})")

    choices = (data or {}).get("choices") or []
    if not choices:
        raise LLMUnavailable("LLM API returned no answer")
    choice = choices[0] or {}
    message = choice.get("message") or {}
    if message.get("refusal") or choice.get("finish_reason") == "content_filter":
        raise LLMUnavailable("model declined the request")
    if choice.get("finish_reason") == "length":
        raise LLMUnavailable("model output was truncated")
    return _parse_json(message.get("content")), data.get("model") or answered_by


async def _call_anthropic(context: dict[str, Any]) -> tuple[dict[str, Any], str]:
    import anthropic

    client = anthropic.AsyncAnthropic(api_key=settings.llm_api_key, timeout=settings.llm_timeout_seconds,
                                      max_retries=2)
    request: dict[str, Any] = {
        "model": settings.llm_model,
        "max_tokens": 16000,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": _user_message(context)}],
        "output_config": {
            "effort": settings.llm_effort,
            "format": {"type": "json_schema", "schema": SUMMARY_SCHEMA},
        },
    }
    try:
        if settings.llm_model in _FALLBACK_MODELS:
            response = await client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks="default", **request)
        else:
            response = await client.messages.create(**request)
    except anthropic.AuthenticationError as exc:
        raise LLMUnavailable("LLM API key rejected") from exc
    except anthropic.RateLimitError as exc:
        raise LLMUnavailable("LLM rate limited") from exc
    except anthropic.APIStatusError as exc:
        raise LLMUnavailable(f"LLM API error {exc.status_code}") from exc
    except anthropic.APIConnectionError as exc:
        raise LLMUnavailable("could not reach the LLM API") from exc
    finally:
        await client.close()

    if response.stop_reason == "refusal":
        raise LLMUnavailable("model declined the request")
    if response.stop_reason == "max_tokens":
        raise LLMUnavailable("model output was truncated")
    text = next((b.text for b in response.content if b.type == "text"), "")
    return _parse_json(text), response.model


# --------------------------------------------------------------------------- template
def _sev(score: float | None) -> str:
    if score is None:
        return "informational"
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"


def template_summary(scan: dict[str, Any]) -> dict[str, Any]:
    """Deterministic summary straight from the data: the fallback and the baseline."""
    domain = scan.get("domain", "the target")
    stats = scan.get("stats") or {}
    vulns = sorted(scan.get("vulnerabilities") or [], key=lambda v: v.get("risk_score") or 0, reverse=True)
    hosts = {h["ip"]: h for h in scan.get("hosts") or []}
    top = vulns[:5]
    overall = _sev(top[0].get("risk_score")) if top else "informational"

    findings = []
    for v in top:
        ips = list(v.get("hosts") or [])
        subs = sorted({s for ip in ips for s in hosts.get(ip, {}).get("subdomains") or []})
        kev = v.get("kev_probability")
        findings.append({
            "title": f"{v['cve_id']} (risk {v.get('risk_score', 0):.0f}/100)",
            "detail": (f"CVSS {v.get('cvss_score') if v.get('cvss_score') is not None else 'n/a'}, "
                       f"EPSS {v.get('epss_score') or 0:.3f}"
                       + (f", estimated KEV likelihood {kev:.0%}" if kev is not None else "")
                       + f". Reported by Shodan InternetDB on {len(ips)} host(s). "
                         "Potential match based on the software version; confirm before patching."),
            "severity": _sev(v.get("risk_score")),
            "cve_ids": [v["cve_id"]],
            "hosts": subs[:5],
            "ips": ips[:5],
        })

    recs = []
    if top:
        recs.append({
            "action": "Patch or upgrade the software behind the highest-risk CVEs first, starting with "
                      + ", ".join(v["cve_id"] for v in top[:3]) + ".",
            "priority": "immediate",
            "cve_ids": [v["cve_id"] for v in top[:3]],
            "hosts": [], "ips": sorted({ip for v in top[:3] for ip in v.get("hosts") or []})[:5],
        })
    exposed = [ip for ip, h in hosts.items() if set(h.get("ports") or []) & {21, 23, 445, 3389, 5900, 3306, 5432, 6379, 27017}]
    if exposed:
        recs.append({
            "action": "Restrict internet access to remote-administration, file-sharing and database ports "
                      "on the listed hosts (firewall or VPN).",
            "priority": "short_term", "cve_ids": [], "hosts": [], "ips": exposed[:5],
        })
    recs.append({
        "action": "Review the discovered subdomains and decommission forgotten or test hosts.",
        "priority": "long_term", "cve_ids": [], "hosts": [], "ips": [],
    })

    def n(count: int, word: str, plural: str | None = None) -> str:
        return f"{count} {word if count == 1 else (plural or word + 's')}"

    n_cves = stats.get("vulnerabilities", len(vulns))
    hidden = stats.get("origin_hidden", 0)
    summary = (f"The passive scan of {domain} found {n(stats.get('subdomains', 0), 'live subdomain')} on "
               f"{n(stats.get('unique_ips', 0), 'IP address', 'IP addresses')}, of which {hidden} "
               f"{'sits' if hidden == 1 else 'sit'} behind a CDN. "
               f"Shodan InternetDB reports {n(n_cves, 'potential CVE')} on the remaining hosts.")
    if top:
        summary += f" The most urgent is {top[0]['cve_id']} with a risk score of {top[0].get('risk_score', 0):.0f}/100."
    cov = coverage(scan)
    n_missing = cov["ips_scanned"] - cov["ips_with_internetdb_data"]
    if n_missing:
        summary += (f" InternetDB had no data for {n(n_missing, 'IP address', 'IP addresses')}, so "
                    f"{'its' if n_missing == 1 else 'their'} exposure is unknown rather than clean.")
        if not top:
            recs.insert(0, {
                "action": "Confirm the exposure of the hosts that passive sources could not see with an "
                          "authorised active scan before treating them as safe.",
                "priority": "short_term", "cve_ids": [], "hosts": [], "ips": cov["ips_without_internetdb_data"][:5],
            })
    return {
        "headline": f"{domain}: {n(n_cves, 'potential CVE')}, overall risk {overall}.",
        "overall_risk": overall,
        "executive_summary": summary,
        "key_findings": findings,
        "recommendations": recs,
        "limitations": [
            "CVEs are inferred from software versions and may include back-ported fixes (false positives).",
            "Hosts behind a CDN were not assessed because their origin servers are hidden.",
            "Certificate Transparency misses hosts without TLS certificates or covered only by wildcard certificates.",
        ],
    }


# --------------------------------------------------------------------------- entry point
def _retry_context(context: dict[str, Any], result: ValidationResult) -> dict[str, Any]:
    """The same facts plus the list of entities the guard could not find, for one corrective retry."""
    rejected = sorted({str(u.get("value")) for u in result.unknown})[:40]
    return {
        **context,
        "previous_attempt_feedback": {
            "status": result.status,
            "not_in_scan_data": rejected,
            "instruction": "Your previous summary cited the entities above, which are not in the scan data, "
                           "or paired an IP with a CVE that the data does not show on it. Write the summary "
                           "again using only entities that appear in this scan data.",
        },
    }


def _better(a: ValidationResult, b: ValidationResult) -> ValidationResult:
    """Prefer a usable summary, then the one with fewer ungrounded mentions (ties keep the first)."""
    if (a.summary is None) != (b.summary is None):
        return a if a.summary is not None else b
    return b if len(b.unknown) < len(a.unknown) else a


async def generate_summary(scan: dict[str, Any], *, use_llm: bool = True, retry: bool = True) -> dict[str, Any]:
    """
    LLM summary, validated. If the first answer is rejected or had to be sanitised,
    the model gets ONE corrective retry that lists what was not found; the better
    validated attempt is used. The first attempt's validation is kept in
    `llm_attempts[0]`, so the evaluation measures the model's raw hallucination
    rate, not the rate after correction.
    """
    evidence = EvidenceIndex.from_scan(scan)
    llm_report: dict[str, Any] | None = None
    attempts: list[dict[str, Any]] = []
    note = None
    model = None

    if use_llm:
        try:
            context = build_context(scan)
            raw, model = await call_llm(context)
            result = validate_summary(raw, evidence)
            attempts.append(result.report())
            if retry and result.status != "accepted":
                try:
                    raw2, model2 = await call_llm(_retry_context(context, result))
                    second = validate_summary(raw2, evidence)
                    attempts.append(second.report())
                    chosen = _better(result, second)
                    if chosen is second:
                        model = model2
                    result = chosen
                except LLMUnavailable as exc:
                    logger.info("Corrective LLM retry failed (%s); keeping the first answer", exc)
            llm_report = result.report()
            if result.summary is not None:
                out = {"generator": "llm", "model": model, **_with_coverage_limitation(result.summary, scan),
                       "validation": llm_report}
                if len(attempts) > 1:
                    out["llm_attempts"] = attempts
                return out
            note = "LLM summary rejected by the hallucination check"
        except LLMUnavailable as exc:
            note = f"LLM unavailable: {exc}"
        logger.info("Using template summary (%s)", note)
    else:
        note = "LLM disabled for this request"

    fallback: ValidationResult = validate_summary(template_summary(scan), evidence)
    extra = {"llm_attempts": attempts} if len(attempts) > 1 else {}
    if fallback.summary is None:  # should never happen; surface it instead of hiding it
        logger.error("Template summary failed validation: %s", fallback.reasons)
        return {"generator": "none", "note": note, "validation": fallback.report(), "llm_validation": llm_report,
                **extra}
    return {"generator": "template", "model": model, "note": note, **_with_coverage_limitation(fallback.summary, scan),
            "validation": fallback.report(), "llm_validation": llm_report, **extra}
