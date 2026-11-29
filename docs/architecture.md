# Cipher Eclipse: architecture

CS3002 Information Security, Fall 2026. This document describes how the system is put
together: its components, how a scan flows through them, the data they exchange, and the
security decisions built into the design. How to run it is in [running.md](running.md); the
findings and evaluation are in [security-analysis.md](security-analysis.md).

## 1. What the system does

Given a root domain, Cipher Eclipse builds a picture of what that organisation exposes to
the internet and ranks what to fix first, **without sending a single packet to the target**.
Every fact comes from a public third-party source:

| Question | Source |
|---|---|
| Which hostnames exist? | Certificate Transparency logs via crt.sh |
| Where do they point? | DNS A records through public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9) |
| Which addresses are CDN edges? | Cloudflare / Fastly / AWS CloudFront published IP lists, plus Shodan tags and reverse-DNS names |
| What runs there, and which CVEs apply? | Shodan InternetDB (open ports, CPE software IDs, matched CVE IDs) |
| How severe and how likely to be exploited? | NVD (CVSS), FIRST EPSS, cached locally in SQLite |
| Which CVEs are actually exploited? | CISA KEV catalogue, used **only** as the training/evaluation label |

## 2. System context

```mermaid
flowchart LR
    user([Defender in a browser])
    subgraph stack[Docker Compose stack]
        fe[Next.js dashboard<br/>port 3000]
        be[FastAPI backend<br/>port 8000]
        db[(vulnerabilities.db<br/>SQLite, read-only)]
        model[[kev_classifier.pkl]]
    end
    crt[crt.sh<br/>CT logs]
    dns[Public DNS<br/>1.1.1.1 / 8.8.8.8 / 9.9.9.9]
    idb[Shodan InternetDB]
    llm[Anthropic Messages API]
    feeds[NVD feeds, EPSS CSV,<br/>CISA KEV JSON]

    user --> fe -->|POST /api/scan| be
    be --> crt & dns & idb
    be -->|summary only, optional| llm
    be --> db & model
    feeds -.->|built once by vulndb.build_db| db
    db -.->|python -m ml.train_kev_classifier| model
```

The target organisation does not appear in the diagram on purpose: nothing connects to it.
`backend/tests/test_passive_scope.py` fails the build if anyone adds raw sockets, direct TCP
connections or active scanners (nmap, masscan, nuclei, ...) to the backend.

## 3. Components

| Component | Path | Owner | Responsibility |
|---|---|---|---|
| Ingestion | `backend/ingestion/` | Hadi | crt.sh query with retries, name cleaning (wildcards, e-mails, out-of-scope SANs), async DNS resolution (100 in flight), 500-subdomain cap, private-IP removal |
| Vulnerability cache | `backend/vulndb/` | Hadi | Streams NVD JSON 2.0 feeds, EPSS and KEV into SQLite once; read-only, indexed lookups at scan time (~3 ms per 500 CVEs) |
| CDN filter | `backend/pipeline/cdn_filter.py` | Azaan | Binary search over merged provider ranges (bundled snapshot); second pass on Shodan tags / PTR names for CDNs without a public list |
| InternetDB client | `backend/pipeline/shodan_internetdb.py` | Azaan | Async lookups (8 in flight), 404 = no data, shared Retry-After pause on 429, retries with backoff, failure stats |
| Risk scoring | `backend/pipeline/risk_scoring.py` | Azaan | Weighted score (CVSS, EPSS, exposure), KEV-model inference, combined score, per-CVE breakdown |
| KEV classifier | `backend/ml/` | Shuja | Offline training on CVSS + EPSS → KEV; model selection by CV; exported scikit-learn pipeline |
| API + orchestrator | `backend/app/main.py`, `scan.py`, `integrations.py`, `scope.py` | Shuja (scope: Azaan) | Routes, CORS, error mapping, concurrency cap, timeout, authorised-target allowlist, stage orchestration |
| LLM summary + validator | `backend/app/llm/` | Shuja | Strict-JSON executive summary; every cited entity checked against the scan; template fallback |
| Dashboard | `frontend/` | Shuja | Threat graph, sortable tables, summary panel, details sidebar, JSON export/import |
| Evaluation | `backend/eval/` | Hadi, Azaan | Run time, subdomain recall, CVE precision, ranking quality, LLM hallucination rate, combined report |
| Containers | `*/Dockerfile`, `docker-compose.yml` | Hadi | Multi-stage, non-root images; DB built on first start into a named volume |

## 4. A scan, step by step

```mermaid
sequenceDiagram
    autonumber
    participant UI as Dashboard
    participant API as FastAPI /api/scan
    participant CT as crt.sh + DNS
    participant CDN as CDN filter
    participant SH as Shodan InternetDB
    participant DB as SQLite cache
    participant RS as Risk scoring
    participant L as LLM + validator
    UI->>API: {"domain": "nmap.org"}
    API->>API: normalise domain, check allowlist (403 if not authorised)
    API->>CT: subdomains from CT logs, then A records
    CT-->>API: {subdomain: [IPs]} (max 500 resolved)
    API->>CDN: unique IPs
    CDN-->>API: scannable IPs, origin-hidden IPs
    API->>SH: scannable IPs only
    SH-->>API: ports, CPEs, hostnames, tags, CVE IDs
    API->>CDN: second pass on Shodan tags / PTR names
    API->>DB: CVSS, EPSS, description per CVE
    API->>RS: CVEs + host exposure
    RS-->>API: weighted, combined and final risk scores
    API->>L: top 25 CVEs and their hosts (facts only)
    L-->>API: JSON summary, stripped or rejected if it cites anything not in the scan
    API-->>UI: one payload: stats, subdomains, hosts, vulnerabilities, summary, timings, warnings
```

All stages are `async`. Blocking work runs in worker threads (SQLite reads, scikit-learn
inference), so one slow scan never stalls others. A semaphore limits concurrent scans
(`MAX_CONCURRENT_SCANS`, default 2) to stay within free API tiers, and the whole scan has a
wall-clock limit (`SCAN_TIMEOUT_SECONDS`, default 240 s). Upstream failures map to HTTP codes:
422 invalid domain, 403 unauthorised target, 502 crt.sh/upstream down, 503 busy, 504 timeout.
Partial failures (some InternetDB lookups failed, CDN edges found late, honeypot tags) are
returned as `warnings` rather than hidden.

## 5. Data

### Scan payload (`POST /api/scan`)

```
scan_id, domain, started_at
stats            subdomains, unique_ips, origin_hidden, hosts_with_data, vulnerabilities,
                 critical/high/medium/low, kev_likely, certificates_seen, wildcard_zones, ...
subdomains[]     {name, ips[]}
hosts[]          {ip, subdomains[], origin_hidden, cdn, cdn_detection, internetdb, ports[],
                  hostnames[], cpes[], tags[], cves[], max_risk}
vulnerabilities[]{cve_id, cvss_score, epss_score, severity, description, hosts[],
                  kev_probability, weighted_score, combined_score, risk_score, risk_factors,
                  confidence: "potential", backport_suspect, in_vulndb}
summary          {generator: llm|template, headline, overall_risk, executive_summary,
                  key_findings[], recommendations[], limitations[], validation{...}}
ranking          {mode, description}
pipeline, timings, warnings
```

The same payload is the input of every evaluation script, so what the dashboard shows and
what is measured are the same data.

### Local vulnerability cache (`vulnerabilities.db`)

| Table | Content | Used for |
|---|---|---|
| `vulnerabilities` | cve_id (PK), cvss_score/version/vector, severity, epss_score/percentile, description, dates, NVD status | scan-time enrichment |
| `kev` | CISA KEV entries | **labels only** (training and evaluation), never a feature |
| `metadata` | build time, EPSS score date, KEV catalogue version | provenance in reports |

The database is opened with `mode=ro` and `PRAGMA query_only`, so the scan path cannot modify it.

## 6. Risk prioritisation

Two scores are computed for every CVE; `RISK_MODE` decides which one orders the list.

| Score | Formula | Role |
|---|---|---|
| exposure | 1.0 if the host exposes remote-admin, database, file-sharing or cleartext ports; 0.7 web only; 0.5 otherwise; +0.1 for end-of-life tags | host factor |
| `weighted_score` | 100 × (0.32·CVSS/10 + 0.48·EPSS + 0.20·exposure) | **default ranking** (`RISK_MODE=weighted`): transparent, explainable |
| `kev_probability` | logistic regression on [CVSS/10, logit(EPSS)] with imputation | experimental signal |
| `combined_score` | 0.5 × weighted + 0.5 × 100 × min(1, p_KEV / 0.5) | `RISK_MODE=combined` |

The proposal makes the transparent score the main method and asks whether the classifier
improves on it; `eval/ranking_quality.py` answers that with KEV as the label. KEV is never
an input to either score, so the evaluation is not circular. The classifier was trained on
406,615 CVEs (1,781 in KEV), chosen by 5-fold cross-validation, and reported on a held-out
20% split (`backend/ml/artifacts/kev_classifier_report.md`).

## 7. LLM executive summary

```mermaid
flowchart LR
    scan[Scan payload] --> ctx[build_context<br/>top 25 CVEs + hosts]
    ctx --> llm[Claude, output_config.format = strict JSON schema]
    llm --> val{validate_summary}
    scan --> idx[EvidenceIndex<br/>all CVEs, IPs, hostnames, CVE-IP pairs]
    idx --> val
    val -->|all grounded| ok[accepted]
    val -->|some unknown| fix[sanitized: drop list items,<br/>findings and sentences that cite them]
    val -->|schema error or >25% unknown| rej[rejected]
    rej --> tpl[template summary from the data]
    fix & ok --> out[summary + validation report]
    tpl --> out
```

The model is treated as an untrusted writer. It only sees facts extracted from the scan,
must answer in a fixed JSON schema, and every CVE ID, IPv4 address and hostname it mentions
(in list fields and free text) is checked against the scan, including whether an IP really
carries the CVE it is paired with. Without an API key, or on any failure, a deterministic
template summary is used, and it passes the same validator.

## 8. Security design of the tool itself

A security tool must not become the weak point. The controls below are part of the design:

| Risk | Control |
|---|---|
| Tool used for active attacks or unauthorised targets | Passive sources only, enforced by a test; Docker stack only scans domains listed in `backend/eval/targets.txt` (HTTP 403 otherwise); a configured but missing allowlist fails closed |
| Blaming the organisation for a CDN's vulnerabilities | Two-pass CDN detection; hidden hosts are shown, never looked up or scored |
| Overstating findings | Every CVE labelled "potential"; distro back-port suspects flagged; hosts tagged as honeypots and failed lookups reported as warnings |
| LLM inventing assets or CVEs | Strict schema + entity-level validation + rejection threshold + template fallback |
| Prompt injection through scan data | The model only receives structured facts (IDs, numbers, short NVD descriptions); its output cannot trigger actions, it is only displayed after validation |
| Abuse of the API / resource exhaustion | Domain validation (RFC length/label rules), concurrent-scan cap, wall-clock timeout, 500-subdomain cap, CORS limited to the dashboard origin, generic 500 errors (details only in logs) |
| Secret leakage | API key only in `backend/.env` (git-ignored and docker-ignored); never sent to the browser |
| Tampering with the vulnerability data | SQLite opened read-only in the request path; atomic DB builds (temp file + rename) |
| Container compromise impact | Multi-stage images, non-root users (uid 10001 / 1001), no build tools in runtime images, health checks |
| Path traversal / injection in offline scripts | Evaluation and training scripts only read/write inside the project or temp folder; SQLite paths passed as escaped `file:` URIs; log text from files stripped of control characters |
| Mislabelled real organisations in reports | Evaluation reports anonymise non-test targets ("Target A", ...); `eval/scans/` and `eval/results/` are git-ignored |

## 9. Deployment

`docker compose up --build` starts two containers on a private network:

* **backend** (Python 3.12-slim, uvicorn): on first start builds `vulnerabilities.db` from the
  NVD, EPSS and KEV feeds into the `vulndb-data` volume, then serves the API on port 8000.
* **frontend** (Node 22-alpine, Next.js standalone build): serves the dashboard on port 3000;
  the browser calls the API at `NEXT_PUBLIC_API_URL`.

## 10. Repository layout

```
backend/
  app/          FastAPI app, scan orchestrator, scope check, LLM summary + validator
  ingestion/    crt.sh + DNS
  pipeline/     CDN filter, InternetDB client, risk scoring (+ data/cdn_ranges.json)
  vulndb/       SQLite cache builder and read-only query layer
  ml/           KEV classifier training + artifacts/
  eval/         evaluation scripts (objective 6) and targets.txt
  tests/        offline test suite (pytest)
frontend/
  app/, components/, lib/   Next.js dashboard
docs/
  architecture.md, running.md, security-analysis.md   final deliverables
  ingestion-and-infra.md, api-and-frontend.md          detailed component docs
docker-compose.yml
```
