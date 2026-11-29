# Cipher Eclipse: API, ML classifier, LLM summary and dashboard

Shuja's slice of Cipher Eclipse (CS3002 Information Security, Fall 2026): the FastAPI
routing that runs the whole pipeline, the KEV classifier, the LLM executive summary
with its hallucination check, and the Next.js dashboard. The project overview is the
root [README](../README.md); ingestion, the vulnerability cache and Docker are in
[ingestion-and-infra.md](ingestion-and-infra.md).

## Layout

```
backend/
  app/main.py            FastAPI app: routes, CORS, error mapping, scan concurrency + timeout
  app/scan.py            orchestrator: ingestion -> CDN filter -> InternetDB -> VulnDB -> risk -> summary
  app/integrations.py    async layer over pipeline/ (thread offload, lookup warnings)
  pipeline/              CDN filter, Shodan InternetDB client, risk scoring (Azaan)
  app/config.py          settings from environment variables
  app/llm/summary.py     prompt, JSON schema, Claude call, deterministic template fallback
  app/llm/validator.py   hallucination check: every CVE / IP / hostname vs the scan data
  ml/train_kev_classifier.py   training script (isolated; reads vulnerabilities.db)
  ml/features.py         feature order + transforms shared by training and inference
  ml/artifacts/          kev_classifier.pkl, metrics JSON, Markdown training report
  tests/test_scan_api.py, test_llm_validator.py, test_ml_training.py
frontend/
  app/page.js            dashboard: scan form, stats, graph + details, summary, tables
  components/ThreatGraph.js   React Flow graph (dagre layout)
  components/DataTables.js    sortable vulnerability + asset tables
  components/SummaryPanel.js  executive summary with validation badge
  components/DetailsPanel.js  side panel for the selected node
  lib/graph.js           scan JSON -> nodes/edges: domain -> subdomain -> IP -> service (CPE) -> CVE
```

## Running locally without Docker

```bash
cd backend
python -m venv .venv && .venv/Scripts/activate      # Windows; use .venv/bin/activate elsewhere
pip install -r requirements.txt -r requirements-dev.txt
python -m vulndb.build_db                           # once, a few minutes
VULNDB_PATH=data/vulnerabilities.db uvicorn app.main:app --port 8000

cd ../frontend
npm ci
npm run dev                                         # http://localhost:3000
```

`docker compose up --build` works exactly as before (see the root README).

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | DB / model / LLM readiness and which pipeline implementations are active |
| POST | `/api/scan` | Full passive scan. Body: `{"domain": "nmap.org", "use_llm": true, "include_summary": true}` |
| GET | `/api/scans/{scan_id}` | A recent result again (in memory, last `SCAN_CACHE_SIZE`) |
| GET | `/api/model` | KEV classifier metrics |
| GET | `/api/ingest?domain=` | Ingestion stage only (debugging) |
| GET | `/api/cve/{id}` | One CVE from the local cache |

Errors: `422` invalid domain, `403` domain not in the authorised-target list (when
`SCAN_ALLOWLIST_FILE` is set; docker-compose points it at `backend/eval/targets.txt`),
`502` crt.sh / upstream down, `503` scanner busy,
`504` scan exceeded `SCAN_TIMEOUT_SECONDS`, `500` generic (details only in the log).
CORS allows `CORS_ORIGINS` (default `http://localhost:3000`).

Everything in the request path is `async`. Blocking work runs off the event loop:
SQLite through `VulnDB.aget_many` and model inference through `asyncio.to_thread`.
At most `MAX_CONCURRENT_SCANS` scans run at once to stay inside the free crt.sh and
InternetDB limits, and at most `MAX_SUBDOMAINS` (default and maximum 500, the proposal's
configurable cap) subdomains are resolved per target.

Authorised targets (proposal, section 3): with `SCAN_ALLOWLIST_FILE` set, `/api/scan` and
`/api/ingest` only accept domains listed in that file and their subdomains. A configured
but missing file allows nothing (fails closed). `/health` shows the list in use.

### `POST /api/scan` response

```jsonc
{
  "scan_id": "5e9d...", "domain": "nmap.org", "started_at": "...",
  "stats": { "subdomains": 4, "unique_ips": 1, "origin_hidden": 0, "scanned_ips": 1,
             "hosts_with_data": 1, "vulnerabilities": 181, "critical": 27, "high": 66,
             "kev_likely": 15, ... },
  "subdomains": [ { "name": "issues.nmap.org", "ips": ["50.116.1.184"] } ],
  "hosts": [ { "ip": "50.116.1.184", "subdomains": [...], "origin_hidden": false, "cdn": null,
               "internetdb": true, "ports": [22, 25, 80, 443], "cpes": [...], "hostnames": [...],
               "cdn_detection": null | "ip-range" | "internetdb",
               "tags": [...], "cves": [...], "max_risk": 98.7 } ],
  "vulnerabilities": [ { "cve_id": "CVE-2021-44790", "cvss_score": 9.8, "epss_score": 0.968,
                         "severity": "CRITICAL", "kev_probability": 0.59, "weighted_score": 97.4,
                         "combined_score": 98.7, "risk_score": 97.4, "risk_mode": "weighted",
                         "hosts": ["50.116.1.184"], "confidence": "potential",
                         "backport_suspect": true, "description": "...", ... } ],
  "summary": { "generator": "llm" | "template", "headline": "...", "overall_risk": "critical",
               "executive_summary": "...", "key_findings": [...], "recommendations": [...],
               "limitations": [...], "validation": { "status": "accepted" | "sanitized",
               "entities_checked": 45, "unknown_entities": [], "hallucination_rate": 0.0 } },
  "ranking": { "mode": "weighted", "description": "risk_score = weighted score: ..." },
  "pipeline": { "cdn_filter": "pipeline.cdn_filter", "internetdb": "pipeline.shodan_internetdb", ... },
  "timings": { "ingestion": 29.6, "internetdb": 0.19, "risk_scoring": 1.2, "total": 31.0 },
  "warnings": []
}
```

Every CVE is labelled `"confidence": "potential"` (InternetDB infers CVEs from versions)
and `backport_suspect` reuses `eval.cve_precision.distro_hint`, so the dashboard and the
precision evaluation flag the same rows. The payload is also a valid input for
`python -m eval.cve_precision template --scan scan.json` (it has a `hosts` list).

## Data-processing stage (`backend/pipeline/`, Azaan's part)

`app/integrations.py` calls these three modules and keeps the event loop free
(model inference runs in a worker thread). `/health` and the `pipeline` field of every
scan name the modules that ran.

### CDN filter: `pipeline/cdn_filter.py`

`filter_cdn_ips(ips) -> (scannable_ips, {hidden_ip: provider})`. IPs inside a CDN edge
range are taken out of the InternetDB queue and shown as "Origin hidden", because Shodan's
data for them describes the CDN, not the target. Ranges come from the providers' own lists
(Cloudflare `ips-v4`, Fastly `public-ip-list`, AWS `ip-ranges.json` entries with service
`CLOUDFRONT`) and are bundled in `pipeline/data/cdn_ranges.json`, so scans never depend on
those endpoints. Lookup is a binary search over merged integer ranges. Refresh the snapshot
before the final evaluation:

```bash
python -m pipeline.cdn_filter --refresh            # also: python -m pipeline.cdn_filter 104.16.1.1 8.8.8.8
```

Second pass, `cdn_from_internetdb(record)`: many CDNs (Akamai, Azure Front Door, Imperva,
Sucuri, ...) publish no usable IP list, so the range filter cannot see them. After the
InternetDB lookup, a host whose record carries Shodan's `cdn` tag or a CDN reverse-DNS name
(e.g. `*.akamaitechnologies.com`, `*.azurefd.net`) is also marked origin hidden
(`cdn_detection: "internetdb"`) and its ports and CVEs are dropped, because they describe
the CDN and would otherwise be blamed on the organisation. The scan's `warnings` say how
many hosts this affected. A host Shodan tags `honeypot` gets a warning too.

### Shodan InternetDB: `pipeline/shodan_internetdb.py`

`async lookup_ips(ips, session=None, stats=None) -> {ip: {"ports", "hostnames", "cpes", "vulns", "tags"}}`.
At most 8 requests in flight. A 404 means Shodan has no data (the IP is left out, not an
error). A 429 pauses every worker until `Retry-After`. 5xx, timeouts and non-JSON bodies are
retried with exponential backoff, up to 4 attempts. IPs that still fail are counted in
`LookupStats` and reported in the scan's `warnings`, so a partial result is never shown as
"no CVEs".

### Risk scoring: `pipeline/risk_scoring.py`

`score_vulnerabilities(vulns, hosts, mode=None)` loads `ml/artifacts/kev_classifier.pkl` once
and adds to every CVE: `kev_probability`, `weighted_score`, `combined_score`, `risk_score`
(the 0-100 Risk Priority Score used for ranking), `risk_mode` and `risk_factors` (the parts
that add up to `risk_score`, shown in the dashboard).

The proposal makes the transparent weighted score the **main** ranking method and the
classifier an experiment tested against it (objective 3). So by default
(`RISK_MODE=weighted`) `risk_score = weighted_score`; p(KEV) and the combined score are
still computed and shown, but do not change the order. `RISK_MODE=combined` ranks by the
50/50 blend instead; switch only if `python -m eval.ranking_quality` shows that the
classifier improves on the weighted score on your evaluation data.

| Term | Definition |
|---|---|
| exposure | 1.0 if the host exposes remote-admin, database, file-sharing or cleartext ports (SSH, RDP, SMB, MySQL, Redis, ...); 0.7 web ports only; 0.5 otherwise; +0.1 (max 1.0) if InternetDB tags the product end-of-life |
| weighted_score | 100 × (0.32 × CVSS/10 + 0.48 × EPSS + 0.20 × exposure), the proposal's transparent score |
| model_score | 100 × min(1, p_KEV / 0.5) |
| combined_score | 0.5 × weighted_score + 0.5 × model_score (None if the model file is missing) |
| risk_score | weighted_score (`RISK_MODE=weighted`, default) or combined_score (`RISK_MODE=combined`) |

KEV membership is never an input. Using the model directly:

```python
import joblib
from ml.features import MODEL_PATH, to_matrix
model = joblib.load(MODEL_PATH)                       # load once, reuse
p_kev = model.predict_proba(to_matrix(vulns))[:, 1]   # NaN CVSS/EPSS are imputed inside the pipeline
```

## KEV classifier

```bash
cd backend
python -m ml.train_kev_classifier          # reads data/vulnerabilities.db, writes ml/artifacts/
```

* Features: CVSS base score and EPSS probability only. KEV membership is the label and is
  never an input (it is read from the separate `kev` table purely for training).
* Data: every CVE in the cache with a CVSS or EPSS score (406,615 CVEs, 1,781 in KEV, 0.44%).
* Stratified 80/20 split, seed 42. Model choice by 5-fold CV average precision on the
  training split only; the held-out test split is used once, for the report.
* Candidates: Logistic Regression on `[CVSS/10, logit(EPSS)]` (median imputation plus
  missing-value indicators) and Histogram Gradient Boosting with monotonic constraints
  (risk never drops when CVSS or EPSS rises). Logistic Regression won (CV AP 0.367 vs 0.261).
* The shipped `.pkl` is refit on all labelled data; reported numbers are held-out.

Held-out test split (81,323 CVEs, 356 in KEV):

| Ranker | ROC-AUC | Avg. precision | Precision@100 | KEV recall in top 1% | top 5% |
|---|---|---|---|---|---|
| **Logistic Regression (shipped)** | 0.955 | **0.316** | **0.68** | 0.47 | 0.78 |
| Gradient Boosting | 0.959 | 0.251 | 0.51 | 0.46 | 0.80 |
| EPSS only | 0.953 | 0.308 | 0.65 | 0.47 | 0.77 |
| Weighted score (0.4 CVSS + 0.6 EPSS) | 0.914 | 0.313 | 0.67 | 0.48 | 0.70 |
| CVSS only | 0.751 | 0.011 | 0.01 | 0.02 | 0.13 |

Reading: plain CVSS sorting is close to useless for finding exploited CVEs. EPSS does most
of the work; the classifier adds a small, consistent gain on top of EPSS and the weighted
score. This is the comparison the proposal asks for. Full numbers, including the CV folds,
are in `ml/artifacts/kev_classifier_report.md` and `/api/model`.

The `.pkl` must be loaded with the pinned scikit-learn version (1.9.1, in requirements.txt).
Retrain after rebuilding the database to pick up new KEV entries.

## LLM executive summary and hallucination check

* Model: Claude via the Anthropic Messages API (`LLM_API_KEY`, `LLM_MODEL`, default
  `claude-opus-5-5`, `LLM_EFFORT` default `medium`). The request uses `output_config.format`
  with a strict JSON schema (`SUMMARY_SCHEMA`), so the reply is always parseable JSON with
  `headline`, `overall_risk`, `executive_summary`, `key_findings[]`, `recommendations[]`,
  `limitations[]`; findings and recommendations carry `cve_ids`, `hosts`, `ips` lists.
  Server-side refusal fallbacks are enabled for the models that support them.
* The model only sees a compact context: the top 25 CVEs by risk and their hosts.
* `validate_summary()` then checks every CVE ID, IPv4 address and hostname, both in the
  list fields and inside the free text (regex extraction), against the full scan:
  * unknown list entries are removed; an IP paired with CVEs Shodan never reported on that
    IP is removed too (fabricated association);
  * a finding or recommendation whose text cites an unknown entity is dropped whole;
  * headline / summary sentences citing unknown entities are removed;
  * the payload is rejected outright on a schema violation or when more than 25% of the
    cited entities are unknown; the cleaned payload is re-scanned and must be fully grounded.
* No key, an API error, a refusal or a rejected payload falls back to a deterministic summary
  built from the data, which passes the same validator. The response reports
  `generator`, `validation` (entities checked, removed, hallucination rate) and, after a
  rejection, `llm_validation`, so the hallucination rate can be measured for the evaluation.

## Dashboard

* Threat graph (React Flow + dagre, left to right): root domain → subdomains → resolved IPs →
  services (CPEs) → CVEs. CDN addresses are dashed grey "Origin hidden" nodes. CVE nodes are
  coloured by CVSS severity, with critical/high in deep red and a red glow, and a
  `KEV-likely` tag when the model gives ≥10%. InternetDB reports CVEs per host, so each CVE
  is attached to the CPE its NVD description names; others go to an "Unattributed software"
  node rather than to a guessed service. "CVEs per service" and "Min risk" controls keep large
  hosts readable (the rest are in the table).
* Clicking a node, a table row or an entity chip in the summary selects it everywhere:
  the graph centres on it and the side panel shows its details.
* Tables: vulnerabilities (sortable by risk score, severity, CVSS, EPSS, KEV probability)
  and assets (subdomain, IP, CDN status, ports, software, CVE count, max risk), with a filter box.
* Export / open scan JSON, so a demo does not depend on crt.sh being up.

## Tests

```bash
cd backend && pytest        # 135 tests, all offline
```

`test_pipeline.py` covers the CDN range index (boundaries, merging, junk input), the
InternetDB client against a fake server (404, 429, 5xx, bad JSON, de-duplication) and the
risk scoring maths.

`test_scan_api.py` runs `POST /api/scan` with every network stage faked (CDN tagging,
InternetDB hand-off, scoring, caching, 403/422/502/504 mapping, CORS, LLM sanitising and
fallback). `test_scan_orchestrator.py` drives `run_scan` directly: the second CDN pass,
the configurable cap, the ranking mode and the authorised-target list. `test_llm_validator.py` covers the hallucination rules. `test_ml_training.py`
trains on a synthetic database and reloads the exported model.
