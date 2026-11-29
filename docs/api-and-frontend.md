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
  pipeline/attribution.py   CVE -> CPE -> open port attribution (service-level exposure)
  app/config.py          settings from environment variables
  app/llm/summary.py     prompt, JSON schema, Claude call, deterministic template fallback
  app/llm/validator.py   hallucination check: every CVE / IP / hostname vs the scan data
  ml/train_kev_classifier.py   training script (isolated; reads vulnerabilities.db)
  ml/features.py         feature order + transforms shared by training and inference
  ml/temporal.py         out-of-time KEV evaluation (no label leakage through EPSS)
  ml/artifacts/          kev_classifier.pkl, metrics JSON, Markdown training report
  ml/artifacts/temporal/ out-of-time metrics, report and (with --export) model
  notebooks/kev_temporal_training.ipynb   Kaggle / Colab run of every training step (CPU only)
  tests/test_scan_api.py, test_llm_validator.py, test_ml_training.py, test_ml_temporal.py,
  tests/test_attribution.py
frontend/
  app/page.js            dashboard: scan form, stats, graph + details, summary, tables
  components/ThreatGraph.js   React Flow graph (dagre layout)
  components/DataTables.js    sortable vulnerability + asset tables
  components/SummaryPanel.js  executive summary with validation badge
  components/DetailsPanel.js  side panel for the selected node
  lib/graph.js           scan JSON -> nodes/edges: domain -> subdomain -> IP -> service (CPE) -> CVE
  lib/anonymise.js       real hostnames / IPs -> example names and RFC 5737 addresses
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
                         "services": [ { "ip": "50.116.1.184", "cpe": "cpe:/a:apache:http_server:2.4.7",
                                         "product": "Apache HTTP Server", "port": 443,
                                         "method": "service" | "product" | "host" } ],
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

Shared hosting platforms, `shared_platform(domain)`: a target that is itself a subdomain of
a platform's own domain (`me.netlify.app`, `user.github.io`, `x.vercel.app`, `*.herokuapp.com`,
... see `SHARED_PLATFORM_SUFFIXES`) resolves to the platform's edge, shared with thousands of
other sites. All its IPs are marked origin hidden (`cdn_detection: "platform-domain"`) and are
not looked up, the scan gets a warning, and the summary's first limitation says so. Custom
domains pointed at such platforms are not caught by this rule.

The dashboard blurs the typed target in the scan box while the anonymised view is on (it
sharpens on focus), so screenshots and prints of an anonymised scan do not show the real name.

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
| exposure | Exposure of the **service** the CVE sits on (`services[]`, see below): 1.0 for a remote-admin, database, file-sharing or cleartext port (SSH, RDP, SMB, MySQL, Redis, ...); 0.7 for a web port; 0.5 otherwise. When the CVE cannot be tied to a service, the host's most exposed open port is used. +0.1 (max 1.0) if InternetDB tags the product end-of-life. A CVE on several hosts takes the highest. |
| weighted_score | 100 × (0.32 × CVSS/10 + 0.48 × EPSS + 0.20 × exposure), the proposal's transparent score |
| model_score | 100 × min(1, p_KEV / 0.5) |
| combined_score | 0.5 × weighted_score + 0.5 × model_score (None if the model file is missing) |
| risk_score | weighted_score (`RISK_MODE=weighted`, default) or combined_score (`RISK_MODE=combined`) |

Service attribution (`pipeline/attribution.py`). InternetDB lists CVEs per host, not per
service, so a host with SSH open would otherwise give every web-server CVE on it the SSH
exposure of 1.0. Each CVE is matched to the host's application CPE whose product (or a known
alias, e.g. `http_server` → "Apache HTTP Server", `openssh`) its NVD description names, and
that product to its usual port if that port is open. `method` records how far this got:
`service` (CPE and port), `product` (CPE but no matching open port: host exposure is used) or
`host` (no CPE named: host exposure is used). The dashboard draws the CVE under that CPE.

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
* Data: every CVE in the cache with a CVSS or EPSS score (414,215 CVEs, 1,806 in KEV, 0.44%;
  EPSS of 2026-11-29, KEV catalogue 2026.11.27).
* Stratified 80/20 split, seed 42. Model choice by 5-fold CV average precision on the
  training split only; the held-out test split is used once, for the report.
* Candidates: Logistic Regression on `[CVSS/10, logit(EPSS)]` (median imputation plus
  missing-value indicators) and Histogram Gradient Boosting with monotonic constraints
  (risk never drops when CVSS or EPSS rises). Logistic Regression won (CV AP 0.258 ± 0.035
  vs 0.181 ± 0.017).
* The shipped `.pkl` is refit on all labelled data; reported numbers are held-out.

Held-out test split (82,843 CVEs, 361 in KEV), trained 2026-11-29:

| Ranker | ROC-AUC | Avg. precision | Precision@100 | KEV recall in top 1% | top 5% |
|---|---|---|---|---|---|
| **Logistic Regression (shipped)** | 0.906 | **0.255** | **0.62** | 0.43 | 0.66 |
| Gradient Boosting | 0.915 | 0.187 | 0.48 | 0.44 | 0.67 |
| EPSS only | 0.899 | 0.244 | 0.61 | 0.42 | 0.66 |
| Weighted score (0.4 CVSS + 0.6 EPSS) | 0.882 | 0.250 | 0.55 | 0.43 | 0.63 |
| CVSS only | 0.761 | 0.011 | 0.01 | 0.01 | 0.14 |

Reading: plain CVSS sorting is close to useless for finding exploited CVEs. EPSS does most
of the work. On this random split the classifier alone is not distinguishable from the
weighted score (`eval.ranking_quality --population`: ΔAP +0.006, 95% CI [-0.009, +0.025]);
the 50/50 combined score is slightly better (ΔAP +0.013, CI [+0.005, +0.020]). Full numbers,
including the CV folds, are in `ml/artifacts/kev_classifier_report.md` and `/api/model`.

**Caveat: these numbers are optimistic.** EPSS v3 and later use membership of curated
exploited-vulnerability lists, CISA KEV included, as model features (Jacobs et al.,
[arXiv:2302.14172](https://arxiv.org/abs/2302.14172)). Today's EPSS score of a CVE that is
already in KEV therefore partly encodes the label, and every ranker that uses current EPSS
(EPSS only, the weighted score, the classifier) looks better against KEV than it would
in practice. The proposal's rule "KEV is never an input" holds for our code, but EPSS
carries KEV in indirectly.

### Out-of-time evaluation (`ml/temporal.py`)

The honest question is prospective: on day T, which ranking would have put the CVEs that
CISA added to KEV *later* at the top?

* Snapshot on day T: EPSS as published that day (historical FIRST file), CVSS from NVD,
  CVEs published before T. CVEs already in KEV on T are excluded.
* Label: added to KEV in (T, T + horizon].
* Train on the 2024-05-15 snapshot (model choice by CV inside it), score once on the
  2025-05-15 snapshot; horizon 365 days, so the two label windows do not overlap.
* Rankers: CVSS only, EPSS only, the weighted score, the classifier on the shipped features,
  and an `extended` classifier that adds CVSS v3 vector one-hots, CVE age and description
  keywords. `epss_today_LEAKY` ranks the same test CVEs by today's EPSS, to show how much a
  current-EPSS evaluation overstates performance. ΔAP vs the weighted score comes with a
  bootstrap 95% interval.

```bash
python -m ml.temporal --download --train-date 2024-05-15 --test-date 2025-05-15 --horizon-days 365 --export
```

It writes `ml/artifacts/temporal/kev_temporal_{metrics.json,report.md}` and, with
`--export`, `kev_classifier_temporal.pkl`; `eval.report` folds the result into the ranking
section of the combined report. It needs internet access to NVD, FIRST and CISA, and runs
on a CPU (no GPU). `backend/notebooks/kev_temporal_training.ipynb` runs the database build,
both trainings and the evaluations on a free Kaggle or Colab CPU and zips the artifacts.

Results (run 2026-11-29; `ml/artifacts/temporal/kev_temporal_report.md`):

| Snapshot | CVEs | Added to KEV within 365 days | Excluded (already in KEV) |
|---|---:|---:|---:|
| train, 2024-05-15 (EPSS v2023.03.01) | 234,438 | 71 (0.030%) | 1,107 |
| test, 2025-05-15 (EPSS v2025.03.14) | 277,412 | 89 (0.032%) | 1,344 |

| Ranker (test snapshot) | AP | ROC-AUC | P@100 | KEV recall top 1% | top 5% | ΔAP vs weighted [95% CI] |
|---|---:|---:|---:|---:|---:|---|
| CVSS only | 0.001 | 0.756 | 0.00 | 0.01 | 0.13 | -0.011 [-0.028, -0.003] |
| EPSS only | **0.046** | 0.782 | **0.07** | 0.27 | 0.52 | **+0.035 [+0.004, +0.073]** |
| Weighted score | 0.010 | 0.843 | 0.03 | **0.29** | 0.51 | reference |
| Classifier, CVSS + EPSS (LR) | 0.007 | 0.840 | 0.03 | 0.21 | 0.47 | -0.003 [-0.009, -0.001] |
| Classifier, extended features (HGB) | 0.014 | **0.904** | 0.04 | 0.25 | **0.58** | +0.007 [-0.014, +0.035] |
| Today's EPSS (leaky, for comparison) | 0.028 | 0.912 | 0.09 | 0.35 | 0.70 | n/a |

Reading:
* Chance AP is the positive rate, 0.032%, so EPSS's 0.046 is about 140 times chance. The
  absolute APs are far below the random-split ones mainly because the positive rate is more
  than ten times lower and the easy positives (CVEs already in KEV) are gone.
* Out of time, the CVSS + EPSS classifier does **not** beat the weighted score (it is
  slightly but significantly worse), so its random-split advantage does not hold up and
  `RISK_MODE=weighted` stays the right default. Richer features (CVSS vector, age,
  description keywords) give the best ROC-AUC and top-5% recall but no significant AP gain.
* EPSS alone beats the weighted score on AP (the top of the list), while the weighted score
  is better on ROC-AUC and top-1% recall: the CVSS term helps order the long tail but pushes
  some high-EPSS CVEs down. A heavier EPSS weight is a possible follow-up; the 0.32 / 0.48 /
  0.20 weights are the proposal's, so that is a design decision, not a bug fix.
* The leak is real but not uniform: ranking the same test CVEs by today's EPSS raises ROC-AUC
  (0.912 vs 0.782) and top-5% recall (0.70 vs 0.52) while AP is lower (0.028 vs 0.046).
  Evaluations that use current EPSS against KEV should not be reported as prospective.
* Only 89 test positives, so the intervals are wide.

The `.pkl` must be loaded with the pinned scikit-learn version (1.9.1, in requirements.txt).
Retrain after rebuilding the database to pick up new KEV entries.

## LLM executive summary and hallucination check

* Model: Claude via the Anthropic Messages API (`LLM_API_KEY`, `LLM_MODEL`, default
  `claude-opus-5-5`, `LLM_EFFORT` default `medium`). The request uses `output_config.format`
  with a strict JSON schema (`SUMMARY_SCHEMA`), so the reply is always parseable JSON with
  `headline`, `overall_risk`, `executive_summary`, `key_findings[]`, `recommendations[]`,
  `limitations[]`; findings and recommendations carry `cve_ids`, `hosts`, `ips` lists.
  Server-side refusal fallbacks are enabled for the models that support them.
* Free alternatives (`LLM_PROVIDER`): `gemini` (Google AI Studio key, default model
  `gemini-3.8-flash`), `groq` (default `openai/gpt-oss-120b`), `openrouter` (set `LLM_MODEL`),
  `openai`, or any OpenAI-compatible API through `LLM_BASE_URL`. These use the
  chat-completions API with strict `json_schema` output; if a model does not support it
  (HTTP 400) the request is repeated once in JSON mode with the schema in the prompt. Free tiers
  are often busy (HTTP 503), slow or out of per-model quota, so a failing model hands over to
  `LLM_FALLBACK_MODELS` (Gemini default: `gemini-3.5-flash-lite`, `gemini-flash-lite-latest`);
  the summary's `model` field names the one that answered. The
  answer goes through the same validator, so the hallucination rate is measured the same way
  whichever provider is used; `/health` and every summary name the provider's model.
* The model only sees a compact context: the top 25 CVEs by risk and their hosts, plus
  `data_coverage`: how many scanned (non-CDN) IPs InternetDB had a record for, and which had
  none. The prompt says that an IP without a record has unknown, not zero, exposure, so a
  scan that finds nothing must not be described as secure. Because a prompt alone is not a
  guarantee, `generate_summary()` also puts a fixed limitation sentence first in
  `limitations[]` whenever any scanned IP had no InternetDB data, for both the LLM and the
  template summary (for example vulnweb.com, whose AWS IP InternetDB has not indexed).
* `validate_summary()` then checks every CVE ID, IPv4 address and hostname, both in the
  list fields and inside the free text (regex extraction), against the full scan:
  * unknown list entries are removed; an IP paired with CVEs Shodan never reported on that
    IP is removed too (fabricated association);
  * a finding or recommendation whose text cites an unknown entity is dropped whole;
  * headline / summary sentences citing unknown entities are removed;
  * the payload is rejected outright on a schema violation or when more than 25% of the
    cited entities are unknown; the cleaned payload is re-scanned and must be fully grounded.
* Corrective retry: when the first answer is sanitised or rejected, the model is asked once
  more with the same data plus `previous_attempt_feedback`, the list of entities the check
  could not find. The better of the two validated answers is used (usable first, then fewer
  unknown entities; ties keep the first). Both reports are kept in `llm_attempts`, and
  `eval.llm_hallucination` scores `llm_attempts[0]`, so the reported hallucination rate is
  the model's raw first-attempt rate, not the rate after correction.
* No key, an API error, a refusal or a rejected payload falls back to a deterministic summary
  built from the data, which passes the same validator. The response reports
  `generator`, `validation` (entities checked, removed, hallucination rate) and, after a
  rejection, `llm_validation`, so the hallucination rate can be measured for the evaluation.

## Dashboard

* Intro (`components/Splash.js`): server-rendered, so it shows with the first paint; the
  vector emblem (`components/Logo.js`) draws itself inside an eclipse, the wordmark fades
  in, then the emblem flies into the header logo slot. Click or any key skips it;
  reduced-motion users get a short fade.
* Risk overview (`components/RiskOverview.js`): a gauge of the peak risk score, the
  severity mix (segmented bar with a labelled legend), and the five fix-first CVEs, each with
  a bar split into its CVSS, EPSS and exposure contributions (`risk_factors`).
* Exploitability matrix (`components/ExploitMatrix.js`): every CVE by CVSS (x) and EPSS
  (y, log), KEV-likely CVEs ringed, the CVSS >= 7 and EPSS >= 10% corner counted as
  "patch now"; hover shows a tooltip, click opens the CVE.
* Scan progress: `components/EclipseLoader.js` (the emblem on an eclipse with a progress
  ring) plus a stage list.
* Threat graph (React Flow + dagre, left to right): root domain → subdomains → resolved IPs →
  services (CPEs) → CVEs. CDN addresses are dashed grey "Origin hidden" nodes. CVE nodes are
  coloured by CVSS severity, with critical/high in deep red and a red glow, and a
  `KEV-likely` tag when the model gives ≥10%. InternetDB reports CVEs per host, so each CVE
  is attached to the CPE the backend attributed it to (`services[]`, the same attribution the
  exposure score uses); others go to an "Unattributed software" node rather than to a guessed
  service. "CVEs per service" and "Min risk" controls keep large
  hosts readable (the rest are in the table).
* Clicking a node, a table row or an entity chip in the summary selects it everywhere:
  the graph centres on it and the side panel shows its details.
* Tables: vulnerabilities (sortable by risk score, severity, CVSS, EPSS, KEV probability)
  and assets (subdomain, IP, CDN status, ports, software, CVE count, max risk), with a filter box.
* Export / open scan JSON, so a demo does not depend on crt.sh being up.
* **Anonymise** toggle (beside Export JSON): replaces the target domain with
  `target-org.example`, subdomains with `host-N.target-org.example`, reverse-DNS names with
  `rdns-N.hosting.example` and IPs with RFC 5737 documentation addresses, consistently across
  the graph, tables, summary and the exported JSON. It is on by default for every target
  except the public test targets (`nmap.org`, `scanme.nmap.org`, `vulnweb.com`, ...), so
  screenshots and exported results for a real organisation do not identify it.

## Tests

```bash
cd backend && python -m pytest        # 166 tests, all offline
```

`test_pipeline.py` covers the CDN range index (boundaries, merging, junk input), the
InternetDB client against a fake server (404, 429, 5xx, bad JSON, de-duplication) and the
risk scoring maths.

`test_scan_api.py` runs `POST /api/scan` with every network stage faked (CDN tagging,
InternetDB hand-off, scoring, caching, 403/422/502/504 mapping, CORS, LLM sanitising and
fallback). `test_scan_orchestrator.py` drives `run_scan` directly: the second CDN pass,
the configurable cap, the ranking mode and the authorised-target list. `test_llm_validator.py` covers the hallucination rules, and `test_scan_api.py` the
corrective retry. `test_ml_training.py` trains on a synthetic database and reloads the
exported model. `test_ml_temporal.py` checks the out-of-time snapshot (no future CVEs, no
CVE already in KEV, labels inside the horizon) and that the leaky EPSS ranker beats the
honest one on a synthetic world built to leak. `test_attribution.py` covers service exposure.
