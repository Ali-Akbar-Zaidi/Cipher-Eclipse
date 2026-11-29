<p align="center">
  <img src="frontend/app/icon.svg" width="96" alt="Cipher Eclipse emblem" />
</p>

<h1 align="center">CIPHER : ECLIPSE</h1>

<p align="center">
  <b>Passive attack-surface mapping and exploit-aware risk prioritisation</b><br/>
  CS3002 Information Security · Fall 2026 · FAST-NUCES Lahore
</p>

<p align="center">
  Next.js 16 · FastAPI · scikit-learn · SQLite · Docker Compose · Gemini / Claude
</p>

---

Cipher Eclipse maps what an organisation exposes to the internet **without sending a single
packet to it**. It finds subdomains in Certificate Transparency logs, resolves them through
public DNS, sets aside CDN and shared-hosting edges, reads exposed ports, software and CVEs
from Shodan InternetDB, and ranks every CVE by **CVSS severity, EPSS exploit likelihood and
service exposure**. A fact-checked AI summary and an interactive dashboard explain what to
fix first.

| | |
|---|---|
| **Full report (run guide, architecture, security analysis)** | [`docs/Cipher-Eclipse-Report.pdf`](docs/Cipher-Eclipse-Report.pdf) |
| Evaluation results | [`backend/eval/results/evaluation_report.md`](backend/eval/results/evaluation_report.md) |
| API, model and dashboard details | [`docs/api-and-frontend.md`](docs/api-and-frontend.md) |
| Ingestion, vulnerability cache and Docker details | [`docs/ingestion-and-infra.md`](docs/ingestion-and-infra.md) |

---

## Contents

1. [What you need](#1-what-you-need)
2. [Quick start (5 commands)](#2-quick-start)
3. [Configuration files explained](#3-configuration-files-explained)
4. [First start: what happens and how long it takes](#4-first-start-what-happens-and-how-long-it-takes)
5. [Using the dashboard](#5-using-the-dashboard)
6. [Which domains you can scan](#6-which-domains-you-can-scan)
7. [Using the API directly](#7-using-the-api-directly)
8. [Stopping, restarting and updating](#8-stopping-restarting-and-updating)
9. [Running without Docker (developers)](#9-running-without-docker-developers)
10. [Running the tests](#10-running-the-tests)
11. [Reproducing the evaluation and the model training](#11-reproducing-the-evaluation-and-the-model-training)
12. [Troubleshooting](#12-troubleshooting)
13. [Project layout](#13-project-layout)
14. [Ethics and scope](#14-ethics-and-scope)

---

## 1. What you need

| Requirement | Version / notes |
|---|---|
| **Docker Desktop** (Windows / macOS) or Docker Engine (Linux) | Compose v2.24 or newer (`docker compose version`). On Windows, WSL 2 must be enabled. |
| Free disk space | About 3 GB (images plus the vulnerability database volume) |
| RAM | 4 GB free is enough |
| Internet access | Needed on the first start (NVD, EPSS and CISA KEV downloads) and for every scan (crt.sh, DNS, Shodan InternetDB) |
| **LLM API key** (optional) | A free Google Gemini key from <https://aistudio.google.com/apikey> works. Without a key the tool still runs and shows a deterministic template summary. |

No GPU is needed anywhere, including model training.

---

## 2. Quick start

```bash
# 1. Get the code (or unzip the submitted archive and cd into it)
git clone https://github.com/Ali-Akbar-Zaidi/Cipher-Eclipse.git
cd Cipher-Eclipse

# 2. Create the backend settings file from the template
cp backend/.env.example backend/.env          # Windows PowerShell: copy backend\.env.example backend\.env

# 3. Open backend/.env and set your LLM key (optional but recommended):
#      LLM_PROVIDER=gemini
#      LLM_API_KEY=<your key>

# 4. Build and start everything
docker compose up --build

# 5. Open the dashboard
#      http://localhost:3000        dashboard
#      http://localhost:8000/health backend status
#      http://localhost:8000/docs   interactive API documentation
```

When the terminal shows `Uvicorn running on http://0.0.0.0:8000`, open
**http://localhost:3000**, type `nmap.org` and press **Scan**.

> **Windows tip:** start Docker Desktop first and wait until it says *Engine running*.
> If `docker compose` says it cannot find `dockerDesktopLinuxEngine`, Docker Desktop is not running.

---

## 3. Configuration files explained

There are three optional settings files. All are git-ignored, so keys never reach the repository.
Each has a documented `.example` template next to it.

### `backend/.env`: the backend (the only one most people need)

| Variable | Default | What it does |
|---|---|---|
| `LLM_PROVIDER` | `anthropic` | `gemini`, `groq`, `openrouter`, `openai` or `anthropic` |
| `LLM_API_KEY` | empty | Key for that provider. Empty: the template summary is used. |
| `LLM_MODEL` | provider default | For example `gemini-3.8-flash` (Gemini default) |
| `LLM_FALLBACK_MODELS` | Gemini: `gemini-3.5-flash-lite,gemini-flash-lite-latest` | Models tried when the main one is busy or out of quota |
| `RISK_MODE` | `weighted` | `weighted` (CVSS + EPSS + exposure) or `combined` (blended with the KEV classifier) |
| `MAX_SUBDOMAINS` | `500` | Subdomain cap per scan (1 to 500) |
| `SCAN_TIMEOUT_SECONDS` | `240` | Time limit for one whole scan |
| `MAX_CONCURRENT_SCANS` | `2` | Scans allowed at the same time |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO` or `WARNING` |

### `.env` in the top folder: Docker Compose settings

| Variable | Default | What it does |
|---|---|---|
| `SCAN_ALLOWLIST_FILE` | `/app/eval/targets.txt` | Set it **empty** (`SCAN_ALLOWLIST_FILE=`) to allow any domain. Leave it out to keep the allowlist. |
| `VULNDB_START_YEAR` | `2002` | First NVD year to download. `2018` builds faster for development. |
| `VULNDB_BUILD_MODE` | `blocking` | `blocking` waits for the database, `background` starts the API at once, `skip` uses an existing one |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Where the browser finds the API (baked in at build time) |
| `TAG` | `latest` | Image tag for `aliakbarzaidi/cipher-eclipse-*` |

### `frontend/.env`: the dashboard container

Only `API_URL_INTERNAL=http://backend:8000` (the address of the API inside Docker). The default works.

---

## 4. First start: what happens and how long it takes

1. Docker builds two images: the backend (Python 3, FastAPI) and the frontend (Next.js). This takes about 3 to 6 minutes the first time.
2. The backend downloads the NVD CVE feeds, FIRST EPSS scores and the CISA KEV catalogue, and
   builds a local SQLite cache (about 414,000 rows) in the Docker volume `vulndb-data`. This took
   **110 seconds** on our test machine. Follow it with `docker compose logs -f backend`.
3. The API starts, and `GET /health` returns `200`.

Later starts reuse the images and the database, so `docker compose up` is ready in seconds.

**Check that everything is ready** at http://localhost:8000/health:

```json
{ "status": "ok", "vulndb_ready": true, "model_ready": true,
  "llm_configured": true, "llm_provider": "gemini", "risk_mode": "weighted",
  "allowlist_enforced": true, "allowed_targets": ["nmap.org", "vulnweb.com"] }
```

`llm_configured: false` means `backend/.env` has no key. The tool still works, with the template summary.

---

## 5. Using the dashboard

1. **Intro.** The emblem draws itself inside an eclipse, then settles in the top-left corner.
   Click or press any key to skip it.
2. **Scan.** Type a domain (a full URL such as `https://www.example.com/page` is trimmed to the
   domain) and press **Scan**. While it runs, the emblem sits inside an eclipse with a progress
   ring, and each stage is ticked off. A scan takes 15 to 60 seconds, mostly waiting on crt.sh.
3. **Read the results**, from top to bottom:
   * **Stat tiles:** subdomains, IPs, hosts behind a CDN, potential CVEs, critical/high, KEV-likely.
   * **Risk posture:** the peak risk score (0 to 100) and its rating.
   * **Severity mix:** how many CVEs are critical, high, medium or low.
   * **Fix first:** the five most urgent CVEs. Each bar shows how much of the score came from CVSS, EPSS and exposure.
   * **Threat graph:** domain → subdomains → IPs → services → CVEs. Drag to pan, Ctrl + scroll to zoom, click any node for details.
   * **Exploitability matrix:** every CVE by CVSS (x) and EPSS (y). The top-right "patch now" corner is what to fix first. Hover for details, click to open.
   * **Executive summary:** a plain-English report from the LLM. The green badge confirms that every CVE, IP and hostname it cites exists in the scan.
   * **Tables:** every vulnerability and asset, sortable and searchable, with links to NVD.
4. **Export JSON** saves the scan. **Open JSON** loads it again later without scanning, which
   is a useful backup for demos.
5. **Anonymise** replaces hostnames and IPs with `example` names and documentation addresses
   (RFC 5737) in the view and in exports. It is on by default for anything except the public
   test targets.

---

## 6. Which domains you can scan

By default only the domains in `backend/eval/targets.txt` and their subdomains are allowed.
Those are `nmap.org` and `vulnweb.com`. Anything else gets **HTTP 403**. This enforces the
project's ethics rule: only authorised targets.

* **To add a domain you are allowed to scan:** add it on its own line in `backend/eval/targets.txt`,
  then restart with `docker compose up`. No rebuild is needed, because the file is mounted into the container.
* **To switch the check off** (for your own sites), create `.env` in the top folder with the line
  `SCAN_ALLOWLIST_FILE=` and restart. `/health` then shows `"allowlist_enforced": false`.

---

## 7. Using the API directly

| Method and path | Purpose |
|---|---|
| `GET /health` | Readiness of the database, the model and the LLM, plus the active settings |
| `POST /api/scan` | Run a scan. Body: `{"domain": "nmap.org", "use_llm": true}` |
| `GET /api/scans/{scan_id}` | Fetch a recent scan again |
| `GET /api/cve/{cve_id}` | CVSS, EPSS and KEV data for one CVE from the local cache |
| `GET /api/model` | KEV classifier metadata and metrics |
| `GET /api/ingest?domain=...` | Subdomain discovery only (crt.sh + DNS) |

```bash
curl -s -X POST http://localhost:8000/api/scan \
     -H "Content-Type: application/json" \
     -d '{"domain": "nmap.org", "use_llm": true}' | python -m json.tool | head -40
```

Interactive documentation: http://localhost:8000/docs.

---

## 8. Stopping, restarting and updating

```bash
Ctrl + C                          # stop (in the terminal running compose)
docker compose up                 # start again, fast
docker compose up --build         # after changing code
docker compose logs -f backend    # follow backend logs
docker compose down               # remove containers (keeps the vulnerability database)
docker compose down -v            # also delete the database volume (rebuilt on next start)
```

---

## 9. Running without Docker (developers)

**Backend** (Python 3.11 or newer):

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # add your key
python -m vulndb.build_db                              # one-off: builds data/vulnerabilities.db
uvicorn app.main:app --reload --port 8000
```

`backend/.env` is read automatically outside Docker. Real environment variables take priority over it.

**Frontend** (Node.js 22):

```bash
cd frontend
npm ci
npm run dev                                            # http://localhost:3000
```

---

## 10. Running the tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest -q                     # 182 tests: ingestion, CDN filter, scoring, LLM guard, API, evaluation
```

The tests make no network calls. Every external service is faked.

---

## 11. Reproducing the evaluation and the model training

Everything runs on a CPU. The two notebooks run on free Google Colab or Kaggle:

| Notebook | What it does |
|---|---|
| [`backend/notebooks/kev_temporal_training.ipynb`](backend/notebooks/kev_temporal_training.ipynb) | Trains the KEV classifier and runs the leakage-free out-of-time evaluation. Unzip its output into `backend/`. |
| [`backend/notebooks/live_evaluation.ipynb`](backend/notebooks/live_evaluation.ipynb) | Scan timing, subdomain recall against subfinder and Amass, CVE precision labelling, LLM hallucination rate, final report |

The same steps from a terminal, in `backend/`:

```bash
python -m vulndb.build_db
python -m ml.train_kev_classifier
python -m ml.temporal --download --train-date 2024-05-15 --test-date 2025-05-15 --horizon-days 365 --export
python -m eval.run_scans --targets-file eval/targets.txt --repeats 3 --pause 20
python -m eval.ranking_quality --scans eval/scans/ --population
python -m eval.llm_hallucination collect
python -m eval.report            # -> eval/results/evaluation_report.md
```

Details: [`backend/eval/README.md`](backend/eval/README.md).

---

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified` | Start Docker Desktop and wait for *Engine running*. If it still fails, run `wsl --update`, then `wsl --shutdown`, and restart Docker Desktop. |
| The page loads but shows **API offline** | The backend is still building the database. Watch `docker compose logs -f backend`. |
| `HTTP 403 ... not an authorised target` | The domain is not in `backend/eval/targets.txt`. See [section 6](#6-which-domains-you-can-scan). |
| The summary says *template* instead of a model name | No key, or the free LLM quota ran out. Check `llm_configured` in `/health`. The scan is still valid. |
| `crt.sh returned HTTP 502/503` | crt.sh is overloaded. Wait a minute and scan again. Scans retry automatically 4 times. |
| A scan finds 0 CVEs | Shodan InternetDB has no record for those IPs. The summary says the exposure is *unknown*, not that the site is safe. |
| Port 3000 or 8000 already in use | Stop the other program, or change the left-hand port in `docker-compose.yml` (for example `"3001:3000"`). |

---

## 13. Project layout

```
Cipher-Eclipse/
├── docker-compose.yml          two services: backend (8000) and frontend (3000)
├── .env.example                Compose settings template
├── backend/
│   ├── app/                    FastAPI app: main.py (API), scan.py (pipeline), config.py, scope.py (allowlist)
│   │   └── llm/                summary.py (LLM call + JSON schema), validator.py (hallucination guard)
│   ├── ingestion/              crt.sh client and async DNS resolver
│   ├── pipeline/               cdn_filter.py, shodan_internetdb.py, attribution.py, risk_scoring.py
│   ├── vulndb/                 NVD + EPSS + KEV download and SQLite cache
│   ├── ml/                     KEV classifier training, out-of-time evaluation, trained artifacts
│   ├── eval/                   evaluation scripts, targets.txt, results/
│   ├── notebooks/              Colab / Kaggle notebooks
│   └── tests/                  182 pytest tests
├── frontend/
│   ├── app/                    Next.js App Router: layout.js, page.js, globals.css, icon.svg
│   ├── components/             Splash, Logo, EclipseLoader, RiskOverview, ExploitMatrix,
│   │                           ThreatGraph, DetailsPanel, SummaryPanel, DataTables
│   └── lib/                    api.js, graph.js (dagre layout), anonymise.js, format.js
└── docs/                       report PDF, API / infrastructure docs
```

---

## 14. Ethics and scope

* **Passive only.** No port scans, banner grabs or exploitation. All data comes from public
  sources: crt.sh, public DNS, Shodan InternetDB, NVD, FIRST EPSS and CISA KEV.
* **Authorised targets only**, enforced by the allowlist: your own domains, public test sites,
  or programmes whose disclosure policy permits OSINT research.
* Findings are **potential** vulnerabilities inferred from software versions. Confirm them
  before acting, because distribution back-ports often fix a CVE without changing the version.
* API keys live only in git-ignored `.env` files and never appear in exports.

*Developed for CS3002 Information Security, Fall 2026, FAST-NUCES Lahore.*
