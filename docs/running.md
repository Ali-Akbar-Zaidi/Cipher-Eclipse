# Running Cipher Eclipse

Two ways to run it: **Docker Compose** (recommended, one command) or **locally** for
development. Architecture is in [architecture.md](architecture.md).

> Only scan domains you own, public test sites (`nmap.org` for scanme.nmap.org, `vulnweb.com`
> for the Acunetix test sites) or programmes whose disclosure policy permits OSINT research.
> The Docker stack refuses any domain not listed in `backend/eval/targets.txt`.

## Prerequisites

| | Docker route | Local route |
|---|---|---|
| Software | Docker Desktop (Compose v2.24+) | Python 3.11+ (3.12 recommended), Node.js 22, npm |
| Disk | ~3 GB (images + vulnerability database) | ~2 GB |
| Network | Internet access to crt.sh, DNS, internetdb.shodan.io, nvd.nist.gov, epss.empiricalsecurity.com, cisa.gov | same |
| Optional | Anthropic API key for LLM summaries | same |

Without an API key everything works; the executive summary is then generated from the data
by a template instead of the LLM.

## 1. Docker Compose (recommended)

```bash
git clone https://github.com/Ali-Akbar-Zaidi/Cipher-Eclipse.git
cd Cipher-Eclipse
cp backend/.env.example backend/.env       # then put your key after LLM_API_KEY= (optional)
cp frontend/.env.example frontend/.env
cp .env.example .env                       # optional compose settings
docker compose up --build
```

* First start: the backend downloads the NVD feeds (2002 to today), the EPSS scores and the
  CISA KEV catalogue and builds `vulnerabilities.db` in the `vulndb-data` volume. This takes a
  few minutes; follow it with `docker compose logs -f backend`. Later starts reuse it.
  For a faster development build set `VULNDB_START_YEAR=2018` in the root `.env`.
* Dashboard: <http://localhost:3000>. API: <http://localhost:8000> (interactive docs at `/docs`).
* Enter `nmap.org` (or click it under "Public test targets") and press **Scan**. A scan takes
  a few seconds to a minute, mostly waiting on crt.sh.
* To allow another authorised domain, add it to `backend/eval/targets.txt` (mounted into the
  container, no rebuild needed).
* Stop with `Ctrl+C` or `docker compose down`. `docker compose down -v` also deletes the
  vulnerability database volume.

## 2. Local development

### Backend

```bash
cd backend
python -m venv .venv
# Windows (PowerShell):  .venv\Scripts\Activate.ps1
# Windows (Git Bash):     source .venv/Scripts/activate
# Linux / macOS:          source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

python -m vulndb.build_db                  # once: builds data/vulnerabilities.db (a few minutes)
```

Start the API (the variables can also be exported in your shell):

```bash
# Git Bash / Linux / macOS
export VULNDB_PATH=data/vulnerabilities.db
export SCAN_ALLOWLIST_FILE=eval/targets.txt      # optional: restrict targets like Docker does
export LLM_API_KEY=sk-ant-...                    # optional
uvicorn app.main:app --port 8000
```

```powershell
# PowerShell
$env:VULNDB_PATH = "data/vulnerabilities.db"
$env:SCAN_ALLOWLIST_FILE = "eval/targets.txt"
uvicorn app.main:app --port 8000
```

`GET http://localhost:8000/health` should report `"vulndb_ready": true` and `"model_ready": true`.

### Frontend

```bash
cd frontend
npm ci
npm run dev                                # http://localhost:3000
```

The dashboard calls `http://localhost:8000` by default; set `NEXT_PUBLIC_API_URL` to change it.

## 3. Configuration

Backend settings (`backend/.env` for Docker, environment variables locally):

| Variable | Default | Meaning |
|---|---|---|
| `LLM_API_KEY` | empty | Anthropic API key; empty = template summary |
| `LLM_MODEL` | `claude-opus-5-5` | Model for the executive summary |
| `LLM_EFFORT` | `medium` | `low` / `medium` / `high` |
| `RISK_MODE` | `weighted` | `weighted` (transparent score) or `combined` (weighted + KEV model) |
| `MAX_SUBDOMAINS` | `500` | Resolved-subdomain cap per target (1-500) |
| `SCAN_TIMEOUT_SECONDS` | `240` | Whole-scan time limit |
| `MAX_CONCURRENT_SCANS` | `2` | Scans allowed at once |
| `SCAN_ALLOWLIST_FILE` | Docker: `/app/eval/targets.txt`; local: empty (no restriction) | Authorised targets |
| `VULNDB_PATH` | Docker: `/app/data/vulnerabilities.db` | Location of the cache |
| `CORS_ORIGINS` | `http://localhost:3000` | Allowed browser origins |

Compose settings (root `.env`): `VULNDB_BUILD_MODE` (`blocking` / `background` / `skip`),
`VULNDB_START_YEAR`, `VULNDB_OFFLINE`, `NEXT_PUBLIC_API_URL`, `TAG`.

## 4. Maintenance commands (from `backend/`)

| Task | Command |
|---|---|
| Rebuild the vulnerability database | `python -m vulndb.build_db --force` (Docker: `docker compose run --rm backend python -m vulndb.build_db --force`) |
| Retrain the KEV classifier | `python -m ml.train_kev_classifier` |
| Refresh CDN IP ranges | `python -m pipeline.cdn_filter --refresh` |
| Ingestion only, for debugging | `python -m ingestion nmap.org --pretty` |
| Run the tests (offline) | `pytest` |

## 5. Reproducing the evaluation

The full procedure is in [backend/eval/README.md](../backend/eval/README.md). Short version:

```bash
cd backend
python -m eval.run_scans --targets-file eval/targets.txt --repeats 3 --pause 20
python -m eval.subdomain_recall --targets-file eval/targets.txt --baseline-dir baselines/ \
    --ours-dir ours/ --run-subfinder --run-amass --resolve-baseline   # needs subfinder + amass on PATH
python -m eval.cve_precision template --scan eval/scans/nmap.org.json --out eval/labels.csv
python -m eval.cve_precision score --labels eval/labels.csv           # after labelling by hand
python -m eval.ranking_quality --scans eval/scans/ --population
python -m eval.llm_hallucination rerun --repeats 5                    # needs LLM_API_KEY
python -m eval.report                                                 # eval/results/evaluation_report.md
```

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Scan fails with 502 "crt.sh unavailable" | crt.sh is a free, often overloaded service. Wait a minute and retry; use **Open JSON** in the dashboard to show a previously exported scan |
| 403 "not an authorised target" | Add the domain to `backend/eval/targets.txt` only if you are allowed to scan it |
| `/api/cve` or scores return 503 / CVSS missing | The vulnerability database is still building; watch `docker compose logs -f backend` |
| Summary says "Data-derived summary (no LLM)" | No `LLM_API_KEY`, or the LLM output failed validation (shown in the badge tooltip) |
| Frontend shows "API offline" | Backend not running on port 8000, or `NEXT_PUBLIC_API_URL` points elsewhere |
| Model warnings about scikit-learn versions | Install the pinned `scikit-learn==1.9.1`; the model must be loaded by the version that trained it |
