# Evaluation scripts (CS3002 metrics, objective 6)

Run from `backend/` (locally or `docker compose run --rm backend <cmd>`).

The proposal's planned evaluation has five measurements. Each has a script, and
`eval.report` combines whatever has been produced into one report on accuracy,
speed and limitations.

| Proposal metric | Script | Output in `eval/results/` |
|---|---|---|
| Run time per domain | `eval.run_scans` | `runtime.{json,md}` (+ scan payloads in `eval/scans/`) |
| Subdomain recall vs subfinder + Amass | `eval.subdomain_recall` | `subdomain_recall.{json,csv,md}` |
| CVE mapping precision | `eval.cve_precision` | `cve_precision.{json,md}` |
| Ranking quality (label: KEV) | `eval.ranking_quality` | `ranking_quality.{json,md}` |
| Ranking quality, out of time (no EPSS→KEV leak) | `ml.temporal` | `ml/artifacts/temporal/kev_temporal_{metrics.json,report.md}` |
| LLM hallucination rate | `eval.llm_hallucination` | `llm_hallucination.{json,md}`, `llm_runs.jsonl` |
| **All of the above** | `eval.report` | `evaluation_report.md` |

Only scan the targets in `eval/targets.txt`: public test hosts (nmap.org for
scanme.nmap.org, the Acunetix zone vulnweb.com) and bug-bounty / VDP domains
that permit OSINT research. Every script is passive. `eval/scans/` and
`eval/results/` are git-ignored because they can hold real organisations' data;
the reports show those organisations as "Target A", "Target B", ...

## Full run, in order

No machine of your own? `backend/notebooks/live_evaluation.ipynb` runs all of this on a free
Colab CPU: it builds the cache, scans the targets, measures the LLM hallucination rate
(free Gemini key via Colab Secrets), installs subfinder and Amass for subdomain recall, hands
you the CVE-precision sheet to label, and downloads the results.

```bash
cd backend
# 0. once: the vulnerability cache (and, after a rebuild, the classifier)
python -m vulndb.build_db
python -m ml.train_kev_classifier

# 1. scan every target, keep the payloads, time each stage (needs internet; LLM key optional)
python -m eval.run_scans --targets-file eval/targets.txt --repeats 3 --pause 20
#    or against a running stack: add --api http://localhost:8000

# 2. subdomain recall (needs subfinder and amass on PATH, or their saved outputs)
python -m eval.subdomain_recall --targets-file eval/targets.txt --baseline-dir baselines/ \
    --ours-dir ours/ --run-subfinder --run-amass --resolve-baseline

# 3. CVE precision: generate the sheet, label it by hand, score it
python -m eval.cve_precision template --scan eval/scans/vulnweb.com.json --out eval/labels.csv
python -m eval.cve_precision score --labels eval/labels.csv

# 4. ranking quality vs KEV (offline, uses the local cache)
python -m eval.ranking_quality --scans eval/scans/ --population
#    and the leakage-free out-of-time check (downloads two historical EPSS files; CPU only)
python -m ml.temporal --download --train-date 2024-05-15 --test-date 2025-05-15 --horizon-days 365 --export

# 5. LLM hallucination rate
python -m eval.llm_hallucination collect                       # runs stored in the scans
python -m eval.llm_hallucination rerun --repeats 5             # optional, needs LLM_API_KEY

# 6. the combined report
python -m eval.report                                          # -> eval/results/evaluation_report.md
```

## 1. Run time per domain (`run_scans.py`)

Runs the full pipeline (in-process, or via `--api` against a running backend) for
each target, `--repeats` times, with `--pause` seconds between scans so crt.sh's
free service is not hammered. Saves the latest successful payload per target to
`eval/scans/<domain>.json` (the input for steps 3 to 5) and reports mean / median /
range of the end-to-end time and of every stage (ingestion, CDN filter,
InternetDB, CVE cache, scoring, summary). Failed attempts (e.g. crt.sh 502) are
kept in the report: availability of the free sources is part of the result.

## 2. Subdomain Recall Rate vs subfinder + Amass combined (`subdomain_recall.py`)

```bash
# Baselines, both passive:
subfinder -d nmap.org -silent -all -o baselines/nmap.org.subfinder.txt
amass enum -passive -d nmap.org -o baselines/nmap.org.amass.txt

python -m eval.subdomain_recall --targets-file eval/targets.txt \
    --baseline-dir baselines/ --ours-dir ours/ --resolve-baseline
# or let it run the tools for missing files: add --run-subfinder --run-amass
```

The baseline is the union of both tools. Reports discovery recall (raw names),
live recall (only names that currently resolve), recall against each tool on its
own, Jaccard, per-target missed names, and our ingestion run time per domain.

## 3. CVE Mapping Precision (`cve_precision.py`)

```bash
python -m eval.cve_precision template --scan eval/scans/vulnweb.com.json --out eval/labels.csv
# ...label each row TP / FP / UNKNOWN; for FP set fp_reason (backport, version_misdetect, ...)
python -m eval.cve_precision score --labels eval/labels.csv
```

Ground truth comes from checking the package revision in the banner/CPE
against the distro's tracker (Ubuntu CVE tracker, Debian security tracker,
Red Hat CVE pages). The template pre-flags `backport_suspect` rows using
distro markers (e.g. `cpe:/o:canonical:ubuntu_linux`, `+deb10u5`, `.el7`).
Results include precision with and without backport FPs, and precision split by
distro-packaged vs upstream builds. Per the proposal, run it on the public test
hosts (scanme.nmap.org, testphp.vulnweb.com, ...) and on a manually checked
sample. Flagged rows are the ones the dashboard shows as "backport suspect".

### CVE precision run of 2026-11-29

nmap.org's host (50.116.1.184) reports CentOS 7 with Apache httpd 2.4.6 and OpenSSH 7.4, and
InternetDB listed 181 CVEs on it. A random sample of 40 (seed 42) was labelled from Red Hat's
security data (`access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json`), using the
"Red Hat Enterprise Linux 7" entry for the httpd / openssh package, with one fixed rule:

| Red Hat Enterprise Linux 7 entry | Label |
|---|---|
| Fixed by an advisory released before CentOS 7's end of life (2024-06-30) | FP, `backport` (CentOS 7 shipped the same fix; the version string did not change) |
| Not affected | FP, `not_applicable` |
| Affected, Fix deferred, Will not fix, Out of support scope, or fixed only for paid Extended Life Support after 2024-06-30 | TP (no fix a CentOS 7 host could install) |
| No Red Hat record | UNKNOWN |

The reason for each row is in the `notes` column of `eval/labels.csv`. Result: precision 55.3%
(21 TP, 17 FP, 2 unknown); 12 of the 17 false positives are back-ports. Older CVEs are mostly
back-port false positives, while the recent ones are real, because CentOS 7 no longer gets fixes.

## 4. Ranking quality, label = CISA KEV (`ranking_quality.py`)

Compares five orderings of the same CVEs:

| Ranker | What it is |
|---|---|
| `cvss_only` | plain CVSS sorting (the baseline the proposal names) |
| `epss_only` | FIRST EPSS probability |
| `weighted_score` | the transparent score, CVSS + EPSS + service exposure: the dashboard's default ranking |
| `classifier` | p(KEV) from the CVSS + EPSS model, **refitted without the CVEs being evaluated** |
| `combined_score` | weighted score blended 50/50 with the classifier (`RISK_MODE=combined`), recomputed with the held-out model |

This answers the proposal's question "does the classifier improve on the weighted
score?". If `combined_score` (or `classifier`) beats `weighted_score` with a 95% CI that
excludes zero, switching `RISK_MODE=combined` is justified; otherwise keep the default.

KEV is read from the separate `kev` table only to label the results; it is never
an input. The shipped `.pkl` was refitted on all labelled CVEs, so using its
stored probabilities on scan findings would be in-sample. The script therefore
refits the selected model family on every cached CVE except the ones under
evaluation (`--no-refit` turns this off and says so in the report).

Two views:

* `--scans eval/scans/`: the CVEs the tool actually reported, per scan,
  averaged over scans, and pooled with a paired bootstrap (resampling whole
  scans) for 95% confidence intervals on AP and on ΔAP vs the weighted score.
  Scans without any KEV CVE are reported but cannot be scored.
* `--population`: every cached CVE, same stratified 80/20 split and seed as the
  training report, adding the shipped weighted formula and combined risk score.

Metrics: average precision (the honest metric at a <1% positive rate), ROC-AUC,
precision and recall at 10 (and 100 for the population), KEV recall in the top
10%, and the expected rank of the first KEV CVE ("how far down the to-do list
before the first known-exploited one"). Top-k metrics are expected values over
random tie-breaks, because CVSS has many ties and an arbitrary tie-break would
favour one ranker by accident.

### 4b. Out of time, without the EPSS→KEV leak (`ml/temporal.py`)

EPSS v3 and later use CISA KEV membership as an input feature (Jacobs et al.,
[arXiv:2302.14172](https://arxiv.org/abs/2302.14172)). Every ranker above that uses
today's EPSS is therefore partly scored on the label it is trying to predict, and the
numbers in section 4 are optimistic. `ml.temporal` answers the prospective question
instead: with the EPSS file published on day T, excluding CVEs already in KEV on T,
which ranking puts the CVEs that were added to KEV in the following year at the top?
The classifier is fitted on the 2024-05-15 snapshot and tested once on 2025-05-15.
`epss_today_LEAKY` ranks the same test CVEs by current EPSS, and its gap to
`epss_only` is the size of the leak. `eval.report` adds these numbers to the ranking
section when `ml/artifacts/temporal/kev_temporal_metrics.json` exists. On Kaggle or
Colab, `backend/notebooks/kev_temporal_training.ipynb` runs this (and steps 0 and 4).

## 5. LLM hallucination rate (`llm_hallucination.py`)

The validator extracts every CVE ID, IPv4 address and hostname from the LLM's
JSON (list fields and free text) and checks each against the scan data; an IP
paired with a CVE Shodan never reported on it also counts. The script reports:

* claim-level rate: unknown entities / entities checked (before the guard),
* per-run rates and the share of runs with any hallucination,
* what the guard did: accepted / sanitized / rejected (template shown),
* hallucinated entities left in summaries the user actually sees, from an
  independent re-check (design target: zero),
* LLM latency per summary.

`collect` reads the one run stored in each scan payload. When the scan used the
corrective retry, it scores the first attempt (`summary.llm_attempts[0]`), so the
rate is the model's own, before the guard's feedback. `rerun --repeats N`
asks the LLM again for each saved scan (only the LLM API is contacted), which
gives a much better estimate because the model is not deterministic. Runs are
appended to `llm_runs.jsonl`; `score` re-aggregates without new calls.

## 6. Combined report (`report.py`)

`python -m eval.report` writes `eval/results/evaluation_report.md`: setup,
accuracy (2.1 to 2.4), speed, and limitations. The limitations section is partly
measured from the saved scans (share of CDN-hidden IPs, IPs with no InternetDB
data, wildcard-only zones, dead CT names, backport-suspect CVEs, CVEs missing
from the cache, the 500-subdomain cap) and partly by design (passive only, IPv4
only, no banners, KEV as a conservative label, entity-level LLM checking).
Sections whose inputs are missing show the command that produces them, so the
report can be regenerated as results come in. `--no-anonymise` gives an
internal copy with real target names.
