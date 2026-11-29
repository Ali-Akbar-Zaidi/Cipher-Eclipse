# Completion report: what was fixed on top of the team's code

The team's code already covered the whole proposal pipeline (passive CT ingestion, CDN
filtering, InternetDB, local NVD/EPSS/KEV cache, weighted score, KEV classifier, validated
LLM summary, React Flow dashboard, Docker, the objective-6 evaluation scripts) with 135
passing tests. These changes close the remaining gaps. Tests: 166 passing, all offline;
`next build` succeeds. The models and evaluation results were retrained on Colab on
2026-11-29 with the included notebook.

## 1. KEV evaluation leak (the most important fix)

The proposal evaluates ranking quality with CISA KEV as the label and "KEV never used as
an input". EPSS v3 and later use KEV membership as one of their own features (Jacobs et al.,
"Enhancing Vulnerability Prioritization", arXiv:2302.14172). Ranking today's CVEs by today's
EPSS and scoring against KEV therefore partly measures the label against itself, so every
EPSS-based number (EPSS only, the weighted score, the classifier) was optimistic.

* New `backend/ml/temporal.py`: out-of-time evaluation. EPSS as published on a past date T,
  CVEs already in KEV on T excluded, label = added to KEV in the following year. Train on
  the 2024-05-15 snapshot, test once on 2025-05-15. Also tests an extended feature set
  (CVSS vector, CVE age, description keywords) and shows the size of the leak
  (`epss_today_LEAKY`).
* `eval.report` adds the out-of-time numbers to the ranking section; the classifier and
  population reports now carry a caveat that points to them.
* Needs internet access to NVD, FIRST and CISA. **CPU only, no GPU.**
  `backend/notebooks/kev_temporal_training.ipynb` runs it on Kaggle or Colab.

### Results (Colab run, 2026-11-29)

Random split (the original design), 82,843 held-out CVEs, 361 in KEV: the shipped
Logistic Regression reaches AP 0.255 (EPSS only 0.244, weighted score 0.250, CVSS only
0.011). These numbers are optimistic because of the leak.

Out of time (train 2024-05-15, test 2025-05-15, 277,412 test CVEs, 89 added to KEV within a
year, chance AP 0.032%):

| Ranker | AP | ROC-AUC | ΔAP vs weighted [95% CI] |
|---|---:|---:|---|
| CVSS only | 0.001 | 0.756 | -0.011 [-0.028, -0.003] |
| EPSS only | 0.046 | 0.782 | +0.035 [+0.004, +0.073] |
| Weighted score (shipped default) | 0.010 | 0.843 | reference |
| Classifier, CVSS + EPSS | 0.007 | 0.840 | -0.003 [-0.009, -0.001] |
| Classifier, extended features | 0.014 | 0.904 | +0.007 [-0.014, +0.035] |

What this means for the report:
* The classifier's small random-split gain does not hold up out of time, so the weighted
  score stays the default ranking (`RISK_MODE=weighted`), as the proposal planned.
* EPSS alone is better at the very top of the list; the weighted score is better over the
  whole list (ROC-AUC) and in the top 1%. Re-weighting towards EPSS is a possible follow-up,
  but the weights are the proposal's design, so I left them unchanged.
* With today's EPSS the same test set gets ROC-AUC 0.912 instead of 0.782, which shows the
  leak inflates current-EPSS evaluations.

## 2. Exposure is now per service, not per host

InternetDB lists CVEs per host. Before, a host with SSH open gave every CVE on it (including
web-server CVEs) the SSH exposure of 1.0. New `backend/pipeline/attribution.py` ties each CVE
to the CPE its NVD description names and that product to its open port; the score uses that
service's exposure, and falls back to the host's only when no service can be named. Each
vulnerability now carries `services[]`, and the dashboard graph uses the same attribution.

## 3. LLM summary: one corrective retry, honest measurement

A sanitised or rejected answer gets one retry with the list of entities that were not in
the scan data. The better validated answer is used. `llm_attempts[0]` keeps the first
attempt, and `eval.llm_hallucination` scores that one, so the reported hallucination rate is
the model's raw rate, not the rate after correction.

## 4. Dashboard anonymise toggle

Proposal section 3 requires anonymised results. One checkbox maps the domain, subdomains,
reverse-DNS names and IPs to `example` names and RFC 5737 addresses across the graph, tables,
summary and exported JSON. It is on by default for anything except the public test targets.

## 5. Free LLM keys

The summary is no longer tied to a paid Claude key. `LLM_PROVIDER=gemini` (free key from
Google AI Studio), `groq` or `openrouter` uses their OpenAI-compatible APIs with the same JSON
schema and the same hallucination check, so the hallucination-rate evaluation can be run
without paying. Tested live with a Gemini key on 2026-11-29: the main flash model was busy
(HTTP 503), the fallback `gemini-3.5-flash-lite` answered, and the summary passed the
hallucination check with 32 entities checked and none unknown.

## 6. Smaller fixes

* `pytest` now works from any directory (`pythonpath = .` in `pytest.ini`); before, only
  `python -m pytest` did.
* README tech stack corrected (React Flow + dagre, Claude via the Anthropic SDK); docs
  updated for all of the above.

## Live evaluation (Colab, 2026-11-29)

Full numbers: `backend/eval/results/evaluation_report.md`.

| Metric | Result |
|---|---|
| Run time per domain | mean 29.1 s, median 18.5 s (5 of 6 scans; 1 failed on crt.sh HTTP 502) |
| LLM hallucination rate | 0 of 336 entities in 12 summaries (Gemini `gemini-3.5-flash-lite`, free tier) |
| CVE mapping precision | 55.3% on a random 40 of nmap.org's 181 CVEs (21 TP, 17 FP, 2 unknown); 12 of the FPs are distro back-ports, and precision without them would be 80.8% |
| Subdomain recall vs subfinder + Amass | 1.4% (nmap.org) and 0.2% (vulnweb.com) of the union; 0% of the names both tools agree on |

Reading:
* The certificate-log approach finds only hosts with TLS certificates. The names both baseline
  tools agree on (scanme.nmap.org, testphp.vulnweb.com, ...) are plain-HTTP hosts with no
  certificates, so this is the expected, documented limit of a CT-only design, not a bug.
  Most of the union baseline is passive-DNS noise, and nmap.org appears to use wildcard DNS,
  so the evaluation now reports a consensus baseline and handles wildcard zones.
* CVE precision shows the back-port problem the proposal predicted: on a CentOS 7 host, old
  CVEs are mostly already fixed, while recent ones are real because CentOS 7 is end-of-life.

## What still needs a person

1. Put an LLM key in `backend/.env` to use the LLM summary (a free Gemini key works:
   `LLM_PROVIDER=gemini`, `LLM_API_KEY=<key>`).
2. Rebuilding the database later (new KEV entries)? Re-run the training notebook and unzip its
   output into `backend/` again.
