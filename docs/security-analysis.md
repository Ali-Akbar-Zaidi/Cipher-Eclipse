# Cipher Eclipse: security analysis, results and lessons

CS3002 Information Security, Fall 2026 — Muhammad Shuja Jamal, Syed Hadi Ali Akbar Zaidi, Azaan Ali.

This document covers what the tool found, how well it works (accuracy and speed), the
security properties of the tool itself, its limitations, and what we learned. How it is built
is in [architecture.md](architecture.md); how to reproduce everything is in
[running.md](running.md) and [backend/eval/README.md](../backend/eval/README.md).

## 1. Method and ethics

* **Targets.** Only public hosts provided for testing security tools, as the proposal requires:
  `nmap.org` (the parent zone of `scanme.nmap.org`) and `vulnweb.com` (the Acunetix test
  sites). The Docker stack refuses any domain not in `backend/eval/targets.txt`.
* **Passive only.** All data came from crt.sh, public DNS resolvers, Shodan InternetDB, NVD,
  FIRST EPSS and CISA KEV. No packet was sent to a target; a test in the suite enforces it.
* **Reporting.** Findings are version-inferred ("potential"). We report counts and CVE IDs,
  not exploit details. Real organisations added later are anonymised by the evaluation scripts.
* **Data versions.** NVD feeds and KEV catalogue 2026.11.13, EPSS scores of 2026-11-15
  (406,615 CVEs, 1,781 in KEV). Scans run on 2026-11-29.

## 2. Findings

### 2.1 nmap.org

| | |
|---|---|
| Certificates in CT logs | 88 |
| Live subdomains | 4 (`nmap.org`, `www`, `issues`, `svn`), 1 more name did not resolve |
| IP addresses | 1, not behind a CDN |
| Exposed services (InternetDB) | ports 22, 25, 80, 443: OpenSSH 7.4, Postfix, Apache httpd 2.4.6 on CentOS |
| Potential CVEs | 181 (27 critical, 66 high, 77 medium, 11 low by CVSS) |
| CVEs with EPSS ≥ 10% | 67 |
| CVEs in CISA KEV | 2: CVE-2024-38475 (Apache mod_rewrite) and CVE-2021-40438 (Apache mod_proxy SSRF) |
| KEV-likely by the model (p ≥ 10%) | 15 |

What a defender should take from this:

1. **The whole web estate sits on one host running an old software stack.** Apache 2.4.6 and
   OpenSSH 7.4 are the versions CentOS 7 shipped. CentOS 7 reached end of life in June 2024, so
   vendor back-ports stopped then; CVEs published after that date (62 of the 181 are from
   2026) are much less likely to be patched silently than older ones.
2. **Ranking matters more than counting.** 181 CVEs is not a to-do list. Sorted by CVSS alone,
   the first known-exploited CVE appears at position 24. Our default ranking puts the two KEV
   CVEs at positions 2 and 3, behind CVE-2021-44790 (mod_lua buffer overflow, EPSS 0.97).
3. **SSH and mail are exposed alongside the web server**, which raises the host's exposure
   factor (remote administration reachable from the internet). OpenSSH findings such as
   CVE-2023-48795 (Terrapin) and CVE-2018-15473 (user enumeration) rank in the top 10 because
   of their high EPSS, not their modest CVSS.
4. **Every finding is a back-port suspect** (CentOS packages keep the upstream version number
   when they patch), which is exactly why the tool labels them "potential" and why CVE
   precision has to be checked by hand (section 3.3).

### 2.2 vulnweb.com and scanme.nmap.org: what the tool cannot see

crt.sh returned **zero certificates** for `vulnweb.com`: the Acunetix test sites are served
over plain HTTP and never had a TLS certificate. The scan therefore found only the apex domain,
whose address has no InternetDB record, and reported no CVEs. Yet resolving known test-site
names by hand shows `testasp.vulnweb.com` (IIS, ASP.NET 2.0) and `rest.vulnweb.com` (Apache
2.4.25, PHP 7.1.26 on Debian) with plenty of exposed software in Shodan. Likewise
`scanme.nmap.org` has no certificate and is absent from the `nmap.org` results.

This is the main limitation the proposal predicted: **Certificate Transparency only reveals
hosts that have (had) a TLS certificate**. HTTP-only, legacy and test hosts, which are often the
weakest, are invisible to CT-based discovery. Section 3.2 quantifies it against subfinder and
Amass, which use many more passive sources.

## 3. Evaluation

### 3.1 Run time per domain

6 scans (3 per target), in-process, template summary:

| Target | Runs OK | Mean total | Ingestion (crt.sh + DNS) | InternetDB | Scoring |
|---|---:|---:|---:|---:|---:|
| nmap.org | 3/3 | 21.6 s (range 9.1–42.4 s) | 21.4 s | 0.2 s | < 0.1 s |
| vulnweb.com | 3/3 | 9.1 s (range 4.0–18.1 s) | 8.2 s | 0.2 s | 0.7 s |

Ingestion is 96% of the total and is almost entirely waiting on crt.sh, whose response time
varied from 1 s to 40 s between identical requests. An earlier batch the same day lost all
three vulnweb.com attempts to DNS timeouts reaching crt.sh, and on 28 November crt.sh returned
HTTP 502 for every query for hours. **Availability of the free data sources, not our code,
decides scan time and success.** Everything after ingestion takes under a second: SQLite
enrichment of 181 CVEs takes about 1 ms, InternetDB about 0.1–0.2 s.

### 3.2 Subdomain recall vs subfinder + Amass

_Results pending (run in progress)._

### 3.3 CVE mapping precision

`python -m eval.cve_precision template` produces a 181-row labelling sheet for nmap.org; all
181 rows are flagged as back-port suspects (CentOS). Ground truth needs the exact package
revision, which InternetDB does not provide (it returns CPEs, not banners), so each row has to
be checked against the Red Hat / CentOS advisories by hand. _Labels pending._

### 3.4 Ranking quality (label: CISA KEV)

KEV membership is only the label; it is never an input. The classifier is refitted without the
CVEs being evaluated.

**Held-out CVE population** (81,323 CVEs, 356 in KEV):

| Ranker | Avg. precision | ROC-AUC | Precision@100 | KEV recall in top 10% |
|---|---:|---:|---:|---:|
| Plain CVSS sorting | 0.011 | 0.751 | 0.011 | 0.31 |
| EPSS only | 0.307 | 0.953 | 0.650 | 0.87 |
| **Weighted score (default)** | **0.311** | 0.914 | 0.670 | 0.75 |
| KEV classifier | 0.316 | 0.954 | 0.680 | 0.86 |
| Combined (weighted + classifier) | 0.321 | 0.921 | 0.675 | 0.78 |

Bootstrap 95% CI of ΔAP vs the weighted score: CVSS only [−0.347, −0.260]; classifier
[−0.017, +0.021]; combined [−0.000, +0.018].

**On the nmap.org scan** (181 CVEs, 2 in KEV): first KEV CVE at rank 24 with CVSS sorting,
rank 2 with the weighted score, rank 1 with the classifier.

Conclusions:

* **CVSS alone is nearly useless for finding exploited vulnerabilities** (AP 0.011 against a
  base rate of 0.004). This is the strongest result of the project.
* The transparent weighted score captures almost all of the available signal. The classifier
  and the combined score are slightly better on average, but the confidence intervals include
  zero, so the improvement is not demonstrated. We therefore keep the weighted score as the
  default ranking (`RISK_MODE=weighted`), as the proposal planned, and report the model's
  probability alongside it.
* EPSS does most of the work in every learned or weighted ranker. The classifier's value is
  mostly calibration (a probability a manager can read) rather than better ordering.

### 3.5 LLM hallucination rate

_Results pending (needs an API key)._ Without a key the template summary is used; it cited 45
entities for nmap.org, all present in the scan data (0% by construction). The guard itself is
covered by 17 unit tests, including invented CVEs, invented hosts, fabricated IP–CVE pairs and
schema violations.

## 4. Security of the tool itself

### 4.1 Threats and controls

| Threat | Control in Cipher Eclipse | Residual risk |
|---|---|---|
| Misuse against unauthorised targets | Allowlist enforced by the API (403), fails closed if the list is missing; passive-only test | A user can edit the allowlist; the tool cannot verify authorisation, only enforce a declared list |
| Wrongly blaming a target for CDN vulnerabilities | Published CDN ranges + Shodan tag/PTR second pass; hidden hosts never scored | CDNs without public ranges or tags can slip through |
| False positives presented as facts | "Potential" label, back-port flags, honeypot warnings, failed-lookup warnings | Users may still read a long list as confirmed |
| LLM fabricating hosts or CVEs | Strict JSON schema, entity validation, association check, 25% rejection threshold, template fallback | Wrong reasoning about real entities (e.g. a misleading priority) is not detected |
| Prompt injection via third-party data | Only structured facts reach the model; output is never executed, only displayed after validation | Short NVD descriptions are free text and could in theory carry instructions |
| Resource abuse / DoS of the API | Domain validation, 2 concurrent scans, 240 s timeout, 500-subdomain cap, CORS | No authentication or per-client rate limit (local deployment assumed) |
| Secret exposure | API key only in git- and docker-ignored `backend/.env`, server-side only | Key readable by anyone with shell access to the host |
| Tampering with vulnerability data | Read-only SQLite in the request path; atomic rebuilds; pinned dependencies | Upstream feeds are trusted as published |
| Container escape impact | Non-root users, multi-stage images without build tools | Base images need regular rebuilds for patches |

### 4.2 Static analysis (SonarQube Cloud)

The repository is analysed by SonarQube Cloud on every pull request. PR #3 failed the quality
gate with security rating C on new code. The findings and what we did:

| Finding | Where | Assessment | Fix |
|---|---|---|---|
| Path traversal via CLI arguments (8×) | evaluation scripts, training script | Low real risk (local, offline scripts) but valid: any path was accepted | All CLI paths resolved and confined to the project or temp folder (`eval.common.safe_path`), with tests |
| Connection-string injection (2×) | `ml/train_kev_classifier.py` | Valid: a file name containing `?mode=rwc` could change SQLite options | Database opened through an escaped `file:` URI (`Path.as_uri()`), test proves read-only holds |
| Log injection (2×) | `eval/llm_hallucination.py` | Valid: domain names from scan files were logged raw | Control characters stripped before logging |
| Unpinned / source builds in Dockerfile, recursive `COPY` | `backend/Dockerfile` | Mitigated: exact version pins, `.dockerignore` excludes secrets and data | Accepted; hash-locked requirements noted as future work |

## 5. Limitations

* **Discovery is bounded by Certificate Transparency** (section 2.2): HTTP-only hosts and
  hosts covered only by wildcard certificates are invisible. Adding more passive sources
  (passive DNS, search engines, the sources subfinder uses) is the clearest improvement.
* **CVE matching is version-based.** InternetDB returns CPEs, not banners, so distribution
  back-ports cannot be detected automatically; findings stay "potential".
* **InternetDB coverage:** it is refreshed weekly and only covers IPs Shodan has scanned. The
  vulnweb.com apex address has no record at all. IPv6 is not covered.
* **Free-service availability** dominated run time and caused whole-scan failures (crt.sh 502s
  and DNS timeouts).
* **KEV is a conservative label:** absence from KEV does not mean "not exploited", so measured
  precision of the rankers is a lower bound.
* **The LLM check is entity-level.** It guarantees the summary only mentions real assets and
  CVEs, not that its reasoning is right.
* **No authentication** on the API: it is meant to run locally or on a trusted network.

## 6. Lessons learned

1. **Prioritisation beats enumeration.** Listing every CVE produced 181 items for a single web
   server; adding EPSS moved the two actually-exploited CVEs from position 24 to the top 3.
   A transparent formula got nearly all of that benefit.
2. **A model must earn its place.** The classifier looked good in isolation (ROC-AUC 0.95), but
   compared against a simple weighted score with proper held-out data and confidence intervals,
   its gain was not significant. Evaluating against strong baselines, not just CVSS, kept us honest.
3. **Treat LLM output as untrusted input.** Forcing a JSON schema made the output parseable;
   checking every entity against ground truth made it trustworthy enough to show.
4. **Passive data has blind spots that matter.** The hosts CT cannot see (HTTP-only test and
   legacy servers) are the ones most likely to be vulnerable.
5. **Free data sources are a dependency like any other.** Retries, timeouts, warnings and
   cached exports (the dashboard's JSON export) were necessary to demo reliably.
6. **Security tools need the same hygiene they check for.** Static analysis found real
   injection issues in our own offline scripts; fixing them took minutes once found.
