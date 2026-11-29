# Out-of-time KEV evaluation (leakage-free)

Generated 2026-11-29T13:40:38+00:00.

EPSS uses membership of exploited-vulnerability lists, CISA KEV included, as an input, so ranking CVEs that are already in KEV by today's EPSS leaks the label. Here every feature is taken as of a past snapshot date, CVEs already in KEV on that date are excluded, and the label is being added to KEV within 365 days after it.

| Split | Snapshot | EPSS file (model) | CVEs | Added to KEV later | Excluded (already KEV) |
|---|---|---|---|---|---|
| train | 2024-05-15 to 2025-05-15 | epss_scores-2024-05-15.csv.gz (v2023.03.01) | 234,438 | 71 (0.030%) | 1,107 |
| test | 2025-05-15 to 2026-05-15 | epss_scores-2025-05-15.csv.gz (v2025.03.14) | 277,412 | 89 (0.032%) | 1,344 |

Model choice by stratified cross-validation on the train snapshot only: basic features -> **logistic_regression**, extended features -> **hist_gradient_boosting**.

## Test snapshot

| Ranker | AP | ROC-AUC | P@100 | KEV recall top 1% | top 5% | 1st KEV rank | ΔAP vs weighted (95% CI) |
|---|---|---|---|---|---|---|---|
| cvss_only | 0.001 | 0.756 | 0.000 | 0.011 | 0.128 | 1887.7 | -0.011 [-0.028, -0.003] |
| epss_only | 0.046 | 0.782 | 0.070 | 0.270 | 0.517 | 1.0 | +0.035 [+0.004, +0.073] |
| weighted_score | 0.010 | 0.843 | 0.030 | 0.292 | 0.506 | 9.0 | reference |
| classifier_basic:logistic_regression | 0.007 | 0.840 | 0.030 | 0.213 | 0.472 | 17.0 | -0.003 [-0.009, -0.001] |
| classifier_extended:hist_gradient_boosting | 0.014 | 0.904 | 0.040 | 0.247 | 0.584 | 4.0 | +0.007 [-0.014, +0.035] |
| epss_today_LEAKY | 0.028 | 0.912 | 0.090 | 0.348 | 0.697 | 3.0 | n/a |

Chance level: a random ranking has AP equal to the positive rate (0.032% on the test snapshot), so compare APs here with that, not with the random-split report, whose positive rate is over ten times higher.

`epss_today_LEAKY` ranks the same CVEs by today's EPSS, which can already reflect the later KEV additions. Compared with the snapshot EPSS it looks better on ROC-AUC 0.912 vs 0.782; KEV recall in the top 5% 0.697 vs 0.517 but worse on AP 0.028 vs 0.046. The leak inflates those metrics, and the out-of-time numbers are the ones to report.

A classifier improves on the weighted score only if its ΔAP interval lies above zero.

Caveats: CVSS comes from today's NVD record (NVD rarely rescores after exploitation, but it can happen); KEV is a conservative label (exploited CVEs CISA has not catalogued count as negatives); the EPSS model version can differ between the two snapshots (see the table).
