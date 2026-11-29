# KEV classifier: training report

Generated 2026-11-29T13:34:44+00:00 with scikit-learn 1.9.1.

## Data

* Source: `data/vulnerabilities.db` (NVD CVSS + FIRST EPSS; label = CISA KEV membership)
* EPSS score date: 2026-11-29T12:00:22Z; KEV catalogue version: 2026.11.27
* CVEs: 414,215 (1,806 in KEV, 0.436%)
* Missing CVSS: 4,437; missing EPSS: 0
* Split: stratified 80%/20% train/test, seed 42 (train 331,372, test 82,843)

## Model selection (5-fold CV on the training split, average precision)

| Model | Mean AP | Std |
|---|---|---|
| logistic_regression | 0.2581 | 0.0347 |
| hist_gradient_boosting | 0.1815 | 0.0167 |

Selected: **logistic_regression**

## Held-out test split

| Ranker | roc_auc | average_precision | precision_at_100 | recall_at_top_1pct | recall_at_top_5pct | recall_at_top_10pct |
|---|---|---|---|---|---|---|
| model:logistic_regression | 0.9057 | 0.2546 | 0.6200 | 0.4349 | 0.6621 | 0.7535 |
| model:hist_gradient_boosting | 0.9152 | 0.1869 | 0.4800 | 0.4377 | 0.6731 | 0.7645 |
| baseline:cvss_only | 0.7611 | 0.0112 | 0.0100 | 0.0138 | 0.1413 | 0.3352 |
| baseline:epss_only | 0.8991 | 0.2435 | 0.6100 | 0.4155 | 0.6565 | 0.7396 |
| baseline:weighted_score | 0.8822 | 0.2496 | 0.5500 | 0.4349 | 0.6343 | 0.6814 |

`recall_at_top_k%`: share of all KEV CVEs in the test split that land in the top k% of the ranking.

**Read these numbers as optimistic.** EPSS v3 and later use CISA KEV membership as one of their inputs (arXiv:2302.14172), so today's EPSS score of a CVE already in KEV partly encodes the label. The leakage-free, out-of-time numbers are in `ml/artifacts/temporal/kev_temporal_report.md` (`python -m ml.temporal`).

## Using the model

```python
import joblib
from ml.features import MODEL_PATH, to_matrix
model = joblib.load(MODEL_PATH)
p_kev = model.predict_proba(to_matrix([{'cvss_score': 9.8, 'epss_score': 0.97}]))[:, 1]
```
