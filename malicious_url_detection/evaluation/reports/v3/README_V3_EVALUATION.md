# Experimental URL Model V3 (`url_v3_lr`) — Verified Evaluation Notes

## Status
**Experimental / Opt-in only.** `url_v2_lr` (`malicious_url_detection/models/v2/`) remains the **active default and fallback** until `url_v3_lr` passes a full held-out test-set evaluation.

To opt in for testing:
```powershell
$env:THREATFUSION_URL_MODEL_VERSION = "v3"
```

## Important Correction on Accuracy Claims
- **Do NOT claim `99.51%` accuracy for `url_v3_lr`.**
- The `99.51%` accuracy / `0.9945` precision / `0.9883` recall / `0.9940` macro F1 / `0.9984` ROC-AUC figures originate from the legacy **`url_xgb_v1`** model (`malicious_url_detection/models/evaluation_metrics.json`), **not** `url_v3_lr`.
- `url_v3_lr` uses **39** domain-aware lexical features (replacing `has_www` and `sensitive_brand_count` with `brand_impersonation_hostname`, `brand_in_path`, and `brand_in_query`).

## Validation-Set Comparison (93,447 rows — from `v3_validation_report.json`)
> **Note:** Held-out **test-set** metrics for `url_v3_lr` (110,859 rows) have **not** been reported yet, and `model_config_v3.json` records `domain_overlap_train_test: 1` (not strictly zero).

| Model / Threshold | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | HTTPS Benign FPR | Brand Impersonation Recall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`url_v2_lr` @ 0.50** (default) | 0.9393 | 0.9244 | 0.9318 | 0.9828 | 0.9795 | 0.0288 | 0.0287 | 0.9729 |
| **`url_v3_lr` @ 0.50** (experimental) | 0.9390 | 0.9241 | 0.9315 | 0.9829 | 0.9795 | 0.0289 | 0.0288 | **0.9812** |
| **`url_v3_lr` @ 0.70** (experimental) | **0.9720** | 0.8919 | 0.9303 | 0.9829 | 0.9795 | **0.0124** | **0.0123** | 0.9729 |

## Key Takeaway
- At threshold `0.50`, `url_v3_lr` improves **brand impersonation recall** (`0.9729 → 0.9812`) with nearly identical overall F1 (`0.9315` vs `0.9318`).
- At threshold `0.70`, `url_v3_lr` cuts **HTTPS benign false positives** from `2.87%` to `1.23%` at the cost of lower recall (`0.9244 → 0.8919`).
- Keep `url_v2_lr` as the production default until a full held-out test-set report for `url_v3_lr` is generated and verified.
