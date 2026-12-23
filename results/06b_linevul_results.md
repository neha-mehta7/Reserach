# Step 6b: LineVul (2022) Code-Only Baseline Results

Model: `MickyMike/LineVul` (CodeBERT fine-tuned on Big-Vul, **no CVE report given**).

## 1. Line-Level Localization Accuracy (120 Vulnerable Functions)

| Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `code_only` (all) | 120 | 14.2% | 26.7% | 33.3% | 0.208 |
| `code_only` (<=2021) | 46 | 17.4% | 34.8% | 37.0% | 0.251 |
| `code_only` (2022-2024) | 74 | 12.2% | 21.6% | 31.1% | 0.182 |

## 2. Function-Level Detection (120 Vulnerable + 120 Patched = 240 Functions)

| Metric | Value |
| :--- | ---: |
| TP / FN / FP / TN | 25 / 95 / 22 / 98 |
| Accuracy | 51.2% |
| Precision | 53.2% |
| Recall | 20.8% |
| F1-Score | 29.9% |
| Patched False-Positive Rate | 18.3% |
| Renaming Flip Rate (Top-1, n=97) | 6.2% (6/97) |