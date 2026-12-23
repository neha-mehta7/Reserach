# Step 6: Dense Embedding Baseline Results (all-MiniLM-L6-v2)

Cosine similarity between query text and 3-line code windows (zero LLM cost, runs on CPU).

## Overall Results

| Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| cwe | 120 | 6.7% | 15.8% | 23.3% | 0.123 |
| cve_raw | 120 | 6.7% | 20.8% | 27.5% | 0.142 |
| cve_redacted | 120 | 5.0% | 17.5% | 29.2% | 0.125 |
| cve_raw_renamed | 97 | 6.2% | 18.6% | 23.7% | 0.126 |

## Hint-Level Breakdown: Raw CVE vs. Redacted CVE

| Hint Bucket | Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **HIGH** | `cve_raw` | 40 | 12.5% | 32.5% | 40.0% | 0.227 |
| **HIGH** | `cve_redacted` | 40 | 2.5% | 25.0% | 40.0% | 0.146 |
| **MEDIUM** | `cve_raw` | 40 | 2.5% | 10.0% | 12.5% | 0.065 |
| **MEDIUM** | `cve_redacted` | 40 | 7.5% | 10.0% | 22.5% | 0.113 |
| **LOW** | `cve_raw` | 40 | 5.0% | 20.0% | 30.0% | 0.134 |
| **LOW** | `cve_redacted` | 40 | 5.0% | 17.5% | 25.0% | 0.116 |