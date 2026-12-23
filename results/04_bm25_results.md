# Step 4: BM25 Baseline Line-Localization Results

Pure keyword matching (zero AI/LLM cost) ranking every line of code against the query text.

## Overall Results (All 120 Cases)

| Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| cwe | 120 | 9.2% | 14.2% | 20.0% | 0.124 |
| cve_raw | 120 | 12.5% | 28.3% | 40.8% | 0.215 |
| cve_redacted | 120 | 6.7% | 15.8% | 23.3% | 0.117 |
| cve_raw_renamed | 97 | 12.4% | 26.8% | 41.2% | 0.214 |

## Hint-Level Breakdown: Raw CVE vs. Redacted CVE

| Hint Bucket | Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **HIGH** | `cve_raw` | 40 | 25.0% | 50.0% | 72.5% | 0.407 |
| **HIGH** | `cve_redacted` | 40 | 7.5% | 12.5% | 22.5% | 0.117 |
| **MEDIUM** | `cve_raw` | 40 | 5.0% | 10.0% | 17.5% | 0.082 |
| **MEDIUM** | `cve_redacted` | 40 | 5.0% | 10.0% | 15.0% | 0.077 |
| **LOW** | `cve_raw` | 40 | 7.5% | 25.0% | 32.5% | 0.158 |
| **LOW** | `cve_redacted` | 40 | 7.5% | 25.0% | 32.5% | 0.158 |