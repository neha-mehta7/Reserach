# Hint-Controlled Vulnerability Localization (FIST-2027)

## Folder Guide
- `data/raw/` — Downloaded samples from SecVulEval, Big-Vul, and CVEfixes.
- `data/processed/` — Cleaned, line-numbered `(vulnerable, patched)` function pairs.
- `data/annotations/` — Ground-truth line labels + redacted CVE descriptions.
- `scripts/` — Numbered Python scripts (`01_...`, `02_...`, etc.) to run step by step.
- `results/` — Audit reports, raw model outputs, metrics, and charts.
- `paper/` — IEEE 6-page LaTeX draft and figures.
