# Day 1 Dataset Audit Report

## Overview

| Metric | SecVulEval (C/C++) | MegaVul (Java) |
| :--- | ---: | ---: |
| Total rows | 25440 | 41949 |
| Vulnerable rows | 10998 | 2433 |
| Clean (vuln, patched) non-identical pairs | 10024 | 162 |
| Unique CVEs (paired) | 4276 | 128 |
| Unique projects (paired) | 609 | 93 |
| Eligible unique CVEs (10–150 lines, known CWE) | 3233 | 98 |
| Median function length (lines) | 44.0 | 20.5 |
| 90th pct function length (lines) | 196.0 | 97.0 |
| CVE year range | 1999–2024 | 2010–2024 |
| Eligible CVEs from 2022+ | 928 | 53 |

## Patch Diff Type Breakdown (All Paired Functions)

### SecVulEval (C/C++)
- **modification**: 9584 (95.6%)
- **insertion_only**: 397 (4.0%)
- **deletion_only**: 43 (0.4%)

### MegaVul (Java)
- **modification**: 162 (100.0%)

## Top CWE Categories (All Paired Functions)

### SecVulEval (C/C++)
- `CWE-125`: 1174
- `CWE-119`: 1055
- `CWE-20`: 825
- `CWE-476`: 721
- `CWE-787`: 715
- `CWE-416`: 701
- `UNKNOWN`: 649
- `CWE-190`: 493

### MegaVul (Java)
- `CWE-22`: 14
- `CWE-400`: 13
- `CWE-502`: 11
- `CWE-89`: 11
- `CWE-74`: 9
- `CWE-79`: 9
- `CWE-Other`: 9
- `CWE-787`: 8
