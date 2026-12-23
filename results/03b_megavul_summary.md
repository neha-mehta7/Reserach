# Step 3b: External Validation Set Summary (MegaVul-Simple C/C++)

- **Source file:** `ods01/MegaVul_simple/megavul_test.csv` (35388 total rows, 1798 vulnerable rows)
- **Eligible unseen surgical CVEs:** 404
- **Selected balanced external set:** **60** cases (**0 CVE overlap** with SecVulEval 120!)
- **Combined master benchmark (`benchmark_180.jsonl`):** **180** unique CVEs (120 SecVulEval + 60 MegaVul)
- **Unique projects (MegaVul subset):** **50**
- **Unique CWEs (MegaVul subset):** **18**
- **CVE year range:** **2018-2024** (2022+: **41**, <=2021: **19**)
- **Median function length:** **50.0 lines**
- **Median vuln/fixed similarity:** **0.958**
- **Renamed local variables available:** **46/60**

## Hint-Level Breakdown

- **HIGH**: 20
- **MEDIUM**: 20
- **LOW**: 20

## Top 10 CWEs (MegaVul-60)

- `CWE-787`: 14
- `CWE-120`: 6
- `CWE-416`: 5
- `CWE-476`: 5
- `CWE-125`: 5
- `CWE-843`: 4
- `CWE-190`: 4
- `CWE-667`: 2
- `CWE-617`: 2
- `CWE-119`: 2

## Top 10 Projects (MegaVul-60)

- `torvalds/linux`: 6
- `pjsip/pjproject`: 2
- `tensorflow`: 2
- `android`: 2
- `kernel/git/netdev/net`: 2
- `wireshark`: 2
- `openssl`: 1
- `MariaDB/server`: 1
- `libtiff`: 1
- `OP-TEE/optee_os`: 1