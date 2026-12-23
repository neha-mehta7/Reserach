# MacBook M3 (36 GB) Handoff — FIST-2027 Vulnerability Localization

**Target Conference:** FIST-2027 (BPIT, Rohini, New Delhi) — **Track 6: Cyber Security, Privacy, and Trustworthy Systems**  
**Paper Submission Deadline:** **15 January 2027** *(aim for 14 January 2027)*  
**Format:** Max **6 pages**, IEEE conference format, **double-blind** (3 reviewers), **Turnitin ≤ 20%**, Microsoft CMT  
**Hardware:** Apple Silicon **M3, 36 GB Unified Memory** (PyTorch `mps` + Apple `mlx-lm`)  
**Handoff Date:** 23 December 2026 *(23 days left!)*

> **Instruction for Antigravity on MacBook:**  
> *"Read `HANDOFF.md` carefully. We are moving from Windows API-limited tests to **training our own local code-oriented models (`CodeT5-base` + `Qwen2.5-Coder-7B` LoRA via `mlx-lm`)** inside our 4-agent **`HintGuard-Agent`** framework on **Apple Silicon M3 36GB** — zero API limits, strict zero-overlap train/test split, evaluated on **all 180+ unseen bugs**."*

---

## 1. What Is Already Built & Verified (All Saved in This Repo!)

### Clean Datasets (Inside `data/`)
- **`data/annotations/benchmark_120.jsonl`** — **120** verified C/C++ CVEs from `SecVulEval` (108 projects, 29 CWEs, 2015–2024: 46 `≤2021` / 74 `2022–2024`, median 49.5 lines, median vuln/fixed similarity **0.993**, balanced **40 `HIGH` / 40 `MEDIUM` / 40 `LOW`** hint buckets, 97/120 renamed local variables).
- **`data/annotations/megavul_60.jsonl`** — **60** unseen verified C/C++ CVEs from `ods01/MegaVul_simple` (50 projects, 18 CWEs, 2018–2024: 19 `≤2021` / 41 `2022–2024`, median 50.0 lines, median similarity **0.958**, balanced **20/20/20**, **0 CVE overlap** with `SecVulEval-120`).
- **`data/annotations/benchmark_180.jsonl`** — Combined **180** test bugs (`60 HIGH / 60 MEDIUM / 60 LOW`). **Keep ALL 180 CVEs strictly HELD OUT from training!**
- **`data/processed/candidates_cpp.parquet`** — **3,233** clean paired unique C/C++ CVEs from `SecVulEval` (ready to filter out the 180 held-out test CVEs + any overlapping projects → **~2,800+ clean training pairs**!).
- **`data/processed/ast_slices_180.jsonl`** — Precomputed `tree-sitter-c` AST + 2-hop backward data/control-flow slices for all 180 test bugs (**26.1% code reduction**, **90.6% pure / 92.8% advisory-seeded GT recall**).
- **`data/processed/pool_with_cve.parquet`** & **`results/02_cve_leakage_report.md`** — Proof of **`38.3%` hint leakage** (`49/128`: `27 HIGH`, `22 MEDIUM`, `79 LOW`).
- **`data/processed/candidates_java.parquet`** & **`results/01b_megavul_java_proof.md`** — Proof that `athrv/megavul-vulnerability-detection-java` failed pair matching (**only `3/98` pairs `sim ≥ 0.70`**, `92/98` `< 0.50` due to Java method overloads).

### Existing Completed Baselines (`results/` — Zero Re-Run Needed!)
| Model | N / Scope | Key Verified Result | File |
| :--- | :--- | :--- | :--- |
| **`BM25`** | All 180 bugs | `HIGH` Top-5: **`66.7% → 26.7%` (−40 pts)**; Top-1 `p = 0.0020` | `results/bm25_predictions.jsonl` |
| **`MiniLM-Emb`** | All 180 bugs | `HIGH` Top-5: `40.0% → 41.7%`; Top-1: `11.7% → 3.3%` | `results/embeddings_predictions.jsonl` |
| **`LineVul-2022`** | All 180 V+F pairs | **12.2% Top-1**, **50.8% Acc**, **28.9% F1**, **18.3% Patched FP** | `results/linevul_predictions.jsonl` |
| **`X-LocVul-2026`** *(0-shot)* | All 180 bugs | **2.8% Top-1**, **25.0% Top-5**, MRR **0.097** *(prefix-copying bias)* | `results/xlocvul_predictions.jsonl` |
| **`Gemini-2.5-Flash`** *(single)* | SecVulEval-120 | `code_only` **29.2%** → `cwe` **34.2%** → `cve_raw` **47.9% T1 / 73.1% T5**; **55.1% Acc**, **`76.3%` Patched FP** | `results/llm_gemini_gemini-2.5-flash.jsonl` |
| **`HintGuard-Agent` (Gemini)** | 30 balanced (90/90) | `cve_redacted` **T1: 40.0% → 53.3% (+13.3)**, **T3: +20.0**, **Patched FP: 83.3% → 63.3% (−20.0)**, **Acc: 53.3% → 61.7%** | `results/agent_gemini_gemini-2.5-flash.jsonl` |
| **`GPT-OSS-120B`** *(single)* | 65 raw / 61 V+F | **47.7% T1**, **72.1% Acc**, **74.6% F1**, **37.7% Patched FP** | `results/llm_groq_openai_gpt-oss-120b.jsonl` |
| **`Qwen3.8-27B`** *(single/agent)* | 49 single / 42 agent | `HIGH` single: **67.5% T1**; paired `cve_raw`: **76.9% → 84.6%** (n=13 easy) | `results/llm_groq_qwen_qwen3.8-27b.jsonl` |
| **`SpecSlice-Loc` (`GPT-OSS`)** | 15 bugs (44/45, smoke) | **Too small (`N=10`)**: T1 dropped `60% → 30%` due to `proj_ov` overriding correct lines + `reasoning_effort="low"`, though T5 = **100%** | `results/specslice_groq_openai_gpt-oss-120b.jsonl` |

*(Note: `results/llm_gemini_gemini-2.5-flash.jsonl` was scrubbed of all `?key=...` strings before committing.)*

---

## 2. Exact Next Plan on MacBook M3 36 GB

### Step 1 — Environment Setup on MacBook (~2 min)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install tree-sitter tree-sitter-c sentence-transformers scikit-learn
pip install mlx mlx-lm accelerate peft transformers datasets
```
*(Optional: copy your old `.env` manually if you ever want API comparisons — NOT required for local training/eval!)*

### Step 2 — Build Strict Zero-Leakage Train / Val Split (`scripts/11_build_train_split.py`)
- Source: `data/processed/candidates_cpp.parquet` (**3,233** clean paired CVEs) — *(or also re-download full `arag0rn/SecVulEval` 30.9 MB + `ods01/MegaVul_simple` train if more examples help!)*.
- **STRICT EXCLUSION:** Drop **every CVE ID** in `benchmark_180.jsonl` AND **check function-hash / normalized-code deduplication** so **0% leakage** into the 180 held-out test bugs!
- Create **paired training examples** (both **vulnerable** AND **patched/fixed** functions so the model explicitly learns `is_vulnerable: false` — curing the 76% false-alarm problem!):
  - Target format (JSON): `{"is_vulnerable": bool, "top_lines": [l1, ...], "evidence_statement": "...", "explanation": "..."}`
  - Include `code_only` + `cwe` + (where CVE text fetched) `cve_raw` / `cve_redacted`!
- Split: ~**90% train / 10% validation** (by CVE ID, zero leakage).

### Step 3 — Train Model A: **`CodeT5-base` (Full Fine-Tune, ~15–25 min on M3 `mps`)**
- Same backbone as **`LocVul` (2026)**, **`SeVaLoc` (2026)**, and **`X-LocVul` (2026)**!
- Input: line-numbered C/C++ function (plus optional `CWE` / `CVE` tag).
- Output: exact vulnerable line number(s) + statement (or `SAFE` on patched version!).
- Evaluate on **ALL 180 test bugs** (`Top-1/3/5/10`, `MRR`, `MAP`, `Effort@20%Recall`, `Acc/Prec/Rec/F1`, `Patched FP`, `Renaming Flip`, `ROC-AUC`, `PR-AUC`, `MCC`).

### Step 4 — Train Model B: **`Qwen2.5-Coder-7B-Instruct` (LoRA Fine-Tune via `mlx-lm`)**
- First run **BASE `Qwen2.5-Coder-7B-Instruct` (before training)** on all **180 test bugs** (`code_only`, `cwe`, `cve_raw`, `cve_redacted`, `patched`, `renamed`).
- Then **LoRA fine-tune** using `mlx_lm.lora` (fast on M3 36 GB, 100% offline, $0!).
- Evaluate **OUR Fine-Tuned `Qwen2.5-Coder-7B-LoRA`** on **ALL 180 test bugs** — direct **Before vs. After** proof!

### Step 5 — Wrap OUR Fine-Tuned Model Inside Our 4-Agent **`HintGuard-Agent`**!
- **Agent 1 (`Triage Router`):** Deterministic hint-leakage check (`HIGH / MEDIUM / LOW / NONE`).
- **Agent 2 (`Retriever`):** `tree-sitter` AST + data/control signals + `BM25` + `MiniLM-Emb` → **Top-8 shortlist** *(keep FULL code visible — do NOT drop 26% of lines!)*.
- **Agent 3 (`OUR Fine-Tuned Qwen2.5-Coder-7B-LoRA`):** Proposes Top-5 lines, verdict, explanation, and quoted statement.
- **Agent 4 (`Local Critic + Safe Alignment`):** Deterministic snippet check (**only** override rank 1 if prose explicitly disagrees with `top_lines[0]` — fix the `proj_ov` bug from `SpecSlice-Loc`!) + local Critic pass (`PASS / REFINE`, max 1 loop).
- **Clean 3-step proof on ALL 180 unseen bugs:**
  1. `Qwen2.5-Coder-7B` *(base, before training)*
  2. **`Qwen2.5-Coder-7B-LoRA`** *(ours, single pass — proves training helps!)*
  3. **`HintGuard-Agent` + `Qwen2.5-Coder-7B-LoRA`** *(ours, 4-agent — proves Agentic AI helps!)*

### Step 6 — Final Comparison Against 2025–2026 Base Papers + Paper Polish (`paper/main.tex`)
- Update `paper/main.tex` (currently complete draft, 0 `[TBD]`s) with final **180-bug full-power statistical results** (`McNemar p-values`, `95% Bootstrap CIs`, `Top-1/3/5/10`, `MRR`, `MAP`, `Effort@20%Recall`, `Acc/Prec/Rec/F1`, `ROC-AUC`, `PR-AUC`, `MCC`, `Patched FP`, `Renaming Flip`, qualitative case studies).
- Reference published 2025–2026 base papers clearly separated from reproduced runs:
  - **`SecVulEval` (2025, same dataset):** `23.83%` statement F1
  - **`VulInstruct` (2026):** `45.0%` F1, `37.7%` Recall (PrimeVul)
  - **`VulnLens` (Oct 2026):** `65.8%` F1 / `66.4%` Acc (transfer to SecVulEval), `77.2%` F1 (PrimeVul)
  - **`SeVaLoc` (2026):** `85.08%` Top-10, `80.98%` MRR, `81.72%` MAP, `Effort@20%Recall = 0.02` (Big-Vul)
  - **`X-LocVul` (Nov 2026):** `83.79%` Top-1 (fuzzy proj.), `0.782` ROC-AUC, `0.110` PR-AUC (Big-Vul)
- Check **≤ 6 IEEE pages** on Overleaf, **double-blind anonymity**, **Turnitin ≤ 20%**, and submit on **Microsoft CMT** by **14 January 2027**!

---

## 3. Existing Key Files
- `paper/main.tex`, `paper/references.bib`, `paper/figures/*.pdf` — Double-blind 6-page IEEE draft + figures
- `ARCHITECTURE.md` — 4-agent Mermaid diagram & fusion weights
- `SIMPLE_EXPLANATION.md` — Plain-English project walkthrough & glossary
- `PROJECT_GUIDE.md` — Literature review & FIST-2027 details
- `scripts/01..10b` — Full reproducible data, baseline, agent, and AST slicing pipeline
