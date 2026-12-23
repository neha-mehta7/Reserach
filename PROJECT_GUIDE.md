# Project Guide: Hint-Controlled Vulnerability Localization with LLMs

**Target Conference:** International Conference on Future Intelligence and Sustainable Technologies (**FIST-2027**), BPIT, Rohini, New Delhi  
**Best-Fit Track:** Track 6 — *Cyber Security, Privacy, and Trustworthy Systems*  
**Submission Deadline:** **15 January 2027** *(aim to submit 14 January 2027)*  
**Last Updated:** 21 December 2026

---

## 1. The Big Picture (In 3 Simple Sentences)

When a security vulnerability (CVE) is reported, developers often have a description of the bug but must find the **exact vulnerable line of code** inside a long function. Many papers ask an AI model (LLM) to locate that line using the CVE description—but **real CVE descriptions often accidentally give away the answer** (by naming the exact variable, function, or API call). In this project, we test **whether LLMs genuinely understand security bugs to localize the right line, or are simply keyword-matching hints and flagging code blindly**, using a controlled benchmark, non-LLM baselines, fixed-code tests, renamed-variable tests, and evidence checks.

---

## 2. Target Conference Details (FIST-2027)

| Milestone | Date |
| :--- | :--- |
| **Paper Submission Deadline** | **15 January 2027** |
| Notification of Acceptance/Rejection | 15 April 2027 |
| Registration Deadline | 15 May 2027 |
| Camera-Ready Submission | 15 June 2027 |
| Conference Dates | 27–28 August 2027 *(Hybrid: physical Aug 27, online Aug 28)* |

**Submission Rules:**
- **Length & Format:** Maximum **6 pages**, official IEEE Word/LaTeX template, submitted as PDF on **Microsoft CMT**.
- **Review Type:** **Double-blind** (3 reviewers) — remove all author names, college names, and identifiable repo links.
- **Plagiarism Limit:** **Turnitin ≤ 20%** (including self-plagiarism).
- **Publication:** Accepted and presented papers are submitted to **IEEE Xplore** *(verify IEEE conference record listing before paying registration)*.

---

## 3. Background Research We Reviewed (Old & New Papers)

| Era | Paper / System | Venue / Year | Simple Summary | What Gap Remains |
| :--- | :--- | :--- | :--- | :--- |
| **Classic Datasets & Models** | **Big-Vul** (Fan et al.) | MSR 2020 | Large C/C++ vulnerability dataset from GitHub + CVEs | Known label noise & missing CVE text in common mirrors |
| | **CVEfixes** (Bhandari et al.) | PROMISE 2021 | Multi-language CVE-to-commit dataset | Very large raw dump (12.7 GB); still contains heuristic noise |
| | **VulDeeLocator** (Li et al.) | IEEE / arXiv 2020 | Bi-LSTM + LLVM IR line localization | Needs IR compilation; no advisory/LLM study |
| | **IVDetect** (Li et al.) | 2020/2021 | Graph Neural Network + GNNExplainer | Code-only; no CVE hint-leakage analysis |
| | **ReVeal** (Chakraborty et al.) | IEEE S&P 2021 | Exposed duplication & flawed benchmarks in DL detection | Function-level only |
| | **LineVul** (Fu & Tantithamthavorn) | MSR 2022 | CodeBERT attention ranks vulnerable lines | Code-only — unfair to compare directly against advisory-given LLMs |
| **Data Quality & Reliability** | **Data Quality for Vuln Datasets** (Croft et al.) | ICSE 2023 | Found 20–71% inaccurate labels & 17–99% duplicates | Shows raw scraped datasets cannot be trusted blindly |
| | **SecLLMHolmes** (Ullah et al.) | IEEE S&P 2024 | LLMs flip answers (26%) on renaming & give unfaithful reasons | Focused on detection/reasoning, not hint-controlled line localization |
| | **PrimeVul** (Ding et al.) | ICSE 2025 | Strict dedup + time split dropped 7B LLM from >68% to ~3% F1 | Shows benchmark hygiene completely changes conclusions |
| **Recent Localization (2024–2026)** | **COSTA** (Nguyen & Vo) | *IST* 2024 | Context-based statement scoring using 4 code contexts | Not a CVE-advisory leakage audit |
| | **Evaluating LLMs for Line-Level Localization** (Zhang et al.) | IEEE TSE 2024 | Benchmarked encoder/decoder LLMs on Big-Vul | Does not isolate raw vs. redacted CVE hints |
| | **Vulnerable Function ID via CVE Desc** (Wu et al.) | ASE 2024 | Maps CVE descriptions to *functions* with LLMs | Stops at function level, not exact line level |
| | **PatchFinder** | arXiv 2024 | IR retrieval + LLM re-ranking to find fix commits | Commit level, not line level |
| | **"Lost in the End"** (Sovrano et al.) | FSE 2025 | Found LLMs miss bugs near the end of long files | Positional bias focus, not hint leakage |
| | **SecVulEval** (Ahmed et al.) | arXiv 2025 | Newer, cleaner statement-level C/C++ benchmark | Benchmark we build on! |
| | **From Trace to Line** (Xi et al.) | arXiv 2025 (ICLR'26 cycle) | LLM agents for OSS line localization | Complex agent setup, not advisory-redaction audit |
| | **LocVul** (Kalouptsoglou et al.) | *IST* 2026 | Seq2Seq LLM directly outputs vulnerable lines | Code-only; no hint-leakage control |
| | **SeVaLoc** (Wang & Lin) | 2026 | Explanation-guided Seq2Seq line localization | Builds on LocVul; does not measure advisory leakage |
| | **X-LocVul** (Le & Huynh) | arXiv 2026 | Evidence-propagation audit of cascaded C/C++ pipelines | Audits pipeline stages, not CVE hint redaction |

---

## 4. What Makes Our Work Novel (and Suitable for a Conference Paper)

Simply asking an LLM *"where is the bug?"* with `code + CVE + CWE` is **not novel anymore**. Our work becomes **genuinely novel and conference-worthy** because of **five concrete contributions**:

1. **Hint-Leakage Measurement & Redaction Protocol (Our Core Novelty):**  
   Code-only tools (`LineVul`, `LocVul`, `SeVaLoc`) do not use CVE text. By contrast, **advisory-guided** works (e.g., `Wu et al., ASE 2024`, `PatchFinder`) pass the full CVE description without testing whether it leaks the answer. At the line level, we quantify *how often* official CVE descriptions literally reveal vulnerable code tokens (`HIGH` = line identifier leaked, `MEDIUM` = function/file leaked, `LOW` = no leak), and build a **hint-redacted** version (replacing leaked names with `[FUNC]`, `[FILE]`, `[IDENT]`, `[EXPR]`) to separate *true security reasoning* from *Ctrl+F keyword matching*.
2. **Fair Baseline Comparison (`BM25` + Embeddings vs. LLMs):**  
   Instead of unfairly comparing an advisory-guided LLM against code-only tools (`LineVul`, `LocVul`), every method receives the **exact same text and numbered code** and outputs a ranked list of 5 lines.
3. **Counterfactual Patched-Code Test (Trustworthiness):**  
   Every vulnerable function is paired with its exact **fixed (patched)** version. We measure how often an LLM *falsely keeps flagging* a bug that is already fixed (**Patched False-Positive Rate**).
4. **Identifier-Renaming Shortcut Test:**  
   In 97/120 functions, we rename local variables to generic names (`var_1`, `var_2`, ...) to test whether models rely on meaningful variable names instead of program logic (**Renaming Flip Rate**).
5. **Automated + Manual Evidence Grounding Check:**  
   We verify whether the snippets quoted in the LLM's explanation **actually exist** in the code and on/near the predicted line—and manually check *"right line, wrong reason"* cases.

**Why it fits FIST-2027 Track 6 (*Cyber Security, Privacy, and Trustworthy Systems*):**
- FIST-2027 is a **6-page IEEE conference** focused on *intelligent, trustworthy, secure systems*.
- Auditing whether AI security localizers are genuinely trustworthy (or fooled by leaked hints, patched code, renamed variables, and hallucinated evidence) matches Track 6 directly.
- We already have **clean, surprising real data** (see Section 5 below!) rather than just opinions.

---

## 5. What We Have Already Completed & Discovered (Steps 1–4)

### Step 1 — Dataset Audit (`scripts/01_audit_datasets.py`)
*Report:* `results/01_dataset_audit.md`

We checked candidate datasets *before* writing any LLM code (and avoided downloading a 12.7 GB raw `CVEfixes` zip).

| Metric | SecVulEval (C/C++) | MegaVul-Java |
| :--- | ---: | ---: |
| Total rows inspected | 25,440 | 41,949 |
| Clean `(vulnerable, patched)` pairs | **10,024** | 162 |
| Unique paired CVEs | **4,276** | 128 |
| Unique projects | **609** | 93 |
| Eligible unique CVEs (10–150 lines, known CWE) | **3,233** | 98 |
| Median function length | 44.0 lines | 20.5 lines |
| Eligible CVEs from 2022–2024 | **928** | 53 |

> **Major Data-Quality Catch (great for our paper!):**  
> When we checked actual code similarity between vulnerable and patched pairs:
> - **MegaVul-Java (HF mirror):** Only **3 / 98 (3.1%)** had similarity ≥ 0.70! The other 95 accidentally paired *different overloaded Java methods* sharing the same name (e.g., `visit(MaterialRevision)` paired with `visit(ModifiedFile)`). We **rejected** it instead of publishing noisy results!
> - **SecVulEval (C/C++):** **2,921 / 3,233 (90.3%)** had similarity ≥ 0.70, and **2,341** had similarity ≥ 0.90!

### Step 2 — Official CVE Descriptions & Hint-Leakage Audit (`scripts/02_fetch_cve_and_leakage.py`)
*Report:* `results/02_cve_leakage_report.md` | *Cache:* `data/raw/cve_cache.json`

We fetched **100% (128 / 128)** official English descriptions from `cveawg.mitre.org` and measured verbatim leaks:
- **HIGH leak (line-level variable/API token leaked):** **21.1%** (27 / 128)
- **MEDIUM leak (function/file name leaked):** **17.2%** (22 / 128)
- **LOW leak (abstract, no direct code leak):** **61.7%** (79 / 128)
- **Combined leaking hints:** **38.3%**!

Real examples we caught:
- `CVE-2024-46722` literally says *"read `mc_data[i-1]` may out-of-bounds"*.
- `CVE-2024-47679` leaks **5 exact code tokens** (`I_FREEING`, `I_NEW`, `I_WILL_FREE`, `i_state`, `inode`).
- `CVE-2024-22667` literally says *"`did_set_langmap` in `map.c` calls `sprintf`"*.

### Step 3 — Balanced 120-Case Benchmark (`scripts/03_build_benchmark.py`)
*Data:* `data/annotations/benchmark_120.jsonl` & `benchmark_120_review.csv` | *Report:* `results/03_benchmark_summary.md`

We built a clean, frozen, stratified benchmark of **120 real-world C/C++ CVEs**:
- **108 unique open-source projects** (Linux is only 9/120 — very diverse!)
- **29 unique CWE categories** (top: `CWE-787`, `CWE-125`, `CWE-120`, `CWE-476`, `CWE-119`, `CWE-190`, `CWE-22`)
- **CVE years:** 2015–2024 (**74** from 2022–2024, **46** from ≤ 2021)
- **Median function length:** **49.5 lines** (min 12, max 120)
- **Median vuln/fixed similarity:** **0.993** (surgical 1–4 line fixes!)
- **Exact balanced hint buckets:** **40 HIGH / 40 MEDIUM / 40 LOW**
- **Renamed-variable coverage:** **97 / 120** functions have local variables renamed to `var_1`, `var_2`, ...
- **Redaction sanity example (`CVE-2024-26599`):**
  - *RAW:* `"pwm: Fix out-of-bounds access in of_pwm_single_xlate() With args->args_count == 2 args->args[2] is not defined."`
  - *REDACTED:* `"pwm: Fix out-of-bounds access in [FUNC]() With [EXPR] == 2 [EXPR] is not defined."`

### Step 4 — First Localizer Baseline: BM25 (`scripts/04_run_bm25.py`)
*Predictions:* `results/bm25_predictions.jsonl` | *Report:* `results/04_bm25_results.md`

BM25 is **pure keyword matching** (no AI, free, runs in <1 second).

**Overall (120 cases):**

| Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `cwe` | 120 | 9.2% | 14.2% | 20.0% | 0.124 |
| `cve_raw` | 120 | 12.5% | 28.3% | 40.8% | 0.215 |
| `cve_redacted` | 120 | 6.7% | 15.8% | 23.3% | 0.117 |
| `cve_raw_renamed` | 97 | 12.4% | 26.8% | 41.2% | 0.214 |

**By Hint Bucket (Raw CVE → Redacted CVE):**

| Hint Bucket | Query | Top-1 | Top-3 | Top-5 | MRR |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **HIGH (40)** | Raw CVE | **25.0%** | **50.0%** | **72.5%** | **0.407** |
| **HIGH (40)** | Redacted CVE | **7.5%** | **12.5%** | **22.5%** | **0.117** |
| **MEDIUM (40)** | Raw → Redacted | 5.0% → 5.0% | 10.0% → 10.0% | 17.5% → 15.0% | 0.082 → 0.077 |
| **LOW (40)** | Raw → Redacted | 7.5% → 7.5% | 25.0% → 25.0% | 32.5% → 32.5% | 0.158 → 0.158 |

> **Key Early Finding:** Dumb keyword search hits **72.5% Top-5** on `HIGH`-hint CVEs without understanding a single line of C — and **crashes by −50.0 percentage points** when hints are removed, while `LOW`-hint CVEs stay **100% unchanged** (32.5% → 32.5%). This proves our redaction protocol works cleanly and sharply!

---

## 6. How Localization Works (All Methods Compared Apples-to-Apples)

```text
  [Line-Numbered Function] + [Condition: None / CWE / Raw CVE / Redacted CVE]
                       │
      ┌────────────────┼────────────────┐
      ▼                ▼                ▼
  1. BM25         2. Embeddings     3. LLMs (2 diverse families)
  (keyword match) (vector match)    (structured JSON + explanation)
      │                │                │
      └────────────────┼────────────────┘
                       ▼
       Ranked top 5 lines: top_lines = [l1, l2, l3, l4, l5]
                       ▼
   Evaluate: Top-1/3/5, MRR, Raw→Redacted Drop (Δ),
             Patched FP Rate, Renaming Flip Rate, Evidence Grounding
```

**Status of LLM script:** `scripts/05_run_llm_localization.py` and `.env.example` are already built and ready to run. It supports **Gemini**, **OpenAI**, **Groq**, and **OpenRouter**, saves after every call (resumable), forces clean JSON output, checks whether `evidence_snippets` actually exist in the code, and runs all 6 conditions:
1. `code_only` — vulnerable code only
2. `cwe` — vulnerable code + CWE category
3. `cve_raw` — vulnerable code + real CVE description
4. `cve_redacted` — vulnerable code + hint-redacted CVE description
5. `patched_cve_raw` — **fixed** code + real CVE description *(false-positive check)*
6. `renamed_cve_raw` — **renamed-variable** code + real CVE description *(shortcut check)*

---

## 7. Next Steps (Roadmap to 15 January 2027)

| Step | What We Will Do | Target Dates |
| :--- | :--- | :--- |
| **Step 5 — Run Smoke Test & LLMs** | Add 1–2 API keys to `.env` (e.g., **Gemini** + **Groq/OpenRouter**). Run a 5-case smoke test first, then run all 120 cases × 6 conditions on **2 diverse LLMs**. | Dec 21–24 |
| **Step 6 — Add Embedding Baseline** | Build & run `scripts/06_run_embeddings.py` (free local `sentence-transformers` model ranking 3-line windows by cosine similarity). | Dec 24–25 |
| **Step 7 — Full Evaluation & Stats** | Build `scripts/07_evaluate_all.py`: generate final comparison tables (`BM25` vs `Embeddings` vs `LLM #1` vs `LLM #2`), `Raw→Redacted` drops, `Patched FP`, `Renaming Flip`, `Evidence Grounding`, CWE/year splits (2022–2024 vs ≤2021), and statistical tests (McNemar / bootstrap CIs). | Dec 26–28 |
| **Step 8 — Manual Verification & Figures** | Manually spot-check ~30–40 Top-1 LLM hits for *"right line, faithful reason"* vs. *"right line, wrong reason"*, document 3–4 failure modes, and generate crisp IEEE-style PDF charts. | Dec 29–Jan 2 |
| **Step 9 — Write 6-Page IEEE Paper** | Draft double-blind LaTeX paper in `paper/` (Intro, Related Work, Dataset & Audit, Experimental Setup, Results, Threats & Conclusion, References). | Jan 3–8 |
| **Step 10 — Review, Turnitin & Submit** | Proofread, check every number matches logs, verify **Turnitin ≤ 20%**, double-check **double-blind anonymity**, and submit PDF on **Microsoft CMT**. | Jan 9–14 *(buffer: Jan 15)* |

*(Bonus if time permits before Dec 28: add 20–30 brand-new 2025–2026 CVEs to directly test post-cutoff contamination!)*

---

## 8. Simple Glossary (Quick Reference for Advisor / Viva)

- **Localization:** Finding the *exact line number(s)* causing a vulnerability, not just saying "yes/no, this function is buggy."
- **Top-1 / Top-3 / Top-5:** How often the true vulnerable line appears in the model's top 1, top 3, or top 5 guesses.
- **MRR (Mean Reciprocal Rank):** Average of `1 / rank` of the correct line (`1.0` = rank 1, `0.5` = rank 2, `0.33` = rank 3, `0` = missed). Higher is better.
- **Hint Leakage:** When a CVE description directly mentions variable names, API calls, or function names from the vulnerable line.
- **Redaction:** Replacing those leaked code names with generic tags (`[FUNC]`, `[FILE]`, `[IDENT]`, `[EXPR]`) to test true reasoning.
- **Patched False-Positive Rate:** How often a model *wrongly* says a fixed/safe function is still vulnerable.
- **Renaming Flip Rate:** How often changing variable names (`buf` → `var_1`) makes the model change its answer from right to wrong (or vice versa).
- **Evidence Grounding:** Checking whether the code quotes in the model's explanation actually appear in the source code (catching hallucinations).
- **BM25:** A classic, non-AI keyword-search formula used to see how much accuracy simple word matching alone can achieve.
