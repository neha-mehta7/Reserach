# Complete Project Explanation — In Very Simple Words

*(Read this slowly once from top to bottom. No difficult computer science words are left unexplained!)*

---

## 1. The Whole Project in One Simple Story

Imagine you have a **50-line computer program** (a function). Someone tells you: *"Hey, there is a security mistake (bug) somewhere inside these 50 lines, and here is a short report describing it."*

Your job is to ask an **AI (like ChatGPT or Gemini)**:  
> **"Point to the exact line number where the mistake is, and tell me why."**

Now imagine the report says:  
> *"There is a mistake in the line that says `args->args[2]`."*

If the AI correctly answers *"Line 20!"*, **did the AI actually understand the bug?**  
**Not necessarily!** It might have just done **Ctrl+F (word search)** for `args->args[2]`. That is like a student getting 100/100 on a math test only because the teacher accidentally wrote the answer inside the question!

**Our research tests this honestly:**
1. First, we check how often real bug reports accidentally give away the answer.
2. Next, we **hide those giveaway words** and ask the AI again — to see if it *still* finds the right line!
3. We also test **non-AI simple tools** (plain word search and similarity search) on the exact same test, to see if a "dumb" tool can score just as high by cheating with keywords.
4. Finally, we test **whether we can trust the AI**:
   - If we give it the **already-fixed (safe)** code, does it stop screaming "BUG"?
   - If we **change the variable names** (e.g., `buffer` → `var_1`), does it get confused?
   - Are the **code quotes** inside its explanation actually real, or did the AI make them up?

That is our entire paper. Simple, honest, and genuinely useful!

---

## 2. Simple Dictionary (Every Word Translated)

Keep this open whenever you see a technical word:

| Technical Word | Simple Everyday Meaning |
| :--- | :--- |
| **Vulnerability** | A security mistake in code that hackers could abuse. |
| **Localization** | Finding the **exact line number** of the mistake (not just saying "yes, this code has a bug"). |
| **CVE** *(e.g., `CVE-2024-26599`)* | An official ID number given to a real public security bug, like a police case number. |
| **CVE Description / Advisory** | The short English paragraph explaining what that bug is. |
| **CWE** *(e.g., `CWE-119`)* | The general *category* of the bug (for example: "memory overflow" or "dividing by zero"). |
| **Function** | One self-contained block of code (ours are between 12 and 120 lines long). |
| **Vulnerable Code** | The **old, buggy** version of the function (before the developer fixed it). |
| **Patched / Fixed Code** | The **new, safe** version of the function (after the developer fixed it). |
| **Ground Truth (GT)** | The **real correct answer** (the exact line number that developers actually changed to fix the bug). |
| **LLM** | Large Language Model — smart AI chatbots like Google Gemini, OpenAI GPT, or Alibaba Qwen. |
| **Prompt** | The exact question/instructions we send to the AI. |
| **JSON** | A neat, strict fill-in-the-blank format (`{ "line": 20, "reason": "..." }`) so our Python code can read the AI's answer automatically. |
| **Top-1 Accuracy** | Out of 100 bugs, how many times the AI's **very first guess (#1)** was the exact right line. |
| **Top-3 / Top-5 Accuracy** | Out of 100 bugs, how many times the right line appeared somewhere inside the AI's **top 3** or **top 5** guesses. |
| **MRR** *(score from 0 to 1)* | Rewards guessing the right line *higher up* the list. Rank 1 = `1.0`, Rank 2 = `0.5`, Rank 3 = `0.33`, Rank 4 = `0.25`, Rank 5 = `0.20`, missed = `0`. Higher is better! |
| **Hint Leakage** | When the bug report accidentally writes out the exact variable name, function name, or code word from the buggy line (giving away the answer). |
| **Redaction** | Blacking out / hiding those giveaway code words using blank tags like `[FUNC]`, `[FILE]`, `[IDENT]`, `[EXPR]`. |
| **BM25** | A classic, non-AI **word-matching search formula** (similar to how old search engines or Ctrl+F rank lines that share words with your search). |
| **Embeddings (`MiniLM-Emb`)** | A small non-chatbot tool that converts sentences and code lines into lists of numbers representing their *rough meaning*, then picks the lines closest in meaning to the bug report. |
| **False Positive** | A **false alarm** — saying safe (already-fixed) code is still buggy. Lower is better! |
| **Flip Rate** | How often a tiny harmless change (like renaming `total` to `var_1`) makes the AI switch from right to wrong (or wrong to right). Lower is better! |
| **Evidence Grounding** | Checking whether the lines of code the AI *quoted* in its explanation actually appear in the code we gave it (catches fake/imagined quotes!). |
| **Similarity Score** *(0 to 1)* | How alike two pieces of code are. `0.99` means almost identical (only 1–2 lines changed). `0.30` means completely different functions! |
| **Overloaded Method** | In Java, two *completely different* functions can accidentally share the exact same name (like `print(text)` and `print(number)`). |
| **`p`-value** *(McNemar test)* | A statistics check telling us if a drop in score is **real** or just **luck**. Under `0.05` means "almost certainly real, not luck!" |
| **95% Confidence Interval (CI)** | A "likely range" for the true difference. If the whole range is below zero (like `[-0.41, -0.18]`), we are very sure the score genuinely went *down*. |
| **Double-Blind Review** | The conference hides our names from reviewers (and hides reviewers' names from us) so grading is fair. |
| **Dataset** | A big collection of real bugs saved in a file that we use to run our experiments. |
| **Baseline** | A simple existing tool we test *alongside* the AI so we can tell if the AI is actually better than something simple. |

---

## 3. One Real Example From Our Actual Dataset

Here is **`CVE-2024-26599`** (a real bug from the Linux kernel, C code):

- **The buggy code (line 20 is the real answer):**
  ```c
  10: if (args->args_count != 1 && args->args_count != 2)
  11:     return ERR_PTR(-EINVAL);
  ...
  20: if (args->args_count == 2 && args->args[2] & PWM_POLARITY_INVERTED)
  ```
  *(Why is Line 20 wrong? If there are only **2** items in a list, their positions are `[0]` and `[1]` — position `[2]` does **not exist**!)*

- **The official CVE description (our `cve_raw` version):**
  > *"pwm: Fix out-of-bounds access in `of_pwm_single_xlate()`. With `args->args_count == 2` `args->args[2]` is not defined."*  
  *(Look! It literally pasted the exact words from Line 20!)*

- **Our cleaned / hidden-hint version (our `cve_redacted` version):**
  > *"pwm: Fix out-of-bounds access in `[FUNC]()`. With `[EXPR] == 2` `[EXPR]` is not defined."*  
  *(Now the giveaway words are hidden! The tool actually has to read the code to figure out which line is wrong.)*

---

## 4. What Data (Datasets) Did We Check — and Which One Did We Use?

Before running any AI, we checked **4 public datasets** (all free on the internet):

| Dataset | Language | Size | What we did | Plain-English Reason |
| :--- | :--- | :--- | :--- | :--- |
| **`CVEfixes v1.0.8`** | Many | **12.7 GB** | Skipped | Too huge to download and clean in our timeline. |
| **`Big-Vul`** | C/C++ | Medium | Skipped | That online copy was missing both bug descriptions and exact changed line numbers, and older research already proved Big-Vul has lots of wrong labels. |
| **`MegaVul-Java`** | Java | 41,949 rows (~16 MB) | **Rejected after testing!** | When we checked if each "buggy" function matched its "fixed" version, only **3 out of 98** were actually the same function! The other 95 matched *different* Java functions that just shared a name (overloaded methods). Throwing away bad data keeps our research honest! |
| **`SecVulEval`** | **C/C++** | **25,440 rows (30.9 MB)** | **USED!** | Published in 2025, clean, small, directly links every buggy function to its **exact fixed version** (**90.3%** matched cleanly!), and has official CVE numbers, CWE bug categories, and changed line numbers. |

**Where did we get the English bug descriptions?**  
`SecVulEval` gives each bug's **CVE number** (like `CVE-2024-26599`), so our script downloaded the **official English bug report** directly from **CVE.org** (`cveawg.mitre.org`, free public website). We got **100%** of them!

---

## 5. What Is Inside Our Final 120-Bug Dataset?

We did **not** just grab 120 random messy examples. We filtered **25,440** rows down carefully:
- `25,440` total functions in `SecVulEval`
- → `10,024` clean `(buggy, fixed)` pairs
- → `3,233` unique bugs between 12 and 150 lines with a known bug category
- → `354` **super-clean** bugs (buggy & fixed versions are almost identical — only **1 to 4 lines changed**, and we fetched their real CVE description)
- → **Final balanced dataset: `120` bugs** saved in `data/annotations/benchmark_120.jsonl` (and `benchmark_120_review.csv` if you want to open it in Excel!).

**Exact contents of those 120 bugs:**
- **108 different real software projects** (Linux is only 9 of them — so it's NOT just Linux!).
- **29 different bug categories (CWEs)** — e.g., out-of-bounds memory write (32), out-of-bounds read (12), buffer copy without size check (12), null pointer crash (9), integer overflow (7), path traversal (6).
- **Years:** 2015 to 2024 (**74 newer bugs** from 2022–2024, **46 older bugs** from 2015–2021).
- **Length of each function:** Typical (median) size is **about 50 lines** (shortest = 12, longest = 120).
- **How clean are the fixes?** Median similarity between buggy and fixed code is **99.3%** (meaning tiny, clean 1–4 line fixes!).
- **Exact balanced "hint" groups (40 + 40 + 40 = 120):**
  - **40 `HIGH`-hint:** The bug report literally repeats at least one variable/API word from the exact buggy line.
  - **40 `MEDIUM`-hint:** The bug report names the function or file, *not* the exact buggy line word.
  - **40 `LOW`-hint:** No direct code names appear in the bug report at all.
- **Renamed-variable copies:** For **97 out of 120** bugs, we automatically created a second copy where local variable names are changed to `var_1`, `var_2`, etc.

---

## 6. Every Single Step We Actually Did (In Order)

| Step | Script File | What It Did (In Simple Words) | Result File |
| :--- | :--- | :--- | :--- |
| **Step 1** | `scripts/01_audit_datasets.py` | Downloaded `SecVulEval` & `MegaVul-Java`, checked sizes, matched buggy & fixed functions, and caught that `MegaVul-Java` had mismatched pairs. | `results/01_dataset_audit.md` |
| **Step 2** | `scripts/02_fetch_cve_and_leakage.py` | Downloaded real English bug reports from CVE.org for 128 bugs and counted how many accidentally leaked code words (**38.3%** leaked!). | `results/02_cve_leakage_report.md` |
| **Step 3** | `scripts/03_build_benchmark.py` | Built our final **120 clean bugs** (`40 HIGH / 40 MEDIUM / 40 LOW`), created hidden-hint versions (`cve_redacted`), and created renamed-variable versions (`var_1`, `var_2`). | `data/annotations/benchmark_120.jsonl` |
| **Step 4** | `scripts/04_run_bm25.py` | Ran **plain keyword search (`BM25`)** on all 120 bugs — free, took 1 second. | `results/04_bm25_results.md` |
| **Step 5** | `scripts/05_run_llm_localization.py` | Asked **3 real AI models** (Gemini, GPT-OSS, Qwen) to find the top 5 buggy lines, explain why, and quote real code lines. Saves automatically after every single call! | `results/llm_*.jsonl` |
| **Step 6** | `scripts/06_run_embeddings.py` | Ran **meaning-similarity search (`MiniLM-Emb`)** locally on your laptop CPU — free! | `results/06_embeddings_results.md` |
| **Step 7** | `scripts/07_evaluate_all.py` | Graded all 5 tools side by side, checked if differences were real or luck (`p`-value & 95% CI), and drew **4 graphs** for the paper! | `results/07_final_report.md` & `paper/figures/` |
| **Step 8** | *(Manual check)* | We opened real AI answers by hand to inspect where the AI got fooled, where hiding hints hurt it, and whether its explanations matched its line numbers. | `results/08_error_and_evidence_analysis.md` |
| **Paper Draft** | `paper/main.tex` | Created the first **double-blind 6-page IEEE conference paper** with real tables, citations, and graphs — leaving `[TBD]` markers for tomorrow's final numbers. | `paper/main.tex` & `paper/references.bib` |

---

## 7. The 5 Tools (Models) We Tested — Like 5 Students Taking Quizzes

All 5 tools get the **exact same numbered code** and must return **5 ranked line numbers** (best guess first).

| Tool / Model | Who Made It | Type | Plain-English Description | Progress Saved Today |
| :--- | :--- | :--- | :--- | :--- |
| **1. BM25** | Classic formula | Non-AI | Pure word-matching search (like Ctrl+F). | **100% done** (457 tests) |
| **2. MiniLM-Emb** | Open source | Small non-chat AI | Matches code lines and bug reports by rough meaning. | **100% done** (457 tests) |
| **3. Gemini-2.5-Flash** | Google | Closed AI (free API key) | Fast modern AI chatbot from Google. | **390 tests saved** |
| **4. GPT-OSS-120B** | OpenAI | Open-weight AI (via Groq free key) | Very large (120 billion parameter) open AI model. | **99 tests saved** |
| **5. Qwen3.8-27B** | Alibaba | Open-weight AI (via Groq free key) | Strong coding/reasoning open AI model (27 billion parameters). | **103 tests saved** |

*(Using 3 different companies — Google, OpenAI, and Alibaba — proves our findings aren't just a quirk of one company's AI!)*

**The 6 "quizzes" (test conditions) we give each AI:**
1. **`code_only`:** Only the buggy code (no hints, no report).
2. **`cwe`:** Buggy code + general bug type (e.g., "Out-of-bounds write").
3. **`cve_raw`:** Buggy code + real original bug report (may contain giveaway words).
4. **`cve_redacted`:** Buggy code + bug report with giveaway words **hidden** (`[FUNC]`, `[IDENT]`, `[EXPR]`).
5. **`patched_cve_raw`:** The **already-fixed, safe** code + real bug report *(checks if AI gives false alarms!)*.
6. **`renamed_cve_raw`:** Buggy code with variable names replaced (`var_1`, `var_2`) + real bug report *(checks if AI only reads variable names!)*.

---

## 8. What Did We Find So Far? (In Normal Words!)

### Finding 1: Real bug reports give away the answer a LOT!
Out of 128 real official CVE reports we checked:
- **21 out of 100** literally named a variable/word from the exact buggy line (`HIGH` leak).
- **17 out of 100** named the function or file (`MEDIUM` leak).
- **About 38 out of 100** leaked *some* direct code clue!

### Finding 2: Hiding hints destroys simple word search, but AI survives much better!
Look at the **40 `HIGH`-hint bugs** (the ones with giveaway words):
- **BM25 (plain word search):**
  - With giveaway words: found the right line in its **Top 5** on **72.5%** of bugs *(almost 3 out of 4!)* — without understanding programming at all!
  - With giveaway words **hidden**: crashed down to **22.5%** *(only 1 out of 4!)* — a **50-point drop**!
  - On `LOW`-hint bugs (which had no giveaway words), BM25 **did not change at all** (`32.5%` → `32.5%`). *That proves our hiding script works fairly!*
- **MiniLM-Emb (meaning search):**
  - Only got **40.0%** Top-5 even *with* giveaway words — **worse than simple word search**, because exact weird variable names get blurred when converted to "rough meaning."
- **The 3 AI models (LLMs):**
  - **`Gemini-2.5-Flash`** *(39 bugs)*: Top-1 **66.7% → 64.1%** (tiny 2.6-point drop), Top-5 **84.6% → 84.6%**.
  - **`Qwen3.8-27B`** *(40 bugs)*: Top-1 **67.5% → 65.0%** (tiny 2.5-point drop), Top-5 **90.0% → 87.5%**.
  - **`GPT-OSS-120B`** *(35 bugs)*: Top-1 **60.0% → 51.4%** (**8.6-point drop**, real drop in MRR!).

### Finding 3: The full bug report helps WAY more than just knowing the bug type (`Gemini`)
- **Code alone:** **36%** Top-1 *(about 36 out of 100 right on the 1st guess)*.
- **Code + bug type (CWE):** **37%** Top-1 *(barely any better — only +1 point!)*.
- **Code + real bug report:** **47.5%** Top-1 *(+11.5 points better!)*.

### Finding 4: Older bugs vs. Newer bugs *(huge surprise on Gemini!)*
- On **older bugs (2015–2021)**, hiding giveaway words caused **NO drop at all** (actually stayed around **63–68%** Top-1 — likely because older famous bugs are easier or already seen during AI training!).
- On **newer bugs (2022–2024)** with `HIGH` hints, hiding giveaway words dropped Gemini's Top-1 from **78.6% down to 57.1%** (**−21.4 points!**).

### Finding 5: AI quotes real code — BUT sometimes mixes up the line number!
- **99.6% to 100%** of the code quotes our 3 AIs gave actually existed word-for-word in the program! *(They almost never invented fake lines of code.)*
- **Cool mistake we caught by hand (`CVE-2022-0137`):** Gemini **explained the exact real bug perfectly in English** (`y > img->height` should be `y >= img->height`), yet put **line 30** instead of **line 23** as its #1 answer!

---

## 9. Which Research Papers Do We Compare With (and Why)?

Think of it like a school exam:
- **Direct comparison (fair fight!):** Our **BM25** and **MiniLM-Emb** tools took the **exact same quiz with the exact same bug reports** as Gemini, GPT-OSS, and Qwen.
- **Related papers we talk about (NOT unfairly compared side by side):**
  - Papers like **LineVul (2022)**, **IVDetect (2021)**, **VulDeeLocator (2020)**, **COSTA (2024)**, **LocVul (2026)**, and **SeVaLoc (2026)** do **not** get the CVE bug report — they only see the code. Comparing an AI *with* a bug report directly against a tool *without* a bug report would be unfair (like comparing an open-book exam to a closed-book exam!).
  - Other recent papers we cite to show we read the latest work:
    - **Big-Vul (2020)** & **CVEfixes (2021)**: older famous datasets.
    - **Croft et al. (2023)** & **PrimeVul (2025)**: showed older datasets have lots of wrong labels and duplicates.
    - **Ullah et al. (2024)**: showed AIs flip answers when variable names change.
    - **Zhang et al. (2024)** & **Wu et al. (2024)**: tested LLMs on line localization and CVE-to-function matching.
    - **Sovrano et al. (2025)**: showed LLMs miss bugs near the end of long files.
    - **SecVulEval (2025)**: the clean dataset we used!
    - **Xi et al. (2025)** & **X-LocVul (2026)**: very recent LLM agent & audit papers.

---

## 10. What Is Actually New (Novel) About Our Paper?

If your advisor asks *"What is new here that wasn't in older papers?"*, give these **4 simple answers**:

1. **We measured and hid giveaway words in real CVE reports.** Older **code-only** tools (`LineVul`, `LocVul`, `SeVaLoc`, etc.) don't take CVE reports at all—so they don't have this problem. *However*, newer **report-guided** papers (like `Wu et al., ASE 2024` for finding functions, or `PatchFinder` for finding commits) **do** pass the full CVE report as input without testing whether the report literally spoiled the answer (`38.3%` leak!). We close that exact gap at the **line level**.
2. **We ran a fair fight against non-AI word search (`BM25`).** Nobody expects simple Ctrl+F to hit **72.5% Top-5** on `HIGH`-hint bugs and crash by **50 points** once words are hidden!
3. **We caught a real hidden bug in a public Java dataset (`MegaVul-Java`).** Only **3 out of 98** pairs matched properly — reporting this honestly helps other researchers avoid bad data.
4. **We test trustworthiness in 4 ways (matching FIST-2027's "Trustworthy Systems" track):**
   - Older vs. newer bugs
   - Fixed (safe) code false alarms *(finishing tomorrow!)*
   - Renamed-variable confusion *(finishing tomorrow!)*
   - Real-code quotes + human check of AI mistakes (like getting the English right but the line number wrong!)

---

## 11. What Happens Tomorrow (22 Dec 2026)

Your free daily limits reset at:
- **Groq** (`GPT-OSS-120B` & `Qwen3.8-27B`): **5:30 AM IST**
- **Google Gemini** (`Gemini-2.5-Flash`): **1:30 PM IST**

Anytime after **1:30 PM IST**, just open this chat and say **"resume"**. We will:
1. Finish the leftover quizzes (`code_only`, `cwe`, **fixed-code test**, **renamed-variable test**, and `MEDIUM`/`LOW` bugs on Groq).
2. Re-run `07_evaluate_all.py` to update every table and graph with final **100% complete numbers**.
3. Replace the few red `[TBD]` spots in `paper/main.tex`.
4. Check our **6-page IEEE PDF**, verify it is **double-blind** (no names anywhere), check similarity (**≤ 20%**), and submit to **FIST-2027** well before **15 January 2027**!
