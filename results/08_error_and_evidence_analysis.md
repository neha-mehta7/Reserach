# Step 8: Preliminary Qualitative Error & Evidence-Faithfulness Analysis

*(Based on completed `Gemini-2.5-Flash` predictions: `cve_raw` n=118, `cve_redacted` n=118, `code_only` n=75, `cwe` n=75.)*

## 1. Summary of Grounding Check
- **Automated verbatim snippet check:** **99.6%** (`Gemini-2.5-Flash`), **100.0%** (`GPT-OSS-120B`), **99.6%** (`Qwen3.8-27B`) of quoted `evidence_snippets` genuinely exist in the source code (and **97.8%–99.2%** fall inside the Top-1 ± 1 line window).
- **Important nuance:** Verbatim snippet grounding is *necessary but not sufficient*—manual inspection revealed cases where the explanation is **right** while the predicted line index is **wrong**, and cases where removing advisory hints causes the LLM to fall back to **generic heuristics** or **fabricated rationales**.

## 2. Four Concrete Failure / Phenomenon Modes Discovered

### Mode A — Hint-Loss Fallback to Generic Heuristics (`HIGH` Raw Hit → Redacted Miss)
- **`CVE-2022-23645`** (`CWE-125`, GT=`[32]` `*dataoffset = ntohs(bh->hdrsize);`):
  - `code_only`: Line 7 (wrong — generic `sizeof(pointer)` suspicion)
  - `cve_raw`: **Line 32 (HIT)** — accurately flags unvalidated `bh->hdrsize`
  - `cve_redacted`: **Line 7 (MISS)** — reverts directly back to the `code_only` heuristic!
- **`CVE-2022-31135`** (`CWE-129`, GT=`[8]` `if (is_int && idx <= area->evidence().size() && idx >= 0)`):
  - `code_only`: Line 7 (wrong)
  - `cve_raw`: **Line 8 (HIT)** — correctly catches off-by-one `idx <= size()`
  - `cve_redacted`: **Line 7 (MISS)** — shifts to an unrelated `argv` validation claim.

### Mode B — Placeholder-Induced Confusion (`CVE-2024-36978`)
- **`CVE-2024-36978`** (`CWE-787`, Linux `multiq_tune`, GT=`[18]` `removed = kmalloc(...)`):
  - `code_only`: Line 16 (wrong)
  - `cve_raw`: **Line 18 (HIT)** — correctly identifies allocation using stale `q->bands`
  - `cve_redacted`: **Line 58 (MISS)** — loses track of which variable `[EXPR]` refers to and flags line 58 instead.

### Mode C — Explanation–Index Misalignment (*Right Reason, Wrong Line!*)
- **`CVE-2022-0137`** (`CWE-787`, GT=`[23]` `y < 0 || y > img->height)`):
  - `cve_redacted` **explicitly wrote the exact right vulnerability explanation** (*"The bounds check for the y coordinate uses `'y > img->height'` instead of `'y >= img->height'`"*), **yet output line `30` as Rank 1** (`top1=0`)!
  - *Implication:* Automated line-index evaluation slightly undercounts semantic comprehension when LLMs misalign prose with JSON `top_lines`.

### Mode D — Genuine Advisory Value (`code_only` Miss → `cve_raw` Hit: **17 cases** on Gemini)
- Examples: `CVE-2024-36978`, `CVE-2022-21731` (`CWE-843`, TensorFlow 64→32-bit truncation), `CVE-2022-31135`, `CVE-2022-4639` (`CWE-134`, format string), `CVE-2022-23645`.
- On **17 of the 75 paired cases (22.7%)**, adding the official CVE advisory turned a `code_only` **miss** into a `cve_raw` **Top-1 hit**—showing advisories *genuinely* supply missing root-cause context when code alone looks ambiguous.

## 3. Preliminary Manual Faithfulness Pass (First 12 `cve_raw` Top-1 Hits)
Out of the first 12 `cve_raw` Top-1 hits inspected in detail (`CVE-2024-46689`, `CVE-2024-36978`, `CVE-2024-26599`, `CVE-2024-1433`, `CVE-2022-21731`, `CVE-2022-31135`, `CVE-2022-2652`, `CVE-2022-4639`, `CVE-2022-37032`, `CVE-2022-23645`, `CVE-2022-31621`, `CVE-2021-37232`):
- **12 / 12 (100%)** quoted real code and articulated a security mechanism consistent with the CVE root cause (`FAITHFUL`).
- *Caveat:* Next step (after completing `MEDIUM` & `LOW` + `patched_cve_raw` + `renamed_cve_raw`) is to inspect **40 stratified hits across all 3 hint buckets and all 3 LLMs** so `MEDIUM` and `LOW` hits are equally represented (we expect lower faithfulness on harder `LOW`-hint cases!).
