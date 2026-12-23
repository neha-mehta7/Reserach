# Architecture: `HintGuard-Agent`
### A 4-Agent, Tool-Augmented Framework for Trustworthy Vulnerability Localization

*(Designed for FIST-2027, Track 6 — Cyber Security, Privacy, and Trustworthy Systems)*

---

## 1. High-Level Architecture Diagram

```mermaid
flowchart TD
    IN["Input: Line-Numbered Function (C/C++) + Optional CVE Advisory"] --> A1

    subgraph A1["Agent 1: Advisory Triage & Router (Deterministic Tool Agent)"]
        T1["Extract code identifiers\n& measure hint leakage"]
        T2["Route decision:\nHIGH / MEDIUM / LOW / NONE"]
        T1 --> T2
    end

    A1 --> A2

    subgraph A2["Agent 2: Evidence Retriever Agent (Multi-Tool Search)"]
        direction LR
        B1["Tool 1: BM25\n(exact word match)"]
        B2["Tool 2: MiniLM-Emb\n(meaning similarity)"]
        B3["Tool 3: Security Pattern Scanner\n(pointers, arrays, alloc/copy,\nbounds & null checks)"]
        B1 & B2 & B3 --> FUSE["Weighted Score Fusion\n(weights set by Triage route)\n→ Top-8 Candidate Shortlist"]
    end

    A2 --> A3

    subgraph A3["Agent 3: Security Localizer Agent (LLM)"]
        L1["Reads full numbered code,\nadvisory, & Top-8 shortlist"]
        L2["Produces structured JSON:\n• is_vulnerable (true/false)\n• top_lines (ranked 1..5)\n• primary_explanation\n• evidence_snippets"]
        L1 --> L2
    end

    A3 --> A4

    subgraph A4["Agent 4: Critic & Verifier Agent (Deterministic Tool + LLM)"]
        V1["Tool: Snippet-Line Aligner\nCheck verbatim existence &\nfind exact line number(s)"]
        V2["LLM Self-Audit:\n• Does explanation match Top-1?\n• Is a safety guard ALREADY present?\n• Is it a false alarm on patched code?"]
        V1 --> V2
    end

    V2 --> DEC{"PASS or\nREFINE?"}
    DEC -- "REFINE\n(max 1 loop)" --> FB["Targeted Feedback Note\n(mismatch / missing check / guard found)"]
    FB --> A3
    DEC -- "PASS\n(or loop done)" --> ALIGN["Final Snippet-Line Alignment\n(re-rank if snippet clearly matches\na different line than Top-1)"]
    ALIGN --> OUT["Final Output:\n• Verified Verdict (Vuln / Safe)\n• Final Top-5 Ranked Lines\n• Grounded Explanation\n• Full Audit Trace JSON"]
```

---

## 2. Plain-English Explanation of Each Agent

### Agent 1 — Advisory Triage & Router *(Fast, Free, Deterministic)*
* **Role:** The "receptionist" who inspects the incoming bug report before anyone spends AI tokens.
* **Tools used:** `extract_code_identifiers()`, `detect_hint_leakage()`
* **Input:** Raw function code + optional CVE description.
* **Output (Routing Decision):**
  * **`HIGH` route** *(advisory directly names code variables/APIs)* → tells Agent 2 to trust **BM25 keyword search heavily**.
  * **`MEDIUM` route** *(advisory names only function/file)* → **balanced weights** across BM25 + MiniLM + Security Patterns.
  * **`LOW` / `NONE` route** *(abstract advisory or code-only)* → leans on **MiniLM meaning search + Security Pattern Scanner** (since keywords won't help!).
* **Why it exists:** Directly applies our empirical discovery that BM25 hits **72.5% Top-5** on `HIGH`-hint CVEs in < 1 ms for **$0**, while failing on `LOW`-hint CVEs.

---

### Agent 2 — Evidence Retriever Agent *(Fast, Free, Multi-Tool)*
* **Role:** The "search assistant" that scans the whole function using **3 independent tools** and hands Agent 3 a focused shortlist of suspicious lines.
* **Tools used:**
  1. **`bm25_search(code, query)`** — classic keyword overlap ranking.
  2. **`minilm_search(code, query)`** — dense vector cosine similarity over 3-line windows (`all-MiniLM-L6-v2`).
  3. **`security_pattern_scan(code)`** — flags lines containing high-risk C/C++ constructs:
     * Memory/string APIs (`strcpy`, `memcpy`, `sprintf`, `kmalloc`, `malloc`, `free`, `kfree`, `memremap`, …)
     * Array/pointer operations (`[`, `->`, `*ptr`, arithmetic indexing)
     * Boundary/validation conditions (`if`, `<`, `<=`, `>`, `>=`, `== NULL`, `sizeof`)
* **Fusion formula (transparent & reproducible):**
  $$\text{score}(\ell) = w_{\text{bm25}} \cdot \tilde{s}_{\text{bm25}}(\ell) + w_{\text{emb}} \cdot \tilde{s}_{\text{emb}}(\ell) + w_{\text{pat}} \cdot \tilde{s}_{\text{pat}}(\ell)$$
  where scores are normalized to $[0, 1]$, and weights depend on Agent 1's route:

  | Route from Agent 1 | $w_{\text{bm25}}$ | $w_{\text{emb}}$ | $w_{\text{pat}}$ |
  | :--- | :---: | :---: | :---: |
  | `HIGH` *(leaked tokens)* | **0.60** | 0.20 | 0.20 |
  | `MEDIUM` *(func/file only)* | 0.35 | 0.35 | 0.30 |
  | `LOW` / `NONE` *(no direct clues)* | 0.15 | **0.45** | **0.40** |

* **Output:** Top-8 candidate shortlist with exact line numbers, code text, and per-tool scores.

---

### Agent 3 — Security Localizer Agent *(LLM Reasoning)*
* **Role:** The "security analyst" who reads the **full line-numbered function**, the **CVE advisory**, and **Agent 2's Top-8 shortlist** (treated as hints to inspect—never blindly obeyed!).
* **Settings:** `temperature = 0` for repeatability; strict JSON output.
* **Output:**
  ```json
  {
    "is_vulnerable": true,
    "top_lines": [20, 10, 17, 13, 6],
    "primary_explanation": "When args->args_count == 2, valid indices are 0 and 1, so args->args[2] reads out of bounds.",
    "evidence_snippets": ["if (args->args_count == 2 && args->args[2] & PWM_POLARITY_INVERTED)"]
  }
  ```

---

### Agent 4 — Critic & Verifier Agent *(Deterministic Tool + LLM Self-Audit)*
* **Role:** The "senior reviewer" who double-checks Agent 3's answer *before* showing it to the developer.
* **Step 4a — Deterministic Tool Check (`verify_snippet_lines()`):**
  * Checks whether every string in `evidence_snippets` actually exists verbatim in the code.
  * Finds the exact line number(s) containing each snippet and checks whether they match `top_lines[0]`!
  * *(Directly catches bugs like **`CVE-2022-0137`**, where Gemini wrote the right explanation in English but returned line 30 instead of line 23!)*
* **Step 4b — LLM Critic Audit:**
  * Receives: code + advisory + Agent 3's proposal + Agent 4a's tool report.
  * Checks three specific questions:
    1. Does the proposed **rank-1 line** genuinely cause the described bug (or is it merely adjacent/unrelated)?
    2. Is a **proper bounds/null/length guard already present** *(crucial for cutting **Patched False Positives** on fixed code!)*?
    3. Does Agent 3's prose explanation match the exact line number in `top_lines[0]`?
  * Outputs: `status: "PASS"` or `status: "REFINE"` with a concrete 1–2 sentence `feedback` note (and optional `suggested_verdict`).
* **Feedback Loop (Strictly Capped at 1 Refinement):**
  * If `REFINE` → Agent 3 re-evaluates **once** using Agent 4's feedback note.
  * Final safeguard: if Agent 3's primary verbatim snippet unambiguously appears on a single line `L != top_lines[0]`, **Snippet-Line Alignment** promotes `L` to rank 1 (logging the correction explicitly!).

---

## 3. Shared State Object (Passed Between Agents)

Every bug produces one **complete, inspectable JSON audit trace** (great for reproducibility, viva demos, and error analysis!):

```json
{
  "id": "cpp_200",
  "cve_id": "CVE-2024-26599",
  "condition": "cve_raw",
  "agent1_triage": { "route": "HIGH", "leaked_tokens": ["args", "args_count"], "weights": [0.60, 0.20, 0.20] },
  "agent2_retriever": { "shortlist_lines": [20, 10, 17, 6, 13, 21, 9, 14] },
  "agent3_draft": { "is_vulnerable": true, "top_lines": [20, 10, 17, 13, 6], "evidence_snippets": ["..."] },
  "agent4_critic": { "snippet_line_match": true, "status": "PASS", "feedback": "" },
  "refined": false,
  "alignment_override": false,
  "final": { "is_vulnerable": true, "top_lines": [20, 10, 17, 13, 6] },
  "llm_calls": 2,
  "latency_s": 2.4
}
```

---

## 4. How We Prove Every Agent Actually Helps (Ablation Plan)

Rather than just claiming "multi-agent is better," we run **paired comparisons on the exact same bugs**:

| Variant | What It Tests |
| :--- | :--- |
| **Non-LLM Baselines** (`BM25`, `MiniLM-Emb`, `LineVul-2022`) | Lower bound (zero LLM cost) |
| **Single-Prompt LLM** *(already collected!)* | Baseline LLM without agents |
| **Agent v1: Triage + Retriever + Localizer** *(no Critic)* | Does **tool-augmented shortlisting** improve `Top-1 / Top-5 / MRR`? |
| **Agent v2: Full `HintGuard-Agent`** *(+ Critic + Alignment)* | Does the **Critic loop + Alignment** raise `Top-1`, `F1`, and cut **Patched False Alarms**? |

**API Budget Efficiency:**
* Agents 1, 2, and 4a are **100% local & free** ($0, < 20 ms total).
* Only Agent 3 (Localizer) and Agent 4b (Critic) call the LLM → **2 calls** when `PASS`, **3 calls** only when `REFINE` triggers.
* Easily runs on **free Groq & Gemini quotas** before **FIST-2027 (15 January 2027)**!
