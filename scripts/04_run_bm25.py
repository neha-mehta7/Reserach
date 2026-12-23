"""
Step 4: Run our FIRST real vulnerability line localizer — BM25 (lexical IR baseline).

For each of the 120 benchmark functions, BM25 scores EVERY line of code against
the query text and outputs the top 5 ranked line numbers (top_lines).

Conditions tested:
  - cwe       : query = "<CWE-ID> <CWE-Name>"
  - cve_raw   : query = official CVE description (WITH hints)
  - cve_red   : query = hint-redacted CVE description (hints masked!)
  - cve_raw_renamed : raw CVE description against renamed-variable code

Outputs:
  - results/bm25_predictions.jsonl
  - results/04_bm25_results.md
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np
from rank_bm25 import BM25Okapi

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_120.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def tokenize_code_or_text(text: str) -> list[str]:
    """Split camelCase, snake_case, and punctuation into lowercase word tokens."""
    # Remove redaction placeholders so they don't match literal text
    text = re.sub(r"\[(FUNC|FILE|IDENT|EXPR)\]", " ", text)
    # Split camelCase
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    # Keep words/numbers
    tokens = re.findall(r"[a-zA-Z0-9]+", text.lower())
    # Also add underscores split chunks already handled by regex
    return [t for t in tokens if len(t) >= 2]


def rank_lines_bm25(code: str, query: str, top_k: int = 5) -> list[int]:
    lines = code.splitlines()
    corpus = [tokenize_code_or_text(ln) for ln in lines]
    # Keep track of non-empty tokenized lines
    valid_indices = [i for i, toks in enumerate(corpus) if toks]
    if not valid_indices:
        return list(range(1, min(top_k, len(lines)) + 1))

    q_toks = tokenize_code_or_text(query)
    if not q_toks:
        return [i + 1 for i in valid_indices[:top_k]]

    bm25 = BM25Okapi([corpus[i] for i in valid_indices])
    scores = bm25.get_scores(q_toks)
    # Sort descending (stable tie-break by earlier line)
    ranked_pos = np.argsort(-scores, kind="stable")[:top_k]
    return [valid_indices[p] + 1 for p in ranked_pos]


def score_prediction(top_lines: list[int], gt_lines: list[int]) -> dict:
    gt = set(gt_lines)
    top1 = int(len(top_lines) >= 1 and top_lines[0] in gt)
    top3 = int(any(ln in gt for ln in top_lines[:3]))
    top5 = int(any(ln in gt for ln in top_lines[:5]))
    rr = 0.0
    for rank, ln in enumerate(top_lines, 1):
        if ln in gt:
            rr = 1.0 / rank
            break
    return {"top1": top1, "top3": top3, "top5": top5, "rr": rr}


def summarize(rows: list[dict], key: str = "ALL") -> str:
    n = len(rows)
    if n == 0:
        return f"| {key} | 0 | - | - | - | - |"
    t1 = 100.0 * sum(r["top1"] for r in rows) / n
    t3 = 100.0 * sum(r["top3"] for r in rows) / n
    t5 = 100.0 * sum(r["top5"] for r in rows) / n
    mrr = sum(r["rr"] for r in rows) / n
    return f"| {key} | {n} | {t1:.1f}% | {t3:.1f}% | {t5:.1f}% | {mrr:.3f} |"


def main() -> None:
    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    print(f"Loaded {len(data)} benchmark cases.")

    preds = []
    for item in data:
        conditions = {
            "cwe": (item["vuln_code"], f"{item['cwe_id']} {item['cwe_name']}"),
            "cve_raw": (item["vuln_code"], item["cve_raw"]),
            "cve_redacted": (item["vuln_code"], item["cve_redacted"]),
            "cve_raw_renamed": (item["renamed_vuln_code"], item["cve_raw"]),
        }
        for cond, (code, query) in conditions.items():
            if cond == "cve_raw_renamed" and not item["rename_map"]:
                continue
            top_lines = rank_lines_bm25(code, query, top_k=5)
            m = score_prediction(top_lines, item["gt_lines"])
            preds.append({
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "condition": cond,
                "method": "BM25",
                "top_lines": top_lines,
                "gt_lines": item["gt_lines"],
                **m,
            })

    out_jsonl = RESULTS_DIR / "bm25_predictions.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for p in preds:
            f.write(json.dumps(p) + "\n")

    lines = [
        "# Step 4: BM25 Baseline Line-Localization Results",
        "",
        "Pure keyword matching (zero AI/LLM cost) ranking every line of code against the query text.",
        "",
        "## Overall Results (All 120 Cases)",
        "",
        "| Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cond in ("cwe", "cve_raw", "cve_redacted", "cve_raw_renamed"):
        sub = [p for p in preds if p["condition"] == cond]
        lines.append(summarize(sub, cond))

    # Hint-level breakdown for RAW vs REDACTED
    lines.extend([
        "",
        "## Hint-Level Breakdown: Raw CVE vs. Redacted CVE",
        "",
        "| Hint Bucket | Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for hl in ("HIGH", "MEDIUM", "LOW"):
        for cond in ("cve_raw", "cve_redacted"):
            sub = [p for p in preds if p["hint_level"] == hl and p["condition"] == cond]
            n = len(sub)
            t1 = 100.0 * sum(r["top1"] for r in sub) / n
            t3 = 100.0 * sum(r["top3"] for r in sub) / n
            t5 = 100.0 * sum(r["top5"] for r in sub) / n
            mrr = sum(r["rr"] for r in sub) / n
            lines.append(f"| **{hl}** | `{cond}` | {n} | {t1:.1f}% | {t3:.1f}% | {t5:.1f}% | {mrr:.3f} |")

    report_path = RESULTS_DIR / "04_bm25_results.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))
    print(f"\nSaved predictions -> {out_jsonl}")
    print(f"Saved report      -> {report_path}")


if __name__ == "__main__":
    main()
