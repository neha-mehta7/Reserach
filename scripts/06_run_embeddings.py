"""
Step 6: Run our second non-LLM baseline — Dense Semantic Embedding line ranking.

Uses a lightweight local SentenceTransformer model (`all-MiniLM-L6-v2`) on CPU:
  - Encodes the query text (CWE / Raw CVE / Redacted CVE) into a vector.
  - Encodes each line ± 1 neighboring line (3-line window) into a vector.
  - Ranks lines by cosine similarity to the query -> top 5 line numbers.

Zero API cost, 100% reproducible!

Outputs:
  - results/embeddings_predictions.jsonl
  - results/06_embeddings_results.md
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np
from sentence_transformers import SentenceTransformer

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_120.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def clean_query(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\[(FUNC|FILE|IDENT|EXPR)\]", " ", text)).strip()


def build_line_windows(code: str, radius: int = 1) -> tuple[list[int], list[str]]:
    lines = code.splitlines()
    line_nums = []
    windows = []
    for i, ln in enumerate(lines):
        if not ln.strip():
            continue
        lo = max(0, i - radius)
        hi = min(len(lines), i + radius + 1)
        win = " ".join(x.strip() for x in lines[lo:hi] if x.strip())
        if win:
            line_nums.append(i + 1)
            windows.append(win)
    return line_nums, windows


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


def summarize(rows: list[dict], label: str) -> str:
    n = len(rows)
    if n == 0:
        return f"| {label} | 0 | - | - | - | - |"
    t1 = 100.0 * sum(r["top1"] for r in rows) / n
    t3 = 100.0 * sum(r["top3"] for r in rows) / n
    t5 = 100.0 * sum(r["top5"] for r in rows) / n
    mrr = sum(r["rr"] for r in rows) / n
    return f"| {label} | {n} | {t1:.1f}% | {t3:.1f}% | {t5:.1f}% | {mrr:.3f} |"


def main() -> None:
    model_name = "sentence-transformers/all-MiniLM-L6-v2"
    print(f"Loading local embedding model: {model_name} ...", flush=True)
    model = SentenceTransformer(model_name, device="cpu")

    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    preds = []

    for idx, item in enumerate(data, 1):
        # Pre-encode windows for vuln & renamed code
        v_nums, v_wins = build_line_windows(item["vuln_code"], radius=1)
        v_emb = model.encode(v_wins, normalize_embeddings=True, show_progress_bar=False)

        r_nums, r_wins, r_emb = [], [], None
        if item["rename_map"]:
            r_nums, r_wins = build_line_windows(item["renamed_vuln_code"], radius=1)
            r_emb = model.encode(r_wins, normalize_embeddings=True, show_progress_bar=False)

        queries = [
            ("cwe", f"{item['cwe_id']} {item['cwe_name']}", v_nums, v_emb),
            ("cve_raw", clean_query(item["cve_raw"]), v_nums, v_emb),
            ("cve_redacted", clean_query(item["cve_redacted"]), v_nums, v_emb),
        ]
        if r_emb is not None:
            queries.append(("cve_raw_renamed", clean_query(item["cve_raw"]), r_nums, r_emb))

        q_texts = [q[1] for q in queries]
        q_embs = model.encode(q_texts, normalize_embeddings=True, show_progress_bar=False)

        for (cond, _, lnums, lemb), qv in zip(queries, q_embs):
            sims = lemb @ qv
            order = np.argsort(-sims, kind="stable")[:5]
            top_lines = [lnums[p] for p in order]
            m = score_prediction(top_lines, item["gt_lines"])
            preds.append({
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "condition": cond,
                "method": "MiniLM-Emb",
                "top_lines": top_lines,
                "gt_lines": item["gt_lines"],
                **m,
            })

        if idx % 20 == 0 or idx == len(data):
            print(f"  encoded {idx}/{len(data)} cases", flush=True)

    out_jsonl = RESULTS_DIR / "embeddings_predictions.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for p in preds:
            f.write(json.dumps(p) + "\n")

    lines = [
        "# Step 6: Dense Embedding Baseline Results (all-MiniLM-L6-v2)",
        "",
        "Cosine similarity between query text and 3-line code windows (zero LLM cost, runs on CPU).",
        "",
        "## Overall Results",
        "",
        "| Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cond in ("cwe", "cve_raw", "cve_redacted", "cve_raw_renamed"):
        sub = [p for p in preds if p["condition"] == cond]
        lines.append(summarize(sub, cond))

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

    report_path = RESULTS_DIR / "06_embeddings_results.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines), flush=True)
    print(f"\nSaved predictions -> {out_jsonl}")
    print(f"Saved report      -> {report_path}")


if __name__ == "__main__":
    main()
