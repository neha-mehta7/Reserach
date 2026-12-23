"""
Step 6d: Run the 2026 published Seq2Seq line-localization model
`jsbe/x-locvul-e3-locator` (CodeT5-base, from X-LocVul, arXiv:2611.21626)
locally on CPU across our 180-bug benchmark (SecVulEval-120 + MegaVul-60).

Method (matching X-LocVul 2026):
  - Feed raw C/C++ function into CodeT5-base Seq2Seq locator (beam search).
  - Project generated vulnerable statement(s) back onto actual source lines
    via normalized fuzzy similarity (difflib.SequenceMatcher) -> Top-5 lines.

Use `--limit 2` first to inspect raw generated output!
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
from pathlib import Path

import torch
from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_180.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def norm_line(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


def fuzzy_project(generated: str, code: str, top_k: int = 5) -> list[int]:
    """Project /~/-delimited generated statements onto source lines via fuzzy similarity."""
    raw_parts = generated.split("/~/") if "/~/" in generated else generated.splitlines()
    gen_lines = [norm_line(x) for x in raw_parts if norm_line(x) and norm_line(x) not in ("{", "}", "};", "~")]
    if not gen_lines:
        gen_norm = norm_line(generated)
        if gen_norm:
            gen_lines = [gen_norm]

    src_lines = code.splitlines()
    scores = []
    for i, sl in enumerate(src_lines, 1):
        ns = norm_line(sl)
        if not ns or ns in ("{", "}", "};"):
            continue
        best = 0.0
        for gl in gen_lines:
            # Boost exact substring containment
            if gl in ns or ns in gl:
                sim = 1.0
            else:
                sim = difflib.SequenceMatcher(None, gl, ns).ratio()
            if sim > best:
                best = sim
        scores.append((best, i))

    scores.sort(key=lambda kv: (-kv[0], kv[1]))
    return [ln for _, ln in scores[:top_k]]


def score_lines(top_lines: list[int], gt_lines: list[int]) -> dict:
    gt = set(gt_lines)
    top1 = int(bool(top_lines) and top_lines[0] in gt)
    top3 = int(any(ln in gt for ln in top_lines[:3]))
    top5 = int(any(ln in gt for ln in top_lines[:5]))
    rr = 0.0
    for r, ln in enumerate(top_lines, 1):
        if ln in gt:
            rr = 1.0 / r
            break
    return {"top1": top1, "top3": top3, "top5": top5, "rr": rr}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="jsbe/x-locvul-e3-locator")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    print(f"Loading 2026 model: {args.repo} ...", flush=True)
    tok = AutoTokenizer.from_pretrained(args.repo)
    model = AutoModelForSeq2SeqLM.from_pretrained(args.repo)
    model.eval()

    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if args.limit > 0:
        data = data[: args.limit]

    preds = []
    with torch.no_grad():
        for idx, item in enumerate(data, 1):
            inputs = tok(
                "/~/".join(item["vuln_code"].splitlines()),
                return_tensors="pt",
                truncation=True,
                max_length=512,
            )
            out_ids = model.generate(
                **inputs,
                max_new_tokens=128,
                num_beams=3,
                early_stopping=True,
            )
            gen_text = tok.decode(out_ids[0], skip_special_tokens=True).strip()
            top_lines = fuzzy_project(gen_text, item["vuln_code"], top_k=5)
            m = score_lines(top_lines, item["gt_lines"])
            preds.append({
                "id": item["id"],
                "cve_id": item["cve_id"],
                "dataset": item.get("dataset", "SecVulEval"),
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "cve_year": item["cve_year"],
                "condition": "code_only",
                "method": "X-LocVul-2026",
                "generated_text": gen_text[:200],
                "top_lines": top_lines,
                "gt_lines": item["gt_lines"],
                "status": "ok",
                **m,
            })
            if args.limit > 0 or idx <= 3 or idx % 20 == 0 or idx == len(data):
                print(
                    f"[{idx}/{len(data)}] {item['cve_id']} | GT={item['gt_lines']} | pred={top_lines} "
                    f"| t1={m['top1']} | gen={gen_text[:70]!r}",
                    flush=True,
                )

    if args.limit > 0:
        return

    out_jsonl = RESULTS_DIR / "xlocvul_predictions.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for p in preds:
            f.write(json.dumps(p) + "\n")

    # Summary
    lines = [
        "# Step 6d: X-LocVul (2026 CodeT5-base Seq2Seq Locator) Results",
        "",
        "Model: `jsbe/x-locvul-e3-locator` (**2026**, code-only, fuzzy-projected to Top-5 lines).",
        "",
        "| Subset | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, sub in [
        ("All (180)", preds),
        ("SecVulEval-120", [p for p in preds if p["dataset"] == "SecVulEval"]),
        ("MegaVul-60", [p for p in preds if p["dataset"] == "MegaVul-Simple"]),
        ("<=2021", [p for p in preds if p["cve_year"] <= 2021]),
        ("2022-2024", [p for p in preds if p["cve_year"] >= 2022]),
    ]:
        if not sub:
            continue
        n = len(sub)
        lines.append(
            f"| {name} | {n} | {100*sum(r['top1'] for r in sub)/n:.1f}% "
            f"| {100*sum(r['top3'] for r in sub)/n:.1f}% "
            f"| {100*sum(r['top5'] for r in sub)/n:.1f}% "
            f"| {sum(r['rr'] for r in sub)/n:.3f} |"
        )
    rep = RESULTS_DIR / "06d_xlocvul_results.md"
    rep.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines), flush=True)
    print(f"\nSaved -> {out_jsonl}\nSaved -> {rep}")


if __name__ == "__main__":
    main()
