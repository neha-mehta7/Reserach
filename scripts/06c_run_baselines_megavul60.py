"""
Step 6c: Run our 3 FREE local baselines (BM25, MiniLM-Emb, LineVul-2022)
on the new 60-case external validation set (data/annotations/megavul_60.jsonl)
and append them cleanly to the master prediction JSONL files (dedup-safe!).

Produces:
  - results/06c_megavul60_baselines.md
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import numpy as np
from sentence_transformers import SentenceTransformer

ROOT = Path(__file__).resolve().parent.parent
MV_PATH = ROOT / "data" / "annotations" / "megavul_60.jsonl"
RESULTS_DIR = ROOT / "results"


def load_mod(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(m)
    return m


def append_dedup(path: Path, new_rows: list[dict]) -> None:
    existing = {}
    if path.exists():
        for ln in path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            r = json.loads(ln)
            existing[(r["id"], r["condition"])] = r
    for r in new_rows:
        existing[(r["id"], r["condition"])] = r
    with path.open("w", encoding="utf-8") as f:
        for r in existing.values():
            f.write(json.dumps(r) + "\n")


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
    data = [json.loads(ln) for ln in MV_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    print(f"Loaded {len(data)} unseen MegaVul-60 cases.", flush=True)

    # 1. BM25
    print("\n[1/3] Running BM25 on MegaVul-60...", flush=True)
    bm25_mod = load_mod("bm25_mod", "scripts/04_run_bm25.py")
    bm25_rows = []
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
            top_lines = bm25_mod.rank_lines_bm25(code, query, top_k=5)
            m = bm25_mod.score_prediction(top_lines, item["gt_lines"])
            bm25_rows.append({
                "id": item["id"], "cve_id": item["cve_id"], "dataset": "MegaVul-Simple",
                "hint_level": item["hint_level"], "cwe_id": item["cwe_id"],
                "condition": cond, "method": "BM25",
                "top_lines": top_lines, "gt_lines": item["gt_lines"], **m,
            })
    append_dedup(RESULTS_DIR / "bm25_predictions.jsonl", bm25_rows)

    # 2. MiniLM-Emb
    print("[2/3] Running MiniLM-Emb on MegaVul-60...", flush=True)
    emb_mod = load_mod("emb_mod", "scripts/06_run_embeddings.py")
    emb_model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2", device="cpu")
    emb_rows = []
    for item in data:
        v_nums, v_wins = emb_mod.build_line_windows(item["vuln_code"], radius=1)
        v_emb = emb_model.encode(v_wins, normalize_embeddings=True, show_progress_bar=False)
        r_nums, r_wins, r_emb = [], [], None
        if item["rename_map"]:
            r_nums, r_wins = emb_mod.build_line_windows(item["renamed_vuln_code"], radius=1)
            r_emb = emb_model.encode(r_wins, normalize_embeddings=True, show_progress_bar=False)
        queries = [
            ("cwe", f"{item['cwe_id']} {item['cwe_name']}", v_nums, v_emb),
            ("cve_raw", emb_mod.clean_query(item["cve_raw"]), v_nums, v_emb),
            ("cve_redacted", emb_mod.clean_query(item["cve_redacted"]), v_nums, v_emb),
        ]
        if r_emb is not None:
            queries.append(("cve_raw_renamed", emb_mod.clean_query(item["cve_raw"]), r_nums, r_emb))
        q_embs = emb_model.encode([q[1] for q in queries], normalize_embeddings=True, show_progress_bar=False)
        for (cond, _, lnums, lemb), qv in zip(queries, q_embs):
            sims = lemb @ qv
            order = np.argsort(-sims, kind="stable")[:5]
            top_lines = [lnums[p] for p in order]
            m = emb_mod.score_prediction(top_lines, item["gt_lines"])
            emb_rows.append({
                "id": item["id"], "cve_id": item["cve_id"], "dataset": "MegaVul-Simple",
                "hint_level": item["hint_level"], "cwe_id": item["cwe_id"],
                "condition": cond, "method": "MiniLM-Emb",
                "top_lines": top_lines, "gt_lines": item["gt_lines"], **m,
            })
    append_dedup(RESULTS_DIR / "embeddings_predictions.jsonl", emb_rows)

    # 3. LineVul-2022
    print("[3/3] Running LineVul-2022 on MegaVul-60...", flush=True)
    lv_mod = load_mod("lv_mod", "scripts/06b_run_linevul.py")
    lv_model, lv_tok = lv_mod.load_linevul("MickyMike/LineVul")
    lv_rows = []
    for idx, item in enumerate(data, 1):
        conds = [
            ("code_only", item["vuln_code"]),
            ("patched_code_only", item["fixed_code"]),
        ]
        if item["rename_map"]:
            conds.append(("renamed_code_only", item["renamed_vuln_code"]))
        for cond, code in conds:
            is_vuln, prob, top_lines = lv_mod.predict_one(lv_model, lv_tok, code, top_k=5)
            m = lv_mod.score_prediction(top_lines, item["gt_lines"])
            lv_rows.append({
                "id": item["id"], "cve_id": item["cve_id"], "dataset": "MegaVul-Simple",
                "hint_level": item["hint_level"], "cwe_id": item["cwe_id"],
                "cve_year": item["cve_year"], "condition": cond, "method": "LineVul-2022",
                "is_vulnerable": is_vuln, "vuln_prob": round(prob, 4),
                "top_lines": top_lines, "gt_lines": item["gt_lines"], "status": "ok", **m,
            })
        if idx % 20 == 0 or idx == len(data):
            print(f"  LineVul processed {idx}/{len(data)}", flush=True)
    append_dedup(RESULTS_DIR / "linevul_predictions.jsonl", lv_rows)

    # Quick summary report
    md = [
        "# Step 6c: Local Baselines on External Validation Set (MegaVul-60)",
        "",
        "| Model | Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
        summarize([r for r in bm25_rows if r["condition"] == "cve_raw"], "BM25"),
        summarize([r for r in bm25_rows if r["condition"] == "cve_redacted"], "BM25 (redacted)"),
        summarize([r for r in bm25_rows if r["condition"] == "cve_raw" and r["hint_level"] == "HIGH"], "BM25 HIGH raw"),
        summarize([r for r in bm25_rows if r["condition"] == "cve_redacted" and r["hint_level"] == "HIGH"], "BM25 HIGH red."),
        summarize([r for r in emb_rows if r["condition"] == "cve_raw"], "MiniLM-Emb"),
        summarize([r for r in emb_rows if r["condition"] == "cve_redacted"], "MiniLM-Emb (red.)"),
        summarize([r for r in lv_rows if r["condition"] == "code_only"], "LineVul-2022"),
    ]
    v = [r for r in lv_rows if r["condition"] == "code_only"]
    f = [r for r in lv_rows if r["condition"] == "patched_code_only"]
    tp = sum(1 for r in v if r["is_vulnerable"])
    fp = sum(1 for r in f if r["is_vulnerable"])
    fn = len(v) - tp
    tn = len(f) - fp
    acc = 100.0 * (tp + tn) / (len(v) + len(f))
    prec = 100.0 * tp / max(tp + fp, 1)
    rec = 100.0 * tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    md.extend([
        "",
        f"LineVul-2022 Function-Level (60+60=120): Acc={acc:.1f}%, Prec={prec:.1f}%, Rec={rec:.1f}%, F1={f1:.1f}%, Patched-FP={100*fp/len(f):.1f}%",
    ])
    rep = RESULTS_DIR / "06c_megavul60_baselines.md"
    rep.write_text("\n".join(md), encoding="utf-8")
    print("\n" + "\n".join(md), flush=True)
    print(f"\nSaved -> {rep}")


if __name__ == "__main__":
    main()
