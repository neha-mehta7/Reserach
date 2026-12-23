"""
Step 7: Master evaluation, statistical testing, manual-audit export, and IEEE-quality figures.

Reads all available prediction files in results/:
  - results/bm25_predictions.jsonl
  - results/embeddings_predictions.jsonl
  - results/llm_*.jsonl

Produces:
  - results/07_final_report.md
  - results/manual_evidence_audit_sample.csv
  - paper/figures/fig1_hint_drop_top1.pdf (+ .png)
  - paper/figures/fig2_hint_drop_top5.pdf (+ .png)
  - paper/figures/fig3_condition_ablation.pdf (+ .png)
  - paper/figures/fig4_trustworthiness.pdf (+ .png)
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_180.jsonl"
RESULTS_DIR = ROOT / "results"
FIG_DIR = ROOT / "paper" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.exists():
        return rows
    for ln in path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
            if r.get("status", "ok") == "ok":
                rows.append(r)
        except Exception:
            continue
    return rows


def dedup_latest(rows: list[dict]) -> list[dict]:
    """Keep the latest ok record per (id, condition)."""
    seen = {}
    for r in rows:
        seen[(r["id"], r["condition"])] = r
    return list(seen.values())


def pretty_model_name(path: Path) -> str:
    stem = path.stem
    if stem == "bm25_predictions":
        return "BM25"
    if stem == "embeddings_predictions":
        return "MiniLM-Emb"
    if stem == "linevul_predictions":
        return "LineVul-2022"
    if stem == "xlocvul_predictions":
        return "X-LocVul-2026"
    name = stem.replace("llm_", "")
    mapping = {
        "gemini_gemini-2.5-flash": "Gemini-2.5-Flash",
        "groq_openai_gpt-oss-120b": "GPT-OSS-120B",
        "groq_qwen_qwen3.8-27b": "Qwen3.8-27B",
    }
    return mapping.get(name, name)


def metrics_dict(rows: list[dict]) -> dict:
    n = len(rows)
    if n == 0:
        return {"n": 0, "top1": np.nan, "top3": np.nan, "top5": np.nan, "mrr": np.nan}
    return {
        "n": n,
        "top1": 100.0 * sum(r["top1"] for r in rows) / n,
        "top3": 100.0 * sum(r["top3"] for r in rows) / n,
        "top5": 100.0 * sum(r["top5"] for r in rows) / n,
        "mrr": sum(r["rr"] for r in rows) / n,
    }


def mcnemar_exact(pairs: list[tuple[int, int]]) -> tuple[int, int, float]:
    """Exact binomial McNemar test on binary paired outcomes (raw, redacted)."""
    b = sum(1 for a, c in pairs if a == 1 and c == 0)  # raw hit, redacted miss
    c = sum(1 for a, c in pairs if a == 0 and c == 1)  # raw miss, redacted hit
    if b + c == 0:
        return b, c, 1.0
    p = float(binomtest(b, b + c, 0.5).pvalue)
    return b, c, p


def bootstrap_mrr_ci(diffs: list[float], n_boot: int = 5000, seed: int = 42) -> tuple[float, float, float]:
    if not diffs:
        return 0.0, 0.0, 0.0
    arr = np.array(diffs, dtype=float)
    rng = np.random.default_rng(seed)
    boots = rng.choice(arr, size=(n_boot, len(arr)), replace=True).mean(axis=1)
    return float(arr.mean()), float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


def main() -> None:
    bench_list = load_jsonl(ANN_PATH)
    bench = {b["id"]: b for b in bench_list}

    sources: dict[str, list[dict]] = {}
    for p in [
        RESULTS_DIR / "bm25_predictions.jsonl",
        RESULTS_DIR / "embeddings_predictions.jsonl",
        RESULTS_DIR / "linevul_predictions.jsonl",
        RESULTS_DIR / "xlocvul_predictions.jsonl",
    ]:
        if p.exists():
            sources[pretty_model_name(p)] = dedup_latest(load_jsonl(p))
    for p in sorted(RESULTS_DIR.glob("llm_*.jsonl")):
        rows = dedup_latest(load_jsonl(p))
        if len(rows) >= 20:  # skip tiny incomplete smoke tests unless meaningful
            sources[pretty_model_name(p)] = rows

    print("Loaded models:", {k: len(v) for k, v in sources.items()})
    if not sources:
        raise SystemExit("No prediction files found in results/.")

    # Save Markdown Report
    md = [
        "# Step 7: Final Evaluation Report — Hint-Controlled Vulnerability Localization",
        "",
        "Dataset: **180 verified C/C++ CVEs** (120 `SecVulEval` + 60 unseen `MegaVul-Simple`; balanced **60 HIGH / 60 MEDIUM / 60 LOW** hint buckets).",
        "",
        "## 1. Overall Localization Performance",
        "",
        "| Model | Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    cond_order = [
        "code_only", "cwe", "cve_raw", "cve_redacted",
        "cve_raw_renamed", "renamed_cve_raw", "renamed_code_only",
        "patched_cve_raw", "patched_code_only",
    ]
    for mname, rows in sources.items():
        present = [c for c in cond_order if any(r["condition"] == c for r in rows)]
        for c in present:
            sub = [r for r in rows if r["condition"] == c]
            mt = metrics_dict(sub)
            md.append(
                f"| **{mname}** | `{c}` | {mt['n']} | {mt['top1']:.1f}% | {mt['top3']:.1f}% | {mt['top5']:.1f}% | {mt['mrr']:.3f} |"
            )

    md.extend([
        "",
        "## 2. Hint-Controlled Ablation: Raw CVE vs. Redacted CVE",
        "",
        "| Model | Hint Bucket | N (paired) | Raw Top-1 | Red. Top-1 | Δ Top-1 | Raw Top-5 | Red. Top-5 | Δ Top-5 | Raw MRR | Red. MRR | Δ MRR [95% CI] | McNemar p (Top-1) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    hint_table_rows = []
    for mname, rows in sources.items():
        raw_map = {r["id"]: r for r in rows if r["condition"] == "cve_raw"}
        red_map = {r["id"]: r for r in rows if r["condition"] == "cve_redacted"}
        common = sorted(set(raw_map) & set(red_map))
        for hl in ("HIGH", "MEDIUM", "LOW", "ALL"):
            ids = common if hl == "ALL" else [i for i in common if raw_map[i]["hint_level"] == hl]
            if not ids:
                continue
            r_sub = [raw_map[i] for i in ids]
            d_sub = [red_map[i] for i in ids]
            rm, dm = metrics_dict(r_sub), metrics_dict(d_sub)
            pairs_t1 = [(raw_map[i]["top1"], red_map[i]["top1"]) for i in ids]
            b, c_cnt, pval = mcnemar_exact(pairs_t1)
            mrr_diffs = [raw_map[i]["rr"] - red_map[i]["rr"] for i in ids]
            mu, lo, hi = bootstrap_mrr_ci(mrr_diffs)
            md.append(
                f"| **{mname}** | **{hl}** | {len(ids)} | {rm['top1']:.1f}% | {dm['top1']:.1f}% | {dm['top1']-rm['top1']:+.1f} "
                f"| {rm['top5']:.1f}% | {dm['top5']:.1f}% | {dm['top5']-rm['top5']:+.1f} "
                f"| {rm['mrr']:.3f} | {dm['mrr']:.3f} | {-mu:+.3f} [{-hi:+.3f}, {-lo:+.3f}] | {pval:.4f} |"
            )
            hint_table_rows.append({
                "model": mname, "hint": hl, "n": len(ids),
                "raw_top1": rm["top1"], "red_top1": dm["top1"],
                "raw_top5": rm["top5"], "red_top5": dm["top5"],
                "raw_mrr": rm["mrr"], "red_mrr": dm["mrr"],
            })

    # 3. Trustworthiness metrics for LLMs + LineVul
    md.extend([
        "",
        "## 3. Function-Level Detection (Vulnerable vs. Patched Pairs) & Trustworthiness",
        "",
        "| Model | Track | N (V+F) | Accuracy | Precision | Recall | F1 | Patched FP | Renaming Flip | Verbatim Snippets | Near Top-1 |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    trust_rows = []
    llm_names = [m for m in sources if m not in ("BM25", "MiniLM-Emb", "LineVul-2022", "X-LocVul-2026")]
    det_names = [m for m in sources if m not in ("BM25", "MiniLM-Emb", "X-LocVul-2026")]
    for mname in det_names:
        rows = sources[mname]
        is_code_only = mname == "LineVul-2022"
        v_cond = "code_only" if is_code_only else "cve_raw"
        f_cond = "patched_code_only" if is_code_only else "patched_cve_raw"
        r_cond = "renamed_code_only" if is_code_only else "renamed_cve_raw"
        track = "Code-Only" if is_code_only else "Advisory"

        raw_rows = [r for r in rows if r["condition"] == v_cond]
        pat_rows = [r for r in rows if r["condition"] == f_cond]
        ren_rows = [r for r in rows if r["condition"] == r_cond]
        raw_map = {r["id"]: r for r in raw_rows}
        pat_map = {r["id"]: r for r in pat_rows}
        ren_map = {r["id"]: r for r in ren_rows}

        paired_vf = sorted(set(raw_map) & set(pat_map))
        if paired_vf:
            tp = sum(1 for i in paired_vf if raw_map[i].get("is_vulnerable"))
            fn = len(paired_vf) - tp
            fp = sum(1 for i in paired_vf if pat_map[i].get("is_vulnerable"))
            tn = len(paired_vf) - fp
            acc = 100.0 * (tp + tn) / (2 * len(paired_vf))
            prec = 100.0 * tp / max(tp + fp, 1)
            rec = 100.0 * tp / max(tp + fn, 1)
            f1 = 2 * prec * rec / max(prec + rec, 1e-9)
            pat_fp = 100.0 * fp / len(paired_vf)
        else:
            acc = prec = rec = f1 = pat_fp = np.nan

        common_ren = [i for i in set(raw_map) & set(ren_map)]
        n_ren = len(common_ren)
        flips = sum(1 for i in common_ren if raw_map[i]["top1"] != ren_map[i]["top1"])
        flip = 100.0 * flips / n_ren if n_ren else np.nan

        g_ratios = [r["grounding"]["in_code_ratio"] for r in raw_rows if "grounding" in r and r["grounding"]["n_snippets"] > 0]
        g_top1 = [int(r["grounding"]["any_on_top1_window"]) for r in raw_rows if "grounding" in r and r["grounding"]["n_snippets"] > 0]
        snip_ok = 100.0 * float(np.mean(g_ratios)) if g_ratios else np.nan
        top1_ok = 100.0 * float(np.mean(g_top1)) if g_top1 else np.nan

        def fmt(v):
            return f"{v:.1f}%" if not (isinstance(v, float) and math.isnan(v)) else "N/A"

        md.append(
            f"| **{mname}** | {track} | {len(paired_vf)}+{len(paired_vf)} "
            f"| {fmt(acc)} | {fmt(prec)} | {fmt(rec)} | {fmt(f1)} "
            f"| {fmt(pat_fp)} | {fmt(flip)} ({n_ren}) | {fmt(snip_ok)} | {fmt(top1_ok)} |"
        )
        if not is_code_only:
            trust_rows.append({
                "model": mname, "vuln_rec": rec, "pat_fp": pat_fp,
                "flip": flip, "snip_ok": snip_ok, "top1_ok": top1_ok,
            })

    # 4. Year / Contamination split (<=2021 vs 2022+)
    md.extend([
        "",
        "## 4. Temporal Split: Legacy CVEs (≤2021) vs. Recent CVEs (2022–2024)",
        "",
        "| Model | Condition | ≤2021 N | ≤2021 Top-1 | ≤2021 MRR | 2022+ N | 2022+ Top-1 | 2022+ MRR |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for mname, rows in sources.items():
        for cond in ("cve_raw", "cve_redacted"):
            sub = [r for r in rows if r["condition"] == cond]
            if not sub:
                continue
            old = [r for r in sub if bench.get(r["id"], {}).get("cve_year", 2020) <= 2021]
            new = [r for r in sub if bench.get(r["id"], {}).get("cve_year", 2020) >= 2022]
            om, nm = metrics_dict(old), metrics_dict(new)
            md.append(
                f"| **{mname}** | `{cond}` | {om['n']} | {om['top1']:.1f}% | {om['mrr']:.3f} "
                f"| {nm['n']} | {nm['top1']:.1f}% | {nm['mrr']:.3f} |"
            )

    # Save manual evidence audit CSV (~40 Top-1 hits across LLMs)
    audit_recs = []
    for mname in llm_names:
        hits = [r for r in sources[mname] if r["condition"] in ("cve_raw", "cve_redacted") and r["top1"] == 1]
        for r in hits[:20]:
            b = bench.get(r["id"], {})
            audit_recs.append({
                "model": mname,
                "condition": r["condition"],
                "hint_level": r["hint_level"],
                "cve_id": r["cve_id"],
                "cwe_id": r["cwe_id"],
                "gt_lines": r["gt_lines"],
                "gt_code_preview": b.get("gt_code_preview", ""),
                "pred_top1": r["top_lines"][0] if r.get("top_lines") else None,
                "in_code_ratio": r.get("grounding", {}).get("in_code_ratio", ""),
                "any_on_top1_window": r.get("grounding", {}).get("any_on_top1_window", ""),
                "explanation": r.get("primary_explanation", ""),
                "evidence_snippets": json.dumps(r.get("evidence_snippets", [])),
                "cve_text": b.get("cve_raw" if r["condition"] == "cve_raw" else "cve_redacted", "")[:300],
                "human_faithfulness_label": "",  # FAITHFUL / PARTIAL / UNFAITHFUL_OR_COPIED
                "human_notes": "",
            })
    if audit_recs:
        pd.DataFrame(audit_recs).to_csv(RESULTS_DIR / "manual_evidence_audit_sample.csv", index=False, encoding="utf-8")

    report_path = RESULTS_DIR / "07_final_report.md"
    report_path.write_text("\n".join(md), encoding="utf-8")
    print(f"Saved report -> {report_path}")

    # ---------------- IEEE-Style Figures ----------------
    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 9,
        "axes.spines.top": False,
        "axes.spines.right": False,
    })

    # Fig 1 & Fig 2: Raw vs Redacted by Hint Bucket (Top-1 and Top-5)
    ht_df = pd.DataFrame(hint_table_rows)
    if not ht_df.empty:
        models = list(sources.keys())
        for metric, fname, ylabel in [
            ("top1", "fig1_hint_drop_top1", "Top-1 Accuracy (%)"),
            ("top5", "fig2_hint_drop_top5", "Top-5 Accuracy (%)"),
        ]:
            fig, axes = plt.subplots(1, 3, figsize=(7.2, 2.55), sharey=True)
            for ax, hl in zip(axes, ("HIGH", "MEDIUM", "LOW")):
                sub = ht_df[ht_df["hint"] == hl].set_index("model")
                xs = np.arange(len(models))
                raw_v = [sub.loc[m, f"raw_{metric}"] if m in sub.index else 0 for m in models]
                red_v = [sub.loc[m, f"red_{metric}"] if m in sub.index else 0 for m in models]
                w = 0.36
                b1 = ax.bar(xs - w/2, raw_v, w, label="Raw CVE", color="#2B5B84", edgecolor="black", linewidth=0.5)
                b2 = ax.bar(xs + w/2, red_v, w, label="Redacted CVE", color="#D97D54", edgecolor="black", linewidth=0.5, hatch="//")
                ax.set_title(f"{hl}-Hint Bucket (n=40)", fontsize=9, fontweight="bold")
                ax.set_xticks(xs)
                ax.set_xticklabels([m.replace("Gemini-2.5-Flash", "Gemini").replace("GPT-OSS-120B", "GPT-OSS") for m in models], rotation=18, ha="right", fontsize=8)
                ax.grid(axis="y", linestyle="--", alpha=0.4)
                ax.set_ylim(0, 100)
                for bar in list(b1) + list(b2):
                    h = bar.get_height()
                    if h > 0:
                        ax.text(bar.get_x() + bar.get_width()/2, h + 1.5, f"{h:.0f}", ha="center", va="bottom", fontsize=6.5)
            axes[0].set_ylabel(ylabel)
            axes[1].legend(loc="upper center", bbox_to_anchor=(0.5, 1.27), ncol=2, frameon=False, fontsize=8)
            fig.tight_layout()
            fig.savefig(FIG_DIR / f"{fname}.pdf", bbox_inches="tight")
            fig.savefig(FIG_DIR / f"{fname}.png", dpi=240, bbox_inches="tight")
            plt.close(fig)

    # Fig 3: Condition ablation (overall Top-1 & Top-5 for LLMs if present)
    if llm_names:
        fig, ax = plt.subplots(figsize=(5.6, 2.7))
        conds = ["code_only", "cwe", "cve_raw", "cve_redacted"]
        clabels = ["Code Only", "Code + CWE", "Code + Raw CVE", "Code + Redacted"]
        xs = np.arange(len(conds))
        w = 0.8 / max(len(llm_names), 1)
        palette = ["#1F4E78", "#C0504D", "#4F81BD"]
        for i, mname in enumerate(llm_names):
            vals = []
            for c in conds:
                sub = [r for r in sources[mname] if r["condition"] == c]
                vals.append(metrics_dict(sub)["top1"] if sub else 0)
            bars = ax.bar(xs + (i - (len(llm_names)-1)/2)*w, vals, w, label=mname, color=palette[i % len(palette)], edgecolor="black", linewidth=0.5)
            for b in bars:
                h = b.get_height()
                if h > 0:
                    ax.text(b.get_x() + b.get_width()/2, h + 1.2, f"{h:.1f}", ha="center", va="bottom", fontsize=7)
        ax.set_xticks(xs)
        ax.set_xticklabels(clabels, fontsize=8.5)
        ax.set_ylabel("Top-1 Accuracy (%)")
        ax.set_ylim(0, 100)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        ax.legend(frameon=False, fontsize=8, loc="upper left")
        fig.tight_layout()
        fig.savefig(FIG_DIR / "fig3_condition_ablation.pdf", bbox_inches="tight")
        fig.savefig(FIG_DIR / "fig3_condition_ablation.png", dpi=240, bbox_inches="tight")
        plt.close(fig)

    # Fig 4: Trustworthiness metrics
    if trust_rows and any(not math.isnan(r["pat_fp"]) for r in trust_rows):
        fig, ax = plt.subplots(figsize=(5.6, 2.7))
        tdf = pd.DataFrame(trust_rows)
        metrics_cfg = [
            ("pat_fp", "Patched FP Rate\n(lower better)"),
            ("flip", "Renaming Flip\n(lower better)"),
            ("snip_ok", "Verbatim Snippets\n(higher better)"),
            ("top1_ok", "Snippet Near Top-1\n(higher better)"),
        ]
        xs = np.arange(len(metrics_cfg))
        w = 0.8 / max(len(tdf), 1)
        palette = ["#1F4E78", "#C0504D", "#4F81BD"]
        for i, (_, row) in enumerate(tdf.iterrows()):
            vals = [0 if math.isnan(row[k]) else row[k] for k, _ in metrics_cfg]
            bars = ax.bar(xs + (i - (len(tdf)-1)/2)*w, vals, w, label=row["model"], color=palette[i % len(palette)], edgecolor="black", linewidth=0.5)
            for b in bars:
                h = b.get_height()
                if h > 0:
                    ax.text(b.get_x() + b.get_width()/2, h + 1.2, f"{h:.1f}", ha="center", va="bottom", fontsize=7)
        ax.set_xticks(xs)
        ax.set_xticklabels([lbl for _, lbl in metrics_cfg], fontsize=8)
        ax.set_ylabel("Percentage (%)")
        ax.set_ylim(0, 108)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        ax.legend(frameon=False, fontsize=8, loc="upper left")
        fig.tight_layout()
        fig.savefig(FIG_DIR / "fig4_trustworthiness.pdf", bbox_inches="tight")
        fig.savefig(FIG_DIR / "fig4_trustworthiness.png", dpi=240, bbox_inches="tight")
        plt.close(fig)

    print(f"Saved figures -> {FIG_DIR}")


if __name__ == "__main__":
    main()
