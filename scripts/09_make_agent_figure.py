"""
Step 9: Generate paired HintGuard-Agent vs Single-Prompt evaluation report
and publication-ready IEEE figure (paper/figures/fig5_agent_vs_single.pdf).
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
FIG_DIR = ROOT / "paper" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def load_ok(path: Path) -> dict[tuple[str, str], dict]:
    out = {}
    if not path.exists():
        return out
    for ln in path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        r = json.loads(ln)
        if r.get("status", "ok") == "ok":
            out[(r["id"], r["condition"])] = r
    return out


def mcnemar_p(pairs: list[tuple[int, int]]) -> tuple[int, int, float]:
    b = sum(1 for a, c in pairs if a == 1 and c == 0)
    c = sum(1 for a, c in pairs if a == 0 and c == 1)
    return b, c, (1.0 if b + c == 0 else float(binomtest(b, b + c, 0.5).pvalue))


def main() -> None:
    ag = load_ok(RESULTS_DIR / "agent_gemini_gemini-2.5-flash.jsonl")
    sp = load_ok(RESULTS_DIR / "llm_gemini_gemini-2.5-flash.jsonl")

    md = [
        "# Step 9: HintGuard-Agent (90/90 Complete) vs. Single-Prompt Gemini-2.5-Flash",
        "",
        "Strict **paired comparison** on the exact same **30 balanced bugs** (`10 HIGH / 10 MEDIUM / 10 LOW`).",
        "",
        "| Condition | Metric | Single-Prompt | HintGuard-Agent | Delta | Wins / Losses (p) |",
        "| :--- | :--- | ---: | ---: | ---: | :--- |",
    ]

    bar_labels, sp_vals, ag_vals = [], [], []
    for cond, clbl in [("cve_raw", "Raw CVE"), ("cve_redacted", "Redacted CVE")]:
        ids = sorted(i for (i, c) in ag if c == cond and (i, c) in sp)
        st1 = 100.0 * sum(sp[(i, cond)]["top1"] for i in ids) / len(ids)
        at1 = 100.0 * sum(ag[(i, cond)]["top1"] for i in ids) / len(ids)
        st3 = 100.0 * sum(sp[(i, cond)]["top3"] for i in ids) / len(ids)
        at3 = 100.0 * sum(ag[(i, cond)]["top3"] for i in ids) / len(ids)
        st5 = 100.0 * sum(sp[(i, cond)]["top5"] for i in ids) / len(ids)
        at5 = 100.0 * sum(ag[(i, cond)]["top5"] for i in ids) / len(ids)
        smrr = sum(sp[(i, cond)]["rr"] for i in ids) / len(ids)
        amrr = sum(ag[(i, cond)]["rr"] for i in ids) / len(ids)
        w, lo, p = mcnemar_p([(ag[(i, cond)]["top1"], sp[(i, cond)]["top1"]) for i in ids])
        md.append(f"| `{cond}` (N={len(ids)}) | Top-1 | {st1:.1f}% | **{at1:.1f}%** | **{at1-st1:+.1f}** | {w}/{lo} (p={p:.4f}) |")
        md.append(f"| `{cond}` (N={len(ids)}) | Top-3 | {st3:.1f}% | **{at3:.1f}%** | **{at3-st3:+.1f}** | - |")
        md.append(f"| `{cond}` (N={len(ids)}) | Top-5 | {st5:.1f}% | **{at5:.1f}%** | **{at5-st5:+.1f}** | - |")
        md.append(f"| `{cond}` (N={len(ids)}) | MRR | {smrr:.3f} | **{amrr:.3f}** | **{amrr-smrr:+.3f}** | - |")
        if cond == "cve_redacted":
            bar_labels.extend(["Red. Top-1", "Red. Top-3", "Red. Top-5"])
            sp_vals.extend([st1, st3, st5])
            ag_vals.extend([at1, at3, at5])
        else:
            bar_labels.extend(["Raw Top-1", "Raw Top-5"])
            sp_vals.extend([st1, st5])
            ag_vals.extend([at1, at5])

    pids = sorted(
        i for (i, c) in ag
        if c == "patched_cve_raw" and (i, "cve_raw") in ag and (i, "patched_cve_raw") in sp and (i, "cve_raw") in sp
    )
    tp_s = sum(1 for i in pids if sp[(i, "cve_raw")]["is_vulnerable"])
    fp_s = sum(1 for i in pids if sp[(i, "patched_cve_raw")]["is_vulnerable"])
    acc_s = 100.0 * (tp_s + (len(pids) - fp_s)) / (2 * len(pids))
    pfp_s = 100.0 * fp_s / len(pids)
    f1_s = 2 * tp_s / max(2 * tp_s + (len(pids) - tp_s) + fp_s, 1) * 100.0

    tp_a = sum(1 for i in pids if ag[(i, "cve_raw")]["is_vulnerable"])
    fp_a = sum(1 for i in pids if ag[(i, "patched_cve_raw")]["is_vulnerable"])
    acc_a = 100.0 * (tp_a + (len(pids) - fp_a)) / (2 * len(pids))
    pfp_a = 100.0 * fp_a / len(pids)
    f1_a = 2 * tp_a / max(2 * tp_a + (len(pids) - tp_a) + fp_a, 1) * 100.0

    md.extend([
        f"| Paired V+F (N={len(pids)}+{len(pids)}) | Accuracy | {acc_s:.1f}% | **{acc_a:.1f}%** | **{acc_a-acc_s:+.1f}** | - |",
        f"| Paired V+F (N={len(pids)}+{len(pids)}) | F1-Score | {f1_s:.1f}% | **{f1_a:.1f}%** | **{f1_a-f1_s:+.1f}** | - |",
        f"| Patched (N={len(pids)}) | False-Alarm Rate (lower better) | {pfp_s:.1f}% | **{pfp_a:.1f}%** | **{pfp_a-pfp_s:+.1f}** | - |",
        "",
        "## Agent Ablation (`cve_redacted`, N=30): Draft (No Critic/Align) vs. Final",
    ])
    ids_r = sorted(i for (i, c) in ag if c == "cve_redacted")
    dt1 = 100.0 * sum(ag[(i, "cve_redacted")]["draft_metrics"]["top1"] for i in ids_r) / len(ids_r)
    ft1 = 100.0 * sum(ag[(i, "cve_redacted")]["top1"] for i in ids_r) / len(ids_r)
    md.append(f"- Draft (Triage + Retriever + Localizer only): **{dt1:.1f}%** Top-1")
    md.append(f"- Final (+ Critic loop + Snippet-Line Alignment): **{ft1:.1f}%** Top-1 (**{ft1-dt1:+.1f}** pts)")
    md.append(f"- Critic refinements triggered: **{sum(1 for r in ag.values() if r.get('refined'))}/{len(ag)}**")
    md.append(f"- Snippet-Line Alignment overrides: **{sum(1 for r in ag.values() if r.get('alignment_override'))}/{len(ag)}**")
    md.append(f"- Average LLM calls per run: **{sum(r['llm_calls'] for r in ag.values())/len(ag):.2f}**")

    rep = RESULTS_DIR / "09_hintguard_agent_report.md"
    rep.write_text("\n".join(md), encoding="utf-8")

    # Add Balanced Accuracy & Patched FP to chart
    bar_labels.extend(["Det. Acc", "Patched FP↓"])
    sp_vals.extend([acc_s, pfp_s])
    ag_vals.extend([acc_a, pfp_a])

    plt.rcParams.update({"font.family": "serif", "font.size": 8.5, "axes.spines.top": False, "axes.spines.right": False})
    fig, ax = plt.subplots(figsize=(6.4, 2.7))
    xs = np.arange(len(bar_labels))
    w = 0.37
    b1 = ax.bar(xs - w/2, sp_vals, w, label="Single-Prompt (Gemini-2.5-Flash)", color="#7F8C8D", edgecolor="black", linewidth=0.5)
    b2 = ax.bar(xs + w/2, ag_vals, w, label="HintGuard-Agent (Ours, 4-Agent)", color="#1F4E78", edgecolor="black", linewidth=0.5, hatch="//")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2, h + 1.3, f"{h:.0f}", ha="center", va="bottom", fontsize=6.5)
    ax.set_xticks(xs)
    ax.set_xticklabels(bar_labels, fontsize=7.8)
    ax.set_ylabel("Percentage (%)")
    ax.set_ylim(0, 105)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, 1.18), ncol=2)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_agent_vs_single.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig5_agent_vs_single.png", dpi=240, bbox_inches="tight")
    plt.close(fig)
    print(f"Saved report -> {rep}")
    print(f"Saved figure -> {FIG_DIR / 'fig5_agent_vs_single.pdf'}")


if __name__ == "__main__":
    main()
