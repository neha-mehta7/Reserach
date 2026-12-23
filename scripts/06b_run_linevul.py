"""
Step 6b: Run pretrained LineVul (Fu & Tantithamthavorn, MSR 2022) — classic
published CODE-ONLY baseline — locally on CPU on our exact 120-bug benchmark.

Model: MickyMike/LineVul (CodeBERT / RoBERTa fine-tuned on Big-Vul, 501 MB).

What it tests (fair Code-Only track!):
  - code_only        : 120 vulnerable functions -> line ranking + vuln prediction
  - patched_code_only: 120 FIXED functions      -> Patched False-Positive Rate + F1!
  - renamed_code_only:  97 renamed functions    -> Renaming Flip Rate!

Exact LineVul line-ranking method:
  - Uses last-layer self-attention weights summed across all 12 heads (total attention
    received by each token), aggregates subword token scores to each source line,
    and ranks non-empty lines descending -> top 5 lines.

Outputs:
  - results/linevul_predictions.jsonl
  - results/06b_linevul_results.md
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from huggingface_hub import hf_hub_download
from transformers import AutoConfig, AutoModel, AutoTokenizer

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_120.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


class RobertaClassificationHead(nn.Module):
    def __init__(self, config):
        super().__init__()
        self.dense = nn.Linear(config.hidden_size, config.hidden_size)
        self.dropout = nn.Dropout(config.hidden_dropout_prob)
        self.out_proj = nn.Linear(config.hidden_size, 2)

    def forward(self, features):
        x = features[:, 0, :]  # <s> token
        x = self.dropout(x)
        x = self.dense(x)
        x = torch.tanh(x)
        x = self.dropout(x)
        x = self.out_proj(x)
        return x


class LineVulModel(nn.Module):
    def __init__(self, config):
        super().__init__()
        self.encoder = AutoModel.from_config(config, attn_implementation="eager")
        self.classifier = RobertaClassificationHead(config)

    def forward(self, input_ids, attention_mask):
        outputs = self.encoder(
            input_ids=input_ids,
            attention_mask=attention_mask,
            output_attentions=True,
        )
        logits = self.classifier(outputs.last_hidden_state)
        last_attn = outputs.attentions[-1]  # (batch, heads, seq, seq)
        return logits, last_attn


def load_linevul(repo_id: str = "MickyMike/LineVul"):
    print(f"Downloading / loading {repo_id} ...", flush=True)
    config = AutoConfig.from_pretrained(repo_id)
    tokenizer = AutoTokenizer.from_pretrained(repo_id)
    bin_path = hf_hub_download(repo_id=repo_id, filename="pytorch_model.bin")
    state = torch.load(bin_path, map_location="cpu", weights_only=False)

    # Map keys cleanly to our LineVulModel
    print(f"Sample state_dict keys ({len(state)} total): {list(state.keys())[:6]} ... {list(state.keys())[-4:]}", flush=True)
    mapped = {}
    for k, v in state.items():
        nk = k
        if nk.startswith("roberta."):
            nk = "encoder." + nk[len("roberta."):]
        elif nk.startswith("encoder.roberta."):
            nk = "encoder." + nk[len("encoder.roberta."):]
        mapped[nk] = v

    model = LineVulModel(config)
    missing, unexpected = model.load_state_dict(mapped, strict=False)
    print(f"Loaded weights | missing={len(missing)} | unexpected={len(unexpected)}", flush=True)
    if missing:
        print("  missing sample:", missing[:6], flush=True)
    if unexpected:
        print("  unexpected sample:", unexpected[:6], flush=True)
    model.eval()
    return model, tokenizer


@torch.no_grad()
def predict_one(model: LineVulModel, tokenizer, code: str, top_k: int = 5) -> tuple[bool, float, list[int]]:
    lines = code.splitlines()
    # Tokenize line-by-line preserving line boundaries accurately up to 510 tokens
    tok_ids = [tokenizer.bos_token_id]
    tok_lines = [0]  # 0 means special token
    for ln_num, ln_text in enumerate(lines, 1):
        # Include newline marker just like CodeBERT sees functions
        piece = ln_text + "\n"
        ids = tokenizer.encode(piece, add_special_tokens=False)
        for tid in ids:
            if len(tok_ids) >= 511:
                break
            tok_ids.append(tid)
            tok_lines.append(ln_num)
        if len(tok_ids) >= 511:
            break
    tok_ids.append(tokenizer.eos_token_id)
    tok_lines.append(0)

    input_ids = torch.tensor([tok_ids], dtype=torch.long)
    attention_mask = torch.ones_like(input_ids)

    logits, last_attn = model(input_ids, attention_mask)
    probs = torch.softmax(logits, dim=-1)[0]
    vuln_prob = float(probs[1].item())
    is_vuln = vuln_prob >= 0.5

    # LineVul attention aggregation: sum attention across all heads & source positions -> target token
    # last_attn shape: (1, heads, seq, seq)
    tok_scores = last_attn[0].sum(dim=0).sum(dim=0).cpu().numpy()  # (seq,)

    line_scores: dict[int, float] = {}
    for pos, ln_num in enumerate(tok_lines):
        if ln_num == 0:
            continue
        if not lines[ln_num - 1].strip():
            continue
        line_scores[ln_num] = line_scores.get(ln_num, 0.0) + float(tok_scores[pos])

    ranked = sorted(line_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    top_lines = [ln for ln, _ in ranked[:top_k]]
    return is_vuln, vuln_prob, top_lines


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


def main() -> None:
    model, tokenizer = load_linevul("MickyMike/LineVul")
    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]

    preds = []
    for idx, item in enumerate(data, 1):
        conds = [
            ("code_only", item["vuln_code"]),
            ("patched_code_only", item["fixed_code"]),
        ]
        if item["rename_map"]:
            conds.append(("renamed_code_only", item["renamed_vuln_code"]))

        for cond, code in conds:
            is_vuln, prob, top_lines = predict_one(model, tokenizer, code, top_k=5)
            m = score_prediction(top_lines, item["gt_lines"])
            preds.append({
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "cve_year": item["cve_year"],
                "condition": cond,
                "method": "LineVul-2022",
                "is_vulnerable": is_vuln,
                "vuln_prob": round(prob, 4),
                "top_lines": top_lines,
                "gt_lines": item["gt_lines"],
                "status": "ok",
                **m,
            })

        if idx % 20 == 0 or idx == len(data):
            print(f"  processed {idx}/{len(data)} cases", flush=True)

    out_jsonl = RESULTS_DIR / "linevul_predictions.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for p in preds:
            f.write(json.dumps(p) + "\n")

    # Compute full metrics
    v_rows = [p for p in preds if p["condition"] == "code_only"]
    f_rows = [p for p in preds if p["condition"] == "patched_code_only"]
    r_rows = [p for p in preds if p["condition"] == "renamed_code_only"]

    n = len(v_rows)
    t1 = 100.0 * sum(r["top1"] for r in v_rows) / n
    t3 = 100.0 * sum(r["top3"] for r in v_rows) / n
    t5 = 100.0 * sum(r["top5"] for r in v_rows) / n
    mrr = sum(r["rr"] for r in v_rows) / n

    # Binary classification metrics on 120 vuln + 120 fixed = 240 functions
    tp = sum(1 for r in v_rows if r["is_vulnerable"])
    fn = n - tp
    fp = sum(1 for r in f_rows if r["is_vulnerable"])
    tn = len(f_rows) - fp
    acc = 100.0 * (tp + tn) / (n + len(f_rows))
    prec = 100.0 * tp / max(tp + fp, 1)
    rec = 100.0 * tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    pat_fp = 100.0 * fp / len(f_rows)

    # Renaming flip rate
    v_map = {r["id"]: r for r in v_rows}
    r_map = {r["id"]: r for r in r_rows}
    common = sorted(set(v_map) & set(r_map))
    flips = sum(1 for i in common if v_map[i]["top1"] != r_map[i]["top1"])
    flip_pct = 100.0 * flips / max(len(common), 1)

    # Era split
    old = [r for r in v_rows if r["cve_year"] <= 2021]
    new = [r for r in v_rows if r["cve_year"] >= 2022]

    lines = [
        "# Step 6b: LineVul (2022) Code-Only Baseline Results",
        "",
        "Model: `MickyMike/LineVul` (CodeBERT fine-tuned on Big-Vul, **no CVE report given**).",
        "",
        "## 1. Line-Level Localization Accuracy (120 Vulnerable Functions)",
        "",
        "| Condition | N | Top-1 | Top-3 | Top-5 | MRR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
        f"| `code_only` (all) | {n} | {t1:.1f}% | {t3:.1f}% | {t5:.1f}% | {mrr:.3f} |",
        f"| `code_only` (<=2021) | {len(old)} | {100*sum(r['top1'] for r in old)/len(old):.1f}% | {100*sum(r['top3'] for r in old)/len(old):.1f}% | {100*sum(r['top5'] for r in old)/len(old):.1f}% | {sum(r['rr'] for r in old)/len(old):.3f} |",
        f"| `code_only` (2022-2024) | {len(new)} | {100*sum(r['top1'] for r in new)/len(new):.1f}% | {100*sum(r['top3'] for r in new)/len(new):.1f}% | {100*sum(r['top5'] for r in new)/len(new):.1f}% | {sum(r['rr'] for r in new)/len(new):.3f} |",
        "",
        "## 2. Function-Level Detection (120 Vulnerable + 120 Patched = 240 Functions)",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| TP / FN / FP / TN | {tp} / {fn} / {fp} / {tn} |",
        f"| Accuracy | {acc:.1f}% |",
        f"| Precision | {prec:.1f}% |",
        f"| Recall | {rec:.1f}% |",
        f"| F1-Score | {f1:.1f}% |",
        f"| Patched False-Positive Rate | {pat_fp:.1f}% |",
        f"| Renaming Flip Rate (Top-1, n={len(common)}) | {flip_pct:.1f}% ({flips}/{len(common)}) |",
    ]
    report_path = RESULTS_DIR / "06b_linevul_results.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines), flush=True)
    print(f"\nSaved predictions -> {out_jsonl}")
    print(f"Saved report      -> {report_path}")


if __name__ == "__main__":
    main()
