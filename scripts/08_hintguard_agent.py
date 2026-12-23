"""
Step 8: HintGuard-Agent — 4-Agent Tool-Augmented Vulnerability Localization System.

Implements ARCHITECTURE.md exactly:
  Agent 1 (Triage & Router)     : detects hint leakage -> route HIGH / MEDIUM / LOW / NONE
  Agent 2 (Evidence Retriever)  : runs BM25 + MiniLM-Emb + Security Pattern Scanner
                                  -> weighted fusion -> Top-8 candidate line shortlist
  Agent 3 (Security Localizer)  : LLM reads full numbered code + advisory + shortlist
                                  -> structured JSON draft (verdict, top_lines, explanation, snippets)
  Agent 4 (Critic & Verifier)   : deterministic Snippet-Line Aligner tool + LLM Critic audit
                                  -> PASS or REFINE (max 1 loop) -> final Snippet-Line Alignment

Saves full inspectable audit traces to results/agent_<provider>_<model>.jsonl
(safely resumable; pauses cleanly on QUOTA_PAUSE).

Usage examples:
  py scripts/08_hintguard_agent.py --provider groq --model qwen/qwen3.8-27b --stratified-n 6 --sleep 6.0
  py scripts/08_hintguard_agent.py --provider groq --model openai/gpt-oss-120b --stratified-n 60 --sleep 6.5
  py scripts/08_hintguard_agent.py --provider gemini --model gemini-2.5-flash --stratified-n 60 --sleep 2.5
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import time
from pathlib import Path

import numpy as np
import requests
from dotenv import load_dotenv
from rank_bm25 import BM25Okapi
from sentence_transformers import SentenceTransformer

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

ANN_PATH = ROOT / "data" / "annotations" / "benchmark_120.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Reuse exact verified API helpers from 05_run_llm_localization.py
spec_llm = importlib.util.spec_from_file_location("llm_mod", ROOT / "scripts" / "05_run_llm_localization.py")
llm_mod = importlib.util.module_from_spec(spec_llm)
assert spec_llm.loader is not None
spec_llm.loader.exec_module(llm_mod)

# Risky C/C++ constructs for Agent 2's Security Pattern Scanner tool
RISKY_APIS = re.compile(
    r"\b(strcpy|strncpy|strcat|strncat|sprintf|snprintf|vsprintf|sscanf|"
    r"memcpy|memmove|memset|memcmp|memremap|kmalloc|kzalloc|kcalloc|krealloc|"
    r"malloc|calloc|realloc|free|kfree|alloca|read|write|recv|send|copy_from_user|"
    r"copy_to_user|get_user|put_user|printf|fprintf|printk|system|popen|exec\w*)\b"
)
BOUNDS_OPS = re.compile(r"(<=|>=|==\s*NULL|!=\s*NULL|sizeof\s*\(|strlen\s*\(|ARRAY_SIZE)")
STOP_TOKENS = {
    "if", "else", "for", "while", "return", "int", "char", "void", "bool", "true",
    "false", "null", "const", "static", "struct", "long", "short", "unsigned",
    "signed", "size", "length", "data", "value", "name", "type", "index", "count",
    "error", "info", "init", "free", "open", "close", "read", "write", "copy",
    "check", "file", "path", "list", "case", "break", "continue", "default",
    "switch", "sizeof", "NULL", "EINVAL", "ENOMEM", "EIO", "EFAULT",
}

ROUTE_WEIGHTS = {
    "HIGH": (0.60, 0.20, 0.20),    # (bm25, emb, pat)
    "MEDIUM": (0.35, 0.35, 0.30),
    "LOW": (0.15, 0.45, 0.40),
    "NONE": (0.00, 0.00, 1.00),
}


def tokenize_text(text: str) -> list[str]:
    text = re.sub(r"\[(FUNC|FILE|IDENT|EXPR)\]", " ", text)
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return [t for t in re.findall(r"[a-zA-Z0-9]+", text.lower()) if len(t) >= 2]


def normalize_scores(arr: np.ndarray) -> np.ndarray:
    if len(arr) == 0:
        return arr
    lo, hi = float(arr.min()), float(arr.max())
    if hi - lo < 1e-9:
        return np.zeros_like(arr, dtype=float)
    return (arr - lo) / (hi - lo)


# ---------------- Agent 1: Advisory Triage & Router ----------------
def agent1_triage(code: str, advisory: str, func_name: str = "") -> dict:
    """Inspect advisory text (WITHOUT looking at ground truth!) to choose routing weights."""
    if not advisory or not advisory.strip():
        return {"route": "NONE", "matched_tokens": [], "weights": list(ROUTE_WEIGHTS["NONE"])}

    # Extract code identifiers present in the function itself (zero GT leakage!)
    code_ids = {t for t in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{3,}\b", code) if t.lower() not in STOP_TOKENS}
    code_ids_no_func = {t for t in code_ids if t.lower() != func_name.lower()}

    matched_in_code = sorted(
        t for t in code_ids_no_func if re.search(rf"\b{re.escape(t)}\b", advisory, re.IGNORECASE)
    )
    has_expr = bool(re.search(r"\b\w+->\w+|\b\w+\[[^\]]+\]", advisory))
    has_func = bool(func_name and len(func_name) >= 4 and re.search(rf"\b{re.escape(func_name)}\b", advisory, re.IGNORECASE))

    if len(matched_in_code) >= 1 or has_expr:
        route = "HIGH"
    elif has_func or re.search(r"\b[\w./-]+\.(?:c|h|cc|cpp)\b", advisory, re.IGNORECASE):
        route = "MEDIUM"
    else:
        route = "LOW"

    return {
        "route": route,
        "matched_tokens": matched_in_code[:8],
        "weights": list(ROUTE_WEIGHTS[route]),
    }


# ---------------- Agent 2: Multi-Tool Evidence Retriever ----------------
def security_pattern_scores(lines: list[str]) -> np.ndarray:
    scores = np.zeros(len(lines), dtype=float)
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s or s in ("{", "}", "};") or s.startswith("//") or s.startswith("/*"):
            continue
        sc = 0.0
        if RISKY_APIS.search(s):
            sc += 2.0
        if "[" in s and "]" in s:
            sc += 1.5
        if "->" in s:
            sc += 1.0
        if re.search(r"\*\s*[A-Za-z_]", s) and not s.startswith("static ") and not s.startswith("const "):
            sc += 0.6
        if BOUNDS_OPS.search(s):
            sc += 1.0
        if re.search(r"\bif\s*\(", s):
            sc += 0.5
        if re.search(r"\breturn\b", s) and re.search(r"NULL|ERR_PTR|-E\w+", s):
            sc += 0.4
        scores[i] = sc
    return scores


def agent2_retrieve(
    code: str,
    advisory: str,
    weights: list[float],
    emb_model: SentenceTransformer,
    top_k: int = 8,
) -> dict:
    lines = code.splitlines()
    n = len(lines)
    w_bm25, w_emb, w_pat = weights

    # Tool 1: BM25
    bm25_raw = np.zeros(n, dtype=float)
    if w_bm25 > 0 and advisory.strip():
        corpus = [tokenize_text(ln) for ln in lines]
        valid = [i for i, toks in enumerate(corpus) if toks]
        q_toks = tokenize_text(advisory)
        if valid and q_toks:
            bm = BM25Okapi([corpus[i] for i in valid])
            sc = bm.get_scores(q_toks)
            for pos, orig_i in enumerate(valid):
                bm25_raw[orig_i] = sc[pos]

    # Tool 2: MiniLM-Emb (3-line window cosine similarity)
    emb_raw = np.zeros(n, dtype=float)
    if w_emb > 0 and advisory.strip():
        valid_i = []
        wins = []
        for i, ln in enumerate(lines):
            if not ln.strip():
                continue
            lo, hi = max(0, i - 1), min(n, i + 2)
            w_txt = " ".join(x.strip() for x in lines[lo:hi] if x.strip())
            if w_txt:
                valid_i.append(i)
                wins.append(w_txt)
        if valid_i:
            q_clean = re.sub(r"\s+", " ", re.sub(r"\[(FUNC|FILE|IDENT|EXPR)\]", " ", advisory)).strip()
            q_vec = emb_model.encode([q_clean], normalize_embeddings=True, show_progress_bar=False)[0]
            w_vecs = emb_model.encode(wins, normalize_embeddings=True, show_progress_bar=False)
            sims = w_vecs @ q_vec
            for pos, orig_i in enumerate(valid_i):
                emb_raw[orig_i] = float(sims[pos])

    # Tool 3: Security Pattern Scanner
    pat_raw = security_pattern_scores(lines)

    # Normalize & fuse
    fused = (
        w_bm25 * normalize_scores(bm25_raw)
        + w_emb * normalize_scores(emb_raw)
        + w_pat * normalize_scores(pat_raw)
    )
    # Ignore empty/comment-only lines
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s or s in ("{", "}", "};") or s.startswith("//") or s.startswith("/*"):
            fused[i] = -1.0

    order = np.argsort(-fused, kind="stable")[:top_k]
    shortlist = []
    for i in order:
        if fused[i] < 0:
            continue
        shortlist.append({
            "line": int(i + 1),
            "code": lines[i].strip()[:110],
            "fused": round(float(fused[i]), 3),
            "bm25": round(float(normalize_scores(bm25_raw)[i]), 2),
            "emb": round(float(normalize_scores(emb_raw)[i]), 2),
            "pat": round(float(normalize_scores(pat_raw)[i]), 2),
        })

    return {"shortlist": shortlist, "shortlist_lines": [x["line"] for x in shortlist]}


# ---------------- Deterministic Snippet-Line Alignment Tool (Agent 4a) ----------------
def verify_snippet_lines(snippets: list[str], code: str, top1_line: int | None) -> dict:
    lines = code.splitlines()
    norm_lines = [re.sub(r"\s+", " ", ln).strip() for ln in lines]
    norm_code = " ".join(norm_lines)

    matches = []
    for sn in snippets:
        nsn = re.sub(r"\s+", " ", sn).strip()
        if not nsn or len(nsn) < 4:
            continue
        in_code = nsn in norm_code
        hit_lines = [i + 1 for i, nln in enumerate(norm_lines) if nsn in nln]
        matches.append({"snippet": sn[:90], "in_code": in_code, "hit_lines": hit_lines[:5]})

    n_in_code = sum(1 for m in matches if m["in_code"])
    primary_hits = matches[0]["hit_lines"] if matches else []
    aligned = bool(top1_line and primary_hits and any(abs(h - top1_line) <= 1 for h in primary_hits))

    # Candidate alignment override ONLY when primary snippet uniquely matches 1 exact line != top1
    override_line = None
    if len(primary_hits) == 1 and top1_line and primary_hits[0] != top1_line:
        override_line = primary_hits[0]

    return {
        "n_snippets": len(matches),
        "n_in_code": n_in_code,
        "in_code_ratio": round(n_in_code / max(len(matches), 1), 3) if matches else 0.0,
        "primary_hit_lines": primary_hits,
        "aligned_with_top1": aligned,
        "override_line": override_line,
    }


# ---------------- LLM Wrapper with Retry + Clean Quota Pause ----------------
def call_llm(endpoint: str, api_key: str, model: str, system_prompt: str, user_prompt: str) -> tuple[str, dict]:
    # Temporarily pass system prompt cleanly without mutating module
    old_sys = llm_mod.SYSTEM_PROMPT
    llm_mod.SYSTEM_PROMPT = system_prompt
    try:
        for attempt in range(5):
            try:
                if endpoint == "gemini":
                    return llm_mod.call_gemini(api_key, model, user_prompt)
                return llm_mod.call_openai_compatible(endpoint, api_key, model, user_prompt)
            except requests.HTTPError as he:
                resp = he.response
                code_st = resp.status_code if resp is not None else 0
                if code_st in (429, 500, 502, 503, 504) and attempt < 4:
                    ra = resp.headers.get("Retry-After") if resp is not None else None
                    try:
                        wait = max(float(ra), 2.0) if ra else min(8 * (attempt + 1), 35)
                    except Exception:
                        wait = min(8 * (attempt + 1), 35)
                    if wait > 120:
                        print(f"  [quota] Retry-After={wait}s — pausing cleanly.", flush=True)
                        raise RuntimeError(f"QUOTA_PAUSE:{wait}")
                    print(f"  [retry {attempt+1}] HTTP {code_st}, sleeping {wait:.1f}s...", flush=True)
                    time.sleep(wait)
                else:
                    raise
    finally:
        llm_mod.SYSTEM_PROMPT = old_sys
    raise RuntimeError("Exhausted retries")


LOCALIZER_SYS = (
    "You are Agent 3 (Security Localizer) in a multi-agent vulnerability localization system. "
    "Examine the FULL line-numbered C/C++ function, the advisory, and the tool-retrieved shortlist "
    "(treat shortlist lines as helpful hints to inspect, NOT guaranteed truth). "
    "Return ONLY valid JSON with no markdown fences."
)

CRITIC_SYS = (
    "You are Agent 4 (Critic & Verifier) in a multi-agent vulnerability localization system. "
    "Skeptically audit Agent 3's proposed line and verdict. Check specifically: "
    "(1) Does rank-1 line truly cause the described bug? "
    "(2) Is a proper bounds/null/length/locking fix ALREADY present (so is_vulnerable should be false)? "
    "(3) Do Agent 3's explanation and quoted snippet match its rank-1 line number? "
    "Return ONLY valid JSON with no markdown fences."
)


def build_localizer_prompt(
    numbered_code: str,
    advisory: str,
    condition: str,
    triage: dict,
    retriever: dict,
    feedback: str = "",
) -> str:
    sl_lines = "\n".join(
        f"  - Line {x['line']} (score={x['fused']}, bm25={x['bm25']}, emb={x['emb']}, pat={x['pat']}): {x['code']}"
        for x in retriever["shortlist"]
    )
    adv_block = ""
    if advisory.strip():
        label = "Advisory Description (redacted)" if condition == "cve_redacted" else "Advisory Description"
        adv_block = f"\n{label}:\n{advisory}\n"
    fb_block = f"\nCRITICAL FEEDBACK FROM VERIFIER AGENT (address this carefully!):\n{feedback}\n" if feedback else ""

    return (
        f"Triage Route: {triage['route']} (detected shared tokens: {triage['matched_tokens']})\n"
        f"{adv_block}"
        f"\nTool-Retrieved Candidate Shortlist (inspect these AND the rest of the function):\n{sl_lines}\n"
        f"{fb_block}\n"
        f"Full Line-Numbered Source Code:\n```c\n{numbered_code}\n```\n\n"
        "Return ONLY this JSON object:\n"
        "{\n"
        '  "is_vulnerable": true or false,\n'
        '  "top_lines": [rank1, rank2, rank3, rank4, rank5],\n'
        '  "primary_explanation": "Concrete explanation tied strictly to rank1 line.",\n'
        '  "evidence_snippets": ["exact short line copied verbatim from rank1 line", "optional supporting line"]\n'
        "}\n"
        "Rules: 5 distinct valid integer line numbers; copy evidence_snippets verbatim from the code; "
        "set is_vulnerable=false if the described bug is ALREADY fixed/absent."
    )


def build_critic_prompt(
    numbered_code: str,
    advisory: str,
    draft: dict,
    tool_check: dict,
) -> str:
    return (
        f"Advisory Description:\n{advisory or '(none — code-only mode)'}\n\n"
        f"Agent 3 Proposed Output:\n"
        f"- is_vulnerable: {draft['is_vulnerable']}\n"
        f"- top_lines: {draft['top_lines']}\n"
        f"- primary_explanation: {draft['primary_explanation']}\n"
        f"- evidence_snippets: {draft['evidence_snippets']}\n\n"
        f"Deterministic Alignment Tool Check:\n"
        f"- Snippets found verbatim in code: {tool_check['n_in_code']}/{tool_check['n_snippets']}\n"
        f"- Primary snippet exact line(s): {tool_check['primary_hit_lines']}\n"
        f"- Aligned with proposed top_lines[0]: {tool_check['aligned_with_top1']}\n\n"
        f"Full Line-Numbered Source Code:\n```c\n{numbered_code}\n```\n\n"
        "Return ONLY this JSON object:\n"
        "{\n"
        '  "status": "PASS" or "REFINE",\n'
        '  "suggested_is_vulnerable": true or false,\n'
        '  "feedback": "If REFINE, give 1-2 crisp sentences stating the exact wrong assumption, already-present fix, or line-number mismatch. Empty string if PASS."\n'
        "}"
    )


def parse_critic_json(raw_text: str) -> dict:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip())
    m = re.search(r"\{.*\}", cleaned, flags=re.S)
    if m:
        cleaned = m.group(0)
    obj = json.loads(cleaned, strict=False)
    st = str(obj.get("status", "PASS")).upper()
    if st not in ("PASS", "REFINE"):
        st = "PASS"
    return {
        "status": st,
        "suggested_is_vulnerable": bool(obj.get("suggested_is_vulnerable", True)),
        "feedback": str(obj.get("feedback", "")).strip(),
    }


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


def stratified_pick(data: list[dict], n: int) -> list[dict]:
    if n <= 0 or n >= len(data):
        return data
    per = max(n // 3, 1)
    out = []
    for hl in ("HIGH", "MEDIUM", "LOW"):
        out.extend([x for x in data if x["hint_level"] == hl][:per])
    return out[:n]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", required=True, choices=["gemini", "openai", "groq", "openrouter"])
    ap.add_argument("--model", required=True)
    ap.add_argument("--dataset", default=str(ANN_PATH))
    ap.add_argument("--conditions", nargs="+", default=["cve_raw", "cve_redacted", "patched_cve_raw"])
    ap.add_argument("--stratified-n", type=int, default=0, help="Pick N balanced cases (equal HIGH/MED/LOW)")
    ap.add_argument("--sleep", type=float, default=2.5)
    args = ap.parse_args()

    endpoint, api_key = llm_mod.get_provider_config(args.provider)
    safe_model = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.model)
    out_path = RESULTS_DIR / f"agent_{args.provider}_{safe_model}.jsonl"

    data = [json.loads(ln) for ln in Path(args.dataset).read_text(encoding="utf-8").splitlines() if ln.strip()]
    data = stratified_pick(data, args.stratified_n)

    done_keys = set()
    if out_path.exists():
        for ln in out_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            try:
                r = json.loads(ln)
                if r.get("status") == "ok":
                    done_keys.add((r["id"], r["condition"]))
            except Exception:
                pass

    tasks = [(it, c) for it in data for c in args.conditions if (it["id"], c) not in done_keys]
    print(f"HintGuard-Agent | {args.provider}/{args.model} | Output: {out_path}", flush=True)
    print(f"Cases: {len(data)} | Already done: {len(done_keys)} | Remaining: {len(tasks)}", flush=True)

    print("Loading local MiniLM model for Agent 2...", flush=True)
    emb_model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2", device="cpu")

    with out_path.open("a", encoding="utf-8") as fout:
        for idx, (item, cond) in enumerate(tasks, 1):
            t0 = time.time()
            if cond == "patched_cve_raw":
                code, numbered, adv = item["fixed_code"], item["numbered_fixed_code"], item["cve_raw"]
            elif cond == "cve_redacted":
                code, numbered, adv = item["vuln_code"], item["numbered_vuln_code"], item["cve_redacted"]
            elif cond == "code_only":
                code, numbered, adv = item["vuln_code"], item["numbered_vuln_code"], ""
            else:
                code, numbered, adv = item["vuln_code"], item["numbered_vuln_code"], item["cve_raw"]

            max_line = len(code.splitlines())
            rec = {
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "condition": cond,
                "provider": args.provider,
                "model": args.model,
                "gt_lines": item["gt_lines"],
            }
            try:
                # Agent 1: Triage
                triage = agent1_triage(code, adv, item.get("func_name", ""))
                # Agent 2: Multi-Tool Retrieval
                retriever = agent2_retrieve(code, adv, triage["weights"], emb_model, top_k=8)

                # Agent 3: Draft Localization
                p3 = build_localizer_prompt(numbered, adv, cond, triage, retriever)
                raw3, _ = call_llm(endpoint, api_key, args.model, LOCALIZER_SYS, p3)
                draft = llm_mod.parse_llm_json(raw3, max_line)
                llm_calls = 1
                time.sleep(args.sleep)

                # Agent 4a: Deterministic Alignment Check
                top1_draft = draft["top_lines"][0] if draft["top_lines"] else None
                tool_check = verify_snippet_lines(draft["evidence_snippets"], code, top1_draft)

                # Agent 4b: LLM Critic Audit
                p4 = build_critic_prompt(numbered, adv, draft, tool_check)
                raw4, _ = call_llm(endpoint, api_key, args.model, CRITIC_SYS, p4)
                critic = parse_critic_json(raw4)
                llm_calls += 1
                time.sleep(args.sleep)

                final_pred = draft
                refined = False
                if critic["status"] == "REFINE" and critic["feedback"]:
                    refined = True
                    p3_ref = build_localizer_prompt(numbered, adv, cond, triage, retriever, feedback=critic["feedback"])
                    raw3_ref, _ = call_llm(endpoint, api_key, args.model, LOCALIZER_SYS, p3_ref)
                    final_pred = llm_mod.parse_llm_json(raw3_ref, max_line)
                    llm_calls += 1
                    time.sleep(args.sleep)

                # Final deterministic Snippet-Line Alignment safety override
                top1_fin = final_pred["top_lines"][0] if final_pred["top_lines"] else None
                final_tool = verify_snippet_lines(final_pred["evidence_snippets"], code, top1_fin)
                alignment_override = False
                final_lines = list(final_pred["top_lines"])
                if final_tool["override_line"] is not None:
                    ov = final_tool["override_line"]
                    if ov in final_lines:
                        final_lines.remove(ov)
                    final_lines = [ov] + final_lines[:4]
                    alignment_override = True

                draft_m = score_lines(draft["top_lines"], item["gt_lines"])
                final_m = score_lines(final_lines, item["gt_lines"])
                rec.update({
                    "status": "ok",
                    "latency_s": round(time.time() - t0, 2),
                    "llm_calls": llm_calls,
                    "agent1_triage": triage,
                    "agent2_shortlist_lines": retriever["shortlist_lines"],
                    "agent3_draft": draft,
                    "draft_metrics": draft_m,
                    "agent4_tool_check": tool_check,
                    "agent4_critic": critic,
                    "refined": refined,
                    "alignment_override": alignment_override,
                    "final_is_vulnerable": final_pred["is_vulnerable"],
                    "final_top_lines": final_lines,
                    "final_explanation": final_pred["primary_explanation"],
                    "final_evidence": final_pred["evidence_snippets"],
                    "final_grounding": final_tool,
                    "is_vulnerable": final_pred["is_vulnerable"],
                    "top_lines": final_lines,
                    **final_m,
                })
                msg = (
                    f"route={triage['route']:6s} | draft_t1={draft_m['top1']} -> final_t1={final_m['top1']} "
                    f"| vuln={final_pred['is_vulnerable']} | critic={critic['status']} "
                    f"| refined={refined} | align_ov={alignment_override}"
                )
            except Exception as e:
                rec.update({"status": "error", "latency_s": round(time.time() - t0, 2), "error": str(e)})
                msg = f"ERROR: {e}"

            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fout.flush()
            print(f"[{idx}/{len(tasks)}] {item['cve_id']} | {cond:15s} | {msg}", flush=True)
            if rec["status"] == "error" and "QUOTA_PAUSE:" in rec.get("error", ""):
                print("Hit quota pause; stopping cleanly.", flush=True)
                break

    print(f"\nFinished! Traces saved -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
