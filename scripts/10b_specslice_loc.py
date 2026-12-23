"""
Step 10b: SpecSlice-Loc — Code-Oriented, Structure-Guided, Label-Blind Localizer.

Synthesizes four 2025-2026 ideas using a CODE-ORIENTED open-weight model (qwen/qwen3.8-27b,
NO Gemini Flash!):
  1. Stage 1 (LLMxCPG, USENIX'25)   : Real tree-sitter AST + 2-hop backward data/control slice
  2. Stage 2 (VulnLens, Oct'26)     : LABEL-BLIND 7-perspective behavior analyzer (no advisory,
                                      no hint of "vulnerable") — cuts patched confirmation bias!
  3. Stage 3 (VulInstruct, 2026)    : Security-Invariant (spec) extractor & statement localizer
                                      comparing neutral behavior report vs. safety invariant
  4. Stage 4 (X-LocVul, Nov'26)     : Fuzzy statement-to-line projection onto AST source lines

Outputs full traces to results/specslice_<provider>_<model>.jsonl (resumable, quota-safe!).

Usage:
  py scripts/10b_specslice_loc.py --provider groq --model qwen/qwen3.8-27b --stratified-n 3 --sleep 5.5
  py scripts/10b_specslice_loc.py --provider groq --model qwen/qwen3.8-27b --stratified-n 30 --sleep 6.0
"""

from __future__ import annotations

import argparse
import difflib
import importlib.util
import json
import re
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

ANN_PATH = ROOT / "data" / "annotations" / "benchmark_180.jsonl"
SLICE_PATH = ROOT / "data" / "processed" / "ast_slices_180.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Reuse verified API helpers
spec_llm = importlib.util.spec_from_file_location("llm_mod", ROOT / "scripts" / "05_run_llm_localization.py")
llm_mod = importlib.util.module_from_spec(spec_llm)
assert spec_llm.loader is not None
spec_llm.loader.exec_module(llm_mod)

# Stage 2: LABEL-BLIND 7-perspective analyzer (VulnLens 2026 style)
BLIND_SYS = (
    "You are a neutral C/C++ program-behavior analyzer. Do NOT assume the code is buggy or safe. "
    "Summarize factual execution behavior across 7 security-relevant perspectives, explicitly noting "
    "BOTH missing protections AND existing guards/checks with exact line numbers. "
    "Return ONLY valid JSON — no markdown fences."
)

# Stage 3: SPEC-GUIDED statement localizer (VulInstruct 2026 style)
SPEC_SYS = (
    "You are a senior C/C++ vulnerability localizer. Given a neutral 7-perspective behavior summary, "
    "a line-numbered AST-sliced function, and an advisory (or code-only context), first state the exact "
    "safety invariant (security specification) required, then check whether any statement VIOLATES it "
    "or whether an existing guard SATISFIES it. "
    "Return ONLY valid JSON — no markdown fences."
)


def call_code_llm(endpoint: str, api_key: str, model: str, sys_prompt: str, user_prompt: str) -> str:
    for attempt in range(5):
        try:
            if endpoint == "gemini":
                old_sys = llm_mod.SYSTEM_PROMPT
                llm_mod.SYSTEM_PROMPT = sys_prompt
                try:
                    txt, _ = llm_mod.call_gemini(api_key, model, user_prompt)
                    return txt
                finally:
                    llm_mod.SYSTEM_PROMPT = old_sys

            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            payload = {
                "model": model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            if "groq.com" in endpoint:
                payload["max_tokens"] = 3072
                if "gpt-oss" in model:
                    payload["reasoning_effort"] = "low"
                else:
                    payload["response_format"] = {"type": "json_object"}
            r = requests.post(f"{endpoint.rstrip('/')}/chat/completions", headers=headers, json=payload, timeout=90)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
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
    raise RuntimeError("Exhausted retries")


def parse_json_obj(raw: str) -> dict:
    s = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip())
    m = re.search(r"\{.*\}", s, flags=re.S)
    if m:
        s = m.group(0)
    return json.loads(s, strict=False)


def fuzzy_project_statement(stmt: str, full_code: str) -> tuple[int | None, float]:
    """X-LocVul (2026)-style fuzzy projection of a statement onto exact source line."""
    ns = re.sub(r"\s+", " ", str(stmt or "")).strip().lower()
    if len(ns) < 5:
        return None, 0.0
    lines = full_code.splitlines()
    best_ln, best_sim = None, 0.0
    for i, ln in enumerate(lines, 1):
        nl = re.sub(r"\s+", " ", ln).strip().lower()
        if not nl or nl in ("{", "}", "};"):
            continue
        if ns in nl or nl in ns:
            sim = 1.0
        else:
            sim = difflib.SequenceMatcher(None, ns, nl).ratio()
        if sim > best_sim:
            best_sim = sim
            best_ln = i
    return (best_ln, round(best_sim, 3)) if best_sim >= 0.72 else (None, round(best_sim, 3))


def score_lines(top_lines: list[int], gt_lines: list[int]) -> dict:
    gt = set(gt_lines)
    top1 = int(bool(top_lines) and top_lines[0] in gt)
    top3 = int(any(ln in gt for ln in top_lines[:3]))
    top5 = int(any(ln in gt for ln in top_lines[:5]))
    top10 = int(any(ln in gt for ln in top_lines[:10]))
    rr = 0.0
    for r, ln in enumerate(top_lines, 1):
        if ln in gt:
            rr = 1.0 / r
            break
    return {"top1": top1, "top3": top3, "top5": top5, "top10": top10, "rr": rr}


def stratified_pick(data: list[dict], n: int) -> list[dict]:
    if n <= 0 or n >= len(data):
        return data
    # Pick from SecVulEval-120 first so it's strictly paired with our existing runs!
    sec = [x for x in data if x.get("dataset", "SecVulEval") == "SecVulEval"]
    per = max(n // 3, 1)
    out = []
    for hl in ("HIGH", "MEDIUM", "LOW"):
        out.extend([x for x in sec if x["hint_level"] == hl][:per])
    return out[:n]


def build_blind_prompt(sliced_code: str) -> str:
    return (
        "Analyze this AST-sliced C/C++ function (original line numbers preserved). "
        "Be strictly factual — cite line numbers for BOTH risks and existing protective checks.\n\n"
        f"```c\n{sliced_code}\n```\n\n"
        "Return ONLY this JSON object (1 short factual sentence per field):\n"
        "{\n"
        '  "memory_bounds": "...",\n'
        '  "pointer_null_safety": "...",\n'
        '  "lifetime_free": "...",\n'
        '  "integer_arithmetic": "...",\n'
        '  "input_format_validation": "...",\n'
        '  "control_flow_guards": "...",\n'
        '  "data_flow_state": "..."\n'
        "}"
    )


def build_spec_prompt(sliced_code: str, blind_report: dict, advisory: str, cond: str) -> str:
    rep_txt = "\n".join(f"  - {k}: {v}" for k, v in blind_report.items())
    adv_block = ""
    if advisory.strip():
        lbl = "Advisory Description (identifiers redacted)" if cond == "cve_redacted" else "Advisory Description"
        adv_block = f"\n{lbl}:\n{advisory}\n"

    return (
        f"{adv_block}\n"
        f"Neutral 7-Perspective Behavior Analysis (label-blind):\n{rep_txt}\n\n"
        f"AST-Sliced Line-Numbered Function:\n```c\n{sliced_code}\n```\n\n"
        "Instructions:\n"
        "1. Write ONE concise security invariant (what MUST hold for this code to be safe).\n"
        "2. Check if an existing guard/fix in the code ALREADY satisfies that invariant.\n"
        "   - If SATISFIED -> set is_vulnerable = false.\n"
        "   - If VIOLATED -> set is_vulnerable = true.\n"
        "3. Rank the top 5 most relevant original line numbers (use exact line numbers shown before ':').\n"
        "4. Copy the exact primary statement verbatim into evidence_statement.\n\n"
        "Return ONLY this JSON object:\n"
        "{\n"
        '  "security_spec": "...",\n'
        '  "guard_check": "Cite exact line showing whether the invariant is satisfied or violated.",\n'
        '  "is_vulnerable": true or false,\n'
        '  "top_lines": [r1, r2, r3, r4, r5],\n'
        '  "evidence_statement": "exact verbatim code statement for r1",\n'
        '  "explanation": "Concise root-cause reasoning."\n'
        "}"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", required=True, choices=["groq", "gemini", "openai", "openrouter"])
    ap.add_argument("--model", required=True)
    ap.add_argument("--conditions", nargs="+", default=["cve_raw", "cve_redacted", "patched_cve_raw"])
    ap.add_argument("--stratified-n", type=int, default=30)
    ap.add_argument("--sleep", type=float, default=6.0)
    args = ap.parse_args()

    endpoint, api_key = llm_mod.get_provider_config(args.provider)
    safe_model = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.model)
    out_path = RESULTS_DIR / f"specslice_{args.provider}_{safe_model}.jsonl"

    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    slices = {json.loads(ln)["id"]: json.loads(ln) for ln in SLICE_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()}
    data = stratified_pick(data, args.stratified_n)

    # Cache Stage 2 label-blind reports per (id, is_patched) — reused across cve_raw & cve_redacted!
    blind_cache: dict[tuple[str, bool], dict] = {}
    done_keys: set[tuple[str, str]] = set()
    if out_path.exists():
        for ln in out_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            try:
                r = json.loads(ln)
                if r.get("status") == "ok":
                    done_keys.add((r["id"], r["condition"]))
                    is_pat = r["condition"] == "patched_cve_raw"
                    if r.get("blind_report"):
                        blind_cache[(r["id"], is_pat)] = r["blind_report"]
            except Exception:
                pass

    tasks = [(it, c) for it in data for c in args.conditions if (it["id"], c) not in done_keys]
    print(f"SpecSlice-Loc | {args.provider}/{args.model} | Cases: {len(data)} | Done: {len(done_keys)} | Remaining: {len(tasks)}", flush=True)

    with out_path.open("a", encoding="utf-8") as fout:
        for idx, (item, cond) in enumerate(tasks, 1):
            t0 = time.time()
            is_pat = cond == "patched_cve_raw"
            sl_obj = slices[item["id"]]
            if is_pat:
                full_code = item["fixed_code"]
                sl = sl_obj["fixed_slice"]
                adv = item["cve_raw"]
            elif cond == "cve_redacted":
                full_code = item["vuln_code"]
                sl = sl_obj["pure_slice"]
                adv = item["cve_redacted"]
            elif cond == "code_only":
                full_code = item["vuln_code"]
                sl = sl_obj["pure_slice"]
                adv = ""
            else:
                full_code = item["vuln_code"]
                sl = sl_obj["adv_slice"]
                adv = item["cve_raw"]

            max_line = len(full_code.splitlines())
            # Use AST slice (with original line numbers preserved!)
            sliced_code = sl["sliced_numbered_code"]
            rec = {
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "condition": cond,
                "provider": args.provider,
                "model": args.model,
                "gt_lines": item["gt_lines"],
                "slice_reduction_pct": sl["reduction_pct"],
            }
            try:
                llm_calls = 0
                # Stage 2: Label-Blind 7-Perspective Behavior Report (cached per vuln/fixed!)
                ckey = (item["id"], is_pat)
                if ckey in blind_cache:
                    blind_report = blind_cache[ckey]
                else:
                    raw_b = call_code_llm(endpoint, api_key, args.model, BLIND_SYS, build_blind_prompt(sliced_code))
                    blind_report = parse_json_obj(raw_b)
                    blind_cache[ckey] = blind_report
                    llm_calls += 1
                    time.sleep(args.sleep)

                # Stage 3: Spec-Guided Localization
                raw_s = call_code_llm(endpoint, api_key, args.model, SPEC_SYS, build_spec_prompt(sliced_code, blind_report, adv, cond))
                spec_obj = parse_json_obj(raw_s)
                llm_calls += 1

                # Parse line numbers & apply Stage 4 Fuzzy Projection (X-LocVul style)
                raw_lines = []
                for x in spec_obj.get("top_lines", []):
                    try:
                        ln = int(x)
                        if 1 <= ln <= max_line and ln not in raw_lines:
                            raw_lines.append(ln)
                    except Exception:
                        continue
                ev_stmt = str(spec_obj.get("evidence_statement", "")).strip()
                proj_ln, proj_sim = fuzzy_project_statement(ev_stmt, full_code)

                final_lines = list(raw_lines)
                proj_override = False
                if proj_ln is not None and proj_sim >= 0.85 and (not final_lines or final_lines[0] != proj_ln):
                    if proj_ln in final_lines:
                        final_lines.remove(proj_ln)
                    final_lines = [proj_ln] + final_lines[:4]
                    proj_override = True

                raw_m = score_lines(raw_lines, item["gt_lines"])
                fin_m = score_lines(final_lines, item["gt_lines"])
                is_vuln = bool(spec_obj.get("is_vulnerable", True))

                rec.update({
                    "status": "ok",
                    "latency_s": round(time.time() - t0, 2),
                    "llm_calls": llm_calls,
                    "blind_report": blind_report,
                    "security_spec": str(spec_obj.get("security_spec", "")),
                    "guard_check": str(spec_obj.get("guard_check", "")),
                    "evidence_statement": ev_stmt,
                    "explanation": str(spec_obj.get("explanation", "")),
                    "raw_top_lines": raw_lines[:5],
                    "proj_line": proj_ln,
                    "proj_sim": proj_sim,
                    "proj_override": proj_override,
                    "is_vulnerable": is_vuln,
                    "top_lines": final_lines[:5],
                    "raw_metrics": raw_m,
                    **fin_m,
                })
                msg = (
                    f"red={sl['reduction_pct']:4.1f}% | calls={llm_calls} | raw_t1={raw_m['top1']}->fin_t1={fin_m['top1']} "
                    f"| vuln={is_vuln} | proj_ov={proj_override}(sim={proj_sim}) | lines={final_lines[:5]}"
                )
            except Exception as e:
                rec.update({"status": "error", "latency_s": round(time.time() - t0, 2), "error": str(e)})
                msg = f"ERROR: {e}"

            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fout.flush()
            print(f"[{idx}/{len(tasks)}] {item['cve_id']} | {cond:15s} | {msg}", flush=True)
            if args.sleep > 0:
                time.sleep(args.sleep)
            if rec["status"] == "error" and "QUOTA_PAUSE:" in rec.get("error", ""):
                print("Hit quota pause; stopping cleanly.", flush=True)
                break

    print(f"\nFinished! Saved -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
