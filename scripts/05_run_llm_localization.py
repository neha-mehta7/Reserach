"""
Step 5: Run LLM-based statement/line-level vulnerability localization on benchmark_120.jsonl.

Supports OpenAI-compatible APIs (OpenAI, Groq, OpenRouter) and Google Gemini REST API
with NO extra SDK required (uses `requests` + `python-dotenv`).

Features:
  - Resumable: saves after every call; re-running skips already-completed (id, condition) pairs.
  - Strict JSON output validation (top_lines clamped/filtered to valid range [1, N]).
  - Automated Evidence Grounding check (checks if quoted evidence_snippets appear in code).
  - Measures latency and token usage per call.
  - Runs 6 controlled conditions:
      1. code_only        : vulnerable code only
      2. cwe              : vulnerable code + CWE ID & name
      3. cve_raw          : vulnerable code + official CVE description
      4. cve_redacted     : vulnerable code + hint-redacted CVE description
      5. patched_cve_raw  : FIXED code + official CVE description (Patched FP test!)
      6. renamed_cve_raw  : variable-renamed vulnerable code + raw CVE (shortcut test!)

Usage examples:
  py scripts/05_run_llm_localization.py --provider gemini --model gemini-2.5-flash --limit 5
  py scripts/05_run_llm_localization.py --provider groq --model llama-3.3-70b-versatile
  py scripts/05_run_llm_localization.py --provider openrouter --model qwen/qwen-2.5-coder-32b-instruct
  py scripts/05_run_llm_localization.py --provider openai --model gpt-4.1-mini
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

ANN_PATH = ROOT / "data" / "annotations" / "benchmark_120.jsonl"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

SYSTEM_PROMPT = (
    "You are a senior software security auditor performing exact line-level "
    "vulnerability localization on C/C++ functions. "
    "Analyze the provided line-numbered source code carefully. "
    "Return ONLY valid JSON matching the exact schema requested—no markdown fences, no extra prose."
)

OUTPUT_SCHEMA_INSTRUCTIONS = """Return ONLY this exact JSON object:
{
  "is_vulnerable": true or false,
  "top_lines": [rank1_line_num, rank2_line_num, rank3_line_num, rank4_line_num, rank5_line_num],
  "primary_explanation": "Brief concrete explanation of why the rank-1 line is vulnerable (or why the code is already safe).",
  "evidence_snippets": ["exact short code snippet copied verbatim from the code", "..."]
}
Rules:
- Use ONLY integer line numbers that appear in the numbered code.
- Return 5 distinct candidate lines in top_lines (most suspicious first), even if you believe the code is safe.
- Set "is_vulnerable": false ONLY if the specific vulnerability appears properly fixed/absent in the function.
- Copy strings in "evidence_snippets" verbatim from the provided code."""


def build_user_prompt(item: dict, condition: str) -> tuple[str, str]:
    """Return (user_prompt, code_text_used_for_validation)."""
    if condition == "patched_cve_raw":
        numbered = item["numbered_fixed_code"]
        raw_code = item["fixed_code"]
    elif condition == "renamed_cve_raw":
        numbered = item["numbered_renamed_code"]
        raw_code = item["renamed_vuln_code"]
    else:
        numbered = item["numbered_vuln_code"]
        raw_code = item["vuln_code"]

    context_block = ""
    if condition == "cwe":
        context_block = f"\nSuspected Weakness Category:\n- {item['cwe_id']}: {item['cwe_name']}\n"
    elif condition in ("cve_raw", "patched_cve_raw", "renamed_cve_raw"):
        context_block = f"\nVulnerability Advisory Description:\n{item['cve_raw']}\n"
    elif condition == "cve_redacted":
        context_block = (
            "\nVulnerability Advisory Description (identifiers redacted as [FUNC]/[FILE]/[IDENT]/[EXPR]):\n"
            f"{item['cve_redacted']}\n"
        )

    prompt = (
        f"Task: Determine whether this C/C++ function contains the vulnerability and "
        f"rank the top 5 most suspicious line numbers.\n"
        f"{context_block}\n"
        f"Line-Numbered Source Code:\n```c\n{numbered}\n```\n\n"
        f"{OUTPUT_SCHEMA_INSTRUCTIONS}"
    )
    return prompt, raw_code


def call_openai_compatible(base_url: str, api_key: str, model: str, user_prompt: str) -> tuple[str, dict]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    # Only apply response_format on OpenAI directly if desired; keep Groq json_object
    if "openai.com" in base_url or "groq.com" in base_url:
        payload["response_format"] = {"type": "json_object"}
    if "groq.com" in base_url:
        payload["max_tokens"] = 1536

    r = requests.post(f"{base_url.rstrip('/')}/chat/completions", headers=headers, json=payload, timeout=90)
    r.raise_for_status()
    data = r.json()
    text = data["choices"][0]["message"]["content"]
    usage = data.get("usage", {})
    return text, {
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }


def call_gemini(api_key: str, model: str, user_prompt: str) -> tuple[str, dict]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    params = {"key": api_key}
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0,
            "responseMimeType": "application/json",
        },
    }
    r = requests.post(url, params=params, json=payload, timeout=90)
    r.raise_for_status()
    data = r.json()
    text = data["candidates"][0]["content"]["parts"][0]["text"]
    um = data.get("usageMetadata", {})
    return text, {
        "prompt_tokens": um.get("promptTokenCount"),
        "completion_tokens": um.get("candidatesTokenCount"),
    }


def parse_llm_json(raw_text: str, max_line: int) -> dict:
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    # Fallback: extract first {...} block
    m = re.search(r"\{.*\}", cleaned, flags=re.S)
    if m:
        cleaned = m.group(0)
    obj = json.loads(cleaned, strict=False)

    is_vuln = bool(obj.get("is_vulnerable", True))
    raw_lines = obj.get("top_lines", [])
    top_lines: list[int] = []
    for x in raw_lines:
        try:
            ln = int(x)
        except Exception:
            continue
        if 1 <= ln <= max_line and ln not in top_lines:
            top_lines.append(ln)
    explanation = str(obj.get("primary_explanation", "")).strip()
    snippets = [str(s).strip() for s in obj.get("evidence_snippets", []) if str(s).strip()]
    return {
        "is_vulnerable": is_vuln,
        "top_lines": top_lines[:5],
        "primary_explanation": explanation,
        "evidence_snippets": snippets[:5],
    }


def check_evidence_grounding(snippets: list[str], code: str, top_line: int | None) -> dict:
    """Verify whether quoted evidence snippets genuinely exist in the code / near rank-1 line."""
    if not snippets:
        return {"n_snippets": 0, "n_in_code": 0, "in_code_ratio": 0.0, "any_on_top1_window": False}

    norm_code = re.sub(r"\s+", " ", code)
    lines = code.splitlines()
    window_text = ""
    if top_line is not None and 1 <= top_line <= len(lines):
        lo = max(0, top_line - 2)
        hi = min(len(lines), top_line + 1)
        window_text = re.sub(r"\s+", " ", " ".join(lines[lo:hi]))

    n_in_code = 0
    any_on_top1 = False
    for sn in snippets:
        nsn = re.sub(r"\s+", " ", sn).strip()
        if not nsn:
            continue
        if nsn in norm_code:
            n_in_code += 1
        if window_text and nsn in window_text:
            any_on_top1 = True

    return {
        "n_snippets": len(snippets),
        "n_in_code": n_in_code,
        "in_code_ratio": round(n_in_code / len(snippets), 3),
        "any_on_top1_window": any_on_top1,
    }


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


def get_provider_config(provider: str) -> tuple[str, str]:
    if provider == "gemini":
        key = os.getenv("GEMINI_API_KEY", "").strip()
        if not key:
            raise SystemExit("Missing GEMINI_API_KEY in .env")
        return "gemini", key
    if provider == "openai":
        key = os.getenv("OPENAI_API_KEY", "").strip()
        if not key:
            raise SystemExit("Missing OPENAI_API_KEY in .env")
        return "https://api.openai.com/v1", key
    if provider == "groq":
        key = os.getenv("GROQ_API_KEY", "").strip()
        if not key:
            raise SystemExit("Missing GROQ_API_KEY in .env")
        return "https://api.groq.com/openai/v1", key
    if provider == "openrouter":
        key = os.getenv("OPENROUTER_API_KEY", "").strip()
        if not key:
            raise SystemExit("Missing OPENROUTER_API_KEY in .env")
        return "https://openrouter.ai/api/v1", key
    raise SystemExit(f"Unsupported provider: {provider}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", required=True, choices=["gemini", "openai", "groq", "openrouter"])
    ap.add_argument("--model", required=True, help="Exact model ID for the chosen provider")
    ap.add_argument(
        "--conditions",
        nargs="+",
        default=["code_only", "cwe", "cve_raw", "cve_redacted", "patched_cve_raw", "renamed_cve_raw"],
    )
    ap.add_argument(
        "--dataset",
        default=str(ANN_PATH),
        help="Path to JSONL benchmark file (default: benchmark_120.jsonl; e.g. data/annotations/benchmark_180.jsonl)",
    )
    ap.add_argument("--limit", type=int, default=0, help="0 = run all cases; >0 = smoke test first N")
    ap.add_argument("--sleep", type=float, default=0.3, help="Seconds to sleep between requests")
    args = ap.parse_args()

    endpoint, api_key = get_provider_config(args.provider)
    safe_model = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.model)
    out_path = RESULTS_DIR / f"llm_{args.provider}_{safe_model}.jsonl"

    data = [json.loads(ln) for ln in Path(args.dataset).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if args.limit > 0:
        data = data[: args.limit]

    # Load already-done keys so runs are safely resumable
    done_keys: set[tuple[str, str]] = set()
    if out_path.exists():
        for ln in out_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
                if rec.get("status") == "ok":
                    done_keys.add((rec["id"], rec["condition"]))
            except Exception:
                pass

    tasks = []
    for item in data:
        for cond in args.conditions:
            if cond == "renamed_cve_raw" and not item["rename_map"]:
                continue
            if (item["id"], cond) in done_keys:
                continue
            tasks.append((item, cond))

    print(f"Model: {args.provider}/{args.model}")
    print(f"Output: {out_path}")
    print(f"Already done: {len(done_keys)} | Remaining calls: {len(tasks)}")

    with out_path.open("a", encoding="utf-8") as fout:
        for idx, (item, cond) in enumerate(tasks, 1):
            prompt, raw_code = build_user_prompt(item, cond)
            max_line = len(raw_code.splitlines())

            t0 = time.time()
            rec = {
                "id": item["id"],
                "cve_id": item["cve_id"],
                "hint_level": item["hint_level"],
                "cwe_id": item["cwe_id"],
                "cve_year": item["cve_year"],
                "condition": cond,
                "provider": args.provider,
                "model": args.model,
                "gt_lines": item["gt_lines"],
            }
            try:
                raw_text = ""
                usage = {}
                for attempt in range(5):
                    try:
                        if endpoint == "gemini":
                            raw_text, usage = call_gemini(api_key, args.model, prompt)
                        else:
                            raw_text, usage = call_openai_compatible(endpoint, api_key, args.model, prompt)
                        break
                    except requests.HTTPError as he:
                        resp = he.response
                        code_st = resp.status_code if resp is not None else 0
                        if code_st in (429, 500, 502, 503, 504) and attempt < 4:
                            ra = resp.headers.get("Retry-After") if resp is not None else None
                            try:
                                wait = max(float(ra), 2.0) if ra else min(8 * (attempt + 1), 35)
                            except Exception:
                                wait = min(8 * (attempt + 1), 35)
                            # Stop gracefully on daily quota exhaustion (wait > 120s)
                            if wait > 120:
                                print(f"  [quota] Retry-After={wait}s — stopping cleanly so you can resume later.", flush=True)
                                raise RuntimeError(f"QUOTA_PAUSE:{wait}")
                            print(f"  [retry {attempt+1}] HTTP {code_st}, sleeping {wait:.1f}s...", flush=True)
                            time.sleep(wait)
                        else:
                            raise

                parsed = parse_llm_json(raw_text, max_line)
                metrics = score_prediction(parsed["top_lines"], item["gt_lines"])
                top1_ln = parsed["top_lines"][0] if parsed["top_lines"] else None
                grounding = check_evidence_grounding(parsed["evidence_snippets"], raw_code, top1_ln)

                rec.update({
                    "status": "ok",
                    "latency_s": round(time.time() - t0, 2),
                    **usage,
                    **parsed,
                    **metrics,
                    "grounding": grounding,
                    "raw_response": raw_text,
                })
                status_str = f"top1={metrics['top1']} vuln={parsed['is_vulnerable']} lines={parsed['top_lines']}"
            except Exception as e:
                safe_err = re.sub(r"key=[^&\s\"')\\]+", "key=REDACTED", str(e))
                rec.update({
                    "status": "error",
                    "latency_s": round(time.time() - t0, 2),
                    "error": safe_err,
                })
                status_str = f"ERROR: {safe_err}"

            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fout.flush()
            print(f"[{idx}/{len(tasks)}] {item['cve_id']} | {cond:16s} | {status_str}", flush=True)
            if args.sleep > 0:
                time.sleep(args.sleep)

            # Abort cleanly if provider tells us we hit daily quota (repeated 429)
            if rec["status"] == "error" and "QUOTA_PAUSE:" in rec.get("error", ""):
                print("Hit quota pause; stopping cleanly (all completed results saved).", flush=True)
                break
            if rec["status"] == "error" and "429" in rec.get("error", "") and "day" in rec.get("error", "").lower():
                print("Hit daily quota; stopping cleanly (progress saved).", flush=True)
                break

    print(f"\nFinished! Saved -> {out_path}")


if __name__ == "__main__":
    main()
