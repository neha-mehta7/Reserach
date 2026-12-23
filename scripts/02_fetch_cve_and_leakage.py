"""
Step 2 (Day 2): Fetch official CVE.org English descriptions for a balanced,
diverse candidate pool of C/C++ (SecVulEval) and Java (MegaVul) pairs,
and quantify verbatim HINT LEAKAGE in each advisory description.

Outputs:
  - data/raw/cve_cache.json
  - data/processed/pool_with_cve.parquet
  - results/02_cve_leakage_report.md
"""

from __future__ import annotations

import concurrent.futures
import json
import re
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
PROC_DIR = ROOT / "data" / "processed"
RESULTS_DIR = ROOT / "results"
CACHE_PATH = RAW_DIR / "cve_cache.json"

STOP_TOKENS = {
    "if", "else", "for", "while", "return", "int", "char", "void", "bool",
    "true", "false", "null", "new", "var", "const", "static", "public",
    "private", "protected", "class", "struct", "this", "final", "try",
    "catch", "throw", "throws", "string", "object", "long", "double",
    "float", "short", "byte", "size", "len", "length", "data", "value",
    "name", "type", "index", "count", "err", "error", "ret", "res", "out",
    "buf", "ptr", "src", "dst", "msg", "str", "ctx", "req", "resp", "get",
    "set", "add", "put", "key", "val", "tmp", "num", "pos", "end", "start",
    "line", "file", "path", "list", "map", "info", "init", "free", "open",
    "close", "read", "write", "copy", "check", "test", "case", "break",
    "continue", "default", "switch", "sizeof", "unsigned", "signed", "auto",
}


def load_cache() -> dict[str, dict]:
    if CACHE_PATH.exists():
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    return {}


def save_cache(cache: dict[str, dict]) -> None:
    CACHE_PATH.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")


def fetch_one_cve(cve_id: str) -> tuple[str, dict]:
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code != 200:
            return cve_id, {"status": r.status_code, "description": ""}
        d = r.json()
        cna = d.get("containers", {}).get("cna", {})
        descs = cna.get("descriptions", [])
        eng = [x.get("value", "") for x in descs if str(x.get("lang", "")).lower().startswith("en")]
        if not eng:
            # Fallback to ADP container if CNA missing
            for adp in d.get("containers", {}).get("adp", []):
                descs2 = adp.get("descriptions", [])
                eng = [x.get("value", "") for x in descs2 if str(x.get("lang", "")).lower().startswith("en")]
                if eng:
                    break
        desc = eng[0].strip() if eng else ""
        date_pub = d.get("cveMetadata", {}).get("datePublished", "")
        return cve_id, {"status": 200, "description": desc, "date_published": date_pub}
    except Exception as e:
        return cve_id, {"status": -1, "description": "", "error": str(e)}


def extract_code_identifiers(text: str) -> set[str]:
    """Extract meaningful code identifiers (>= 4 chars, not generic stopwords)."""
    raw = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{3,}\b", text)
    return {t for t in raw if t.lower() not in STOP_TOKENS}


def compute_leakage(row: pd.Series, description: str) -> dict:
    """Measure how directly the CVE description leaks the vulnerable location."""
    if not description:
        return {
            "has_description": False,
            "desc_word_count": 0,
            "leaks_func_name": False,
            "leaks_file_name": False,
            "leaked_vuln_line_tokens": "[]",
            "n_leaked_line_tokens": 0,
            "hint_level": "NONE",
            "exact_line_token_ratio": 0.0,
        }

    desc_low = description.lower()
    func_name = str(row["func_name"]).strip()
    file_base = Path(str(row["filepath"])).name

    leaks_func = len(func_name) >= 4 and func_name.lower() in desc_low
    leaks_file = len(file_base) >= 5 and file_base.lower() in desc_low

    # Gather distinctive identifiers from the deleted/changed lines (or anchor lines)
    vuln_lines = str(row["vuln_code"]).splitlines()
    del_nums = row["deleted_line_nums"]
    if hasattr(del_nums, "tolist"):
        del_nums = del_nums.tolist()
    if not del_nums:
        del_nums = row["inserted_anchor_nums"]
        if hasattr(del_nums, "tolist"):
            del_nums = del_nums.tolist()

    target_text = "\n".join(vuln_lines[ln - 1] for ln in del_nums if 1 <= ln <= len(vuln_lines))
    target_ids = extract_code_identifiers(target_text)
    # Remove func_name itself from line-token leak check so we distinguish both
    target_ids_no_func = {t for t in target_ids if t.lower() != func_name.lower()}

    leaked_tokens = sorted(
        t for t in target_ids_no_func if re.search(rf"\b{re.escape(t)}\b", description, re.IGNORECASE)
    )
    ratio = len(leaked_tokens) / max(len(target_ids_no_func), 1)

    if len(leaked_tokens) >= 1:
        hint_level = "HIGH"      # directly leaks token(s) from the vulnerable line
    elif leaks_func or leaks_file:
        hint_level = "MEDIUM"    # leaks function/file name, not the exact line
    else:
        hint_level = "LOW"       # abstract description, no direct identifier match

    return {
        "has_description": True,
        "desc_word_count": len(description.split()),
        "leaks_func_name": leaks_func,
        "leaks_file_name": leaks_file,
        "leaked_vuln_line_tokens": json.dumps(leaked_tokens),
        "n_leaked_line_tokens": len(leaked_tokens),
        "hint_level": hint_level,
        "exact_line_token_ratio": round(ratio, 3),
    }


def select_cpp_pool(cpp_df: pd.DataFrame, target_n: int = 110) -> pd.DataFrame:
    """Select a diverse C/C++ pool across projects, CWEs, and years."""
    df = cpp_df[
        (cpp_df["n_deleted"] <= 6)
        & (cpp_df["cwe_id"] != "CWE-Other")
        & (cpp_df["vuln_line_count"] >= 12)
        & (cpp_df["vuln_line_count"] <= 120)
    ].copy()

    # Cap per-project so Linux kernel doesn't dominate (max 3 per project, max 12 for linux)
    picked_idx = []
    proj_counts: dict[str, int] = {}
    cwe_counts: dict[str, int] = {}

    # Prefer balanced mix of 2022+ and <=2021, and include a few insertion_only cases
    df["is_recent"] = df["cve_year"] >= 2022
    df = df.sort_values(["is_recent", "n_deleted", "cve_year"], ascending=[False, True, False])

    for pass_limit in (1, 3):
        for idx, row in df.iterrows():
            if len(picked_idx) >= target_n:
                break
            if idx in picked_idx:
                continue
            proj = row["project"]
            cwe = row["cwe_id"]
            max_proj = 10 if proj == "linux" else pass_limit
            if proj_counts.get(proj, 0) >= max_proj:
                continue
            if cwe_counts.get(cwe, 0) >= 18:
                continue
            picked_idx.append(idx)
            proj_counts[proj] = proj_counts.get(proj, 0) + 1
            cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        if len(picked_idx) >= target_n:
            break

    return df.loc[picked_idx].drop(columns=["is_recent"]).copy()


def select_java_pool(java_df: pd.DataFrame) -> pd.DataFrame:
    """Keep all clean Java paired CVEs (excluding CWE-Other)."""
    df = java_df[
        (java_df["cwe_id"] != "CWE-Other")
        & (java_df["n_deleted"] <= 10)
    ].copy()
    return df


def main() -> None:
    cpp_df = pd.read_parquet(PROC_DIR / "candidates_cpp.parquet")
    java_df = pd.read_parquet(PROC_DIR / "candidates_java.parquet")

    cpp_pool = select_cpp_pool(cpp_df, target_n=110)
    java_pool = select_java_pool(java_df)
    pool = pd.concat([cpp_pool, java_pool], ignore_index=True)
    print(f"Candidate pool: {len(cpp_pool)} C/C++ + {len(java_pool)} Java = {len(pool)} unique CVEs")

    cache = load_cache()
    missing = [c for c in pool["cve_id"].unique() if c not in cache]
    print(f"Fetching {len(missing)} CVE descriptions from cveawg.mitre.org (cached: {len(cache)})...")

    if missing:
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            for cve_id, info in ex.map(fetch_one_cve, missing):
                cache[cve_id] = info
                done += 1
                if done % 25 == 0 or done == len(missing):
                    print(f"  progress: {done}/{len(missing)}")
                    save_cache(cache)

    descs = [cache.get(c, {}).get("description", "") for c in pool["cve_id"]]
    pool["cve_description"] = descs
    pool["date_published"] = [cache.get(c, {}).get("date_published", "") for c in pool["cve_id"]]

    leak_rows = [compute_leakage(pool.iloc[i], descs[i]) for i in range(len(pool))]
    leak_df = pd.DataFrame(leak_rows)
    full = pd.concat([pool.reset_index(drop=True), leak_df], axis=1)

    out_path = PROC_DIR / "pool_with_cve.parquet"
    full.to_parquet(out_path, index=False)
    print(f"\nSaved pool with CVE descriptions & leakage metrics -> {out_path}")

    # Write Markdown Report
    lines = [
        "# Day 2: Official CVE Descriptions & Hint-Leakage Report",
        "",
        "Checks how often the official CVE.org advisory **directly reveals** identifiers from the vulnerable code.",
        "",
        "- **HIGH:** At least one non-generic identifier (variable, field, API call) from the *vulnerable line(s)* appears verbatim in the CVE description.",
        "- **MEDIUM:** The vulnerable *function name* or *filename* appears, but no line-level identifier.",
        "- **LOW:** Abstract description — no direct function, file, or vulnerable-line identifier leaked.",
        "",
        "| Language | Total Pool | With CVE Desc | Leaks Func Name | Leaks File Name | HIGH Hint | MEDIUM Hint | LOW Hint |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lang in ("C/C++", "Java"):
        sub = full[full["language"] == lang]
        with_desc = sub[sub["has_description"]]
        n = max(len(with_desc), 1)
        hc = with_desc["hint_level"].value_counts().to_dict()
        lines.append(
            f"| {lang} | {len(sub)} | {len(with_desc)} "
            f"| {int(with_desc['leaks_func_name'].sum())} ({100*with_desc['leaks_func_name'].mean():.1f}%) "
            f"| {int(with_desc['leaks_file_name'].sum())} ({100*with_desc['leaks_file_name'].mean():.1f}%) "
            f"| {hc.get('HIGH',0)} ({100*hc.get('HIGH',0)/n:.1f}%) "
            f"| {hc.get('MEDIUM',0)} ({100*hc.get('MEDIUM',0)/n:.1f}%) "
            f"| {hc.get('LOW',0)} ({100*hc.get('LOW',0)/n:.1f}%) |"
        )

    # Combined row
    wd = full[full["has_description"]]
    n_all = max(len(wd), 1)
    hc_all = wd["hint_level"].value_counts().to_dict()
    lines.append(
        f"| **Combined** | **{len(full)}** | **{len(wd)}** "
        f"| **{int(wd['leaks_func_name'].sum())} ({100*wd['leaks_func_name'].mean():.1f}%)** "
        f"| **{int(wd['leaks_file_name'].sum())} ({100*wd['leaks_file_name'].mean():.1f}%)** "
        f"| **{hc_all.get('HIGH',0)} ({100*hc_all.get('HIGH',0)/n_all:.1f}%)** "
        f"| **{hc_all.get('MEDIUM',0)} ({100*hc_all.get('MEDIUM',0)/n_all:.1f}%)** "
        f"| **{hc_all.get('LOW',0)} ({100*hc_all.get('LOW',0)/n_all:.1f}%)** |"
    )

    lines.extend(["", "## Sample HIGH-Hint Examples (Verbatim Leaks)", ""])
    high_samples = wd[wd["hint_level"] == "HIGH"].head(6)
    for _, r in high_samples.iterrows():
        snippet = r["cve_description"].replace("\n", " ")[:180]
        lines.append(
            f"- **{r['cve_id']}** ({r['language']}, `{r['cwe_id']}`, `{r['func_name']}`) "
            f"→ leaked tokens: `{r['leaked_vuln_line_tokens']}` — \"{snippet}...\""
        )

    # Write report using ASCII arrow on Windows console safety
    safe_lines = [ln.replace("\u2192", "->") for ln in lines]
    report_path = RESULTS_DIR / "02_cve_leakage_report.md"
    report_path.write_text("\n".join(safe_lines), encoding="utf-8")
    print("\n" + "\n".join(safe_lines))
    print(f"\nSaved report -> {report_path}")


if __name__ == "__main__":
    main()
