"""
Step 3 (Day 3): Build the clean, balanced, verified 120-case C/C++ benchmark
from SecVulEval (after rejecting MegaVul-Java due to 96.9% overload/mismatch noise).

What this script creates for EVERY case:
  - numbered_vuln_code   : vulnerable function with explicit line numbers (1: ...)
  - numbered_fixed_code  : patched function with explicit line numbers
  - gt_lines             : ground-truth vulnerable line numbers (1-indexed)
                           (deleted/replaced lines for mod/del; anchor line(s) for insertion_only)
  - cwe_id               : official CWE category
  - cve_raw              : exact official English CVE.org description
  - cve_redacted         : hint-redacted description ([FUNC], [FILE], [IDENT], [EXPR])
  - hint_level           : HIGH / MEDIUM / LOW
  - renamed_vuln_code    : local identifiers renamed deterministically (shortcut test)

Outputs:
  - data/annotations/benchmark_120.jsonl
  - data/annotations/benchmark_120_review.csv
  - results/03_benchmark_summary.md
"""

from __future__ import annotations

import concurrent.futures
import difflib
import json
import re
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
PROC_DIR = ROOT / "data" / "processed"
ANN_DIR = ROOT / "data" / "annotations"
RESULTS_DIR = ROOT / "results"
ANN_DIR.mkdir(parents=True, exist_ok=True)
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
    "goto", "enum", "union", "typedef", "extern", "inline", "volatile",
    "register", "do", "NULL", "EINVAL", "ENOMEM", "EIO", "EFAULT", "TRUE",
    "FALSE", "likely", "unlikely",
}

C_TYPES_AND_STD = STOP_TOKENS | {
    "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "u8", "u16", "u32", "u64",
    "s8", "s16", "s32", "s64", "bool", "gfp_t", "loff_t", "off_t", "pid_t",
    "memcpy", "memset", "memmove", "memcmp", "malloc", "calloc", "realloc",
    "kfree", "kmalloc", "kzalloc", "strcpy", "strncpy", "strcat", "strncat",
    "strcmp", "strncmp", "strlen", "sprintf", "snprintf", "printf", "fprintf",
    "sscanf", "vsnprintf", "printk", "pr_err", "pr_warn", "pr_info",
    "dev_err", "dev_warn", "dev_info", "assert", "BUG_ON", "WARN_ON",
    "IS_ERR", "PTR_ERR", "ERR_PTR", "ARRAY_SIZE", "min", "max", "clamp",
    "container_of", "list_for_each_entry", "mutex_lock", "mutex_unlock",
    "spin_lock", "spin_unlock", "rcu_read_lock", "rcu_read_unlock",
}

CWE_NAMES = {
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input",
    "CWE-125": "Out-of-bounds Read",
    "CWE-129": "Improper Validation of Array Index",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-191": "Integer Underflow",
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-264": "Permissions, Privileges, and Access Controls",
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-362": "Race Condition",
    "CWE-369": "Divide By Zero",
    "CWE-399": "Resource Management Errors",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-401": "Memory Leak",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-59": "Improper Link Resolution Before File Access",
    "CWE-617": "Reachable Assertion",
    "CWE-662": "Improper Synchronization",
    "CWE-667": "Improper Locking",
    "CWE-682": "Incorrect Calculation",
    "CWE-704": "Incorrect Type Conversion or Cast",
    "CWE-754": "Improper Check for Unusual or Exceptional Conditions",
    "CWE-755": "Improper Handling of Exceptional Conditions",
    "CWE-763": "Release of Invalid Pointer or Reference",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-772": "Missing Release of Resource after Effective Lifetime",
    "CWE-787": "Out-of-bounds Write",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-824": "Access of Uninitialized Pointer",
    "CWE-835": "Infinite Loop",
    "CWE-843": "Type Confusion",
    "CWE-908": "Use of Uninitialized Resource",
    "CWE-909": "Missing Initialization of Resource",
    "CWE-94": "Code Injection",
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


def number_lines(code: str) -> str:
    return "\n".join(f"{i}: {line}" for i, line in enumerate(code.splitlines(), 1))


def extract_code_identifiers(text: str) -> set[str]:
    raw = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{3,}\b", text)
    return {t for t in raw if t.lower() not in STOP_TOKENS}


def analyze_hint_and_redact(row: pd.Series, description: str) -> dict:
    func_name = str(row["func_name"]).strip()
    file_base = Path(str(row["filepath"])).name
    file_stem = Path(str(row["filepath"])).stem

    vuln_lines = str(row["vuln_code"]).splitlines()
    del_nums = row["deleted_line_nums"]
    ins_nums = row["inserted_anchor_nums"]
    if hasattr(del_nums, "tolist"):
        del_nums = del_nums.tolist()
    if hasattr(ins_nums, "tolist"):
        ins_nums = ins_nums.tolist()

    gt_lines = sorted(set(int(x) for x in (del_nums if del_nums else ins_nums) if 1 <= int(x) <= len(vuln_lines)))
    target_text = "\n".join(vuln_lines[ln - 1] for ln in gt_lines)
    target_ids = extract_code_identifiers(target_text)
    target_ids_no_func = {t for t in target_ids if t.lower() != func_name.lower()}

    leaked_tokens = sorted(
        t for t in target_ids_no_func if re.search(rf"\b{re.escape(t)}\b", description, re.IGNORECASE)
    )
    leaks_func = len(func_name) >= 4 and bool(re.search(rf"\b{re.escape(func_name)}\b", description, re.IGNORECASE))
    leaks_file = len(file_base) >= 5 and file_base.lower() in description.lower()

    if len(leaked_tokens) >= 1:
        hint_level = "HIGH"
    elif leaks_func or leaks_file:
        hint_level = "MEDIUM"
    else:
        hint_level = "LOW"

    # Build redacted description
    redacted = description
    # 1. Mask inline C member/array expressions like foo->bar[i] or foo->bar
    redacted = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*->[A-Za-z0-9_\[\]]+", "[EXPR]", redacted)
    # 2. Mask function calls explicitly written as name()
    redacted = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\(\)", "[FUNC]()", redacted)
    # 3. Mask exact vulnerable function name
    if len(func_name) >= 4:
        redacted = re.sub(rf"\b{re.escape(func_name)}\b", "[FUNC]", redacted, flags=re.IGNORECASE)
    # 4. Mask exact file name (e.g., map.c)
    if len(file_base) >= 5:
        redacted = re.sub(re.escape(file_base), "[FILE]", redacted, flags=re.IGNORECASE)
    # 5. Mask all leaked tokens from vulnerable line(s) (longest first)
    for tok in sorted(leaked_tokens, key=len, reverse=True):
        redacted = re.sub(rf"\b{re.escape(tok)}\b", "[IDENT]", redacted, flags=re.IGNORECASE)
    # 6. Also mask any remaining snake_case identifiers (>= 2 underscores or looks like code)
    redacted = re.sub(r"\b[a-zA-Z]+_[a-zA-Z0-9_]+\b", "[IDENT]", redacted)
    # 7. Mask generic C file paths like foo/bar/baz.c
    redacted = re.sub(r"\b[\w./-]+\.(?:c|h|cc|cpp|cxx|hpp)\b", "[FILE]", redacted, flags=re.IGNORECASE)
    # Collapse repeated whitespace/placeholders tidily
    redacted = re.sub(r"\s+", " ", redacted).strip()
    # Keep concise (first ~900 chars if huge kernel stack trace dump)
    if len(description) > 1200:
        # Cut stack traces if present
        m = re.search(r"(Call Trace:|BUG:|WARNING:|KASAN:|UBSAN:|Oops:|Fixes:|Signed-off-by:)", description)
        if m and m.start() >= 80:
            description = description[: m.start()].strip()
        redacted_m = re.search(r"(Call Trace:|BUG:|WARNING:|KASAN:|UBSAN:|Oops:|Fixes:|Signed-off-by:)", redacted)
        if redacted_m and redacted_m.start() >= 80:
            redacted = redacted[: redacted_m.start()].strip()

    # Clean file_stem check (avoid false positives)
    _ = file_stem

    return {
        "gt_lines": gt_lines,
        "cve_raw": description.strip(),
        "cve_redacted": redacted,
        "hint_level": hint_level,
        "leaks_func_name": leaks_func,
        "leaks_file_name": leaks_file,
        "leaked_tokens": leaked_tokens,
    }


def rename_local_identifiers(code: str, func_name: str, max_renames: int = 8) -> tuple[str, dict[str, str]]:
    """
    Deterministically rename local declared variable names inside a C/C++ function
    to generic names (var_1, var_2, ...) to test reliance on identifier names.
    Leaves function calls, struct fields after '->'/'.', keywords, and types untouched.
    """
    # Strip string literals & comments during candidate discovery
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
    no_str = re.sub(r"//.*", "", no_str)
    no_str = re.sub(r"/\*.*?\*/", "", no_str, flags=re.S)

    # Heuristic: local declarations like `struct foo *bar =`, `int count;`, `const char *ptr,`
    decl_pat = re.compile(
        r"\b(?:const\s+|unsigned\s+|signed\s+|static\s+|struct\s+\w+\s+|enum\s+\w+\s+)?"
        r"(?:int|char|long|short|void|bool|size_t|ssize_t|u8|u16|u32|u64|s8|s16|s32|s64|uint\d+_t|int\d+_t)"
        r"[\s\*]+([A-Za-z_][A-Za-z0-9_]{2,})\s*(?:[=;,\[)])"
    )
    struct_decl_pat = re.compile(r"\bstruct\s+\w+\s*\*+\s*([A-Za-z_][A-Za-z0-9_]{2,})\s*(?:[=;,\[)])")

    candidates = []
    seen = set()
    for pat in (decl_pat, struct_decl_pat):
        for m in pat.finditer(no_str):
            tok = m.group(1)
            if tok in seen or tok in C_TYPES_AND_STD or tok == func_name or tok.isupper():
                continue
            # Require it appears >= 2 times (actually used)
            if len(re.findall(rf"\b{re.escape(tok)}\b", no_str)) >= 2:
                seen.add(tok)
                candidates.append(tok)

    mapping = {tok: f"var_{i+1}" for i, tok in enumerate(candidates[:max_renames])}
    if not mapping:
        return code, {}

    # Replace carefully: skip occurrences preceded by '->' or '.' or followed by '('
    # and skip string literals
    def replace_segment(seg: str) -> str:
        for old, new in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
            seg = re.sub(
                rf"(?<![.\w])(?<!->)\b{re.escape(old)}\b(?!\s*\()",
                new,
                seg,
            )
        return seg

    # Split preserving double-quoted strings and comments
    parts = re.split(r'("(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*)', code, flags=re.S)
    out = []
    for i, p in enumerate(parts):
        out.append(p if i % 2 == 1 else replace_segment(p))
    return "".join(out), mapping


def main() -> None:
    df = pd.read_parquet(PROC_DIR / "candidates_cpp.parquet")
    # Compute similarity between vuln and fixed code
    df["sim"] = [difflib.SequenceMatcher(None, a, b).ratio() for a, b in zip(df["vuln_code"], df["fixed_code"])]

    # Strict quality filter
    clean = df[
        (df["sim"] >= 0.75)
        & (df["vuln_line_count"] >= 12)
        & (df["vuln_line_count"] <= 120)
        & (df["cwe_id"].isin(CWE_NAMES.keys()))
        & (
            ((df["diff_type"].isin(["modification", "deletion_only"])) & (df["n_deleted"] >= 1) & (df["n_deleted"] <= 4))
            | (df["diff_type"] == "insertion_only")
        )
    ].copy()
    print(f"High-quality SecVulEval C/C++ pool after strict filter: {len(clean)}")

    # Draw a diverse candidate pool (~360 CVEs across projects & CWEs) to guarantee 40/40/40
    clean["is_recent"] = clean["cve_year"] >= 2022
    clean = clean.sort_values(["is_recent", "diff_type", "n_deleted", "sim"], ascending=[False, False, True, False])

    picked = []
    proj_counts: dict[str, int] = {}
    for max_other, max_linux in ((1, 25), (3, 55)):
        for idx, row in clean.iterrows():
            if len(picked) >= 360:
                break
            if idx in picked:
                continue
            p = row["project"]
            cap = max_linux if p == "linux" else max_other
            if proj_counts.get(p, 0) >= cap:
                continue
            picked.append(idx)
            proj_counts[p] = proj_counts.get(p, 0) + 1
        if len(picked) >= 360:
            break

    sub = clean.loc[picked].drop(columns=["is_recent"]).copy()

    # Fetch missing official CVE descriptions
    cache = load_cache()
    missing = [c for c in sub["cve_id"].unique() if c not in cache]
    print(f"Fetching {len(missing)} additional CVE descriptions (already cached: {len(cache)})...")
    if missing:
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for cve_id, info in ex.map(fetch_one_cve, missing):
                cache[cve_id] = info
                done += 1
                if done % 40 == 0 or done == len(missing):
                    print(f"  progress: {done}/{len(missing)}")
                    save_cache(cache)

    # Process every candidate
    records = []
    for _, row in sub.iterrows():
        desc = cache.get(row["cve_id"], {}).get("description", "").strip()
        if len(desc.split()) < 8:
            continue
        # Skip huge unusable descriptions (>400 words even after trimming)
        hinfo = analyze_hint_and_redact(row, desc)
        if not hinfo["gt_lines"] or len(hinfo["cve_raw"].split()) > 300:
            continue
        # Skip trivial comment/brace-only diffs
        vl = str(row["vuln_code"]).splitlines()
        gt_code = [vl[ln - 1].strip() for ln in hinfo["gt_lines"]]
        if all(g in ("", "{", "}", "};") or g.startswith("//") or g.startswith("/*") for g in gt_code):
            continue

        renamed_code, rename_map = rename_local_identifiers(str(row["vuln_code"]), str(row["func_name"]))

        records.append({
            "id": str(row["id"]),
            "cve_id": str(row["cve_id"]),
            "cve_year": int(row["cve_year"]),
            "cwe_id": str(row["cwe_id"]),
            "cwe_name": CWE_NAMES[str(row["cwe_id"])],
            "project": str(row["project"]),
            "filepath": str(row["filepath"]),
            "func_name": str(row["func_name"]),
            "diff_type": str(row["diff_type"]),
            "vuln_line_count": int(row["vuln_line_count"]),
            "n_gt_lines": len(hinfo["gt_lines"]),
            "gt_lines": hinfo["gt_lines"],
            "gt_code_preview": " | ".join(g[:80] for g in gt_code[:3]),
            "similarity": round(float(row["sim"]), 3),
            "hint_level": hinfo["hint_level"],
            "leaks_func_name": hinfo["leaks_func_name"],
            "leaks_file_name": hinfo["leaks_file_name"],
            "leaked_tokens": hinfo["leaked_tokens"],
            "cve_raw": hinfo["cve_raw"],
            "cve_redacted": hinfo["cve_redacted"],
            "vuln_code": str(row["vuln_code"]),
            "fixed_code": str(row["fixed_code"]),
            "numbered_vuln_code": number_lines(str(row["vuln_code"])),
            "numbered_fixed_code": number_lines(str(row["fixed_code"])),
            "renamed_vuln_code": renamed_code,
            "numbered_renamed_code": number_lines(renamed_code),
            "rename_map": rename_map,
        })

    print(f"Usable annotated pool: {len(records)}")
    pool_df = pd.DataFrame(records)
    print("Available by hint_level:", pool_df["hint_level"].value_counts().to_dict())
    print("Available by diff_type:", pool_df["diff_type"].value_counts().to_dict())

    # Balanced selection: 40 HIGH, 40 MEDIUM, 40 LOW = 120 cases
    # Prefer diversity across projects and include insertion_only cases!
    final_rows = []
    used_cves = set()
    for hl in ("HIGH", "MEDIUM", "LOW"):
        bucket = pool_df[pool_df["hint_level"] == hl].copy()
        # Sort so insertion_only (up to 7 per bucket) and diverse projects appear early
        ins = bucket[bucket["diff_type"] == "insertion_only"].head(7)
        rest = bucket[bucket["diff_type"] != "insertion_only"].sort_values(
            ["cve_year", "n_gt_lines"], ascending=[False, True]
        )
        ordered = pd.concat([ins, rest], ignore_index=True)

        proj_c: dict[str, int] = {}
        count = 0
        for pass_cap in (1, 3, 99):
            for _, r in ordered.iterrows():
                if count >= 40:
                    break
                if r["cve_id"] in used_cves:
                    continue
                p = r["project"]
                cap = min(pass_cap * 3, 12) if p == "linux" else pass_cap
                if proj_c.get(p, 0) >= cap:
                    continue
                final_rows.append(r.to_dict())
                used_cves.add(r["cve_id"])
                proj_c[p] = proj_c.get(p, 0) + 1
                count += 1
            if count >= 40:
                break

    final_df = pd.DataFrame(final_rows)

    # Save JSONL master benchmark
    jsonl_path = ANN_DIR / "benchmark_120.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as f:
        for rec in final_rows:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # Save readable CSV for manual spot-checking
    csv_cols = [
        "id", "cve_id", "cve_year", "cwe_id", "project", "func_name",
        "diff_type", "vuln_line_count", "gt_lines", "gt_code_preview",
        "hint_level", "leaks_func_name", "leaks_file_name", "leaked_tokens",
        "similarity", "rename_map", "cve_raw", "cve_redacted",
    ]
    csv_path = ANN_DIR / "benchmark_120_review.csv"
    final_df[csv_cols].to_csv(csv_path, index=False, encoding="utf-8")

    # Write Markdown summary report
    lines = [
        "# Day 3: Final 120-Case Benchmark Summary (SecVulEval C/C++)",
        "",
        f"- **Total verified paired cases:** **{len(final_df)}** (each has vulnerable + patched + renamed + raw CVE + redacted CVE)",
        f"- **Unique projects:** **{final_df['project'].nunique()}**",
        f"- **Unique CWEs:** **{final_df['cwe_id'].nunique()}**",
        f"- **CVE year range:** **{int(final_df['cve_year'].min())}-{int(final_df['cve_year'].max())}** "
        f"(2022+: **{int((final_df['cve_year'] >= 2022).sum())}**, <=2021: **{int((final_df['cve_year'] <= 2021).sum())}**)",
        f"- **Median function length:** **{final_df['vuln_line_count'].median():.1f} lines** "
        f"(min {int(final_df['vuln_line_count'].min())}, max {int(final_df['vuln_line_count'].max())})",
        f"- **Cases with >=1 renamed local identifier:** **{int((final_df['rename_map'].apply(len) >= 1).sum())}/{len(final_df)}**",
        f"- **Median vuln/fixed code similarity:** **{final_df['similarity'].median():.3f}**",
        "",
        "## Breakdown by Hint Level",
        "",
    ]
    for k, v in final_df["hint_level"].value_counts().items():
        lines.append(f"- **{k}**: {v}")
    lines.extend(["", "## Breakdown by Patch Diff Type", ""])
    for k, v in final_df["diff_type"].value_counts().items():
        lines.append(f"- **{k}**: {v}")
    lines.extend(["", "## Top 10 CWEs", ""])
    for k, v in final_df["cwe_id"].value_counts().head(10).items():
        lines.append(f"- `{k}` ({CWE_NAMES.get(k, '')}): {v}")
    lines.extend(["", "## Top 10 Projects", ""])
    for k, v in final_df["project"].value_counts().head(10).items():
        lines.append(f"- `{k}`: {v}")

    lines.extend(["", "## Sample Redaction Before / After (HIGH-Hint Cases)", ""])
    for _, r in final_df[final_df["hint_level"] == "HIGH"].head(3).iterrows():
        lines.append(f"### {r['cve_id']} (`{r['cwe_id']}`, `{r['project']}`, func=`{r['func_name']}`)")
        lines.append(f"- **GT line(s):** `{r['gt_lines']}` -> `{r['gt_code_preview']}`")
        lines.append(f"- **Leaked tokens:** `{r['leaked_tokens']}`")
        lines.append(f"- **RAW CVE:** {r['cve_raw'][:260]}")
        lines.append(f"- **REDACTED CVE:** {r['cve_redacted'][:260]}")
        lines.append("")

    report_path = RESULTS_DIR / "03_benchmark_summary.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nSaved benchmark JSONL -> {jsonl_path}")
    print(f"Saved review CSV      -> {csv_path}")
    print(f"Saved summary report  -> {report_path}")


if __name__ == "__main__":
    main()
