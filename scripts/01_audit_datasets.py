"""
Step 1 (Day 1): Download and audit candidate C/C++ (SecVulEval) and Java (MegaVul) datasets.

Outputs:
  - results/01_dataset_audit.md         (summary tables for paper Table I)
  - data/processed/candidates_cpp.parquet
  - data/processed/candidates_java.parquet
"""

from __future__ import annotations

import difflib
import json
import re
from collections import Counter
from pathlib import Path

import pandas as pd
from huggingface_hub import hf_hub_download

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
PROC_DIR = ROOT / "data" / "processed"
RESULTS_DIR = ROOT / "results"
for d in (RAW_DIR, PROC_DIR, RESULTS_DIR):
    d.mkdir(parents=True, exist_ok=True)


def classify_diff(vuln_code: str, fixed_code: str) -> dict:
    """Compare vulnerable and fixed function line-by-line."""
    v_lines = vuln_code.splitlines()
    f_lines = fixed_code.splitlines()
    sm = difflib.SequenceMatcher(None, v_lines, f_lines)
    deleted_lines: list[int] = []
    inserted_at: list[int] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "delete":
            deleted_lines.extend(range(i1 + 1, i2 + 1))  # 1-indexed
        elif tag == "insert":
            inserted_at.append(min(i1 + 1, len(v_lines)))
        elif tag == "replace":
            deleted_lines.extend(range(i1 + 1, i2 + 1))
            inserted_at.append(min(i1 + 1, len(v_lines)))

    n_del = len(deleted_lines)
    n_ins = sum(j2 - j1 for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag in ("insert", "replace"))
    if n_del > 0 and n_ins > 0:
        diff_type = "modification"
    elif n_del > 0:
        diff_type = "deletion_only"
    elif n_ins > 0:
        diff_type = "insertion_only"
    else:
        diff_type = "identical"

    return {
        "diff_type": diff_type,
        "deleted_line_nums": deleted_lines,
        "inserted_anchor_nums": sorted(set(inserted_at)),
        "n_deleted": n_del,
        "n_inserted": n_ins,
        "vuln_line_count": len(v_lines),
        "fixed_line_count": len(f_lines),
    }


def extract_year(cve_id: str) -> int | None:
    m = re.search(r"CVE-(\d{4})-", str(cve_id))
    return int(m.group(1)) if m else None


def normalize_first_item(val) -> str:
    if val is None:
        return ""
    if isinstance(val, (list, tuple)):
        return str(val[0]) if len(val) > 0 else ""
    if hasattr(val, "__len__") and not isinstance(val, (str, bytes, dict)):
        try:
            return str(val[0]) if len(val) > 0 else ""
        except Exception:
            pass
    s = str(val).strip()
    if s.startswith("[") and s.endswith("]"):
        items = re.findall(r"'([^']+)'|\"([^\"]+)\"", s)
        if items:
            return items[0][0] or items[0][1]
    return s


def audit_secvuleval() -> tuple[dict, pd.DataFrame]:
    print("\n[1/2] Downloading & auditing SecVulEval (C/C++)...")
    pq_path = hf_hub_download(
        repo_id="arag0rn/SecVulEval",
        filename="data/train-00000-of-00001.parquet",
        repo_type="dataset",
        local_dir=str(RAW_DIR / "secvuleval"),
    )
    df = pd.read_parquet(pq_path)
    total_rows = len(df)
    vuln_df = df[df["is_vulnerable"] == True].copy()  # noqa: E712

    # Map idx -> func_body for pairing vulnerable -> fixed
    idx_to_body = dict(zip(df["idx"].tolist(), df["func_body"].tolist()))

    paired_records = []
    for _, row in vuln_df.iterrows():
        ff_idx = row["fixed_func_idx"]
        if pd.isna(ff_idx):
            continue
        ff_key = int(ff_idx)
        fixed_body = idx_to_body.get(ff_key)
        vuln_body = row["func_body"]
        if not vuln_body or not fixed_body:
            continue
        cve_id = normalize_first_item(row["cve_list"])
        cwe_id = normalize_first_item(row["cwe_list"])
        if not cve_id.startswith("CVE-"):
            continue
        info = classify_diff(str(vuln_body), str(fixed_body))
        if info["diff_type"] == "identical":
            continue
        paired_records.append(
            {
                "id": f"cpp_{row['idx']}",
                "language": "C/C++",
                "dataset": "SecVulEval",
                "cve_id": cve_id,
                "cve_year": extract_year(cve_id),
                "cwe_id": cwe_id if cwe_id.startswith("CWE-") else "UNKNOWN",
                "project": str(row["project"]),
                "filepath": str(row["filepath"]),
                "func_name": str(row["func_name"]),
                "commit_id": str(row["commit_id"]),
                "vuln_code": str(vuln_body),
                "fixed_code": str(fixed_body),
                "dataset_changed_statements": json.dumps(
                    row["changed_statements"].tolist()
                    if hasattr(row["changed_statements"], "tolist")
                    else row["changed_statements"]
                ),
                **info,
            }
        )

    pairs_df = pd.DataFrame(paired_records)
    eligible_df = pairs_df[
        (pairs_df["vuln_line_count"] >= 10)
        & (pairs_df["vuln_line_count"] <= 150)
        & (pairs_df["cwe_id"] != "UNKNOWN")
        & (pairs_df["diff_type"].isin(["modification", "deletion_only", "insertion_only"]))
    ].copy()
    # Deduplicate to 1 function per CVE (prefer modification with smallest changed count)
    type_rank = {"modification": 0, "deletion_only": 1, "insertion_only": 2}
    eligible_df["_rank"] = eligible_df["diff_type"].map(type_rank)
    eligible_df = eligible_df.sort_values(
        ["_rank", "n_deleted", "cve_year"], ascending=[True, True, False]
    ).drop_duplicates(subset=["cve_id"], keep="first").drop(columns=["_rank"])

    stats = {
        "dataset": "SecVulEval (C/C++)",
        "total_rows": total_rows,
        "vuln_rows": len(vuln_df),
        "paired_non_identical": len(pairs_df),
        "unique_cves_paired": int(pairs_df["cve_id"].nunique()) if len(pairs_df) else 0,
        "unique_projects_paired": int(pairs_df["project"].nunique()) if len(pairs_df) else 0,
        "eligible_unique_cves_10_150_lines": len(eligible_df),
        "diff_types": pairs_df["diff_type"].value_counts().to_dict(),
        "top_cwes": pairs_df["cwe_id"].value_counts().head(8).to_dict(),
        "line_count_median": float(pairs_df["vuln_line_count"].median()) if len(pairs_df) else 0,
        "line_count_p90": float(pairs_df["vuln_line_count"].quantile(0.9)) if len(pairs_df) else 0,
        "cve_year_range": (
            f"{int(pairs_df['cve_year'].min())}–{int(pairs_df['cve_year'].max())}"
            if len(pairs_df) and pairs_df["cve_year"].notna().any()
            else "N/A"
        ),
        "recent_2022_plus": int((eligible_df["cve_year"] >= 2022).sum()) if len(eligible_df) else 0,
    }
    return stats, eligible_df


def audit_megavul_java() -> tuple[dict, pd.DataFrame]:
    print("\n[2/2] Downloading & auditing MegaVul (Java)...")
    dfs = []
    for split in ("train", "validation", "test"):
        p = hf_hub_download(
            repo_id="athrv/megavul-vulnerability-detection-java",
            filename=f"data/{split}-00000-of-00001.parquet",
            repo_type="dataset",
            local_dir=str(RAW_DIR / "megavul_java"),
        )
        part = pd.read_parquet(p)
        part["_split"] = split
        dfs.append(part)
    df = pd.concat(dfs, ignore_index=True)
    total_rows = len(df)
    df["is_vulnerable"] = df["is_vulnerable"].astype(int)

    # Build pairing key: (cve_id, repo_name, file_path, func_name, commit_hash)
    key_cols = ["cve_id", "repo_name", "file_path", "func_name", "commit_hash"]
    vuln_df = df[df["is_vulnerable"] == 1].copy()
    fixed_df = df[df["is_vulnerable"] == 0].copy()

    # Deduplicate keys keeping first occurrence
    vuln_dedup = vuln_df.drop_duplicates(subset=key_cols, keep="first")
    fixed_dedup = fixed_df.drop_duplicates(subset=key_cols, keep="first")

    merged = vuln_dedup.merge(
        fixed_dedup[key_cols + ["input"]],
        on=key_cols,
        how="inner",
        suffixes=("_vuln", "_fixed"),
    )

    paired_records = []
    for idx, row in merged.iterrows():
        cve_id = str(row["cve_id"]).strip()
        cwe_id = normalize_first_item(row["cwe_ids"])
        if not cve_id.startswith("CVE-"):
            continue
        vuln_body = str(row["input_vuln"])
        fixed_body = str(row["input_fixed"])
        info = classify_diff(vuln_body, fixed_body)
        if info["diff_type"] == "identical":
            continue
        paired_records.append(
            {
                "id": f"java_{idx}",
                "language": "Java",
                "dataset": "MegaVul-Java",
                "cve_id": cve_id,
                "cve_year": extract_year(cve_id),
                "cwe_id": cwe_id if cwe_id.startswith("CWE-") else "UNKNOWN",
                "project": str(row["repo_name"]),
                "filepath": str(row["file_path"]),
                "func_name": str(row["func_name"]),
                "commit_id": str(row["commit_hash"]),
                "vuln_code": vuln_body,
                "fixed_code": fixed_body,
                "dataset_changed_statements": "[]",
                **info,
            }
        )

    pairs_df = pd.DataFrame(paired_records)
    eligible_df = pairs_df[
        (pairs_df["vuln_line_count"] >= 10)
        & (pairs_df["vuln_line_count"] <= 150)
        & (pairs_df["cwe_id"] != "UNKNOWN")
        & (pairs_df["diff_type"].isin(["modification", "deletion_only", "insertion_only"]))
    ].copy()
    type_rank = {"modification": 0, "deletion_only": 1, "insertion_only": 2}
    eligible_df["_rank"] = eligible_df["diff_type"].map(type_rank)
    eligible_df = eligible_df.sort_values(
        ["_rank", "n_deleted", "cve_year"], ascending=[True, True, False]
    ).drop_duplicates(subset=["cve_id"], keep="first").drop(columns=["_rank"])

    stats = {
        "dataset": "MegaVul (Java)",
        "total_rows": total_rows,
        "vuln_rows": len(vuln_df),
        "paired_non_identical": len(pairs_df),
        "unique_cves_paired": int(pairs_df["cve_id"].nunique()) if len(pairs_df) else 0,
        "unique_projects_paired": int(pairs_df["project"].nunique()) if len(pairs_df) else 0,
        "eligible_unique_cves_10_150_lines": len(eligible_df),
        "diff_types": pairs_df["diff_type"].value_counts().to_dict(),
        "top_cwes": pairs_df["cwe_id"].value_counts().head(8).to_dict(),
        "line_count_median": float(pairs_df["vuln_line_count"].median()) if len(pairs_df) else 0,
        "line_count_p90": float(pairs_df["vuln_line_count"].quantile(0.9)) if len(pairs_df) else 0,
        "cve_year_range": (
            f"{int(pairs_df['cve_year'].min())}–{int(pairs_df['cve_year'].max())}"
            if len(pairs_df) and pairs_df["cve_year"].notna().any()
            else "N/A"
        ),
        "recent_2022_plus": int((eligible_df["cve_year"] >= 2022).sum()) if len(eligible_df) else 0,
    }
    return stats, eligible_df


def write_report(all_stats: list[dict]) -> None:
    lines = [
        "# Day 1 Dataset Audit Report",
        "",
        "## Overview",
        "",
        "| Metric | SecVulEval (C/C++) | MegaVul (Java) |",
        "| :--- | ---: | ---: |",
    ]
    fields = [
        ("Total rows", "total_rows"),
        ("Vulnerable rows", "vuln_rows"),
        ("Clean (vuln, patched) non-identical pairs", "paired_non_identical"),
        ("Unique CVEs (paired)", "unique_cves_paired"),
        ("Unique projects (paired)", "unique_projects_paired"),
        ("Eligible unique CVEs (10–150 lines, known CWE)", "eligible_unique_cves_10_150_lines"),
        ("Median function length (lines)", "line_count_median"),
        ("90th pct function length (lines)", "line_count_p90"),
        ("CVE year range", "cve_year_range"),
        ("Eligible CVEs from 2022+", "recent_2022_plus"),
    ]
    s0, s1 = all_stats[0], all_stats[1]
    for label, key in fields:
        lines.append(f"| {label} | {s0[key]} | {s1[key]} |")

    lines.extend(["", "## Patch Diff Type Breakdown (All Paired Functions)", ""])
    for s in all_stats:
        lines.append(f"### {s['dataset']}")
        for k, v in s["diff_types"].items():
            pct = 100.0 * v / max(s["paired_non_identical"], 1)
            lines.append(f"- **{k}**: {v} ({pct:.1f}%)")
        lines.append("")

    lines.extend(["## Top CWE Categories (All Paired Functions)", ""])
    for s in all_stats:
        lines.append(f"### {s['dataset']}")
        for k, v in s["top_cwes"].items():
            lines.append(f"- `{k}`: {v}")
        lines.append("")

    report_path = RESULTS_DIR / "01_dataset_audit.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))
    print(f"\nSaved audit report -> {report_path}")


def main() -> None:
    cpp_stats, cpp_df = audit_secvuleval()
    java_stats, java_df = audit_megavul_java()

    cpp_out = PROC_DIR / "candidates_cpp.parquet"
    java_out = PROC_DIR / "candidates_java.parquet"
    cpp_df.to_parquet(cpp_out, index=False)
    java_df.to_parquet(java_out, index=False)
    print(f"\nSaved {len(cpp_df)} C/C++ candidates -> {cpp_out}")
    print(f"Saved {len(java_df)} Java candidates  -> {java_out}")

    write_report([cpp_stats, java_stats])


if __name__ == "__main__":
    main()
