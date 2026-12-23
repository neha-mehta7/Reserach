"""
Step 3b: Download ods01/MegaVul_simple (megavul_test.csv, ~103 MB), strictly
audit & deduplicate against our existing 120 SecVulEval CVEs (ZERO overlap!),
fetch official CVE.org descriptions, build hint-redacted + renamed variants,
and select a balanced 60-case external validation set (20 HIGH / 20 MED / 20 LOW).

Outputs:
  - data/annotations/megavul_60.jsonl
  - data/annotations/megavul_60_review.csv
  - data/annotations/benchmark_180.jsonl     (120 SecVulEval + 60 MegaVul)
  - results/03b_megavul_summary.md
"""

from __future__ import annotations

import concurrent.futures
import difflib
import importlib.util
import json
from pathlib import Path

import pandas as pd
from huggingface_hub import hf_hub_download

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
ANN_DIR = ROOT / "data" / "annotations"
RESULTS_DIR = ROOT / "results"

# Reuse exact verified helper functions from 03_build_benchmark.py
spec = importlib.util.spec_from_file_location("build_bench", ROOT / "scripts" / "03_build_benchmark.py")
bb = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(bb)


def parse_cwe_first(val) -> str:
    s = str(val or "").strip()
    import re
    m = re.search(r"CWE-\d+", s)
    return m.group(0) if m else "UNKNOWN"


def classify_diff(vuln_code: str, fixed_code: str) -> dict:
    v_lines = vuln_code.splitlines()
    f_lines = fixed_code.splitlines()
    sm = difflib.SequenceMatcher(None, v_lines, f_lines)
    deleted_lines: list[int] = []
    inserted_at: list[int] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "delete":
            deleted_lines.extend(range(i1 + 1, i2 + 1))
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
        "sim": round(sm.ratio(), 3),
    }


def extract_year(cve_id: str) -> int:
    import re
    m = re.search(r"CVE-(\d{4})-", str(cve_id))
    return int(m.group(1)) if m else 0


def main() -> None:
    # Load existing SecVulEval 120 CVEs to guarantee ZERO overlap
    existing = [json.loads(ln) for ln in (ANN_DIR / "benchmark_120.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    existing_cves = {x["cve_id"] for x in existing}
    print(f"Loaded {len(existing)} existing SecVulEval cases ({len(existing_cves)} unique CVEs).", flush=True)

    print("Downloading ods01/MegaVul_simple megavul_test.csv (~103 MB)...", flush=True)
    csv_path = hf_hub_download(
        repo_id="ods01/MegaVul_simple",
        filename="megavul_test.csv",
        repo_type="dataset",
        local_dir=str(RAW_DIR / "megavul_simple"),
    )
    df = pd.read_csv(csv_path)
    total_rows = len(df)
    print(f"Total rows in megavul_test.csv: {total_rows}", flush=True)

    # Filter strictly to vulnerable rows with distinct func_before & func, unseen CVE
    vuln = df[df["is_vul"] == True].copy()  # noqa: E712
    print(f"Vulnerable rows (is_vul=True): {len(vuln)}", flush=True)

    candidates = []
    seen_cves = set()
    for idx, row in vuln.iterrows():
        cve_id = str(row.get("cve_id", "")).strip()
        if not cve_id.startswith("CVE-") or cve_id in existing_cves or cve_id in seen_cves:
            continue
        cwe_id = parse_cwe_first(row.get("cwe_ids"))
        if cwe_id not in bb.CWE_NAMES:
            continue
        v_code = row.get("func_before")
        f_code = row.get("func")
        if pd.isna(v_code) or pd.isna(f_code):
            continue
        v_code, f_code = str(v_code), str(f_code)
        if not v_code.strip() or not f_code.strip() or v_code == f_code:
            continue
        v_len = len(v_code.splitlines())
        if v_len < 12 or v_len > 120:
            continue
        info = classify_diff(v_code, f_code)
        if info["sim"] < 0.75:
            continue
        if not (
            (info["diff_type"] in ("modification", "deletion_only") and 1 <= info["n_deleted"] <= 4)
        ):
            continue
        seen_cves.add(cve_id)
        candidates.append({
            "id": f"mv_{idx}",
            "dataset": "MegaVul-Simple",
            "cve_id": cve_id,
            "cve_year": extract_year(cve_id),
            "cwe_id": cwe_id,
            "project": str(row.get("repo_name", "unknown")),
            "filepath": str(row.get("file_path", "")),
            "func_name": str(row.get("func_name", "")),
            "vuln_code": v_code,
            "fixed_code": f_code,
            **info,
        })

    cdf = pd.DataFrame(candidates)
    print(f"Eligible unseen surgical MegaVul C/C++ CVEs: {len(cdf)}", flush=True)
    if len(cdf) == 0:
        raise SystemExit("No eligible MegaVul candidates found!")

    # Take diverse pool (up to 300) to hit balanced 20/20/20
    cdf["is_recent"] = cdf["cve_year"] >= 2022
    cdf = cdf.sort_values(["is_recent", "n_deleted", "sim"], ascending=[False, True, False])
    picked = []
    proj_c: dict[str, int] = {}
    for cap in (1, 3, 10):
        for idx, r in cdf.iterrows():
            if len(picked) >= 300:
                break
            if idx in picked:
                continue
            p = r["project"]
            if proj_c.get(p, 0) >= (cap * 3 if "linux" in p.lower() else cap):
                continue
            picked.append(idx)
            proj_c[p] = proj_c.get(p, 0) + 1
        if len(picked) >= 300:
            break
    sub = cdf.loc[picked].drop(columns=["is_recent"]).copy()

    # Fetch official CVE descriptions (reusing cache!)
    cache = bb.load_cache()
    missing = [c for c in sub["cve_id"].unique() if c not in cache]
    print(f"Fetching {len(missing)} new CVE descriptions (cache has {len(cache)})...", flush=True)
    if missing:
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for cve_id, info in ex.map(bb.fetch_one_cve, missing):
                cache[cve_id] = info
                done += 1
                if done % 40 == 0 or done == len(missing):
                    print(f"  progress: {done}/{len(missing)}", flush=True)
                    bb.save_cache(cache)

    # Annotate & redact using exact same logic as SecVulEval benchmark
    records = []
    for _, row in sub.iterrows():
        desc = cache.get(row["cve_id"], {}).get("description", "").strip()
        if len(desc.split()) < 8:
            continue
        hinfo = bb.analyze_hint_and_redact(row, desc)
        if not hinfo["gt_lines"] or len(hinfo["cve_raw"].split()) > 300:
            continue
        vl = str(row["vuln_code"]).splitlines()
        gt_code = [vl[ln - 1].strip() for ln in hinfo["gt_lines"]]
        if all(g in ("", "{", "}", "};") or g.startswith("//") or g.startswith("/*") for g in gt_code):
            continue
        renamed_code, rename_map = bb.rename_local_identifiers(str(row["vuln_code"]), str(row["func_name"]))
        records.append({
            "id": str(row["id"]),
            "dataset": "MegaVul-Simple",
            "cve_id": str(row["cve_id"]),
            "cve_year": int(row["cve_year"]),
            "cwe_id": str(row["cwe_id"]),
            "cwe_name": bb.CWE_NAMES[str(row["cwe_id"])],
            "project": str(row["project"]),
            "filepath": str(row["filepath"]),
            "func_name": str(row["func_name"]),
            "diff_type": str(row["diff_type"]),
            "vuln_line_count": int(row["vuln_line_count"]),
            "n_gt_lines": len(hinfo["gt_lines"]),
            "gt_lines": hinfo["gt_lines"],
            "gt_code_preview": " | ".join(g[:80] for g in gt_code[:3]),
            "similarity": float(row["sim"]),
            "hint_level": hinfo["hint_level"],
            "leaks_func_name": hinfo["leaks_func_name"],
            "leaks_file_name": hinfo["leaks_file_name"],
            "leaked_tokens": hinfo["leaked_tokens"],
            "cve_raw": hinfo["cve_raw"],
            "cve_redacted": hinfo["cve_redacted"],
            "vuln_code": str(row["vuln_code"]),
            "fixed_code": str(row["fixed_code"]),
            "numbered_vuln_code": bb.number_lines(str(row["vuln_code"])),
            "numbered_fixed_code": bb.number_lines(str(row["fixed_code"])),
            "renamed_vuln_code": renamed_code,
            "numbered_renamed_code": bb.number_lines(renamed_code),
            "rename_map": rename_map,
        })

    pdf = pd.DataFrame(records)
    print(f"Usable MegaVul annotated pool: {len(pdf)}", flush=True)
    print("Available by hint_level:", pdf["hint_level"].value_counts().to_dict(), flush=True)

    # Balanced selection: 20 HIGH, 20 MEDIUM, 20 LOW = 60 cases
    selected = []
    used = set()
    for hl in ("HIGH", "MEDIUM", "LOW"):
        b = pdf[pdf["hint_level"] == hl].sort_values(["cve_year", "n_gt_lines"], ascending=[False, True])
        cnt = 0
        pc: dict[str, int] = {}
        for cap in (1, 3, 99):
            for _, r in b.iterrows():
                if cnt >= 20:
                    break
                if r["cve_id"] in used:
                    continue
                p = r["project"]
                if pc.get(p, 0) >= (cap * 2 if "linux" in p.lower() else cap):
                    continue
                selected.append(r.to_dict())
                used.add(r["cve_id"])
                pc[p] = pc.get(p, 0) + 1
                cnt += 1
            if cnt >= 20:
                break

    sdf = pd.DataFrame(selected)
    overlap = set(sdf["cve_id"]) & existing_cves
    assert len(overlap) == 0, f"Unexpected CVE overlap: {overlap}"

    # Tag SecVulEval records with dataset="SecVulEval" in combined benchmark_180
    combined = []
    for x in existing:
        x2 = dict(x)
        x2.setdefault("dataset", "SecVulEval")
        combined.append(x2)
    combined.extend(selected)

    mv_jsonl = ANN_DIR / "megavul_60.jsonl"
    with mv_jsonl.open("w", encoding="utf-8") as f:
        for rec in selected:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    all_jsonl = ANN_DIR / "benchmark_180.jsonl"
    with all_jsonl.open("w", encoding="utf-8") as f:
        for rec in combined:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    csv_cols = [
        "id", "dataset", "cve_id", "cve_year", "cwe_id", "project", "func_name",
        "vuln_line_count", "gt_lines", "gt_code_preview", "hint_level",
        "leaked_tokens", "similarity", "cve_raw", "cve_redacted",
    ]
    sdf[csv_cols].to_csv(ANN_DIR / "megavul_60_review.csv", index=False, encoding="utf-8")

    md = [
        "# Step 3b: External Validation Set Summary (MegaVul-Simple C/C++)",
        "",
        f"- **Source file:** `ods01/MegaVul_simple/megavul_test.csv` ({total_rows} total rows, {len(vuln)} vulnerable rows)",
        f"- **Eligible unseen surgical CVEs:** {len(cdf)}",
        f"- **Selected balanced external set:** **{len(sdf)}** cases (**0 CVE overlap** with SecVulEval 120!)",
        f"- **Combined master benchmark (`benchmark_180.jsonl`):** **{len(combined)}** unique CVEs (120 SecVulEval + {len(sdf)} MegaVul)",
        f"- **Unique projects (MegaVul subset):** **{sdf['project'].nunique()}**",
        f"- **Unique CWEs (MegaVul subset):** **{sdf['cwe_id'].nunique()}**",
        f"- **CVE year range:** **{int(sdf['cve_year'].min())}-{int(sdf['cve_year'].max())}** "
        f"(2022+: **{int((sdf['cve_year'] >= 2022).sum())}**, <=2021: **{int((sdf['cve_year'] <= 2021).sum())}**)",
        f"- **Median function length:** **{sdf['vuln_line_count'].median():.1f} lines**",
        f"- **Median vuln/fixed similarity:** **{sdf['similarity'].median():.3f}**",
        f"- **Renamed local variables available:** **{int((sdf['rename_map'].apply(len) >= 1).sum())}/{len(sdf)}**",
        "",
        "## Hint-Level Breakdown",
        "",
    ]
    for k, v in sdf["hint_level"].value_counts().items():
        md.append(f"- **{k}**: {v}")
    md.extend(["", "## Top 10 CWEs (MegaVul-60)", ""])
    for k, v in sdf["cwe_id"].value_counts().head(10).items():
        md.append(f"- `{k}`: {v}")
    md.extend(["", "## Top 10 Projects (MegaVul-60)", ""])
    for k, v in sdf["project"].value_counts().head(10).items():
        md.append(f"- `{k}`: {v}")

    rep = RESULTS_DIR / "03b_megavul_summary.md"
    rep.write_text("\n".join(md), encoding="utf-8")
    print("\n" + "\n".join(md), flush=True)
    print(f"\nSaved -> {mv_jsonl}\nSaved -> {all_jsonl}\nSaved -> {rep}")


if __name__ == "__main__":
    main()
