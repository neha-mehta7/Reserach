"""
Step 10a: Real AST + Backward Data-Flow / Control-Flow Slicer using tree-sitter-c.
(Inspired by LLMxCPG, USENIX Security 2025 — zero Joern overhead, runs in <3 seconds on CPU!)

For every C/C++ function (vulnerable AND patched):
  1. Parse into a real Concrete Syntax / Abstract Syntax Tree via tree-sitter-c.
  2. Identify security-critical SINKS:
       - Risky memory / string / alloc / free / copy / IO / lock API calls
       - Array subscript expressions (arr[idx])
       - Pointer dereferences (ptr->field, *ptr)
       - Arithmetic operations involving size/len/offset variables
  3. Extract variable identifiers referenced at each sink (and optional advisory tokens).
  4. Perform backward variable-dependency slicing + enclosing control-guard inclusion
     (if / for / while headers controlling each sink or defining those variables).
  5. Record exact Code Reduction Ratio (%) and verify Ground-Truth Line Recall in Slice (%).

Outputs:
  - data/processed/ast_slices_180.jsonl
  - results/10a_ast_slicer_report.md
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import tree_sitter_c as tsc
from tree_sitter import Language, Node, Parser

ROOT = Path(__file__).resolve().parent.parent
ANN_PATH = ROOT / "data" / "annotations" / "benchmark_180.jsonl"
PROC_DIR = ROOT / "data" / "processed"
RESULTS_DIR = ROOT / "results"
PROC_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

C_LANG = Language(tsc.language())
PARSER = Parser(C_LANG)

RISKY_FUNCS = {
    "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf", "vsprintf",
    "vsnprintf", "sscanf", "memcpy", "memmove", "memset", "memcmp", "memremap",
    "bcopy", "kmalloc", "kzalloc", "kcalloc", "krealloc", "vmalloc", "malloc",
    "calloc", "realloc", "alloca", "free", "kfree", "vfree", "copy_from_user",
    "copy_to_user", "get_user", "put_user", "read", "write", "recv", "send",
    "fread", "fwrite", "printf", "fprintf", "printk", "pr_err", "dev_err",
    "system", "popen", "execv", "execl", "execve", "mutex_lock", "mutex_unlock",
    "spin_lock", "spin_unlock", "pthread_mutex_lock", "pthread_mutex_unlock",
    "atoi", "atol", "strtol", "strtoul", "strlen", "strnlen", "strcmp", "strncmp",
    "ntohs", "ntohl", "htons", "htonl", "get", "put",
}

C_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "alignof", "typeof", "struct",
    "union", "enum", "typedef", "const", "static", "extern", "inline", "volatile",
    "unsigned", "signed", "void", "char", "short", "int", "long", "float",
    "double", "bool", "true", "false", "NULL", "null", "nullptr", "size_t",
    "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
    "int32_t", "int64_t", "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64",
    "EINVAL", "ENOMEM", "EIO", "EFAULT", "ENOENT", "EPERM", "ERR_PTR", "IS_ERR",
}

SKIP_SINK_CALLEES = {
    "dev_err", "dev_warn", "dev_info", "pr_err", "pr_warn", "pr_info",
    "printk", "printf", "fprintf", "LOG", "DCHECK",
}


def iter_nodes(root: Node):
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        for ch in reversed(n.children):
            stack.append(ch)


def node_ids(node: Node, code_bytes: bytes) -> set[str]:
    ids = set()
    for ch in iter_nodes(node):
        if ch.type == "identifier":
            txt = code_bytes[ch.start_byte:ch.end_byte].decode("utf-8", errors="ignore")
            if len(txt) >= 2 and txt not in C_KEYWORDS:
                ids.add(txt)
    return ids


def node_line_range(node: Node) -> tuple[int, int]:
    return node.start_point[0] + 1, node.end_point[0] + 1  # 1-indexed inclusive


def extract_slice(code: str, extra_seed_tokens: set[str] | None = None, max_depth: int = 2) -> dict:
    """
    Parse C/C++ code with tree-sitter-c and compute a backward data-flow + control-guard slice.
    """
    lines = code.splitlines()
    n_lines = len(lines)
    code_bytes = code.encode("utf-8", errors="replace")
    tree = PARSER.parse(code_bytes)
    root = tree.root_node

    # Map each line -> identifiers defined/assigned, identifiers used, control header lines
    sink_lines: set[int] = set()
    guard_lines: set[int] = set()
    defs_by_var: dict[str, set[int]] = {}
    uses_by_line: dict[int, set[str]] = {}
    enclosing_guards: dict[int, set[int]] = {}
    call_lines: set[int] = set()

    def walk(node: Node, active_guards: list[int]):
        st_ln = node.start_point[0] + 1
        en_ln = node.end_point[0] + 1
        ntype = node.type

        if ntype in ("if_statement", "while_statement", "for_statement", "switch_statement"):
            cond = node.child_by_field_name("condition")
            header_lines = []
            if cond is not None:
                cs, ce = node_line_range(cond)
                header_lines = list(range(cs, min(ce, cs + 2) + 1))
                for hl in header_lines:
                    guard_lines.add(hl)
                    uses_by_line.setdefault(hl, set()).update(node_ids(cond, code_bytes))
            new_guards = active_guards + header_lines
            for ch in node.children:
                walk(ch, new_guards)
            return

        # Record enclosing guards for leaf statements
        if ntype in ("expression_statement", "return_statement", "declaration", "goto_statement"):
            for ln in range(st_ln, min(en_ln, st_ln + 2) + 1):
                enclosing_guards.setdefault(ln, set()).update(active_guards)
                uses_by_line.setdefault(ln, set()).update(node_ids(node, code_bytes))

        # Sinks (broad security-relevant operations: memory, arrays, pointers, calls, checks, updates, returns)
        if ntype == "subscript_expression":
            sink_lines.add(st_ln)
        elif ntype == "field_expression":
            txt = code_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")
            if "->" in txt:
                sink_lines.add(st_ln)
        elif ntype in ("pointer_expression", "cast_expression"):
            sink_lines.add(st_ln)
        elif ntype == "call_expression":
            fn = node.child_by_field_name("function")
            call_lines.add(st_ln)
            if fn is not None:
                fname = code_bytes[fn.start_byte:fn.end_byte].decode("utf-8", errors="ignore").split(".")[-1].split("->")[-1]
                if fname not in SKIP_SINK_CALLEES:
                    sink_lines.add(st_ln)
        elif ntype == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and code_bytes[op.start_byte:op.end_byte] in (b"<", b"<=", b">", b">=", b"==", b"!=", b"+", b"-", b"*", b"/", b"%"):
                sink_lines.add(st_ln)
        elif ntype == "return_statement":
            sink_lines.add(st_ln)
        elif ntype == "assignment_expression":
            lhs = node.child_by_field_name("left")
            if lhs is not None:
                for v in node_ids(lhs, code_bytes):
                    defs_by_var.setdefault(v, set()).add(st_ln)
        elif ntype == "init_declarator":
            decl = node.child_by_field_name("declarator")
            if decl is not None:
                for v in node_ids(decl, code_bytes):
                    defs_by_var.setdefault(v, set()).add(st_ln)

        for ch in node.children:
            walk(ch, active_guards)

    walk(root, [])

    # Always keep function signature (first non-empty lines up to opening brace)
    sig_lines: set[int] = set()
    for i, ln in enumerate(lines, 1):
        sig_lines.add(i)
        if "{" in ln or i >= 4:
            break

    # Seed slice with security sinks + lines matching optional advisory tokens
    seed_lines: set[int] = set(sink_lines)
    if extra_seed_tokens:
        for i, ln in enumerate(lines, 1):
            if any(re.search(rf"\b{re.escape(tok)}\b", ln, re.I) for tok in extra_seed_tokens):
                seed_lines.add(i)

    # Fallback if a function has very few AST sinks
    if len(seed_lines) < 3:
        seed_lines |= call_lines | guard_lines

    # Backward data-flow expansion (2 hops) + enclosing control guards
    slice_lines: set[int] = set(sig_lines) | set(seed_lines)
    frontier_vars: set[str] = set()
    for ln in seed_lines:
        frontier_vars |= uses_by_line.get(ln, set())
        slice_lines |= enclosing_guards.get(ln, set())

    seen_vars: set[str] = set()
    for _ in range(max_depth):
        next_vars: set[str] = set()
        for v in frontier_vars - seen_vars:
            seen_vars.add(v)
            def_lns = defs_by_var.get(v, set())
            for dl in def_lns:
                slice_lines.add(dl)
                slice_lines |= enclosing_guards.get(dl, set())
                next_vars |= uses_by_line.get(dl, set())
        frontier_vars = next_vars

    # Keep only valid non-empty lines (and drop stray comment-only lines unless signature)
    clean_slice = sorted(
        ln for ln in slice_lines
        if 1 <= ln <= n_lines and lines[ln - 1].strip() and lines[ln - 1].strip() not in ("{", "}", "};")
    )

    # Build numbered sliced text (preserving ORIGINAL line numbers!)
    sliced_text = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in clean_slice)
    non_empty_total = sum(1 for ln in lines if ln.strip() and ln.strip() not in ("{", "}", "};"))
    reduction_pct = 100.0 * (1.0 - len(clean_slice) / max(non_empty_total, 1))

    # Build compact local-guard hint summary
    guard_summary = [f"L{ln}: {lines[ln - 1].strip()[:80]}" for ln in sorted(guard_lines)[:10]]

    return {
        "n_total_lines": n_lines,
        "n_non_empty_lines": non_empty_total,
        "n_slice_lines": len(clean_slice),
        "reduction_pct": round(reduction_pct, 1),
        "slice_line_nums": clean_slice,
        "sink_line_nums": sorted(sink_lines),
        "guard_line_nums": sorted(guard_lines),
        "sliced_numbered_code": sliced_text,
        "guard_summary": guard_summary,
    }


def main() -> None:
    data = [json.loads(ln) for ln in ANN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    out_rows = []

    rec_code_only = 0
    rec_with_hint = 0
    red_code_only = []
    red_with_hint = []
    red_fixed = []

    for item in data:
        # 1. Pure AST slice (no advisory — fair for code-only & redacted!)
        sl_pure = extract_slice(item["vuln_code"], extra_seed_tokens=None, max_depth=2)
        # 2. Advisory-seeded AST slice (using tokens from raw advisory that exist in code)
        adv_tokens = {t for t in item.get("leaked_tokens", []) if len(t) >= 3}
        sl_adv = extract_slice(item["vuln_code"], extra_seed_tokens=adv_tokens or None, max_depth=2)
        # 3. Patched function slice (no GT info)
        sl_fix = extract_slice(item["fixed_code"], extra_seed_tokens=None, max_depth=2)

        gt = set(item["gt_lines"])
        hit_pure = bool(gt & set(sl_pure["slice_line_nums"]))
        hit_adv = bool(gt & set(sl_adv["slice_line_nums"]))
        rec_code_only += int(hit_pure)
        rec_with_hint += int(hit_adv)
        red_code_only.append(sl_pure["reduction_pct"])
        red_with_hint.append(sl_adv["reduction_pct"])
        red_fixed.append(sl_fix["reduction_pct"])

        out_rows.append({
            "id": item["id"],
            "cve_id": item["cve_id"],
            "dataset": item.get("dataset", "SecVulEval"),
            "hint_level": item["hint_level"],
            "gt_lines": item["gt_lines"],
            "pure_hit_gt": hit_pure,
            "adv_hit_gt": hit_adv,
            "pure_slice": sl_pure,
            "adv_slice": sl_adv,
            "fixed_slice": sl_fix,
        })

    out_jsonl = PROC_DIR / "ast_slices_180.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for r in out_rows:
            f.write(json.dumps(r) + "\n")

    n = len(out_rows)
    avg_pure = sum(red_code_only) / n
    avg_adv = sum(red_with_hint) / n
    avg_fix = sum(red_fixed) / n

    md = [
        "# Step 10a: `tree-sitter` AST + Backward Data-Flow Slicer Report",
        "",
        f"Evaluated on all **{n} verified C/C++ bugs** (`SecVulEval-120` + `MegaVul-60`).",
        "",
        "| Slice Mode | Avg Code Reduction (%) | Ground-Truth Line Kept in Slice (%) |",
        "| :--- | ---: | ---: |",
        f"| **Pure AST + Data/Control Slice** *(no advisory)* | **{avg_pure:.1f}%** | **{100*rec_code_only/n:.1f}% ({rec_code_only}/{n})** |",
        f"| **Advisory-Seeded AST Slice** | **{avg_adv:.1f}%** | **{100*rec_with_hint/n:.1f}% ({rec_with_hint}/{n})** |",
        f"| **Patched Function AST Slice** | **{avg_fix:.1f}%** | *(safe version)* |",
        "",
        "## Per-Dataset Breakdown (Pure AST Slice)",
        "",
    ]
    for ds in ("SecVulEval", "MegaVul-Simple"):
        sub = [r for r in out_rows if r["dataset"] == ds]
        h = sum(1 for r in sub if r["pure_hit_gt"])
        ared = sum(r["pure_slice"]["reduction_pct"] for r in sub) / max(len(sub), 1)
        md.append(f"- **{ds}** (`N={len(sub)}`): Avg Reduction = **{ared:.1f}%** | GT Recall in Slice = **{100*h/len(sub):.1f}% ({h}/{len(sub)})**")

    rep = RESULTS_DIR / "10a_ast_slicer_report.md"
    rep.write_text("\n".join(md), encoding="utf-8")
    print("\n" + "\n".join(md))
    print(f"\nSaved slices -> {out_jsonl}\nSaved report -> {rep}")


if __name__ == "__main__":
    main()
