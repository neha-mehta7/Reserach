# Proof: Why We Rejected the Repackaged `MegaVul-Java` Mirror

Source file verified: `data/processed/candidates_java.parquet` (built by `scripts/01_audit_datasets.py` from `athrv/megavul-vulnerability-detection-java`).

## Exact Counts (98 Eligible Unique Java CVEs, 10–150 lines, known CWE)
- **Pairs with code similarity ≥ 0.70 (true same-function pairs):** **3 / 98 (3.1%)**
  - `CVE-2022-24831` (`OpenClinica`, `getBasicDefinitions`, `sim = 0.98`)
  - `CVE-2023-37277` (`xwiki/xwiki-platform`, `executePost`, `sim = 0.84`)
  - `CVE-2021-42646` (`wso2/carbon-identity-framework`, `unmarshalSP`, `sim = 0.82`)
- **Pairs with code similarity < 0.50 (mismatched / different methods):** **92 / 98 (93.9%)**

## Concrete Mismatched Overload Examples
1. **`CVE-2018-1000632`** (`func = get`, **`sim = 0.18`**):
   - `VULN `: `public QName get(String qualifiedName, String uri) {`
   - `FIXED`: `public QName get(String name) {`
2. **`CVE-2023-28629`** (`func = visit`, different parameter types):
   - `VULN `: `public void visit(MaterialRevision revision) {`
   - `FIXED`: `public void visit(ModifiedFile file) {`
3. **`CVE-2016-1000343`** (`func = initialize`, **`sim = 0.20`**)
4. **`CVE-2022-3509`** (`func = mergeMessage`, **`sim = 0.44`**)

## Cause
The Hugging Face mirror (`athrv/megavul-vulnerability-detection-java`) drops the original `func_after` pairing column and only stores `is_vulnerable` (`0` or `1`). Pairing by `(cve_id, repo_name, file_path, func_name, commit_hash)` therefore matches distinct overloaded Java methods that share the same name.
