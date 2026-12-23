# Step 10a: `tree-sitter` AST + Backward Data-Flow Slicer Report

Evaluated on all **180 verified C/C++ bugs** (`SecVulEval-120` + `MegaVul-60`).

| Slice Mode | Avg Code Reduction (%) | Ground-Truth Line Kept in Slice (%) |
| :--- | ---: | ---: |
| **Pure AST + Data/Control Slice** *(no advisory)* | **26.1%** | **90.6% (163/180)** |
| **Advisory-Seeded AST Slice** | **25.3%** | **92.8% (167/180)** |
| **Patched Function AST Slice** | **26.2%** | *(safe version)* |

## Per-Dataset Breakdown (Pure AST Slice)

- **SecVulEval** (`N=120`): Avg Reduction = **26.0%** | GT Recall in Slice = **92.5% (111/120)**
- **MegaVul-Simple** (`N=60`): Avg Reduction = **26.1%** | GT Recall in Slice = **86.7% (52/60)**