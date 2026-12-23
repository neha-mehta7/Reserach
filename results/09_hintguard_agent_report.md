# Step 9: HintGuard-Agent (90/90 Complete) vs. Single-Prompt Gemini-2.5-Flash

Strict **paired comparison** on the exact same **30 balanced bugs** (`10 HIGH / 10 MEDIUM / 10 LOW`).

| Condition | Metric | Single-Prompt | HintGuard-Agent | Delta | Wins / Losses (p) |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `cve_raw` (N=30) | Top-1 | 46.7% | **46.7%** | **+0.0** | 3/3 (p=1.0000) |
| `cve_raw` (N=30) | Top-3 | 63.3% | **66.7%** | **+3.3** | - |
| `cve_raw` (N=30) | Top-5 | 83.3% | **90.0%** | **+6.7** | - |
| `cve_raw` (N=30) | MRR | 0.577 | **0.612** | **+0.036** | - |
| `cve_redacted` (N=30) | Top-1 | 40.0% | **53.3%** | **+13.3** | 4/0 (p=0.1250) |
| `cve_redacted` (N=30) | Top-3 | 56.7% | **76.7%** | **+20.0** | - |
| `cve_redacted` (N=30) | Top-5 | 73.3% | **83.3%** | **+10.0** | - |
| `cve_redacted` (N=30) | MRR | 0.503 | **0.636** | **+0.132** | - |
| Paired V+F (N=30+30) | Accuracy | 53.3% | **61.7%** | **+8.3** | - |
| Paired V+F (N=30+30) | F1-Score | 65.9% | **69.3%** | **+3.5** | - |
| Patched (N=30) | False-Alarm Rate (lower better) | 83.3% | **63.3%** | **-20.0** | - |

## Agent Ablation (`cve_redacted`, N=30): Draft (No Critic/Align) vs. Final
- Draft (Triage + Retriever + Localizer only): **50.0%** Top-1
- Final (+ Critic loop + Snippet-Line Alignment): **53.3%** Top-1 (**+3.3** pts)
- Critic refinements triggered: **6/90**
- Snippet-Line Alignment overrides: **1/90**
- Average LLM calls per run: **2.07**