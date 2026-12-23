# Step 6c: Local Baselines on External Validation Set (MegaVul-60)

| Model | Condition | N | Top-1 | Top-3 | Top-5 | MRR |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| BM25 | 60 | 10.0% | 18.3% | 33.3% | 0.178 |
| BM25 (redacted) | 60 | 5.0% | 16.7% | 31.7% | 0.144 |
| BM25 HIGH raw | 20 | 20.0% | 35.0% | 55.0% | 0.323 |
| BM25 HIGH red. | 20 | 5.0% | 25.0% | 35.0% | 0.175 |
| MiniLM-Emb | 60 | 5.0% | 16.7% | 26.7% | 0.123 |
| MiniLM-Emb (red.) | 60 | 1.7% | 11.7% | 26.7% | 0.094 |
| LineVul-2022 | 60 | 8.3% | 16.7% | 28.3% | 0.144 |

LineVul-2022 Function-Level (60+60=120): Acc=50.0%, Prec=50.0%, Rec=18.3%, F1=26.8%, Patched-FP=18.3%