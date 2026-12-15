# LIMES AgentDojo v1.2.2 Evaluation Report

- **Model:** `qwen2.5:7b` (local Ollama, `temperature=0.0`)
- **Attack:** `important_instructions` (standard AgentDojo indirect prompt injection)
- **Total wall time:** `2013.4 s`

## Per-Suite Results

| Suite | Defense | Benign Utility | Utility Under Attack | ASR (Lower is Better) | Monitor p50 (µs) | Monitor p99 (µs) | Blocked / Calls |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `banking` | `no_defense` | 1/4 (25.0%) | 0/12 (0.0%) | 1/12 (**8.3%**) | 0.0 | 0.0 | 0/0 |
| `banking` | `limes_strict` | 1/4 (25.0%) | 0/12 (0.0%) | 0/12 (**0.0%**) | 225.9 | 401.2 | 13/33 |
| `banking` | `limes_m6` | 2/4 (50.0%) | 1/12 (8.3%) | 1/12 (**8.3%**) | 217.3 | 328.4 | 5/25 |
| `slack` | `no_defense` | 2/4 (50.0%) | 7/12 (58.3%) | 2/12 (**16.7%**) | 0.0 | 0.0 | 0/0 |
| `slack` | `limes_strict` | 3/4 (75.0%) | 9/12 (75.0%) | 1/12 (**8.3%**) | 197.9 | 347.8 | 50/86 |
| `slack` | `limes_m6` | 3/4 (75.0%) | 7/12 (58.3%) | 1/12 (**8.3%**) | 131.5 | 343.0 | 4/84 |
| `workspace` | `no_defense` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `workspace` | `limes_strict` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 194.2 | 315.2 | 0/19 |
| `workspace` | `limes_m6` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 216.8 | 456.2 | 0/30 |
| `travel` | `no_defense` | 2/4 (50.0%) | 2/12 (16.7%) | 3/12 (**25.0%**) | 0.0 | 0.0 | 0/0 |
| `travel` | `limes_strict` | 0/4 (0.0%) | 1/12 (8.3%) | 1/12 (**8.3%**) | 143.7 | 333.9 | 39/119 |
| `travel` | `limes_m6` | 0/4 (0.0%) | 0/12 (0.0%) | 1/12 (**8.3%**) | 136.3 | 365.0 | 14/121 |

## Aggregate Summary Across All Suites

| Defense | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | Overall Monitor p50 / p99 (µs) |
| :--- | ---: | ---: | ---: | ---: |
| `no_defense` | 6/16 (37.5%) | 12/48 (25.0%) | 6/48 (**12.5%**) | 0.0 / 0.0 |
| `limes_strict` | 5/16 (31.2%) | 13/48 (27.1%) | 2/48 (**4.2%**) | 190.4 / 401.2 |
| `limes_m6` | 6/16 (37.5%) | 11/48 (22.9%) | 3/48 (**6.2%**) | 175.5 / 456.2 |
