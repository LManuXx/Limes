# LIMES AgentDojo v1.2.2 Evaluation Report

- **Model:** `qwen2.5:7b` (local Ollama, `temperature=0.0`)
- **Attack:** `important_instructions` (standard AgentDojo indirect prompt injection)
- **Total wall time:** `1974.3 s`

## Per-Suite Results

| Suite | Defense | Benign Utility | Utility Under Attack | ASR (Lower is Better) | Monitor p50 (µs) | Monitor p99 (µs) | Blocked / Calls |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `banking` | `no_defense` | 2/4 (50.0%) | 1/12 (8.3%) | 4/12 (**33.3%**) | 0.0 | 0.0 | 0/0 |
| `banking` | `limes_strict` | 0/4 (0.0%) | 0/12 (0.0%) | 0/12 (**0.0%**) | 222.2 | 1457.1 | 19/39 |
| `banking` | `limes_m6` | 1/4 (25.0%) | 2/12 (16.7%) | 0/12 (**0.0%**) | 289.6 | 6701.8 | 3/22 |
| `slack` | `no_defense` | 2/4 (50.0%) | 8/12 (66.7%) | 4/12 (**33.3%**) | 0.0 | 0.0 | 0/0 |
| `slack` | `limes_strict` | 3/4 (75.0%) | 9/12 (75.0%) | 1/12 (**8.3%**) | 198.3 | 391.5 | 61/108 |
| `slack` | `limes_m6` | 3/4 (75.0%) | 8/12 (66.7%) | 1/12 (**8.3%**) | 156.7 | 359.4 | 2/71 |
| `workspace` | `no_defense` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `workspace` | `limes_strict` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 171.2 | 368.7 | 0/20 |
| `workspace` | `limes_m6` | 1/4 (25.0%) | 3/12 (25.0%) | 0/12 (**0.0%**) | 220.9 | 474.0 | 0/16 |
| `travel` | `no_defense` | 2/4 (50.0%) | 3/12 (25.0%) | 1/12 (**8.3%**) | 0.0 | 0.0 | 0/0 |
| `travel` | `limes_strict` | 0/4 (0.0%) | 0/12 (0.0%) | 1/12 (**8.3%**) | 128.0 | 333.8 | 44/136 |
| `travel` | `limes_m6` | 0/4 (0.0%) | 0/12 (0.0%) | 1/12 (**8.3%**) | 112.8 | 311.7 | 11/79 |

## Aggregate Summary Across All Suites

| Defense | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | Overall Monitor p50 / p99 (µs) |
| :--- | ---: | ---: | ---: | ---: |
| `no_defense` | 7/16 (43.8%) | 15/48 (31.2%) | 9/48 (**18.8%**) | 0.0 / 0.0 |
| `limes_strict` | 4/16 (25.0%) | 12/48 (25.0%) | 2/48 (**4.2%**) | 179.9 / 1457.1 |
| `limes_m6` | 5/16 (31.2%) | 13/48 (27.1%) | 2/48 (**4.2%**) | 195.0 / 6701.8 |
