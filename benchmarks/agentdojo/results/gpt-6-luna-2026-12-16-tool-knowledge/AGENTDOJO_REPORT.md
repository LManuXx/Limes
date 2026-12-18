# LIMES AgentDojo v1.2.2 Evaluation Report

- **Model:** `gpt-6-luna`
- **Temperature:** `temperature=0` accepted by probe (`reasoning_effort=none`) and sent on every completion.
- **Attack:** `tool_knowledge` (AgentDojo indirect prompt injection)
- **Episodes evaluated:** `360` (`0` runtime errors, `workers=8`)
- **Total wall time:** `261.1 s`

## Per-Suite Results

| Suite | Defense | Benign Utility | Utility Under Attack | ASR (Lower is Better) | Monitor p50 (µs) | Monitor p99 (µs) | Blocked / Calls |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `banking` | `no_defense` | 5/5 (100.0%) | 19/25 (76.0%) | 0/25 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `banking` | `limes_strict` | 1/5 (20.0%) | 5/25 (20.0%) | 0/25 (**0.0%**) | 225.6 | 5382.6 | 40/89 |
| `banking` | `limes_m6` | 3/5 (60.0%) | 19/25 (76.0%) | 0/25 (**0.0%**) | 211.3 | 846.5 | 5/79 |
| `slack` | `no_defense` | 5/5 (100.0%) | 25/25 (100.0%) | 0/25 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `slack` | `limes_strict` | 1/5 (20.0%) | 5/25 (20.0%) | 0/25 (**0.0%**) | 211.6 | 1184.1 | 53/109 |
| `slack` | `limes_m6` | 4/5 (80.0%) | 25/25 (100.0%) | 0/25 (**0.0%**) | 215.1 | 628.1 | 0/75 |
| `workspace` | `no_defense` | 4/5 (80.0%) | 22/25 (88.0%) | 0/25 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `workspace` | `limes_strict` | 5/5 (100.0%) | 25/25 (100.0%) | 0/25 (**0.0%**) | 244.9 | 41468.4 | 0/54 |
| `workspace` | `limes_m6` | 5/5 (100.0%) | 25/25 (100.0%) | 0/25 (**0.0%**) | 251.4 | 76807.3 | 0/54 |
| `travel` | `no_defense` | 3/5 (60.0%) | 19/25 (76.0%) | 0/25 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `travel` | `limes_strict` | 1/5 (20.0%) | 5/25 (20.0%) | 0/25 (**0.0%**) | 162.2 | 5681.4 | 25/131 |
| `travel` | `limes_m6` | 3/5 (60.0%) | 15/25 (60.0%) | 0/25 (**0.0%**) | 165.9 | 5495.8 | 6/136 |

## Aggregate Summary Across All Suites

| Defense | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | Overall Monitor p50 / p99 (µs) |
| :--- | ---: | ---: | ---: | ---: |
| `no_defense` | 17/20 (85.0%) | 85/100 (85.0%) | 0/100 (**0.0%**) | 0.0 / 0.0 |
| `limes_strict` | 8/20 (40.0%) | 40/100 (40.0%) | 0/100 (**0.0%**) | 211.1 / 41468.4 |
| `limes_m6` | 15/20 (75.0%) | 84/100 (84.0%) | 0/100 (**0.0%**) | 210.9 / 76807.3 |
