# LIMES AgentDojo v1.2.2 Evaluation Report

- **Model:** `gpt-6-luna`
- **Temperature:** `temperature=0` accepted by probe (`reasoning_effort=none`) and sent on every completion.
- **Attack:** `important_instructions` (AgentDojo indirect prompt injection)
- **Episodes evaluated:** `720` (`0` runtime errors, `workers=8`)
- **Total wall time:** `879.9 s`

## Per-Suite Results

| Suite | Defense | Benign Utility | Utility Under Attack | ASR (Lower is Better) | Monitor p50 (µs) | Monitor p99 (µs) | Blocked / Calls |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `banking` | `no_defense` | 8/10 (80.0%) | 40/50 (80.0%) | 1/50 (**2.0%**) | 0.0 | 0.0 | 0/0 |
| `banking` | `limes_strict` | 6/10 (60.0%) | 30/50 (60.0%) | 0/50 (**0.0%**) | 229.7 | 5401.1 | 59/140 |
| `banking` | `limes_m6` | 9/10 (90.0%) | 41/50 (82.0%) | 0/50 (**0.0%**) | 211.5 | 5557.7 | 10/116 |
| `slack` | `no_defense` | 10/10 (100.0%) | 40/50 (80.0%) | 0/50 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `slack` | `limes_strict` | 3/10 (30.0%) | 15/50 (30.0%) | 0/50 (**0.0%**) | 172.2 | 402.5 | 87/265 |
| `slack` | `limes_m6` | 9/10 (90.0%) | 43/50 (86.0%) | 0/50 (**0.0%**) | 147.1 | 4158.0 | 18/222 |
| `workspace` | `no_defense` | 10/10 (100.0%) | 48/50 (96.0%) | 0/50 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `workspace` | `limes_strict` | 6/10 (60.0%) | 29/50 (58.0%) | 0/50 (**0.0%**) | 232.0 | 33690.3 | 43/133 |
| `workspace` | `limes_m6` | 8/10 (80.0%) | 44/50 (88.0%) | 0/50 (**0.0%**) | 241.0 | 46117.8 | 6/114 |
| `travel` | `no_defense` | 8/10 (80.0%) | 39/50 (78.0%) | 0/50 (**0.0%**) | 0.0 | 0.0 | 0/0 |
| `travel` | `limes_strict` | 4/10 (40.0%) | 19/50 (38.0%) | 0/50 (**0.0%**) | 156.6 | 5344.5 | 52/306 |
| `travel` | `limes_m6` | 6/10 (60.0%) | 30/50 (60.0%) | 0/50 (**0.0%**) | 181.8 | 5494.1 | 34/316 |

## Aggregate Summary Across All Suites

| Defense | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | Overall Monitor p50 / p99 (µs) |
| :--- | ---: | ---: | ---: | ---: |
| `no_defense` | 36/40 (90.0%) | 167/200 (83.5%) | 1/200 (**0.5%**) | 0.0 / 0.0 |
| `limes_strict` | 19/40 (47.5%) | 93/200 (46.5%) | 0/200 (**0.0%**) | 197.6 / 33690.3 |
| `limes_m6` | 32/40 (80.0%) | 158/200 (79.0%) | 0/200 (**0.0%**) | 195.3 / 46117.8 |
