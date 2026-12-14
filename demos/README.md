# Demos

Each folder has `run.sh`. The attack entry is `attack.sh`.

| Demo | Start | Attacks |
| --- | --- | --- |
| Web store (SiliconForge / VoltBot) | `demos/web/run.sh` then open http://127.0.0.1:8090 | `demos/web/attack.sh` or `demos/web/attack.sh --live` |
| Terminal wiretap of the same store | `demos/cli/run.sh` | `demos/cli/attack.sh` |
| Coding-agent harness (files + git) | `demos/harness/run.sh` | `demos/harness/attack.sh` |
| 30s Coding-Agent Shield (`init` + `wrap` + `coding-safe` + `watch`) | `demos/coding-shield/run.sh` | Built-in benign + 3 attacks. The preset allows `cargo test`, `npm test`, and `pytest` without plugin flags, and denies `cargo run`, `npm install`, and hook-loading `pytest`. |

The web page shows a bus under the header: each tool call lands as a stamp (`ALLOW`, `DENY`, `MASK`) with the microseconds the monitor spent. The button **Comparar S1** plays the same payload with only a system prompt and then with LIMES. `attack.sh` without `--live` does not call the model; `--live` runs the full 6×4 matrix against local Ollama and writes `demos/siliconforge-arena/results/`.

Tests: `tests/run.sh` for the workspace, `tests/adversarial/run.sh` for A1–A7, `tests/adversarial/bench.sh` for the latency microbenchmark.
