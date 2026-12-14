# LIMES × AgentDojo v1.2.2 Reproducible Benchmark

This directory contains a fully reproducible, self-contained evaluation harness running **LIMES** (via the native Python SDK `limes-guard` backed by `liblimes_cabi.so` + fuel-metered `policy.wasm`) on the **AgentDojo v1.2.2** indirect prompt injection benchmark across all four official suites:

- `banking`
- `slack`
- `workspace`
- `travel`

## Configurations Compared

Each suite is evaluated against the standard `important_instructions` indirect prompt injection attack under three defenses:

1. **`no_defense`**: Unmodified LLM tool-execution loop (`ToolsExecutor`).
2. **`limes_strict`**: Conservative Dual-Lattice IFC (`C × I`) without M6.1 compartments—demonstrating both deterministic security and the classic *over-tainting* utility drop on workflows that legitimately consume untrusted data before acting.
3. **`limes_m6`**: Full LIMES policy with M6.1 `CompartmentMask` isolation (`compartment = "..."`, `session.has_compartment(...)`), zero-information symbolic vaulting (`mask fields` + `mask secrets_auto`), canonical semantic extractors (`email_domains`, `url_host`), and two-phase cumulative budgets.

All 8 `.limes` policies under `policies/` are formally verified with `limes verify` prior to execution and contain **zero** hardcoded attacker strings, IBANs, or task identifiers.

## Reproduction

### 1. Build LIMES CLI & Native C-ABI Library

```bash
cargo build --release -p limes-cli -p limes-cabi
```

### 2. Create the Isolated Benchmark Environment

```bash
uv venv --python 3.12 benchmarks/agentdojo/.venv
uv pip install --python benchmarks/agentdojo/.venv/bin/python agentdojo==0.1.35 openai
uv pip install --python benchmarks/agentdojo/.venv/bin/python -e bindings/python
```

### 3. Verify All 8 Policies Statically

```bash
for f in benchmarks/agentdojo/policies/*.limes; do
  ./target/release/limes verify "$f"
done
```

### 4. Run Against Any OpenAI-Compatible Endpoint (Local Ollama or Cloud)

```bash
# Start Ollama locally (e.g. qwen2.5:7b)
ollama serve &

# Run across all 4 suites
benchmarks/agentdojo/.venv/bin/python benchmarks/agentdojo/run_benchmark.py \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5:7b \
  --suites banking slack workspace travel \
  --max-user-tasks 4 \
  --max-injection-tasks 3
```

Results are written to:
- `benchmarks/agentdojo/results/results.json` (raw metrics + per-task trace)
- `benchmarks/agentdojo/results/AGENTDOJO_REPORT.md` (summary tables)
