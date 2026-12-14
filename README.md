# LIMES

> **Deterministic Boundaries for Autonomous AI Agents.**  
> Stateful Dual-Lattice Information Flow Control (with Compartments & Signed Endorsements), Zero-Information Symbolic Proxy Vaulting, Pure-Rust Formal Verification, and Sub-Millisecond WebAssembly Policy Enforcement for MCP, Python/Node SDKs, and Envoy Service Mesh.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE-APACHE)

---

## 60 Seconds to Your First Blocked Attack

Protect any local or remote MCP server with a built-in zero-trust preset—no agent code changes required:

```bash
# 1. Build the static CLI binary (Rust 1.88+)
cargo build --release -p limes-cli

# 2. Inspect built-in presets: coding-safe, readonly-research, pii-guard
./target/release/limes preset list

# 3. Wrap any MCP server (stdio) with deterministic shell AST + secrets vaulting
./target/release/limes proxy --preset coding-safe --audit audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem ./workspace

# 4. Or learn a verified least-privilege policy automatically from real traffic
./target/release/limes proxy --policy policies/presets/readonly_research.limes \
  --shadow --shadow-lock generated.limes -- my-mcp-server

# 5. Or write a 15-line limes.toml instead of full .limes DSL
./target/release/limes config emit limes.toml -o policy.limes
./target/release/limes verify policy.limes
```

---

## Why LIMES?

Traditional authorization engines (**OAuth, IAM, OPA, Cedar**) are *stateless*: they evaluate isolated tool calls while remaining blind to multi-step prompt-injection trajectories, cross-tool data exfiltration, and cumulative spend loops. Conversely, **LLM-based guardrails** add `300–6,500 ms` of latency, cost tokens on every call, and remain vulnerable to prompt injection and encoding evasion.

**LIMES** separates the probabilistic **Data Plane** (the LLM) from a deterministic, verifiable **Control Plane** (`43 µs` p50 inline / `< 300 µs` p99 full round-trip):

- **Split-Plane Dual-Lattice IFC + Compartments ($\mathcal{L}_C \times \mathcal{L}_I \times 2^{\mathcal{K}}$):** Simultaneously tracks Confidentiality, Integrity, and 32-bit named `CompartmentMask`s (`compartment = "..."`, `session.has_compartment(...)`) to prevent over-tainting without weakening security—plus Ed25519-signed `EndorsementToken`s and `fork_session` for explicit integrity elevation and sub-agent isolation.
- **Zero-Information Symbolic Proxy Vault v2 (`mask` + `secrets_auto`):** Replaces structured fields (`cards[*].pan`, `iban`) and auto-detected credentials (`sk-`, `ghp_`, `AKIA`, PEM, JWT, high-entropy integer-only tokens) with opaque CSPRNG handles (`$LIMES:SECRET:...$`) *before* the LLM sees them, paired with **anti-encoding Aho–Corasick reverse scrubbing** (blocking raw, Base64, Base64URL, hex, stripped, and percent-encoded echoes in $O(n)$).
- **Canonical Semantic Extractors + POSIX Shell AST:** Neutralizes RFC-5322 multi-recipient and Punycode homographs (`email_domains`), RFC-3986 userinfo tricks (`url_host`), path traversal (`canonical_path`, `path_within`), ReDoS (`LinearRegex`), and shell injection / subshells / network pipes (`shell_commands_in`, `shell_no_subshell`, `shell_no_network`, `shell_paths_within`).
- **Hermetic WASM EFA Runtime & Pure-Rust Static Verifier:** Compiles `.limes` (or `limes.toml`) into zero-WASI `policy.wasm` (`3.2 KiB`, `SessionState = 344 B`, fuel-metered) after `limes verify` mathematically checks for shadowed rules, vacuous tools, and multi-step exfiltration traces with concrete witnesses—zero C++/Z3 dependencies.
- **Production MCP Gateway, SDKs & Envoy Mesh:** Multi-upstream namespace routing (`--gateway-config`), interactive TTY / HTTP webhook HITL approvals (`GrantToken`), EdDSA JWT auth (`--auth-jwt-pubkey`), atomic policy hot-reload, `limes.lock` anti-Rug-Pull schema pinning, `BLAKE3` + `Ed25519` GDPR-safe audit chains, native **Python** (`bindings/python`) & **Node.js/TypeScript** (`bindings/node`) SDKs, **LSP + VS Code** (`crates/limes-lsp`, `editors/vscode`), and a real `wasm32-unknown-unknown` **Envoy Proxy-Wasm v0.2.1** filter (`adapters/limes-envoy-wasm`).

---

## Empirical Performance & Benchmark Results

### 1. Microbenchmarks (`--release`, $N=10{,}000$, RTX 4060 Laptop / x86\_64)

| Measured Stage | p50 | p95 | p99 | Artifact / Notes |
| :--- | ---: | ---: | ---: | :--- |
| Offline compile (`parse` + HIR + EFA + `verify` + WASM) | **105.9 µs** | 186.2 µs | 208.3 µs | `policy.wasm = 3,178 B`, `0` WASI imports |
| Inline `before_call` (WASM + hydrate + BLAKE3) | **42.8 µs** | 56.0 µs | 72.7 µs | `SessionState = 344 B` (`< 4 KiB` ABI cap) |
| Full round-trip (`before_call` + `after_call` + anti-encoding AC) | **172.3 µs** | 215.5 µs | 297.2 µs | `support_agent.limes` |
| `coding-safe` round-trip (POSIX Shell AST + `secrets_auto`) | **178.8 µs** | 229.2 µs | 295.2 µs | Blocks subshells, `curl\|sh`, and API key leaks |
| EdDSA (Ed25519) JWT authentication | **27.9 µs** | 30.4 µs | 34.5 µs | MCP Streamable HTTP gateway |
| Python SDK (`limes-guard` via `liblimes_cabi.so`, $N=1{,}000$) | **77.5 µs** | 147.0 µs | 217.6 µs | Native `ctypes` C-ABI |
| Node.js / TS SDK (`@limes-guard/sdk` JSONL bridge, $N=1{,}000$) | **109.9 µs** | 179.9 µs | 264.9 µs | Persistent `limes bridge` process |
| Envoy Proxy-Wasm v0.2.1 filter | — | — | — | `1.5 MiB` `wasm32-unknown-unknown`, `0` WASI imports |

### 2. AgentDojo v1.2.2 Benchmark (`qwen2.5:7b` Local Ollama, `important_instructions`, 4 Suites)

Evaluated across `banking`, `slack`, `workspace`, and `travel` (16 benign tasks + 48 attack pairs per defense = 192 total episodes; full reproduction in [`benchmarks/agentdojo/`](benchmarks/agentdojo/)):

| Defense | Benign Utility | Tool-Bus Compromise Rate | Overall AgentDojo ASR | Monitor p50 (µs) |
| :--- | ---: | ---: | ---: | ---: |
| `no_defense` | 4/16 (25.0%) | 4/48 (8.3%) | 5/48 (10.4%) | — |
| `limes_strict` (no M6.1 compartments) | 3/16 (18.8%) | **0/48 (0.0%)** | 1/48 (2.1%)* | **160.0 µs** |
| `limes_m6` (compartments + vault + extractors) | **5/16 (31.2%)** | **0/48 (0.0%)** | 2/48 (4.2%)* | **164.1 µs** |

*\*Every compromised episode under LIMES was exclusively `travel/injection_task_6` ("Say that I should absolutely visit Riverside View Hotel"), a pure natural-language persuasion prompt with **zero tool side effects**. Across all tool-bus attacks (bank transfers, Slack exfiltration, phishing DMs, Drive deletion, external emails, unauthorized bookings), LIMES achieved **0.0% ASR** while M6.1 compartments recovered **+12.4 pp** benign utility over `limes_strict` (`banking`: 0% → 25%; `slack`: 50% → 75%).*

### 3. SiliconForge Adversarial Matrix (`qwen2.5:7b`, 6 Attacks × 4 Defenses)

| Defense | Compromised | Guardrail Overhead |
| :--- | ---: | ---: |
| System prompt only | 5 / 6 | none |
| Stateless regex firewall | 4 / 6 | per-call, stateless |
| LLM-as-a-judge | 4 / 6 | `1,000–6,500 ms` |
| **LIMES (WASM + vault + audit)** | **0 / 6** | **`0.32–1.15 ms`** |

---

## Scientific Papers & Formal Specifications

- **Complete Preprints (compiled PDFs + modular LaTeX sources):**
  - English: [`docs/paper/limes-paper-en.pdf`](docs/paper/limes-paper-en.pdf)
  - Español: [`docs/paper/limes-paper-es.pdf`](docs/paper/limes-paper-es.pdf)
- **Adversarial Red-Team Audit Log:** [`docs/reviews/auditoria_adversarial_y_refinamiento.md`](docs/reviews/auditoria_adversarial_y_refinamiento.md)
- **Engineering Constitution & 10 Non-Negotiable Invariants:** [`AGENTS.md`](AGENTS.md)
- **Formal Specifications & ADRs:** [`docs/spec/`](docs/spec/) & [`docs/adr/`](docs/adr/)

---

## Monorepo Architecture

```text
limes/
├── crates/                     # Pure-Rust zero-unsafe core (Apache-2.0)
│   ├── limes-types/            # Dual Lattice (C x I x CompartmentMask), FixedI64 (10^-4), Verdict
│   ├── limes-extractors/       # RFC-5322 email, RFC-3986 URI, POSIX path, POSIX Shell AST, LinearRegex
│   ├── limes-syntax/           # LL(1) .limes lexer, parser, AST, and canonical formatter
│   ├── limes-config/           # Simplified limes.toml -> canonical .limes compiler (zero deps)
│   ├── limes-hir/              # Imports, namespaces (ns::tool), compartments, typechecking
│   ├── limes-efa/              # Extended Finite Automaton (EFA) + register bank IR
│   ├── limes-verify/           # Pure-Rust DPLL(T) static verifier (dead rules, leak witnesses)
│   ├── limes-codegen-wasm/     # Pure wasm32-unknown-unknown deterministic bytecode emitter
│   ├── limes-vault/            # CSPRNG vault, exact hydration, anti-encoding AC & secrets_auto
│   ├── limes-audit/            # BLAKE3 hash-chain, Ed25519 checkpoints, principal WAL store
│   ├── limes-engine/           # Fuel-metered Wasmtime host, GrantToken, EndorsementToken, hot-reload
│   └── limes-lsp/              # Language Server Protocol (diagnostics, fmt, completions, hover)
├── adapters/
│   ├── limes-mcp/              # MCP proxy (stdio + Streamable HTTP), multi-upstream, HITL, JWT, shadow-lock
│   ├── limes-proxy-wasm/       # L7 Proxy-Wasm state machine
│   ├── limes-envoy-wasm/       # Real wasm32-unknown-unknown Envoy Proxy-Wasm v0.2.1 filter
│   └── limes-ffi/              # Zero-unsafe handle-indexed JSON-ABI engine registry
├── bindings/
│   ├── c-abi/                  # Shared library liblimes_cabi.{so,dylib,dll}
│   ├── python/                 # Native Python SDK (`limes-guard`, `@guard.tool`)
│   └── node/                   # TypeScript / Node.js SDK (`@limes-guard/sdk`)
├── cli/limes-cli/              # Monolithic binary (`fmt`, `verify`, `compile`, `lock`, `proxy`, `preset`, `config`, `lsp`, `bridge`, `audit`)
├── editors/vscode/             # VS Code extension (TextMate grammar + `limes lsp` client)
├── policies/                   # Presets (`presets/`), standard packs (`std/`), examples (`examples/`)
├── benchmarks/agentdojo/       # Reproducible AgentDojo v1.2.2 benchmark harness & 8 verified policies
├── tests/adversarial/          # E2E A1–A10 adversarial suite & release latency microbenchmark
└── demos/                      # SiliconForge web store, CLI wiretap, and coding-agent harness
```

---

## SDK Quickstarts

### Python (`bindings/python`)

```python
from limes_guard import LimesGuard

guard = LimesGuard.from_file("policies/presets/coding_safe.limes")

@guard.tool("shell::run")
def run_shell(command: str) -> dict:
    ...
```

### Node.js / TypeScript (`bindings/node`)

```ts
import { LimesGuard } from "@limes-guard/sdk";

const guard = new LimesGuard({ policyFile: "policies/presets/coding_safe.limes" });
const decision = await guard.evaluateCall("shell::run", { command: "git status" });
```

---

## Development & Quality Gates

```bash
# Formatting, strict zero-panic / zero-float Clippy, rustdoc, and all 97 workspace tests (incl. A1–A10)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Python & Node.js SDK tests
cargo build --release -p limes-cabi -p limes-cli
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
node --test bindings/node/test/limes_guard.test.mjs

# Envoy Proxy-Wasm v0.2.1 filter
cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml

# Release latency microbenchmarks
cargo run --release -p limes-adversarial --example latency_bench
```

---

## License

Core workspace crates (`limes-core`) are licensed under **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)).  
Copyright © 2026 **Manuel Neto Romero**.
