# LIMES

> **Deterministic Boundaries for Autonomous AI Agents.**  
> Stateful Dual-Lattice Information Flow Control, Zero-Information Symbolic Vaulting, Static Formal Verification, and Sub-Millisecond WebAssembly Policy Enforcement for MCP & Agent SDKs.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE-APACHE)

---

## Why LIMES?

Traditional authorization engines (**OAuth, IAM, OPA, Cedar**) are *stateless*: they evaluate individual tool calls in isolation while remaining blind to multi-step prompt-injection chains, cross-tool data exfiltration, and cumulative spend loops. Conversely, **LLM-based guardrails** are slow ($>300\,\text{ms}$), expensive, probabilistic, and vulnerable to new prompt injections.

**LIMES** separates the probabilistic **Data Plane** (the LLM) from a deterministic, verifiable **Control Plane** (`< 250 µs` inline latency):

- **Split-Plane Dual-Lattice IFC ($\mathcal{L}_C \times \mathcal{L}_I$):** Simultaneously enforces Confidentiality (*anti-exfiltration*) and Integrity (*anti-indirect prompt injection*) across multi-turn sessions.
- **Zero-Information Symbolic Proxy Vault (`mask`):** Replaces structured secrets (IBANs, PANs, API keys) with cryptographic handles (`$LIMES:IBAN:...$`) *before* they reach the LLM context, paired with linear-time **Aho–Corasick reverse scrubbing** on tool outputs/errors.
- **Extended Finite Automata (EFA) in Hermetic WASM:** Compiles `.limes` policies into pure, zero-WASI `policy.wasm` artifacts with `< 4 KB` memory per session, instruction fuel metering, and two-phase TOCTOU-free budget reservations.
- **Pure-Rust Static Verification (`limes verify`):** Mathematically detects shadowed rules, policy contradictions, and multi-step exfiltration paths at compile time—without external C++ solver dependencies.
- **Full-Surface MCP Firewall & Tamper-Evident Audit:** Protects `tools`, `resources`, `prompts`, and `sampling` over `stdio` and `Streamable HTTP`, pins tool schemas (`limes.lock`) against Rug-Pulls, and records GDPR-safe `BLAKE3` + `Ed25519` hash-chained logs.

---

## Scientific Papers & Architecture Constitution

- **Foundational Preprints (15 pages, compiled PDFs + LaTeX sources):**
  - English: [`docs/paper/limes-paper-en.pdf`](docs/paper/limes-paper-en.pdf)
  - Español: [`docs/paper/limes-paper-es.pdf`](docs/paper/limes-paper-es.pdf)
- **Adversarial Red-Team Audit Log:** [`docs/reviews/auditoria_adversarial_y_refinamiento.md`](docs/reviews/auditoria_adversarial_y_refinamiento.md)
- **Engineering Constitution & Non-Negotiable Invariants:** [`AGENTS.md`](AGENTS.md)
- **Formal Specifications & ADRs:** [`docs/spec/`](docs/spec/) & [`docs/adr/`](docs/adr/)

---

## Monorepo Architecture

```text
limes/
├── crates/                  # Pure-Rust transport-agnostic core (Apache-2.0)
│   ├── limes-types/         # Dual Lattice (C x I), FixedI64 (10^-4), Verdict, ActionEnvelope
│   ├── limes-extractors/    # Canonical RFC-5322 email, RFC-3986 URI, POSIX path & linear regex
│   ├── limes-syntax/        # LL(1) .limes lexer, parser, AST, and canonical formatter
│   ├── limes-hir/           # Name resolution, imports, namespaces (ns::tool), typechecking
│   ├── limes-efa/           # Extended Finite Automaton (EFA) + register bank IR
│   ├── limes-verify/        # Pure-Rust static solver (dead rules, conflicts, leak traces)
│   ├── limes-codegen-wasm/  # Pure wasm32-unknown-unknown deterministic bytecode emitter
│   ├── limes-vault/         # CSPRNG token vault, exact hydration & Aho-Corasick scrubber
│   ├── limes-audit/         # BLAKE3 hash-chain, Ed25519 checkpoints, principal WAL store
│   └── limes-engine/        # Fuel-metered Wasmtime host, session actor & 2-phase budgets
├── adapters/                # Protocol & SDK boundaries
│   ├── limes-mcp/           # MCP JSON-RPC 2.0 proxy (stdio + Streamable HTTP) & limes.lock
│   ├── limes-proxy-wasm/    # Envoy / Istio Proxy-Wasm filter adapter
│   └── limes-ffi/           # C-ABI / language bindings foundation (Python, TS, Go)
├── cli/limes-cli/           # Single monolithic static binary (`limes`)
└── policies/                # Standard reusable policy packs & enterprise examples
```

---

## Development Quickstart

```bash
# Typecheck and run strict zero-panic / zero-float Clippy gates
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit and property-based tests, including the A1–A7 adversarial suite
cargo test --workspace

# Build documentation with missing-docs enforcement
cargo doc --workspace --no-deps
```

## Command line

```bash
limes fmt policies/examples/support_agent.limes --check
limes verify policies/examples/support_agent.limes
limes compile policies/examples/support_agent.limes -o policy.wasm
limes lock tools.json -o limes.lock
limes proxy --policy policies/examples/support_agent.limes --lock limes.lock --audit audit.jsonl -- server
limes audit verify audit.jsonl --pubkey <hex>
```

`limes proxy` prints the audit verifying key on stdout. It reads newline-delimited JSON-RPC from stdin and speaks the same protocol to the MCP server after `--`. Policy denies become MCP results with `isError: true` and `limes_decision`. `tools/list` hides tools that the policy does not allow and rejects a schema that drifts from `limes.lock`. `--shadow` records calls without blocking and can later be turned into a verified least-privilege draft.

Reusable packs live in [`policies/std/`](policies/std/): `pii_gdpr.limes`, `filesystem_sandbox.limes`, and `git_safe.limes`.

The executable demonstration of attacks A1–A7 is `tests/adversarial/run.sh` (or `cargo test -p limes-adversarial`). It drives the real WASM engine, vault, audit chain, and MCP firewall. The latency microbenchmark is `tests/adversarial/bench.sh`. The full workspace suite is `tests/run.sh`.

Interactive demos, each with `run.sh` and `attack.sh`, are described in [`demos/README.md`](demos/README.md): the SiliconForge web store, a terminal wiretap of the same attacks, and a coding-agent harness over the filesystem and git policies.

---

## License

Core workspace crates (`limes-core`) are licensed under **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)).  
Copyright © 2026 **Manuel Neto Romero**.
