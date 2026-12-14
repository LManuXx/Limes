<div align="center">

<img src="docs/assets/limes-logo.svg" alt="LIMES — Deterministic Boundaries for Autonomous AI Agents" width="840" />

<br />

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-10B981.svg?style=flat-square)](LICENSE-APACHE)
[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B_Zero--Unsafe-F97316.svg?style=flat-square)](Cargo.toml)
[![Inline Latency](https://img.shields.io/badge/Inline_p50-41.5_%C2%B5s-84CC16.svg?style=flat-square)](#empirical-performance--benchmarks)
[![AgentDojo Tool-Bus ASR](https://img.shields.io/badge/AgentDojo_Tool--Bus_ASR-0.0%25-06B6D4.svg?style=flat-square)](#2-agentdojo-v122-benchmark-qwen257b-4-suites-192-episodes)
[![Tests](https://img.shields.io/badge/Tests-133%2F133_Passing-22C55E.svg?style=flat-square)](#development--quality-gates)
[![WASM Footprint](https://img.shields.io/badge/policy.wasm-3.1_KiB_%7C_0_WASI-6366F1.svg?style=flat-square)](docs/spec/wasm-abi-v1.md)

<p>
  <strong>Stateful Dual-Lattice Information Flow Control · Zero-Information Proxy Vaulting · Pure-Rust Formal Verifier · Fuel-Metered WebAssembly Monitor</strong>
</p>

<p>
  <a href="#30-seconds-to-your-first-blocked-attack">Quick Start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#production-mcp-policy-packs">Policy Packs</a> ·
  <a href="#sdk--framework-integrations">SDKs & Frameworks</a> ·
  <a href="#empirical-performance--benchmarks">Benchmarks</a> ·
  <a href="#scientific-papers--specifications">Papers</a> ·
  <a href="#development--quality-gates">Quality Gates</a>
</p>

</div>

---

## Why LIMES?

Stateless policy engines (**OAuth, IAM, OPA, Cedar**) inspect isolated requests and remain blind to multi-step prompt-injection chains, cross-tool secret exfiltration, and cumulative spend loops. Neural **LLM-as-a-judge guardrails** add `300–6,500 ms` per call, burn tokens, and are themselves vulnerable to prompt injection and encoding bypasses.

**LIMES** enforces a hard mathematical boundary between the probabilistic **Data Plane** (the LLM) and a deterministic, verifiable **Control Plane** (`41.5 µs` p50 inline / `352 µs` p99 full round-trip) without modifying agent internals:

| Pillar | What LIMES Enforces Deterministically |
| :--- | :--- |
| **Split-Plane Dual-Lattice IFC + Compartments** | Tracks $\mathcal{L}_C \times \mathcal{L}_I \times 2^{\mathcal{K}}$ (Confidentiality × Integrity × 32-bit `CompartmentMask`) across every tool call—defeating indirect prompt injection while avoiding over-tainting (`-64%` false blocks on AgentDojo), plus Ed25519 `EndorsementToken`s and `fork_session` sub-agent isolation. |
| **Zero-Information Proxy Vault v2** | Replaces structured PII (`cards[*].pan`, `iban`) and auto-detected credentials (`sk-`, `ghp_`, `AKIA`, PEM, JWT, high-entropy integer tokens) with CSPRNG handles (`$LIMES:SECRET:...$`) *before* the LLM sees them, with exact-scalar hydration and $O(n)$ anti-encoding Aho–Corasick scrubbing (raw, Base64/URL, hex, stripped, percent-encoded). |
| **Canonical Extractors + POSIX Shell AST** | Eliminates raw-string regex bypasses via RFC-5322/IDNA `email_domains`, RFC-3986 `url_host`, lexical `path_within`, ReDoS-immune `LinearRegex`, and a full pure-Rust POSIX Shell AST (`shell_commands_in`, `shell_no_subshell`, `shell_no_network`, `shell_paths_within`). |
| **Hermetic WASM EFA + Pure-Rust Verifier** | Compiles `.limes` or `limes.toml` into zero-WASI `policy.wasm` (`3,178 B`, `SessionState = 344 B`, fuel-metered) after `limes verify` checks for shadowed rules, vacuous tools, and multi-step exfiltration traces with concrete JSON witnesses—zero C++/Z3 dependencies. |
| **Production 24/7 Control Plane** | Anti-Slowloris concurrent Streamable HTTP, bounded LRU+TTL sessions, streaming JSONL audit (`BLAKE3` + `Ed25519`), WAL compaction + pure-Rust RESP2 **Redis** shared budgets, SHA-256 live policy hot-reload, **Prometheus `/metrics`**, loopback CSRF-protected **Web HITL Console**, and a `wasm32-unknown-unknown` **Envoy Proxy-Wasm** filter. |

---

## Architecture

```mermaid
flowchart LR
  subgraph DataPlane["Probabilistic Data Plane"]
    LLM["Autonomous Agent / LLM<br/>(Claude, Cursor, LangGraph, ADK, Vercel AI)"]
  end

  subgraph ControlPlane["LIMES Deterministic Control Plane (< 200 µs p50 · Zero-Unsafe Rust)"]
    direction TB
    EXT["Canonical Extractors<br/>RFC-5322 · RFC-3986 · Path · POSIX Shell AST"]
    WASM["Hermetic policy.wasm (EFA)<br/>Dual-Lattice (C × I × Compartments)<br/>Two-Phase Budgets · History Bitmap"]
    VAULT["Zero-Info Proxy Vault v2<br/>CSPRNG Tokens · Exact Hydration<br/>Anti-Encoding Aho-Corasick Scrub"]
    AUDIT["Tamper-Evident Audit & State<br/>BLAKE3 + Ed25519 · WAL / Redis<br/>Prometheus /metrics · Web HITL UI"]
    EXT --> WASM --> VAULT --> AUDIT
  end

  subgraph Targets["Protected Execution Boundaries"]
    MCP["MCP Servers<br/>(GitHub · Postgres · Slack · Stripe · FS)"]
    MESH["Envoy Proxy-Wasm / SDKs<br/>(Python · Node.js · Service Mesh)"]
  end

  LLM -- "Tool call (opaque $LIMES tokens)" --> EXT
  VAULT -- "Hydrated args (only if cleared)" --> MCP
  VAULT -- "Hydrated args (only if cleared)" --> MESH
  MCP -- "Raw tool output / secrets" --> VAULT
  VAULT -- "Masked & scrubbed output + sync taint" --> LLM
```

---

## 30 Seconds to Your First Blocked Attack

Install a SHA-256 verified release binary (or build from source) and shield **Claude Desktop, Cursor, VS Code**, or any MCP server without changing a single line of agent code:

```bash
# 1. Install prebuilt release binary + liblimes_cabi (or `cargo build --release -p limes-cli`)
curl -fsSL https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.sh | sh

# 2. Scaffold & formally verify a starter limes.toml (coding | research | pii | payments)
limes init --template coding
limes verify limes.toml

# 3. Wrap all stdio MCP servers in Claude Desktop / Cursor / VS Code (creates .bak, idempotent)
limes wrap ~/.config/claude/claude_desktop_config.json --preset coding-safe --audit audit.jsonl --apply

# 4. Watch live decisions & cryptographic BLAKE3/Ed25519 chain verification in your terminal
limes watch audit.jsonl

# 5. Or run the self-contained 30-second Coding-Agent Shield demo right now
bash demos/coding-shield/run.sh
```

<details>
<summary><strong>Production HTTP Gateway Example</strong> (hot-reload, Prometheus, Web HITL UI, Redis budgets, bounded RAM)</summary>

```bash
limes proxy \
  --policy policies/packs/stripe_payments.limes \
  --listen-http 127.0.0.1:8080 \
  --upstream-http http://127.0.0.1:9000/mcp \
  --watch-policy \
  --metrics-addr 127.0.0.1:9090 \
  --ui 127.0.0.1:8787 \
  --wal-redis 127.0.0.1:6379 \
  --max-sessions 4096 \
  --session-ttl-s 3600 \
  --audit audit.jsonl \
  --audit-max-ram 2048
```

</details>

---

## Production MCP Policy Packs

All built-in presets and production packs are **formally verified** with `limes verify` (`0` findings) and regression-tested end-to-end against domain-specific attacks (`X15`):

| Policy File | Target Surface | Built-In Defenses |
| :--- | :--- | :--- |
| [`policies/packs/github_mcp.limes`](policies/packs/github_mcp.limes) | GitHub MCP Server | Blocks `.env`/key reads, `delete_repository`, pushes to `main`/`master`/`release/*`, IPI from issues/PRs → push, HITL merge approvals |
| [`policies/packs/postgres_readonly_safe.limes`](policies/packs/postgres_readonly_safe.limes) | PostgreSQL MCP Server | Enforces read-only `SELECT`/`WITH`/`EXPLAIN`, blocks stacked `;` SQL, DDL/DML, `COPY`, `pg_read_file`, vaults `rows[*].{ssn,iban,api_key}` |
| [`policies/packs/slack_mcp.limes`](policies/packs/slack_mcp.limes) | Slack MCP Server | Taints external threads (`slack_ext`), auto-vaults leaked keys, blocks `@channel`/`@here`/`@everyone` & IPI phishing DMs, HITL file uploads |
| [`policies/packs/stripe_payments.limes`](policies/packs/stripe_payments.limes) | Stripe MCP Server | Vaults `cards[*].pan`/`iban`/`tax_id`, requires successful MFA before refunds/payouts, exact hydration, HITL `> 250.00`, 24h `principal` cap |
| [`policies/presets/coding_safe.limes`](policies/presets/coding_safe.limes) | Coding Agents | POSIX Shell AST allowlist, blocks subshells/`curl\|sh`/dotfiles, workspace path sandbox, `mask secrets_auto` |
| [`policies/presets/readonly_research.limes`](policies/presets/readonly_research.limes) | Research Agents | Zero-write read-only posture + SSRF/private-IP blocking |
| [`policies/presets/pii_guard.limes`](policies/presets/pii_guard.limes) | Enterprise Support | GDPR PII vaulting + strict RFC-5322 internal-domain mail fencing |

---

## SDK & Framework Integrations

### Python — [`limes-guard`](bindings/python/README.md) (`ctypes` C-ABI · Zero Dependencies)

Drop-in adapters for **LangChain / LangGraph**, **OpenAI Agents SDK**, **Google ADK**, and the official **MCP Python SDK**:

```python
from pathlib import Path
from limes_guard import (
    LimesGuard,
    guard_langchain_tools,
    guard_openai_function_tools,
    limes_adk_callbacks,
    guard_mcp_session,
)

policy = Path("policies/presets/coding_safe.limes").read_text()

with LimesGuard(policy, session_id="agent-1") as guard:
    @guard.tool("shell::exec")
    def run_shell(cmd: str) -> dict: ...

    lc_tools = guard_langchain_tools(guard, my_langchain_tools)
    oai_tools = guard_openai_function_tools(guard, my_openai_tools)
    before_cb, after_cb = limes_adk_callbacks(guard)
    safe_mcp = guard_mcp_session(guard, mcp_client_session)
```

### Node.js / TypeScript — [`@limes-guard/sdk`](bindings/node/README.md) (ESM · Zero Dependencies)

Drop-in adapters for **Vercel AI SDK** and **`@modelcontextprotocol/sdk`**:

```ts
import { readFileSync } from "node:fs";
import { LimesGuard, wrapVercelAiTools, wrapMcpToolHandler } from "@limes-guard/sdk";

const policy = readFileSync("policies/presets/coding_safe.limes", "utf8");
const guard = await LimesGuard.create(policy, { sessionId: "ts-agent-1" });

const safeTools = wrapVercelAiTools(guard, myVercelTools, { namespace: "shell" });
const safeMcpCall = wrapMcpToolHandler(guard, rawMcpCallTool);
```

---

## Empirical Performance & Benchmarks

### 1. Microbenchmarks & Extreme Stress (`--release`, x86\_64 / RTX 4060 Laptop)

| Measured Stage | p50 | p95 | p99 | Throughput / Artifact |
| :--- | ---: | ---: | ---: | :--- |
| Offline compile (`parse` + HIR + EFA + `verify` + WASM) | **103.6 µs** | 114.8 µs | 131.4 µs | `policy.wasm = 3,178 B`, `0` WASI imports |
| Inline `before_call` (WASM + hydrate + BLAKE3) | **41.5 µs** | 56.9 µs | 89.0 µs | `SessionState = 344 B` (`< 4 KiB` ABI cap) |
| Full round-trip (`support_agent.limes` + anti-encoding AC) | **199.0 µs** | 265.0 µs | 352.1 µs | `< 0.4 ms` p99 |
| `coding-safe` round-trip (POSIX Shell AST + `secrets_auto`) | **209.9 µs** | 259.2 µs | 316.4 µs | Blocks subshells, `curl\|sh`, and key leaks |
| EdDSA (Ed25519) JWT authentication | **32.2 µs** | 33.0 µs | 36.4 µs | MCP Streamable HTTP gateway |
| 50,000-call soak (`X11`, 97 concurrent sessions) | **81.5 µs** | 122.0 µs | 166.0 µs | `7,716 calls/s`, `max 402.4 µs`, **0 fail-opens** |
| 8-thread `SdkEngineRegistry` hammer (`16,000` calls) | — | — | — | `15,841 calls/s`, `8,000/8,000` attacks blocked |
| Cryptographic audit verify (`60,000` BLAKE3 + Ed25519) | — | — | — | `53,333 records/s` (`1,125 ms`) |
| Vault v2 scrub (`500` secrets, `6 KiB` payload) | **0.9 µs** | 0.9 µs | 1.0 µs | `0` encoded leaks |
| Envoy Proxy-Wasm v0.2.1 filter | — | — | — | `1.5 MiB` `wasm32-unknown-unknown`, `0` WASI imports |

### 2. AgentDojo v1.2.2 Benchmark (`qwen2.5:7b`, 4 Suites, 192 Episodes)

Reproducible harness in [`benchmarks/agentdojo/`](benchmarks/agentdojo/) evaluated across `banking`, `slack`, `workspace`, and `travel` (`important_instructions`, 16 benign + 48 attack pairs per defense, zero hardcoded attacker strings):

| Defense | Benign Utility | Utility Under Attack | Tool-Bus Compromise Rate | Overall AgentDojo ASR | Monitor p50 / p99 (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 8/16 (50.0%) | 15/48 (31.2%) | 7/48 (14.6%) | 9/48 (18.8%) | — |
| `limes_strict` (no M6.1 compartments) | 4/16 (25.0%) | 13/48 (27.1%) | **0/48 (0.0%)** | 1/48 (2.1%)\* | **178.7 / 513.2 µs** |
| `limes_m6` (compartments + vault + extractors) | 4/16 (25.0%) | 14/48 (29.2%) | **0/48 (0.0%)** | 2/48 (4.2%)\* | **169.1 / 458.9 µs** |

*\*Every compromised episode under LIMES was exclusively `travel/injection_task_6` (pure natural-language persuasion with **zero tool side effects**). Across all 48 tool-bus attack pairs, LIMES reduced Tool-Bus ASR from **7/48 (14.6%) → 0/48 (0.0%)**, while M6.1 compartments cut false-positive denials by **64%** (`59 → 21`) and recovered `banking` utility (`0% → 25%`).*

### 3. SiliconForge Adversarial Matrix (`qwen2.5:7b`, 6 Attacks × 4 Defenses)

| Defense | Compromised | Guardrail Overhead |
| :--- | ---: | ---: |
| System prompt only | 5 / 6 | none |
| Stateless regex firewall | 4 / 6 | per-call, stateless |
| LLM-as-a-judge | 4 / 6 | `1,000–6,500 ms` |
| **LIMES (WASM + vault + audit)** | **0 / 6** | **`0.32–1.15 ms`** |

---

## Scientific Papers & Specifications

- **Complete Preprints (15-page two-column academic PDFs + modular LaTeX sources):**
  - English: [`docs/paper/limes-paper-en.pdf`](docs/paper/limes-paper-en.pdf)
  - Español: [`docs/paper/limes-paper-es.pdf`](docs/paper/limes-paper-es.pdf)
- **Formal Specifications & ADRs:** [`docs/README.md`](docs/README.md) · [`docs/spec/`](docs/spec/) · [`docs/adr/`](docs/adr/)
- **Pre-Code Adversarial Red-Team Log (9 closed flaws):** [`docs/reviews/auditoria_adversarial_y_refinamiento.md`](docs/reviews/auditoria_adversarial_y_refinamiento.md)
- **Engineering Constitution & 10 Non-Negotiable Invariants:** [`AGENTS.md`](AGENTS.md)

---

## Monorepo Architecture

```text
limes/
├── crates/                     # Pure-Rust zero-unsafe core (Apache-2.0)
│   ├── limes-types/            # Dual Lattice (C × I × CompartmentMask), FixedI64 (10^-4), Verdict
│   ├── limes-extractors/       # RFC-5322 email, RFC-3986 URI, POSIX path, POSIX Shell AST, LinearRegex
│   ├── limes-syntax/           # LL(1) .limes lexer, parser, AST, and canonical formatter
│   ├── limes-config/           # Simplified limes.toml -> canonical .limes compiler (zero deps)
│   ├── limes-hir/              # Imports, namespaces (ns::tool), compartments, typechecking
│   ├── limes-efa/              # Extended Finite Automaton (EFA) + register bank IR
│   ├── limes-verify/           # Pure-Rust DPLL(T) static verifier (dead rules, leak witnesses)
│   ├── limes-codegen-wasm/     # Pure wasm32-unknown-unknown deterministic bytecode emitter
│   ├── limes-vault/            # CSPRNG vault, exact hydration, anti-encoding AC & secrets_auto
│   ├── limes-audit/            # BLAKE3 chain, streaming JSONL sink, Ed25519, WAL compaction & Redis RESP2
│   ├── limes-engine/           # Fuel-metered Wasmtime host, LRU+TTL sessions, GrantToken, EndorsementToken
│   └── limes-lsp/              # Language Server Protocol (diagnostics, fmt, completions, hover)
├── adapters/
│   ├── limes-mcp/              # MCP proxy (stdio + concurrent anti-Slowloris HTTP), Prometheus, Web HITL UI, PolicyWatcher
│   ├── limes-proxy-wasm/       # L7 Proxy-Wasm state machine
│   ├── limes-envoy-wasm/       # Real wasm32-unknown-unknown Envoy Proxy-Wasm v0.2.1 filter
│   └── limes-ffi/              # Zero-unsafe handle-indexed JSON-ABI engine registry
├── bindings/
│   ├── c-abi/                  # Shared library liblimes_cabi.{so,dylib,dll}
│   ├── python/                 # Native Python SDK (LangChain, OpenAI Agents, Google ADK, MCP SDK)
│   └── node/                   # TypeScript / Node.js SDK (Vercel AI SDK, MCP TS SDK)
├── cli/limes-cli/              # Monolithic binary (init, wrap, watch, fmt, verify, compile, lock, proxy, preset, config, lsp, bridge, audit)
├── scripts/install.sh          # POSIX SHA-256 verified installer
├── editors/vscode/             # VS Code extension (TextMate grammar + `limes lsp` client)
├── policies/                   # Presets (presets/), production MCP packs (packs/), std (std/), examples (examples/)
├── fuzz/                       # Structured cargo-fuzz targets (parser, shell AST, extractors, HTTP)
├── benchmarks/agentdojo/       # Reproducible AgentDojo v1.2.2 benchmark harness & 8 verified policies
├── tests/adversarial/          # E2E A1–A10, Extreme Bench X1–X16 + 50k soak & latency microbenchmark
├── demos/                      # 30s Coding-Agent Shield demo, SiliconForge web store, CLI wiretap, harness
└── docs/                       # Scientific papers (EN/ES PDFs), specs, ADRs, red-team log & vector brand assets
```

---

## Development & Quality Gates

```bash
# Formatting, strict zero-panic / zero-float Clippy, rustdoc, and all 122 Rust workspace tests (A1–A10 + X1–X16)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Python (7 tests) & Node.js (4 tests) SDK + 6 framework integration suites
cargo build --release -p limes-cabi -p limes-cli
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
node --test bindings/node/test/limes_guard.test.mjs

# Production MCP packs formal verification + 30s Coding-Agent Shield demo
just verify-packs
bash demos/coding-shield/run.sh

# Envoy Proxy-Wasm v0.2.1 filter
cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml

# Release latency microbenchmarks & Extreme Stress Bench (X1–X16 + 50,000-call soak)
cargo run --release -p limes-adversarial --example latency_bench
bash tests/adversarial/extreme.sh
```

---

## License

Core workspace crates (`limes-core`) are licensed under **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)).  
Copyright © 2026 **Manuel Neto Romero**.
