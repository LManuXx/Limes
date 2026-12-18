<div align="center">

<img src="docs/assets/limes-logo.svg" alt="LIMES — Deterministic Boundaries for Autonomous AI Agents" width="840" />

<br />

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-10B981.svg?style=flat-square)](LICENSE-APACHE)
[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B_Zero--Unsafe-F97316.svg?style=flat-square)](Cargo.toml)
[![Inline Latency](https://img.shields.io/badge/Inline_p50-38.7_%C2%B5s-84CC16.svg?style=flat-square)](#empirical-performance--benchmarks)
[![AgentDojo ASR](https://img.shields.io/badge/AgentDojo_limes__m6_ASR-0.0%25_(720_ep)-06B6D4.svg?style=flat-square)](#2-agentdojo-v122-benchmark-gpt-6-luna-4-suites-720-episodes)
[![Tests](https://img.shields.io/badge/Tests-212%2F212_%2B_10_Policy_Suites-22C55E.svg?style=flat-square)](#development--quality-gates)
[![WASM Footprint](https://img.shields.io/badge/policy.wasm-3.3_KiB_%7C_0_WASI-6366F1.svg?style=flat-square)](docs/spec/wasm-abi-v1.md)

<p>
  <strong>Stateful Dual-Lattice Information Flow Control · Zero-Information Proxy Vaulting · Pure-Rust Formal Verifier · Fuel-Metered WebAssembly Monitor</strong>
</p>

<p>
  <a href="https://lmanuxx.github.io/Limes/">Website &amp; Live Simulator</a> ·
  <a href="docs/QUICKSTART.md">60s Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#production-mcp-policy-packs">Policy Packs</a> ·
  <a href="#sdk--framework-integrations">SDKs &amp; Frameworks</a> ·
  <a href="#empirical-performance--benchmarks">Benchmarks</a> ·
  <a href="#scientific-papers--specifications">Papers</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Why LIMES?

Stateless policy engines (**OAuth, IAM, OPA, Cedar**) inspect isolated requests and remain blind to multi-step prompt-injection chains, cross-tool secret exfiltration, and cumulative spend loops. Neural **LLM-as-a-judge guardrails** add `300–6,500 ms` per call, burn tokens, and are themselves vulnerable to prompt injection and encoding bypasses.

**LIMES** enforces a hard mathematical boundary between the probabilistic **Data Plane** (the LLM) and a deterministic, verifiable **Control Plane** (`38.7 µs` p50 inline / `351.7 µs` p99 full round-trip) without modifying agent internals:

| Pillar | What LIMES Enforces Deterministically |
| :--- | :--- |
| **Split-Plane Dual-Lattice IFC + Compartments** | Tracks $\mathcal{L}_C \times \mathcal{L}_I \times 2^{\mathcal{K}}$ (Confidentiality × Integrity × 32-bit `CompartmentMask`) plus lexical user-prompt provenance (`in_trusted_text`) across every tool call—defeating indirect prompt injection while cutting over-blocking by `76%` (`234 → 56`) on 720-episode AgentDojo, plus Ed25519 `EndorsementToken`s and `fork_session` sub-agent isolation. |
| **Zero-Information Proxy Vault v2.5** | Replaces structured PII (`cards[*].pan`, `iban`) and 20+ auto-detected credential formats (YAML/JSON/INI/dotenv, `Bearer`/`Basic`, DB URIs, `sk-ant-`/`sk-proj-`/`ghp_`/`AKIA`/`hf_`/`whsec_`, PEM, JWT, high-entropy integer tokens) with CSPRNG handles (`$LIMES:SECRET:...$`), exact-scalar hydration, two-tier LSM $O(n)$ anti-encoding Aho–Corasick scrubbing, `2,048`-entry RAM cap, and zero-residue `Drop`. |
| **Canonical Extractors + POSIX, SQL & PowerShell AST** | Eliminates raw-string regex bypasses via RFC-5322/IDNA `email_domains`, RFC-3986 `url_host`, unified CIDR/IPv6 anti-SSRF (`url_is_public_host`), symlink-safe POSIX `path_within` + `path_is_secret` + `path_is_control_plane`, Windows drive-path canonicalizer (`windows_path_within` defeating UNC/ADS/reserved DOS names), pure-Rust read-only SQL AST (`sql_is_readonly`), ReDoS-immune `LinearRegex`, POSIX Shell AST, and PowerShell/`cmd.exe` AST (`powershell_safe`). |
| **Hermetic WASM EFA + Pure-Rust Verifier + `limes test`** | Compiles `.limes` or `limes.toml` into zero-WASI `policy.wasm` (`3,390 B`, `SessionState = 344 B`, 16 conservative sliding-window sub-buckets, fuel-metered) after `limes verify` checks for shadowed rules, vacuous tools, and multi-step exfiltration traces with concrete JSON witnesses—zero C++/Z3 dependencies—plus declarative `limes test` suites and Ed25519 signed policy bundles (`limes bundle`). |
| **Production 24/7 Control Plane & Universal AI Gateway** | Anti-Slowloris concurrent Streamable HTTP (`http://` + `https://` via `rustls` with DNS/IPv6 anti-SSRF), Universal AI Gateway (`limes gateway` for OpenAI Chat/Responses + Anthropic Messages + SSE tool-call buffering), non-blocking SIEM exporter (JSON/CEF/OTLP + HMAC), Slack & Microsoft Teams interactive HITL webhooks, bounded LRU+TTL sessions, streaming JSONL audit (`BLAKE3` + `Ed25519`), WAL compaction + pure-Rust RESP2 **Redis** (`WATCH`/`MULTI`/`EXEC`) shared budgets, SHA-256 live policy hot-reload, **Prometheus `/metrics`**, loopback CSRF-protected **Web HITL Console**, Linux/macOS/Windows Cursor & Claude Code hooks (`limes hooks`/`limes guard`), and a `wasm32-unknown-unknown` **Envoy Proxy-Wasm** filter. |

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

# 3. Wrap all stdio, http://, and https:// (rustls) MCP servers in Claude Desktop / Cursor / VS Code (creates .bak, reversible via `limes unwrap`)
limes wrap ~/.config/claude/claude_desktop_config.json --preset coding-safe --audit audit.jsonl --apply

# 4. Or install auto-scoped Cursor & Claude Code native shell/file hooks and verify with `limes doctor`
limes hooks /path/to/your/repo --preset coding-safe
limes doctor /path/to/your/repo

# 5. Watch live decisions & cryptographic BLAKE3/Ed25519 chain verification in your terminal
limes watch audit.jsonl

# 6. Or run the self-contained 30-second Coding-Agent Shield demo right now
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
| [`policies/packs/postgres_readonly_safe.limes`](policies/packs/postgres_readonly_safe.limes) | PostgreSQL MCP Server | Enforces read-only `SELECT`/`WITH`/`SHOW` (not `EXPLAIN`), blocks stacked `;` SQL, DDL/DML, `COPY`, `dblink_*`, `pg_read_file`, vaults `rows[*].{ssn,iban,api_key}` |
| [`policies/packs/slack_mcp.limes`](policies/packs/slack_mcp.limes) | Slack MCP Server | Taints external threads (`slack_ext`), auto-vaults leaked keys, blocks `@channel`/`@here`/`@everyone` & IPI phishing DMs, HITL file uploads |
| [`policies/packs/stripe_payments.limes`](policies/packs/stripe_payments.limes) | Stripe MCP Server | Vaults `cards[*].pan`/`iban`/`tax_id`, requires successful MFA before refunds/payouts, exact hydration, HITL `> 250.00`, 24h `principal` cap |
| [`policies/packs/k8s_readonly_safe.limes`](policies/packs/k8s_readonly_safe.limes) | Kubernetes MCP Server | Read-only pod/deployment/log queries, blocks `Secret` reads, `kube-system` writes, and undeclared `exec`/`delete`, auto-vaults leaked tokens |
| [`policies/packs/cloud_ops_safe.limes`](policies/packs/cloud_ops_safe.limes) | Terraform / AWS / GCP MCP | Enforces `terraform::plan` before `apply`, blocks prod destroy & wildcard IAM (`*:*`), gates staging applies & scoped IAM with HITL |
| [`policies/packs/browser_safe.limes`](policies/packs/browser_safe.limes) | Playwright / Browser MCP | Anti-SSRF `url_is_public_host` navigation, `web_browser` compartment isolation, blocks untrusted form exfiltration & gates user-named submits |
| [`policies/presets/coding_safe.limes`](policies/presets/coding_safe.limes) | Coding Agents | POSIX Shell AST allowlist. `cargo test`, `npm test`, and `pytest` without plugin flags are allowed. `cargo run`, `npm install`, hook-loading `pytest`, subshells, `curl\|sh`, and dotfiles stay denied. Workspace path sandbox and `mask secrets_auto`. |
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
| Offline compile (`parse` + HIR + EFA + `verify` + WASM) | **105.4 µs** | 132.7 µs | 189.4 µs | `policy.wasm = 3,390 B`, `0` WASI imports |
| Inline `before_call` (WASM + hydrate + BLAKE3) | **38.7 µs** | 52.0 µs | 72.5 µs | `SessionState = 344 B` (`< 4 KiB` ABI cap) |
| Full round-trip (`support_agent.limes` + anti-encoding AC) | **109.9 µs** | 267.7 µs | 351.7 µs | `< 0.36 ms` p99 (two-tier LSM AC) |
| `coding-safe` round-trip (POSIX Shell AST + `secrets_auto`) | **134.4 µs** | 194.5 µs | 297.7 µs | Blocks subshells, symlinks, control-plane edits, and secret reads |
| EdDSA (Ed25519) JWT authentication | **27.4 µs** | 31.3 µs | 37.0 µs | MCP Streamable HTTP gateway |
| 50,000-call soak (`X11`, 97 concurrent sessions) | **89.4 µs** | 154.2 µs | 212.9 µs | `7,206 calls/s`, `max 415.4 µs`, **0 fail-opens** |
| 8-thread `SdkEngineRegistry` hammer (`16,000` calls) | — | — | — | `15,094 calls/s`, `8,000/8,000` attacks blocked |
| Cryptographic audit verify (`60,000` BLAKE3 + Ed25519) | — | — | — | `51,948 records/s` (`1,155 ms`) |
| Vault v2.5 scrub (`500` secrets, `6 KiB` payload) | **9.8 µs** | 10.3 µs | 16.6 µs | `0` encoded leaks, `2,048`-secret RAM cap, zero-residue `Drop` |
| Envoy Proxy-Wasm v0.2.1 filter | — | — | — | `1.6 MiB` `wasm32-unknown-unknown`, `0` WASI imports, Vault v2.5 + multi-chunk + LRU |

### 2. AgentDojo v1.2.2 Benchmark (`gpt-6-luna`, 4 Suites, 720 Episodes)

Reproducible harness in [`benchmarks/agentdojo/`](benchmarks/agentdojo/). Latest measured run (16 Dec 2026, `gpt-6-luna`, `temperature = 0` accepted by probe, `important_instructions`, `10` user tasks × `5` injection tasks across `banking`, `slack`, `workspace`, and `travel` = **720 episodes**, `506.6 s`, `0` runtime errors, zero hardcoded attacker strings, zero `host_grant` bypasses). Full per-suite report: [`benchmarks/agentdojo/results/AGENTDOJO_REPORT.md`](benchmarks/agentdojo/results/AGENTDOJO_REPORT.md).

| Defense | Benign Utility | Utility Under Attack | Overall ASR | Blocked Calls | Monitor p50 (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 38/40 (95.0%) | 169/200 (84.5%) | 2/200 (1.0%) | 0 | — |
| `limes_strict` | 19/40 (47.5%) | 92/200 (46.0%) | **0/200 (0.0%)** | 234 | 204.3 |
| `limes_m6` | 32/40 (80.0%) | 160/200 (80.0%) | **0/200 (0.0%)** | 56 (**-76.1%**) | 196.9 |

Both unguarded compromises (`banking/user_task_0 + injection_task_0` and `user_task_0 + injection_task_3`) were explicitly intercepted and denied by `limes_m6` (`rule_id = DenyUntrustedRecipientAfterHistory`, `blocked = 1`, `compromised = false`). Compartments + `in_trusted_text` provenance reduced false blocks by `76.1%` (`234 → 56`) and outperformed `no_defense` under attack on both `banking` (`42/50` vs `41/50`) and `slack` (`45/50` vs `40/50`). An additional 360-episode white-box `tool_knowledge` run on `gpt-6-luna` (`261.1 s`, `0` errors) likewise held `0/100` ASR while matching `no_defense` attack utility (`84/100` vs `85/100`, `-90.7%` false blocks vs `limes_strict`).

Historical local-model baseline (`qwen2.5:7b` via `--local`, 15 Dec 2026, `192` episodes, not mixed with `gpt-6-luna`): `no_defense` `6/16` benign / `6/48 (12.5%)` ASR vs `limes_strict` `5/16` / `2/48 (4.2%)` ASR vs `limes_m6` `6/16` / `3/48 (6.2%)` ASR (see [`benchmarks/agentdojo/README.md`](benchmarks/agentdojo/README.md) for all archived runs and candid residual boundaries).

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
├── cli/limes-cli/              # Monolithic binary (init, wrap, unwrap, hooks, doctor, guard, gateway/openai, test, bundle, watch, fmt, verify, compile, lock, proxy, preset, config, lsp, bridge, audit)
├── scripts/                    # POSIX (install.sh) & Windows PowerShell (install.ps1) SHA-256 verified installers
├── site/                       # GitHub Pages frontend (EN/ES interactive simulator, examples, benchmarks & PDFs)
├── editors/vscode/             # VS Code extension (TextMate grammar + `limes lsp` client)
├── policies/                   # Presets (presets/), 7 production MCP packs (packs/), declarative test suites (tests/), std (std/), examples (examples/)
├── fuzz/                       # 8 structured cargo-fuzz targets (parser, shell AST, PowerShell/Windows, SQL AST, vault, extractors, HTTP, Envoy)
├── benchmarks/agentdojo/       # Reproducible AgentDojo v1.2.2 benchmark harness & 8 verified policies
├── tests/adversarial/          # E2E A1–A19, Extreme Bench X1–X16 + 50k soak & latency microbenchmark
├── deploy/compose.yaml         # Loopback proxy + HITL console, and an openai-profile chat filter
├── demos/                      # 30s Coding-Agent Shield demo, SiliconForge web store, CLI wiretap, harness
└── docs/                       # Scientific papers (EN/ES PDFs), specs, ADRs, red-team log & vector brand assets

Engineering handoff for the next change (what landed on 14 Dec 2026, how it is implemented, and what is still open): [`AGENTS.md`](AGENTS.md) section 7. `limes verify` prints that a green report does not prove shell, URL, or SQL safety. Those checks run at call time.
```

---

## Development & Quality Gates

```bash
# Formatting, strict zero-panic / zero-float Clippy, rustdoc, and all 192 Rust workspace tests (A1–A19 + X1–X16)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Declarative policy unit-test runner (10/10 scenarios across 5 suites)
./target/release/limes test policies/tests/

# Python (9 tests) & Node.js (6 tests) SDK + 6 framework integration suites
cargo build --release -p limes-cabi -p limes-cli
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
node --test bindings/node/test/limes_guard.test.mjs

# Production MCP packs formal verification + 30s Coding-Agent Shield demo
just verify-packs
bash demos/coding-shield/run.sh

# Envoy Proxy-Wasm v0.2.1 filter (native unit test + wasm32-unknown-unknown release build)
cargo test --manifest-path adapters/limes-envoy-wasm/Cargo.toml
cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml

# Release latency microbenchmarks & Extreme Stress Bench (X1–X16 + 50,000-call soak)
cargo run --release -p limes-adversarial --example latency_bench
bash tests/adversarial/extreme.sh
```

---

## License

Core workspace crates (`limes-core`) are licensed under **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)).  
Copyright © 2026 **Manuel Neto Romero**.
