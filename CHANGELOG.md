# Changelog

All notable changes to **LIMES** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-15

### Added
- **Pure-Rust Zero-Unsafe Core (`crates/`):**
  - Dual-Lattice Information Flow Control ($\mathcal{L}_C \times \mathcal{L}_I \times 2^{\mathcal{K}}$) with 32-bit `CompartmentMask`, `EndorsementToken` (Ed25519), and `fork_session` sub-agent isolation.
  - Checked `FixedI64` ($10^{-4}$ scale, zero floats) and two-phase pessimistic budgets with 16-entry sliding window rings, atomic WAL compaction, orphaned-inflight TTL recovery, and pure-Rust RESP2 Redis `WATCH`/`MULTI`/`EXEC` shared budgets.
  - Canonical semantic extractors: RFC-5322/IDNA `email_domains`, RFC-3986 `url_host`/`url_scheme`, lexical POSIX `path_within`, ReDoS-immune Thompson NFA/DFA `LinearRegex`, and a pure-Rust POSIX Shell AST (`shell_commands_in`, `shell_no_subshell`, `shell_no_network`, `shell_paths_within`).
  - `.limes` LL(1) DSL + simplified `limes.toml` compiler + LSP server (`limes lsp`) + VS Code extension (`editors/vscode`).
  - Pure-Rust DPLL($\mathcal{T}$) static verifier (`limes verify`, zero C++/Z3) emitting concrete JSON counterexample traces.
  - Hermetic `wasm32-unknown-unknown` bytecode emitter (`policy.wasm = 3,216 B`, `0` WASI imports, `SessionState = 344 B`, fuel-metered via `wasmtime`) plus interpreted execution mode (`--runtime interpreter`).
  - Zero-Information Proxy Vault v2 (`$LIMES:<TAG>:<16-hex>$`), exact-scalar hydration, integer-only `secrets_auto`, and $O(n)$ anti-encoding Aho–Corasick scrubbing (raw, stripped, Base64/URL, hex, percent-encoded, invisible Unicode separators, and numeric PANs).
  - Tamper-evident RFC-8785 JCS + `BLAKE3` hash-chained + `Ed25519` signed audit log with bounded-RAM streaming JSONL sink and fail-closed sink-write enforcement.
- **Gateways, Mesh & CLI (`adapters/`, `cli/`):**
  - MCP Firewall (`limes proxy`) supporting `stdio` and anti-Slowloris concurrent Streamable HTTP (SSE, `Mcp-Session-Id` isolation, EdDSA JWT auth, `limes.lock` SHA-256 schema pinning, multi-upstream routing, `--watch-policy` SHA-256 hot-reload, Prometheus `/metrics`, loopback CSRF-protected Web HITL Console, TTY & HMAC-SHA256 webhook HITL).
  - Developer onboarding & operations CLI: `limes init`, `limes wrap` (stdio + `http://`), `limes unwrap`, `limes hooks` (auto-scoped Cursor & Claude Code hooks), `limes doctor`, `limes guard` (`--root` + actionable `remediation_hint`), `limes openai` (OpenAI chat tool-call filter), and `limes watch`.
  - Standalone Envoy Proxy-Wasm v0.2.1 filter (`wasm32-unknown-unknown`, `0` WASI imports).
- **SDKs & Production Packs (`bindings/`, `policies/`):**
  - Zero-dependency Python SDK (`limes-guard`) with drop-in adapters for LangChain/LangGraph, OpenAI Agents SDK, Google ADK, and MCP Python SDK.
  - Zero-dependency TypeScript/Node.js SDK (`@limes-guard/sdk`) with drop-in adapters for Vercel AI SDK and MCP TypeScript SDK.
  - 4 formally verified MCP packs (`github_mcp`, `postgres_readonly_safe`, `slack_mcp`, `stripe_payments`) and 3 built-in presets (`coding-safe`, `readonly-research`, `pii-guard`).
- **Verification, Benchmarks & Launch Site:**
  - 159/159 automated tests (Rust workspace, Envoy, Python, Node.js), `A1–A10` + `X1–X16` extreme stress & 50,000-call soak (`0` fail-opens), 4 `cargo-fuzz` targets, reproducible AgentDojo v1.2.2 & SiliconForge harnesses, bilingual EN/ES LaTeX papers, and GitHub Pages frontend (`site/`).
