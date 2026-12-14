# LIMES — Scientific Papers, Specifications & Architecture Decisions

This directory holds the formal mathematical specifications, architecture decision records (ADRs), pre-implementation adversarial audit log, brand assets, and both English and Spanish preprints of **LIMES** (*Deterministic Boundaries for Autonomous AI Agents*).

## Index

### 1. Scientific Papers (LaTeX + Compiled PDFs)
- **English Edition (15 pages, two-column academic format):**
  - Compiled PDF: [`paper/limes-paper-en.pdf`](paper/limes-paper-en.pdf)
  - Modular LaTeX sources: [`paper/en/main.tex`](paper/en/main.tex) and `paper/en/sections/01..08`
- **Spanish Edition (15 pages, two-column academic format):**
  - Compiled PDF: [`paper/limes-paper-es.pdf`](paper/limes-paper-es.pdf)
  - Modular LaTeX sources: [`paper/es/main.tex`](paper/es/main.tex) and `paper/es/sections/01..08`

### 2. Formal Specifications
- [`spec/grammar-v1.ebnf`](spec/grammar-v1.ebnf) — Complete LL(1) grammar of the `.limes` policy DSL v1.0.
- [`spec/wasm-abi-v1.md`](spec/wasm-abi-v1.md) — Hermetic `wasm32-unknown-unknown` ABI (zero WASI imports, `SessionState <= 4096 B`).
- [`spec/audit-log-schema.md`](spec/audit-log-schema.md) — Canonical RFC-8785 JCS + `BLAKE3` hash chain + `Ed25519` GDPR-safe audit format.

### 3. Architecture Decision Records (ADRs)
- [`adr/0001-split-plane-dual-lattice-and-vault.md`](adr/0001-split-plane-dual-lattice-and-vault.md)
- [`adr/0002-pure-rust-static-verifier.md`](adr/0002-pure-rust-static-verifier.md)
- [`adr/0003-efa-over-pure-dfa-in-wasm.md`](adr/0003-efa-over-pure-dfa-in-wasm.md)

### 4. Adversarial Audit & Brand Assets
- [`reviews/auditoria_adversarial_y_refinamiento.md`](reviews/auditoria_adversarial_y_refinamiento.md) — 4 red-team design cycles closing 9 subtle protocol/lattice vulnerabilities prior to code.
- [`assets/limes-logo.svg`](assets/limes-logo.svg) & [`assets/limes-icon.svg`](assets/limes-icon.svg) — Vector brand marks.

---

## 5. Engineering handoff

The operational source of truth for the next change is [`../AGENTS.md`](../AGENTS.md), section 7 (14 Dec 2026, including S1–S4 stabilization). It records how the window ring, single-use grants, MCP fail-closed proxy, shell test allowlist, `limes openai`, audit-sink denial, shadow drafts, Redis `WATCH`/`MULTI`/`EXEC` + AUTH, real-repo `limes hooks`, and loop-isolated HTTP sessions are implemented, plus the findings that remain open. Both compiled PDFs (`limes-paper-en.pdf` and `limes-paper-es.pdf`) have been regenerated with Tectonic to reflect the 14 Dec 2026 AgentDojo rerun, empirical release benchmarks, and 158/158 verified test counts.

## Reproducible Paper Compilation

Both papers compile deterministically with [Tectonic](https://tectonic-typesetting.github.io/) (or `just papers`):

```bash
cd docs/paper/en && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-en.pdf
cd docs/paper/es && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-es.pdf
```
