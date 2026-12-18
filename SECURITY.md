# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security` → `Advisories` → `Report a vulnerability` on [LManuXx/Limes](https://github.com/LManuXx/Limes/security/advisories)) or directly to the maintainer (**Manuel Neto Romero**).

Please include:
1. A minimal `.limes` policy (or preset name) and tool-call / HTTP / MCP payload reproducing the issue.
2. Expected verdict (`DENY` / `MASK` / `REQUIRE_APPROVAL`) vs observed behavior.
3. Version (`limes --version`) and OS/architecture.

We aim to acknowledge reports within **72 hours** and publish a verified fix plus regression test in `tests/adversarial/`.

## Threat Model & Honest Residual Boundaries

LIMES enforces **deterministic, fail-closed control-plane boundaries** at the tool/MCP/AI-gateway/SDK/mesh interface:
- **In scope:** policy evaluation bypasses, WASM ABI / fuel escapes, Dual-Lattice IFC or compartment leaks, Vault v2.5 tokenization/hydration/scrubbing leaks, extractor bypasses (RFC-5322 email, RFC-3986 URL, CIDR/DNS/redirect anti-SSRF, POSIX & Windows paths, symlink escapes, POSIX Shell AST, SQL read-only AST, PowerShell/`cmd.exe` AST, ReDoS), budget accounting/TOCTOU races, JWT/HMAC/Ed25519/signed-bundle verification bypasses, HTTP request smuggling, audit-chain forgery, and panics/DoS in parsers.
- **Explicitly outside any tool-bus monitor (documented in our whitepaper §8):**
  1. Pure text-only persuasion in natural-language LLM replies that invoke no tool call and access no vaulted secret.
  2. Secrets embedded in unstructured free text that match neither declared JSON `FieldPath` rules nor `secrets_auto` heuristics (handled conservatively via session-level confidentiality tainting).
  3. Host UI Markdown image rendering (`![leak](https://evil.example/...)`), which must be mitigated by host CSP (`img-src 'self'`).
  4. DNS-rebinding attacks occurring inside an external upstream MCP server that performs its own HTTP fetches outside `limes proxy`'s `HttpUpstream` / `post_http_json_checked` boundary.
