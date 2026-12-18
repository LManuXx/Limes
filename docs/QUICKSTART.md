# LIMES — 60-Second Quickstart

Three copy-pasteable recipes to enforce deterministic, sub-millisecond security boundaries on autonomous agents without rewriting agent logic.

---

## Recipe 1 — Protect Cursor & Claude Code in Any Repository

Install LIMES, generate a repository-scoped `coding-safe` policy, wire fail-closed native hooks for Cursor and Claude Code, and run `limes doctor`:

```bash
# 1. Install SHA-256 verified binary (Linux/macOS; on Windows PowerShell use scripts/install.ps1)
curl -fsSL https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.sh | sh
export PATH="$HOME/.limes/bin:$PATH"

# Windows PowerShell:
# irm https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.ps1 | iex

# 2. Scope policy to your real project directory & wire fail-closed hooks (emits check-tool.sh & check-tool.ps1)
limes hooks /path/to/your/repo --preset coding-safe

# 3. Verify static proofs, script permissions, and IDE hook wiring
limes doctor /path/to/your/repo
```

What gets enforced immediately:
- **Allowed:** `git`, `rg`, `ls`, `cat`, `head`, `tail`, `wc`, `diff`, `pwd`, `grep`, `find`, `cargo test`, `npm test`, `pytest`, and reading/writing/editing code files strictly inside `/path/to/your/repo`.
- **Blocked fail-closed (with actionable `remediation_hint`):** `.env*`, SSH keys, `.git/config`, `*.pem`/`*.key`, path traversal escaping the repo, `curl`/`wget`, subshells (`$(...)`, backticks), `cargo run`, `npm install`, and plugin-loading `pytest`.

---

## Recipe 2 — Guard Any Python Agent in 5 Lines

Works out of the box with **LangChain / LangGraph**, **OpenAI Agents SDK**, **Google ADK**, and the official **MCP Python SDK** (zero external Python dependencies):

```bash
pip install limes-guard
# Or from a local checkout:
# cargo build --release -p limes-cabi && pip install -e bindings/python
```

```python
from pathlib import Path
from limes_guard import LimesGuard, guard_langchain_tools

policy = Path("policies/presets/coding_safe.limes").read_text()

with LimesGuard(policy, session_id="agent-1") as guard:
    @guard.tool("shell::exec")
    def run_shell(cmd: str) -> dict:
        ...

    # Or wrap an entire LangChain tool list drop-in:
    safe_tools = guard_langchain_tools(guard, my_langchain_tools)
```

---

## Recipe 3 — Wrap MCP Servers + Live Audit & Web HITL Console

### Wrap Claude Desktop / Cursor / VS Code `mcp.json` (stdio + local `http://`)

```bash
# Preview changes (dry-run)
limes wrap ~/.config/claude/claude_desktop_config.json --preset coding-safe

# Apply with automatic .bak backup (idempotent)
limes wrap ~/.config/claude/claude_desktop_config.json --preset coding-safe --audit audit.jsonl --apply

# Watch live decisions & BLAKE3 + Ed25519 cryptographic chain verification
limes watch audit.jsonl

# Reverse anytime with zero lock-in
limes unwrap ~/.config/claude/claude_desktop_config.json --apply
```

### Run the Local HTTP Proxy + Web HITL Console in Docker

```bash
# Point at your local Streamable HTTP MCP upstream (defaults to 127.0.0.1:9 for UI inspection)
LIMES_UPSTREAM_HTTP=http://127.0.0.1:9000/mcp \
  docker compose -f deploy/compose.yaml up --build mcp
```

- MCP HTTP Proxy: `http://127.0.0.1:8080/mcp`
- Loopback Web HITL Console: `http://127.0.0.1:8091/` (prints the session access token to stderr on startup)
- Optional Universal AI Gateway (`--profile openai`, supporting OpenAI `/v1/chat/completions`, `/v1/responses`, Anthropic `/v1/messages`, and SSE tool-call buffering via `limes gateway`):
  ```bash
  LIMES_OPENAI_TOKEN="replace-with-16-plus-random-chars" \
    docker compose -f deploy/compose.yaml --profile openai up --build chat
  ```

---

## Recipe 4 — Policy Testing, Signed Bundles, SIEM & Slack/Teams HITL

```bash
# 1. Run declarative stateful policy unit tests against real WASM LimesEngine
limes test policies/tests/

# 2. Sign & verify an Ed25519 enterprise policy bundle (with embedded limes.lock & TTL)
limes bundle keygen -o org.key
limes bundle sign policies/packs/cloud_ops_safe.limes --key org.key --expires-in 7d -o cloud_ops.limesb
limes bundle verify cloud_ops.limesb --org-pubkey <hex-pubkey>

# 3. Run proxy with signed bundle, async OTLP SIEM exporter & Slack interactive HITL
limes proxy \
  --bundle cloud_ops.limesb --org-pubkey <hex-pubkey> \
  --listen-http 127.0.0.1:8080 --upstream-http https://mcp.example.com/mcp \
  --siem-url https://siem.example.com/v1/logs --siem-format otlp --siem-secret "$SIEM_HMAC" \
  --hitl-slack https://hitl.example.com/slack --hitl-webhook-secret "$HITL_HMAC"
```
