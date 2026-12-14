# `limes-guard` — Python SDK for LIMES

In-process, sub-millisecond deterministic policy enforcement, compartmentalized Dual-Lattice IFC, and zero-information symbolic proxy vaulting for Python AI agents—powered directly by `liblimes_cabi` (`ctypes`, zero external runtime dependencies).

## Built-In Framework Integrations

| Framework | Adapter | Capabilities |
| :--- | :--- | :--- |
| **Any Python Function** | `@guard.tool("ns::tool")` | Sync decorator with hydration & error scrubbing |
| **LangChain / LangGraph** | `guard_langchain_tools(guard, tools)` | Wraps `BaseTool` / `StructuredTool` (`invoke` + `ainvoke`) |
| **OpenAI Agents SDK** | `guard_openai_function_tools(guard, tools)` | Wraps async `FunctionTool.on_invoke_tool` |
| **Google ADK** | `limes_adk_callbacks(guard)` / `LimesAdkPlugin` | Drop-in `before_tool_callback` + `after_tool_callback` |
| **MCP Python SDK** | `guard_mcp_session(guard, client_session)` | In-process `ClientSession.call_tool` firewall |

## Native Library Discovery Order

`limes-guard` automatically discovers `liblimes_cabi.{so,dylib,dll}` from:
1. Explicit `library_path=...` or `LIMES_CABI_LIB` environment variable
2. Bundled wheel binary (`limes_guard/_native/`)
3. Installer home (`~/.limes/lib/`)
4. Local Cargo workspace (`target/release/` or `target/debug/`)

## Quickstart & Tests

```bash
cargo build --release -p limes-cabi
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
```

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

with LimesGuard(policy, session_id="py-agent-1") as guard:
    @guard.tool("shell::exec")
    def run_shell(cmd: str) -> dict:
        ...

    # Drop-in framework adapters:
    safe_lc = guard_langchain_tools(guard, langchain_tools)
    safe_oai = guard_openai_function_tools(guard, openai_tools)
    before_cb, after_cb = limes_adk_callbacks(guard)
    safe_mcp = guard_mcp_session(guard, mcp_session)

    # Sub-agent session isolation & signed integrity endorsement:
    guard.fork_session("py-agent-1", "py-subagent-1")
```
