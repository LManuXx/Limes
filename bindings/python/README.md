# `limes-guard` — Python SDK for LIMES

In-process, sub-millisecond deterministic policy enforcement, dual-lattice IFC,
and zero-information symbolic vaulting for Python AI agents (LangGraph, OpenAI
Agents SDK, Anthropic SDK, custom tool loops).

## Quickstart

```bash
cargo build --release -p limes-cabi
PYTHONPATH=bindings/python python3 -m unittest discover -s bindings/python/tests
```

```python
from limes_guard import LimesGuard

with LimesGuard(policy_source) as guard:
    @guard.tool("shell::exec")
    def run_shell(cmd: str) -> dict:
        ...
```
