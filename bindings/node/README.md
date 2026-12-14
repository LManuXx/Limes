# `@limes-guard/sdk` — TypeScript / Node.js SDK for LIMES

Zero-dependency TypeScript/ESM SDK driving the native `limes bridge` WebAssembly reference monitor for Node.js agents, **Vercel AI SDK**, and **`@modelcontextprotocol/sdk`** clients.

## Built-In Framework Integrations

| Framework | Adapter | Capabilities |
| :--- | :--- | :--- |
| **Any Async/Sync Function** | `guard.wrapTool(target, fn)` | Hydration, vault masking, reverse Aho–Corasick error scrubbing |
| **Vercel AI SDK** | `wrapVercelAiTools(guard, tools, opts)` | Guards every `execute(args, options)` in a tool map |
| **MCP TypeScript SDK** | `wrapMcpToolHandler(guard, handler, opts)` | Wraps `tools/call` handlers (throw or structured `isError`) |
| **Session Controls** | `forkSession`, `endorseSession`, `exportAuditRecords` | Sub-agent isolation, signed integrity endorsement, audit export |

## Binary Discovery Order

`@limes-guard/sdk` locates `limes` automatically via:
1. Explicit `{ limesBinary }` option or `LIMES_BIN` environment variable
2. Packaged binary (`bin/limes`)
3. Installer home (`~/.limes/bin/limes`)
4. Local Cargo build (`target/release/limes` or `target/debug/limes`) or `PATH`

## Quickstart & Tests

```bash
cargo build --release -p limes-cli
node --test bindings/node/test/limes_guard.test.mjs
```

```ts
import { readFileSync } from "node:fs";
import { LimesGuard, wrapVercelAiTools, wrapMcpToolHandler } from "@limes-guard/sdk";

const policy = readFileSync("policies/presets/coding_safe.limes", "utf8");
const guard = await LimesGuard.create(policy, { sessionId: "ts-1" });

const safeShell = guard.wrapTool("shell::exec", async ({ cmd }) => ({ stdout: cmd }));
const safeVercelTools = wrapVercelAiTools(guard, myVercelTools, {
  nameMap: { read: "fs::read", exec: "shell::exec" },
});
const safeMcpCall = wrapMcpToolHandler(guard, rawMcpCallTool, { namespace: "fs" });

await guard.close();
```
