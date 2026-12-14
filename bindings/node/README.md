# `@limes-guard/sdk` — TypeScript / Node.js SDK for LIMES

Zero-dependency TypeScript/ESM SDK driving the native `limes bridge` WASM
reference monitor for Node.js agents and `@modelcontextprotocol/sdk` clients.

## Quickstart

```bash
cargo build --release -p limes-cli
node --test bindings/node/test/limes_guard.test.mjs
```

```ts
import { LimesGuard } from "@limes-guard/sdk";

const guard = await LimesGuard.create(policySource, { sessionId: "ts-1" });
const safeShell = guard.wrapTool("shell::exec", async ({ cmd }) => ({ stdout: cmd }));
await guard.close();
```
