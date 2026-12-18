import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

export class LimesPolicyDeniedError extends Error {
  constructor(outcome) {
    const msg =
      outcome?.violation?.policy_message ?? outcome?.error ?? "denied by LIMES policy";
    super(`LIMES ${outcome?.verdict ?? "DENY"}: ${msg}`);
    this.name = "LimesPolicyDeniedError";
    this.outcome = outcome;
  }
}

function discoverBinary(explicit) {
  const candidates = [];
  if (explicit) candidates.push(explicit);
  if (process.env.LIMES_BIN) candidates.push(process.env.LIMES_BIN);
  const here = dirname(fileURLToPath(import.meta.url));
  const pkgRoot = resolve(here, "..");
  const repoRoot = resolve(here, "..", "..", "..");
  const exe = process.platform === "win32" ? "limes.exe" : "limes";
  candidates.push(resolve(pkgRoot, "bin", exe));
  candidates.push(resolve(homedir(), ".limes", "bin", exe));
  candidates.push(resolve(repoRoot, "target", "release", exe));
  candidates.push(resolve(repoRoot, "target", "debug", exe));
  for (const cand of candidates) {
    if (existsSync(cand)) return cand;
  }
  return exe;
}

function encodeTarget(target) {
  const sep = target.indexOf("::");
  if (sep >= 0) {
    const ns = target.slice(0, sep);
    const local = target.slice(sep + 2);
    return {
      namespace: ns,
      name: local === "*" ? "Wildcard" : { Exact: local },
    };
  }
  return { namespace: null, name: { Exact: target } };
}

export class LimesGuard {
  constructor(child, rl, handle, verifyingKeyHex, sessionId, principalId) {
    this.child = child;
    this.rl = rl;
    this.handle = handle;
    this.verifyingKeyHex = verifyingKeyHex;
    this.sessionId = sessionId;
    this.principalId = principalId;
    this.sequence = 0;
    this.closed = false;
    this.chain = Promise.resolve();
    this.pending = [];
    this.rl.on("line", (line) => {
      const resolver = this.pending.shift();
      if (resolver) resolver(line);
    });
  }

  static async create(policySource, opts = {}) {
    const bin = discoverBinary(opts.limesBinary);
    const child = spawn(bin, ["bridge"], { stdio: ["pipe", "pipe", "pipe"] });
    const rl = createInterface({ input: child.stdout });
    const config = { policy_source: policySource };
    if (opts.signingKeyHex) config.signing_key_hex = opts.signingKeyHex;
    if (opts.walPath) config.wal_path = opts.walPath;

    const created = await new Promise((resolvePromise, reject) => {
      const onLine = (line) => {
        rl.off("line", onLine);
        try {
          resolvePromise(JSON.parse(line));
        } catch (err) {
          reject(err);
        }
      };
      rl.on("line", onLine);
      child.once("error", reject);
      child.stdin.write(`${JSON.stringify({ op: "create_engine", payload: config })}\n`);
    });

    if (!created.ok || typeof created.handle !== "number") {
      child.kill();
      throw new Error(String(created.error ?? "failed to create LIMES engine"));
    }

    return new LimesGuard(
      child,
      rl,
      created.handle,
      String(created.verifying_key_hex ?? ""),
      opts.sessionId ?? "node-session-1",
      opts.principalId ?? "user:local",
    );
  }

  send(req) {
    const task = this.chain.then(
      () =>
        new Promise((resolvePromise) => {
          if (this.closed) {
            resolvePromise({
              ok: false,
              verdict: "DENY",
              triggered_rules: ["EngineClosed"],
              payload: null,
              receipt: { reservations: [] },
              error: "LimesGuard is closed",
            });
            return;
          }
          const timer = setTimeout(() => {
            resolvePromise({
              ok: false,
              verdict: "DENY",
              triggered_rules: ["BridgeTimeout"],
              payload: null,
              receipt: { reservations: [] },
              error: "limes bridge timed out",
            });
          }, 5000);
          this.pending.push((line) => {
            clearTimeout(timer);
            try {
              resolvePromise(JSON.parse(line));
            } catch {
              resolvePromise({
                ok: false,
                verdict: "DENY",
                triggered_rules: ["BridgeMalformedJson"],
                payload: null,
                receipt: { reservations: [] },
                error: "malformed bridge JSON",
              });
            }
          });
          this.child.stdin.write(`${JSON.stringify(req)}\n`);
        }),
    );
    this.chain = task.catch(() => undefined);
    return task;
  }

  async evaluateCall(target, args, opts = {}) {
    this.sequence += 1;
    const envelope = {
      session_id: opts.sessionId ?? this.sessionId,
      principal_id: opts.principalId ?? this.principalId,
      sequence_no: this.sequence,
      timestamp_ms: opts.timestampMs ?? Date.now(),
      kind: opts.kind ?? "tool",
      target: encodeTarget(target),
      phase: "before_call",
      payload: args,
      is_error: false,
    };
    if (typeof opts.trustedText === "string" && opts.trustedText.length > 0) {
      envelope.trusted_text = opts.trustedText.slice(0, 16384);
    }
    return this.send({
      op: "evaluate_call",
      handle: this.handle,
      payload: envelope,
    });
  }

  async evaluateResponse(target, payload, receipt, opts = {}) {
    return this.send({
      op: "evaluate_response",
      handle: this.handle,
      payload: {
        envelope: {
          session_id: opts.sessionId ?? this.sessionId,
          principal_id: opts.principalId ?? this.principalId,
          sequence_no: this.sequence,
          timestamp_ms: opts.timestampMs ?? Date.now(),
          kind: opts.kind ?? "tool",
          target: encodeTarget(target),
          phase: "after_call",
          payload,
          is_error: opts.isError ?? false,
        },
        receipt,
      },
    });
  }

  async forkSession(parentSessionId, childSessionId) {
    return this.send({
      op: "fork_session",
      handle: this.handle,
      payload: {
        parent_session_id: parentSessionId,
        child_session_id: childSessionId,
      },
    });
  }

  async endorseSession(opts) {
    return this.send({
      op: "endorse_session",
      handle: this.handle,
      payload: {
        session_id: opts.sessionId,
        principal_id: opts.principalId ?? this.principalId,
        sequence_no: opts.sequenceNo,
        target_integrity: opts.targetIntegrity,
        clear_compartments: opts.clearCompartments ?? 0,
        reason: opts.reason,
        timestamp_ms: opts.timestampMs ?? Date.now(),
        signature_hex: opts.signatureHex,
      },
    });
  }

  async exportAuditRecords() {
    return this.send({
      op: "export_audit_records",
      handle: this.handle,
    });
  }

  wrapTool(target, fn) {
    return async (args) => {
      const before = await this.evaluateCall(target, args);
      if (!before.ok || (before.verdict !== "ALLOW" && before.verdict !== "MASK")) {
        throw new LimesPolicyDeniedError(before);
      }
      const hydrated =
        before.payload && typeof before.payload === "object" ? before.payload : args;
      let result;
      try {
        result = await fn(hydrated);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const afterErr = await this.evaluateResponse(target, { error: message }, before.receipt, {
          isError: true,
        });
        if (!afterErr.ok || (afterErr.verdict !== "ALLOW" && afterErr.verdict !== "MASK")) {
          throw new LimesPolicyDeniedError(afterErr);
        }
        const scrubbed =
          afterErr.payload && typeof afterErr.payload === "object" && "error" in afterErr.payload
            ? String(afterErr.payload.error)
            : "tool execution failed";
        throw new Error(scrubbed);
      }
      const after = await this.evaluateResponse(target, result, before.receipt, {
        isError: false,
      });
      if (!after.ok || (after.verdict !== "ALLOW" && after.verdict !== "MASK")) {
        throw new LimesPolicyDeniedError(after);
      }
      return after.payload;
    };
  }

  async close() {
    if (this.closed) return;
    await this.send({ op: "destroy_engine", handle: this.handle });
    this.closed = true;
    this.rl.close();
    this.child.stdin.end();
    this.child.kill();
  }
}

function resolveTarget(name, opts) {
  if (opts?.nameMap && name in opts.nameMap) {
    return opts.nameMap[name];
  }
  if (name.includes("::") || !opts?.namespace) {
    return name;
  }
  return `${opts.namespace}::${name}`;
}

export function wrapVercelAiTools(guard, tools, opts) {
  const out = {};
  for (const [key, def] of Object.entries(tools)) {
    if (!def || typeof def.execute !== "function") {
      continue;
    }
    const target = resolveTarget(key, opts);
    const origExec = def.execute;
    out[key] = {
      ...def,
      execute: async (args, execOpts) => {
        const before = await guard.evaluateCall(target, args ?? {});
        if (!before.ok || (before.verdict !== "ALLOW" && before.verdict !== "MASK")) {
          throw new LimesPolicyDeniedError(before);
        }
        const hydrated =
          before.payload && typeof before.payload === "object" ? before.payload : args;
        let result;
        try {
          result = await origExec(hydrated, execOpts);
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const afterErr = await guard.evaluateResponse(target, { error: message }, before.receipt, {
            isError: true,
          });
          if (!afterErr.ok || (afterErr.verdict !== "ALLOW" && afterErr.verdict !== "MASK")) {
            throw new LimesPolicyDeniedError(afterErr);
          }
          const scrubbed =
            afterErr.payload && typeof afterErr.payload === "object" && "error" in afterErr.payload
              ? String(afterErr.payload.error)
              : "tool execution failed";
          throw new Error(scrubbed);
        }
        const after = await guard.evaluateResponse(target, result, before.receipt, {
          isError: false,
        });
        if (!after.ok || (after.verdict !== "ALLOW" && after.verdict !== "MASK")) {
          throw new LimesPolicyDeniedError(after);
        }
        return after.payload;
      },
    };
  }
  return out;
}

export function wrapMcpToolHandler(guard, handler, opts) {
  const throwOnDeny = opts?.throwOnDeny ?? true;
  return async (name, args) => {
    const target = resolveTarget(name, opts);
    const before = await guard.evaluateCall(target, args ?? {});
    if (!before.ok || (before.verdict !== "ALLOW" && before.verdict !== "MASK")) {
      if (throwOnDeny) {
        throw new LimesPolicyDeniedError(before);
      }
      return {
        isError: true,
        verdict: before.verdict,
        violation: before.violation,
      };
    }
    const hydrated =
      before.payload && typeof before.payload === "object" ? before.payload : args;
    let result;
    try {
      result = await handler(name, hydrated);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const afterErr = await guard.evaluateResponse(target, { error: message }, before.receipt, {
        isError: true,
      });
      if (!afterErr.ok || (afterErr.verdict !== "ALLOW" && afterErr.verdict !== "MASK")) {
        if (throwOnDeny) {
          throw new LimesPolicyDeniedError(afterErr);
        }
        return {
          isError: true,
          verdict: afterErr.verdict,
          violation: afterErr.violation,
        };
      }
      const scrubbed =
        afterErr.payload && typeof afterErr.payload === "object" && "error" in afterErr.payload
          ? String(afterErr.payload.error)
          : "tool execution failed";
      throw new Error(scrubbed);
    }
    const isError = Boolean(result && typeof result === "object" && result.isError);
    const after = await guard.evaluateResponse(target, result, before.receipt, { isError });
    if (!after.ok || (after.verdict !== "ALLOW" && after.verdict !== "MASK")) {
      if (throwOnDeny) {
        throw new LimesPolicyDeniedError(after);
      }
      return {
        isError: true,
        verdict: after.verdict,
        violation: after.violation,
      };
    }
    return after.payload;
  };
}
