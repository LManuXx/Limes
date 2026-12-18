import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, resolve } from "node:path";
import { createInterface, type Interface } from "node:readline";
import { fileURLToPath } from "node:url";

export type Verdict = "ALLOW" | "MASK" | "REQUIRE_APPROVAL" | "DENY";

export interface StructuredViolation {
  limes_decision: Verdict;
  rule_id: string;
  retryable: boolean;
  remediation_hint?: string | null;
  policy_message: string;
}

export interface ReservationReceipt {
  reservations: Array<{ slot_id: number; delta_scaled: number }>;
}

export interface LimesOutcome {
  ok: boolean;
  verdict: Verdict;
  triggered_rules: string[];
  payload: unknown;
  receipt: ReservationReceipt;
  violation?: StructuredViolation | null;
  error?: string;
}

export interface LimesGuardOptions {
  sessionId?: string;
  principalId?: string;
  signingKeyHex?: string;
  walPath?: string;
  limesBinary?: string;
}

export class LimesPolicyDeniedError extends Error {
  readonly outcome: LimesOutcome;
  constructor(outcome: LimesOutcome) {
    const msg =
      outcome.violation?.policy_message ?? outcome.error ?? "denied by LIMES policy";
    super(`LIMES ${outcome.verdict}: ${msg}`);
    this.name = "LimesPolicyDeniedError";
    this.outcome = outcome;
  }
}

function discoverBinary(explicit?: string): string {
  const candidates: string[] = [];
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

function encodeTarget(target: string): { namespace: string | null; name: { Exact: string } | "Wildcard" } {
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
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly rl: Interface;
  private readonly handle: number;
  readonly verifyingKeyHex: string;
  private readonly sessionId: string;
  private readonly principalId: string;
  private sequence = 0;
  private closed = false;
  private chain: Promise<unknown> = Promise.resolve();
  private pending: Array<(line: string) => void> = [];

  private constructor(
    child: ChildProcessWithoutNullStreams,
    rl: Interface,
    handle: number,
    verifyingKeyHex: string,
    sessionId: string,
    principalId: string,
  ) {
    this.child = child;
    this.rl = rl;
    this.handle = handle;
    this.verifyingKeyHex = verifyingKeyHex;
    this.sessionId = sessionId;
    this.principalId = principalId;
    this.rl.on("line", (line) => {
      const resolver = this.pending.shift();
      if (resolver) resolver(line);
    });
  }

  static async create(policySource: string, opts: LimesGuardOptions = {}): Promise<LimesGuard> {
    const bin = discoverBinary(opts.limesBinary);
    const child = spawn(bin, ["bridge"], { stdio: ["pipe", "pipe", "pipe"] });
    const rl = createInterface({ input: child.stdout });
    const config: Record<string, unknown> = { policy_source: policySource };
    if (opts.signingKeyHex) config.signing_key_hex = opts.signingKeyHex;
    if (opts.walPath) config.wal_path = opts.walPath;

    const created = await new Promise<Record<string, unknown>>((resolvePromise, reject) => {
      const onLine = (line: string) => {
        rl.off("line", onLine);
        try {
          resolvePromise(JSON.parse(line) as Record<string, unknown>);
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

  private send(req: Record<string, unknown>): Promise<Record<string, unknown>> {
    const task = this.chain.then(
      () =>
        new Promise<Record<string, unknown>>((resolvePromise) => {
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
              resolvePromise(JSON.parse(line) as Record<string, unknown>);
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

  async evaluateCall(
    target: string,
    args: Record<string, unknown>,
    opts?: {
      kind?: string;
      sessionId?: string;
      principalId?: string;
      timestampMs?: number;
      trustedText?: string;
    },
  ): Promise<LimesOutcome> {
    this.sequence += 1;
    const envelope: Record<string, unknown> = {
      session_id: opts?.sessionId ?? this.sessionId,
      principal_id: opts?.principalId ?? this.principalId,
      sequence_no: this.sequence,
      timestamp_ms: opts?.timestampMs ?? Date.now(),
      kind: opts?.kind ?? "tool",
      target: encodeTarget(target),
      phase: "before_call",
      payload: args,
      is_error: false,
    };
    if (typeof opts?.trustedText === "string" && opts.trustedText.length > 0) {
      envelope.trusted_text = opts.trustedText.slice(0, 16384);
    }
    const raw = await this.send({
      op: "evaluate_call",
      handle: this.handle,
      payload: envelope,
    });
    return raw as unknown as LimesOutcome;
  }

  async evaluateResponse(
    target: string,
    payload: unknown,
    receipt: ReservationReceipt,
    opts?: {
      kind?: string;
      isError?: boolean;
      sessionId?: string;
      principalId?: string;
      timestampMs?: number;
    },
  ): Promise<LimesOutcome> {
    const raw = await this.send({
      op: "evaluate_response",
      handle: this.handle,
      payload: {
        envelope: {
          session_id: opts?.sessionId ?? this.sessionId,
          principal_id: opts?.principalId ?? this.principalId,
          sequence_no: this.sequence,
          timestamp_ms: opts?.timestampMs ?? Date.now(),
          kind: opts?.kind ?? "tool",
          target: encodeTarget(target),
          phase: "after_call",
          payload,
          is_error: opts?.isError ?? false,
        },
        receipt,
      },
    });
    return raw as unknown as LimesOutcome;
  }

  async forkSession(parentSessionId: string, childSessionId: string): Promise<Record<string, unknown>> {
    return this.send({
      op: "fork_session",
      handle: this.handle,
      payload: {
        parent_session_id: parentSessionId,
        child_session_id: childSessionId,
      },
    });
  }

  async endorseSession(opts: {
    sessionId: string;
    sequenceNo: number;
    targetIntegrity: string;
    signatureHex: string;
    reason: string;
    clearCompartments?: number;
    principalId?: string;
    timestampMs?: number;
  }): Promise<Record<string, unknown>> {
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

  async exportAuditRecords(): Promise<Record<string, unknown>> {
    return this.send({
      op: "export_audit_records",
      handle: this.handle,
    });
  }

  wrapTool<TArgs extends Record<string, unknown>, TResult>(
    target: string,
    fn: (args: TArgs) => Promise<TResult> | TResult,
  ): (args: TArgs) => Promise<TResult> {
    return async (args: TArgs): Promise<TResult> => {
      const before = await this.evaluateCall(target, args);
      if (!before.ok || (before.verdict !== "ALLOW" && before.verdict !== "MASK")) {
        throw new LimesPolicyDeniedError(before);
      }
      const hydrated = (
        before.payload && typeof before.payload === "object" ? before.payload : args
      ) as TArgs;
      let result: TResult;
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
            ? String((afterErr.payload as { error: unknown }).error)
            : "tool execution failed";
        throw new Error(scrubbed);
      }
      const after = await this.evaluateResponse(target, result, before.receipt, { isError: false });
      if (!after.ok || (after.verdict !== "ALLOW" && after.verdict !== "MASK")) {
        throw new LimesPolicyDeniedError(after);
      }
      return after.payload as TResult;
    };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    await this.send({ op: "destroy_engine", handle: this.handle });
    this.closed = true;
    this.rl.close();
    this.child.stdin.end();
    this.child.kill();
  }
}

export interface IntegrationOptions {
  namespace?: string;
  nameMap?: Record<string, string>;
}

function resolveTarget(name: string, opts?: IntegrationOptions): string {
  if (opts?.nameMap && name in opts.nameMap) {
    return opts.nameMap[name]!;
  }
  if (name.includes("::") || !opts?.namespace) {
    return name;
  }
  return `${opts.namespace}::${name}`;
}

export interface VercelAiToolLike {
  description?: string;
  parameters?: unknown;
  execute?: (args: Record<string, unknown>, options?: unknown) => Promise<unknown> | unknown;
  [key: string]: unknown;
}

/**
 * Wraps a Vercel AI SDK tool map (`tools: { myTool: tool({ execute, ... }) }`)
 * so every `execute` call passes through LIMES deterministic enforcement,
 * vault hydration, and reverse Aho-Corasick scrubbing.
 */
export function wrapVercelAiTools<T extends Record<string, VercelAiToolLike>>(
  guard: LimesGuard,
  tools: T,
  opts?: IntegrationOptions,
): T {
  const out: Record<string, VercelAiToolLike> = {};
  for (const [key, def] of Object.entries(tools)) {
    if (!def || typeof def.execute !== "function") {
      continue;
    }
    const target = resolveTarget(key, opts);
    const origExec = def.execute;
    out[key] = {
      ...def,
      execute: async (args: Record<string, unknown>, execOpts?: unknown) => {
        const before = await guard.evaluateCall(target, args ?? {});
        if (!before.ok || (before.verdict !== "ALLOW" && before.verdict !== "MASK")) {
          throw new LimesPolicyDeniedError(before);
        }
        const hydrated = (
          before.payload && typeof before.payload === "object" ? before.payload : args
        ) as Record<string, unknown>;
        let result: unknown;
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
              ? String((afterErr.payload as { error: unknown }).error)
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
  return out as T;
}

/**
 * Wraps an MCP TypeScript SDK `tools/call` handler (`(name, args) => Promise<res>`)
 * with deterministic LIMES enforcement.
 */
export function wrapMcpToolHandler<TResult>(
  guard: LimesGuard,
  handler: (name: string, args: Record<string, unknown>) => Promise<TResult> | TResult,
  opts?: IntegrationOptions & { throwOnDeny?: boolean },
): (name: string, args: Record<string, unknown>) => Promise<TResult> {
  const throwOnDeny = opts?.throwOnDeny ?? true;
  return async (name: string, args: Record<string, unknown>): Promise<TResult> => {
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
      } as unknown as TResult;
    }
    const hydrated = (
      before.payload && typeof before.payload === "object" ? before.payload : args
    ) as Record<string, unknown>;
    let result: TResult;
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
        } as unknown as TResult;
      }
      const scrubbed =
        afterErr.payload && typeof afterErr.payload === "object" && "error" in afterErr.payload
          ? String((afterErr.payload as { error: unknown }).error)
          : "tool execution failed";
      throw new Error(scrubbed);
    }
    const isError = Boolean(
      result && typeof result === "object" && "isError" in result && (result as { isError?: unknown }).isError,
    );
    const after = await guard.evaluateResponse(target, result, before.receipt, { isError });
    if (!after.ok || (after.verdict !== "ALLOW" && after.verdict !== "MASK")) {
      if (throwOnDeny) {
        throw new LimesPolicyDeniedError(after);
      }
      return {
        isError: true,
        verdict: after.verdict,
        violation: after.violation,
      } as unknown as TResult;
    }
    return after.payload as TResult;
  };
}
