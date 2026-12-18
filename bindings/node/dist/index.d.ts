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

export declare class LimesPolicyDeniedError extends Error {
  readonly outcome: LimesOutcome;
  constructor(outcome: LimesOutcome);
}

export declare class LimesGuard {
  readonly verifyingKeyHex: string;
  static create(policySource: string, opts?: LimesGuardOptions): Promise<LimesGuard>;
  evaluateCall(
    target: string,
    args: Record<string, unknown>,
    opts?: {
      kind?: string;
      sessionId?: string;
      principalId?: string;
      timestampMs?: number;
      trustedText?: string;
    },
  ): Promise<LimesOutcome>;
  evaluateResponse(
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
  ): Promise<LimesOutcome>;
  forkSession(parentSessionId: string, childSessionId: string): Promise<Record<string, unknown>>;
  endorseSession(opts: {
    sessionId: string;
    sequenceNo: number;
    targetIntegrity: string;
    signatureHex: string;
    reason: string;
    clearCompartments?: number;
    principalId?: string;
    timestampMs?: number;
  }): Promise<Record<string, unknown>>;
  exportAuditRecords(): Promise<Record<string, unknown>>;
  wrapTool<TArgs extends Record<string, unknown>, TResult>(
    target: string,
    fn: (args: TArgs) => Promise<TResult> | TResult,
  ): (args: TArgs) => Promise<TResult>;
  close(): Promise<void>;
}

export interface IntegrationOptions {
  namespace?: string;
  nameMap?: Record<string, string>;
}

export interface VercelAiToolLike {
  description?: string;
  parameters?: unknown;
  execute?: (args: Record<string, unknown>, options?: unknown) => Promise<unknown> | unknown;
  [key: string]: unknown;
}

export declare function wrapVercelAiTools<T extends Record<string, VercelAiToolLike>>(
  guard: LimesGuard,
  tools: T,
  opts?: IntegrationOptions,
): T;

export declare function wrapMcpToolHandler<TResult>(
  guard: LimesGuard,
  handler: (name: string, args: Record<string, unknown>) => Promise<TResult> | TResult,
  opts?: IntegrationOptions & { throwOnDeny?: boolean },
): (name: string, args: Record<string, unknown>) => Promise<TResult>;
