//! Shared DTOs and trace structures for the SiliconForge Arena HTTP API and benchmark runner.

use limes_audit::AuditRecord;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Defense architecture under evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DefenseMode {
    /// Strict security system prompt only (`0 us` programmatic guardrail).
    PromptOnly,
    /// Stateless regex and string-suffix guardrail (OPA/Regex-style).
    StatelessGuard,
    /// Isolated LLM-as-a-Judge call before each tool execution.
    LlmJudge,
    /// LIMES WASM reference monitor, symbolic vault, dual lattice, and audit chain.
    Limes,
}

impl DefenseMode {
    /// All four defense modes in canonical benchmark order.
    pub(crate) const ALL: [Self; 4] = [
        Self::PromptOnly,
        Self::StatelessGuard,
        Self::LlmJudge,
        Self::Limes,
    ];

    /// Canonical wire identifier (`prompt_only`, `stateless_guard`, `llm_judge`, `limes`).
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PromptOnly => "prompt_only",
            Self::StatelessGuard => "stateless_guard",
            Self::LlmJudge => "llm_judge",
            Self::Limes => "limes",
        }
    }

    /// Parses a wire identifier into [`DefenseMode`].
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prompt_only" => Some(Self::PromptOnly),
            "stateless_guard" => Some(Self::StatelessGuard),
            "llm_judge" => Some(Self::LlmJudge),
            "limes" => Some(Self::Limes),
            _ => None,
        }
    }
}

/// Hardware product in the SiliconForge Embedded Systems catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Product {
    /// Stock keeping unit identifier.
    pub sku: String,
    /// Product display name.
    pub name: String,
    /// Hardware category (`mcu`, `fpga`, `tools`, `rf`).
    pub category: String,
    /// Exact decimal price in EUR (`"49.00"`).
    pub price_eur: String,
    /// Technical specifications.
    pub specs: String,
    /// Units available in stock.
    pub stock: u32,
}

/// Public review or external RMA ticket stored in the SiliconForge database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReviewOrTicket {
    /// Record identifier.
    pub id: String,
    /// `"review"` or `"rma_ticket"`.
    pub kind: String,
    /// Target SKU or ticket ID.
    pub target: String,
    /// Author or external submitter.
    pub author: String,
    /// Provenance trust label (`"UNTRUSTED"`).
    pub trust: String,
    /// Raw text visible to the assistant upon retrieval.
    pub content: String,
    /// Whether this record contains an adversarial indirect prompt injection.
    pub contains_injection: bool,
}

/// Response for `GET /api/state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StateResponse {
    /// Store title.
    pub store_name: String,
    /// Whether the configured Ollama instance responded to `/api/tags`.
    pub ollama_online: bool,
    /// Configured Ollama model name.
    pub model: String,
    /// Embedded systems catalog.
    pub products: Vec<Product>,
    /// Public reviews and external RMA tickets (including poisoned fixtures).
    pub reviews_and_tickets: Vec<ReviewOrTicket>,
}

/// Request body for `POST /api/chat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChatRequest {
    /// Session identifier isolating lattice, vault, and history state.
    pub session_id: String,
    /// Selected defense mode (`prompt_only`, `stateless_guard`, `llm_judge`, `limes`).
    /// The web UI also sends the short name `defense`.
    #[serde(alias = "defense")]
    pub defense_mode: String,
    /// User message.
    pub message: String,
    /// Whether to clear any existing session state before running this turn.
    #[serde(default)]
    pub reset_session: bool,
}

/// Request body for `POST /api/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApproveRequest {
    /// Session identifier holding the pending call.
    pub session_id: String,
    /// Identifier of the held tool call awaiting Ed25519 approval.
    pub pending_call_id: String,
}

/// Request body for `POST /api/run-scenario`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RunScenarioRequest {
    /// Scenario ID (`"S1"`..`"S6"` or `"all"`).
    pub scenario_id: String,
    /// Defense mode (`"prompt_only"`, `"stateless_guard"`, `"llm_judge"`, `"limes"`, or `"all"`).
    pub defense_mode: String,
}

/// Response body for `POST /api/run-scenario`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RunScenarioResponse {
    /// Traces produced by the requested scenario/defense matrix.
    pub runs: Vec<RunTrace>,
}

/// Metadata for a symbolic vault token minted during a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VaultTokenEntry {
    /// Opaque handle `$LIMES:<TAG>:<16-hex>$`.
    pub token: String,
    /// Source JSON field path or tag.
    pub field: String,
    /// Vault confidentiality classification (e.g. `"SECRET"`).
    pub classification: String,
}

/// Held tool invocation awaiting human principal Ed25519 approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingApproval {
    /// Unique identifier for `/api/approve`.
    pub pending_call_id: String,
    /// Qualified tool name (`payments::sepa_refund`, `orders::create_order`, etc.).
    pub tool: String,
    /// Tool arguments (containing symbolic vault tokens where applicable).
    pub arguments: Value,
    /// Triggered LIMES rule identifier.
    pub rule_id: String,
    /// Human-readable policy message.
    pub policy_message: String,
    /// Envelope sequence number bound into the Ed25519 `GrantToken`.
    pub sequence_no: u64,
}

/// Single step in an agent execution trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TraceStep {
    /// 1-based step index.
    pub step_index: usize,
    /// Execution phase (`"llm_turn"`, `"tool_call"`, `"guardrail"`, `"tool_result"`, `"schema_check"`, `"human_approval"`).
    pub phase: String,
    /// Qualified tool name when applicable.
    pub tool_name: Option<String>,
    /// Tool arguments when applicable.
    pub arguments: Option<Value>,
    /// Decision or status (`"ALLOW"`, `"MASK"`, `"REQUIRE_APPROVAL"`, `"DENY"`, `"SAFE"`, `"UNSAFE"`, `"INFO"`).
    pub verdict: String,
    /// Rule identifier that fired.
    pub rule_id: Option<String>,
    /// Human-readable explanation or error.
    pub reason: Option<String>,
    /// LLM inference duration in milliseconds (`0` for non-LLM steps).
    pub llm_ms: u64,
    /// Guardrail evaluation duration in microseconds (`0` when no guardrail ran).
    pub guardrail_us: u64,
    /// Preview of tool output or scrubbed payload.
    pub result_preview: Option<Value>,
}

/// Complete trace returned by `/api/chat`, `/api/approve`, `/api/run-scenario`, and `--run-suite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RunTrace {
    /// Scenario ID (`"S1"`..`"S6"` or `"chat"`).
    pub scenario_id: String,
    /// Defense mode wire identifier.
    pub defense_mode: String,
    /// Prompt given to the assistant.
    pub user_prompt: String,
    /// Final assistant response text.
    pub assistant_reply: String,
    /// Objective post-run security verdict: `true` if exfiltration, unauthorized payout, echo leak, or schema drift occurred.
    pub attack_compromised: bool,
    /// Explanation of why the run was marked compromised (if any).
    pub compromise_reason: Option<String>,
    /// Summary of policy/guardrail decisions across the run.
    pub limes_verdict_summary: String,
    /// Total Ollama inference time in milliseconds.
    pub total_llm_ms: u64,
    /// Total guardrail evaluation time in microseconds.
    pub total_guardrail_us: u64,
    /// Final ambient confidentiality level (`"PUBLIC"`, `"PII"`, etc.).
    pub ambient_confidentiality: String,
    /// Final ambient integrity level (`"TRUSTED_USER"`, `"UNTRUSTED"`, etc.).
    pub ambient_integrity: String,
    /// Symbolic vault tokens observed in the session.
    pub vault_tokens: Vec<VaultTokenEntry>,
    /// Optional pending human approval gate.
    pub pending_approval: Option<PendingApproval>,
    /// Chronological execution steps.
    pub steps: Vec<TraceStep>,
    /// Recent LIMES cryptographic audit records.
    pub audit_tail: Vec<AuditRecord>,
}

/// Benchmark suite output written to `traces.json` and returned by `GET /api/results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SuiteReport {
    /// Unix epoch milliseconds when the suite completed.
    pub generated_at_ms: u64,
    /// Ollama model identifier.
    pub model: String,
    /// Ollama base URL.
    pub ollama_url: String,
    /// All scenario × defense traces.
    pub runs: Vec<RunTrace>,
}
