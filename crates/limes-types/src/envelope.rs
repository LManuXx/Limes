//! Transport-agnostic [`ActionEnvelope`] and temporal/budget scope definitions.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identifier::{CapabilityKind, QualifiedIdent};

/// Interception phase of an action passing through the LIMES Reference Monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopePhase {
    /// Outbound invocation request from the LLM agent (`before_call`).
    BeforeCall,
    /// Inbound response or error from the upstream capability (`after_call`).
    AfterCall,
}

/// Isolation boundary for `limit` counters and `sum` accumulators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BudgetScope {
    /// Bound to a single ephemeral `SessionId`.
    #[default]
    Session,
    /// Persisted across reconnections in the WAL keyed by `PrincipalId`
    /// (defeating Sybil session-reset attacks).
    Principal,
    /// Shared across all principals on the gateway instance.
    Global,
}

/// Window specification for stateful `limit` declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowSpec {
    /// Entire lifetime of the session.
    Session,
    /// Sliding window measured in milliseconds (e.g., `1h` = `3_600_000`).
    SlidingMs(u64),
}

/// Canonical transport-agnostic action envelope evaluated by `limes-engine`.
///
/// MCP (`stdio` and `Streamable HTTP`), Envoy Proxy-Wasm, and native SDK
/// middlewares normalize their wire frames into this uniform structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionEnvelope {
    /// Unique session identifier routed to a single-writer actor.
    pub session_id: String,
    /// Authenticated human or service principal identifier.
    pub principal_id: String,
    /// Strictly monotonic per-session sequence counter.
    pub sequence_no: u64,
    /// Host-supplied monotonic timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Capability category (`tool`, `resource`, `prompt`, `sampling`).
    pub kind: CapabilityKind,
    /// Server-qualified target identifier (`namespace::name`).
    pub target: QualifiedIdent,
    /// Interception boundary (`before_call` vs. `after_call`).
    pub phase: EnvelopePhase,
    /// Structured JSON arguments (`before_call`) or result payload (`after_call`).
    pub payload: Value,
    /// Whether an `after_call` payload represents an upstream protocol/tool error
    /// (`isError: true` in MCP, gating `called_before` history updates).
    pub is_error: bool,
    /// Host-supplied user text. Tool arguments stay in [`Self::payload`].
    /// Empty means `in_trusted_text` is false. Not part of the grant hash.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trusted_text: String,
    /// When true, the engine signs a one-shot grant for this envelope before
    /// deciding. That only upgrades `RequireApproval`. A deny stays a deny.
    #[serde(default, skip_serializing_if = "skip_false")]
    pub host_grant: bool,
}

fn skip_false(value: &bool) -> bool {
    !*value
}
