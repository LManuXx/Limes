//! Four-valued decision lattice $\mathcal{D}$ and structured LLM feedback payloads.

use core::fmt;

use serde::{Deserialize, Serialize};

/// Totally ordered policy evaluation verdict ($\mathcal{D}, \prec_{\mathcal{D}}$):
/// `Allow < Mask < RequireApproval < Deny`.
///
/// When multiple rules fire simultaneously, LIMES selects the supremum
/// (`Most-Restrictive-Wins`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum Verdict {
    /// Action is permitted immediately.
    Allow = 0,
    /// Action or output is permitted subject to symbolic vault masking/hydration.
    Mask = 1,
    /// Action pauses pending cryptographically bound Human-in-the-Loop approval.
    RequireApproval = 2,
    /// Action is deterministically blocked (`Fail-Closed` top element).
    Deny = 3,
}

impl Verdict {
    /// Combines two verdicts under Most-Restrictive-Wins semantics ($\bigsqcup_{\mathcal{D}}$).
    #[must_use]
    pub fn combine(self, other: Self) -> Self {
        core::cmp::max(self, other)
    }

    /// Returns `true` if execution may proceed to the upstream provider without
    /// waiting for external human approval (`Allow` or `Mask`).
    #[must_use]
    pub const fn is_permitted_inline(self) -> bool {
        matches!(self, Self::Allow | Self::Mask)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("ALLOW"),
            Self::Mask => f.write_str("MASK"),
            Self::RequireApproval => f.write_str("REQUIRE_APPROVAL"),
            Self::Deny => f.write_str("DENY"),
        }
    }
}

/// Root policy posture for capabilities not explicitly authorized by an `allow`
/// rule. Defaults strictly to [`DefaultPosture::Deny`] (*Zero-Trust*, Invariant #2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultPosture {
    /// Zero-Trust: undeclared tools, resources, prompts, and sampling are blocked.
    #[default]
    Deny,
    /// Opt-in egress-firewall mode: undeclared capabilities pass unless restricted.
    Allow,
}

impl DefaultPosture {
    /// Converts the fallback posture into its corresponding base [`Verdict`].
    #[must_use]
    pub const fn base_verdict(self) -> Verdict {
        match self {
            Self::Deny => Verdict::Deny,
            Self::Allow => Verdict::Allow,
        }
    }
}

/// Structured error payload returned to the LLM agent upon `DENY` or
/// `REQUIRE_APPROVAL` so the orchestrator can recover deterministically instead
/// of entering blind retry loops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredViolation {
    /// Final decision (`DENY` or `REQUIRE_APPROVAL`).
    pub limes_decision: Verdict,
    /// Identifier of the policy rule or invariant that triggered.
    pub rule_id: String,
    /// Whether satisfying a prerequisite (e.g., `verify_mfa`) could allow retry
    /// in the current session (`false` for permanent lattice confinement).
    pub retryable: bool,
    /// Optional actionable hint for the agent orchestrator.
    pub remediation_hint: Option<String>,
    /// Human- and LLM-readable explanation defined in the `.limes` policy.
    pub policy_message: String,
}
