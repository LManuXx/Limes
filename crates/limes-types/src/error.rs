//! Exhaustive error taxonomy for LIMES with mandatory fail-closed semantics.

use core::fmt;

use crate::verdict::Verdict;

/// Canonical error type across LIMES core primitives.
///
/// Per Invariant #1 of `AGENTS.md` (*Absolute Fail-Closed Security*), every
/// [`LimesError`] maps deterministically to [`Verdict::Deny`] when encountered
/// during policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimesError {
    /// Decimal string could not be parsed into exact `10^-4` fixed-point `i64`.
    InvalidFixedPointLiteral {
        /// Raw offending input text.
        input: String,
        /// Human-readable diagnostic reason.
        reason: &'static str,
    },
    /// Fixed-point arithmetic overflowed 64-bit signed integer bounds.
    ArithmeticOverflow,
    /// A budget delta in a `sum(...)` accumulator was strictly negative (`< 0`),
    /// which would otherwise credit back accumulated spend.
    NegativeBudgetDelta {
        /// Offending scaled value (`10^-4` units).
        raw_scaled: i64,
    },
    /// Malformed capability or server-qualified identifier (`namespace::name`).
    InvalidIdentifier {
        /// Raw identifier string.
        input: String,
        /// Reason for rejection.
        reason: &'static str,
    },
    /// Malformed JSON field path expression (e.g., `items[*].amount`).
    InvalidFieldPath {
        /// Raw path string.
        input: String,
        /// Reason for rejection.
        reason: &'static str,
    },
    /// Unrecognized or syntactically forged `$LIMES:<TAG>:<NONCE>$` handle.
    InvalidVaultHandle {
        /// Raw candidate token string.
        input: String,
    },
    /// Malformed security lattice level name.
    UnknownLatticeLevel {
        /// Raw level string.
        input: String,
    },
    /// Semantic extractor rejected a malformed or ambiguous input (RFC-5322,
    /// RFC-3986 URI, POSIX path, or non-linear regular expression).
    ExtractorFailure {
        /// Name of the semantic extractor (e.g., `email_domains`).
        extractor: &'static str,
        /// Specific failure cause.
        reason: String,
    },
}

impl LimesError {
    /// Returns the mandatory fail-closed verdict associated with any runtime
    /// or parsing error (`Verdict::Deny`).
    #[must_use]
    pub const fn fail_closed_verdict(&self) -> Verdict {
        Verdict::Deny
    }
}

impl fmt::Display for LimesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFixedPointLiteral { input, reason } => {
                write!(f, "invalid fixed-point literal '{input}': {reason}")
            }
            Self::ArithmeticOverflow => f.write_str("fixed-point i64 arithmetic overflow"),
            Self::NegativeBudgetDelta { raw_scaled } => {
                write!(
                    f,
                    "negative budget delta ({raw_scaled} * 10^-4) rejected (fail-closed)"
                )
            }
            Self::InvalidIdentifier { input, reason } => {
                write!(f, "invalid identifier '{input}': {reason}")
            }
            Self::InvalidFieldPath { input, reason } => {
                write!(f, "invalid field path '{input}': {reason}")
            }
            Self::InvalidVaultHandle { input } => {
                write!(
                    f,
                    "invalid or forged LIMES vault capability handle '{input}'"
                )
            }
            Self::UnknownLatticeLevel { input } => {
                write!(f, "unknown security lattice level '{input}'")
            }
            Self::ExtractorFailure { extractor, reason } => {
                write!(f, "semantic extractor '{extractor}' failed: {reason}")
            }
        }
    }
}

impl std::error::Error for LimesError {}
