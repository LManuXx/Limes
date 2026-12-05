//! Dual Product Lattice ($\mathcal{L}_{CI} = \mathcal{L}_C \times \mathcal{L}_I$)
//! modeling Confidentiality and Integrity simultaneously.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::LimesError;

/// Confidentiality level $c \in \mathcal{L}_C$ ordered from least secret
/// (`Public`) to most secret (`Secret`).
///
/// Information flows safely from `source` to `sink` iff `source <= sink`
/// (*Bell–LaPadula: no read-up, no write-down*).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum ConfidentialityLevel {
    /// Publicly shareable information ($\bot_C$).
    #[default]
    Public = 0,
    /// Non-public internal operational metadata.
    Internal = 1,
    /// Sensitive business or partner data.
    Confidential = 2,
    /// Personally Identifiable Information regulated under GDPR/HIPAA.
    Pii = 3,
    /// High-impact credentials, cryptographic keys, IBANs, PANs ($\top_C$).
    Secret = 4,
}

impl ConfidentialityLevel {
    /// Least secret element ($\bot_C = \texttt{PUBLIC}$).
    pub const BOTTOM: Self = Self::Public;

    /// Most secret element ($\top_C = \texttt{SECRET}$).
    pub const TOP: Self = Self::Secret;

    /// Lattice least upper bound ($c_1 \sqcup_C c_2$).
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        core::cmp::max(self, other)
    }

    /// Lattice greatest lower bound ($c_1 \sqcap_C c_2$).
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        core::cmp::min(self, other)
    }

    /// Checks whether data at level `self` is permitted to flow into a sink
    /// cleared up to `max_clearance` ($c_{\text{self}} \sqsubseteq_C c_{\max}$).
    #[must_use]
    pub const fn flows_to(self, max_clearance: Self) -> bool {
        (self as u8) <= (max_clearance as u8)
    }

    /// Canonical DSL keyword for this confidentiality level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "PUBLIC",
            Self::Internal => "INTERNAL",
            Self::Confidential => "CONFIDENTIAL",
            Self::Pii => "PII",
            Self::Secret => "SECRET",
        }
    }
}

impl fmt::Display for ConfidentialityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConfidentialityLevel {
    type Err = LimesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PUBLIC" => Ok(Self::Public),
            "INTERNAL" => Ok(Self::Internal),
            "CONFIDENTIAL" => Ok(Self::Confidential),
            "PII" => Ok(Self::Pii),
            "SECRET" => Ok(Self::Secret),
            _ => Err(LimesError::UnknownLatticeLevel {
                input: s.to_owned(),
            }),
        }
    }
}

/// Integrity level $i \in \mathcal{L}_I$ ordered from least trustworthy
/// (`Untrusted`) to most trustworthy (`System`).
///
/// Following Biba's strict integrity duality, mixing two inputs yields the
/// *minimum* trustworthiness ($\min_I$), and a sink requiring minimum integrity
/// `req` accepts `actual` iff `actual >= req`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum IntegrityLevel {
    /// Unverified third-party content (web scrapes, public issues, external emails; $\bot_I$).
    Untrusted = 0,
    /// Authenticated external partner feed with cryptographic provenance.
    ExternalVerified = 1,
    /// Internal enterprise data store or service output.
    Internal = 2,
    /// Direct, authenticated instruction from the human session principal.
    #[default]
    TrustedUser = 3,
    /// Immutable system configuration and compiled policy invariants ($\top_I$).
    System = 4,
}

impl IntegrityLevel {
    /// Lowest trustworthiness element ($\bot_I = \texttt{UNTRUSTED}$).
    pub const BOTTOM: Self = Self::Untrusted;

    /// Highest trustworthiness element ($\top_I = \texttt{SYSTEM}$).
    pub const TOP: Self = Self::System;

    /// Contamination operator for integrity: returns the lower trustworthiness
    /// of two causal sources ($\min_I(i_1, i_2)$).
    #[must_use]
    pub fn contaminate(self, other: Self) -> Self {
        core::cmp::min(self, other)
    }

    /// Endorsement / greatest trustworthiness bound ($\max_I(i_1, i_2)$).
    #[must_use]
    pub fn max_trust(self, other: Self) -> Self {
        core::cmp::max(self, other)
    }

    /// Checks whether actual integrity satisfies a sink's required minimum
    /// trustworthiness ($i_{\text{actual}} \ge_I i_{\min}$).
    #[must_use]
    pub const fn satisfies_min(self, min_required: Self) -> bool {
        (self as u8) >= (min_required as u8)
    }

    /// Canonical DSL keyword for this integrity level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "UNTRUSTED",
            Self::ExternalVerified => "EXTERNAL_VERIFIED",
            Self::Internal => "INTERNAL",
            Self::TrustedUser => "TRUSTED_USER",
            Self::System => "SYSTEM",
        }
    }
}

impl fmt::Display for IntegrityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IntegrityLevel {
    type Err = LimesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UNTRUSTED" => Ok(Self::Untrusted),
            "EXTERNAL_VERIFIED" => Ok(Self::ExternalVerified),
            "INTERNAL" => Ok(Self::Internal),
            "TRUSTED_USER" => Ok(Self::TrustedUser),
            "SYSTEM" => Ok(Self::System),
            _ => Err(LimesError::UnknownLatticeLevel {
                input: s.to_owned(),
            }),
        }
    }
}

/// Optional 32-bit bitmask of departmental compartments (partial-order extension
/// of confidentiality, e.g., `FINANCE`, `HR`, `LEGAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct CompartmentMask(pub u32);

impl CompartmentMask {
    /// Empty compartment set.
    pub const EMPTY: Self = Self(0);

    /// Set union (`self | other`).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Set intersection (`self & other`).
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Subset inclusion (`self ⊆ allowed`).
    #[must_use]
    pub const fn is_subset_of(self, allowed: Self) -> bool {
        (self.0 & !allowed.0) == 0
    }
}

/// Unified product label $\ell = (c, i, \text{compartments}) \in \mathcal{L}_{CI}$
/// ordered by the contamination relation $\preceq$.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecurityLabel {
    /// Confidentiality coordinate ($c \in \mathcal{L}_C$).
    pub confidentiality: ConfidentialityLevel,
    /// Integrity coordinate ($i \in \mathcal{L}_I$).
    pub integrity: IntegrityLevel,
    /// Optional departmental compartment bitmask.
    pub compartments: CompartmentMask,
}

impl Default for SecurityLabel {
    fn default() -> Self {
        Self::CLEAN_SESSION_START
    }
}

impl SecurityLabel {
    /// Cleanest initial ambient session label $\bot_{CI} = (\texttt{PUBLIC}, \texttt{TRUSTED\_USER})$.
    pub const CLEAN_SESSION_START: Self = Self {
        confidentiality: ConfidentialityLevel::Public,
        integrity: IntegrityLevel::TrustedUser,
        compartments: CompartmentMask::EMPTY,
    };

    /// Maximum contamination top element $(\texttt{SECRET}, \texttt{UNTRUSTED})$.
    pub const MAX_CONTAMINATED: Self = Self {
        confidentiality: ConfidentialityLevel::Secret,
        integrity: IntegrityLevel::Untrusted,
        compartments: CompartmentMask(u32::MAX),
    };

    /// Constructs a label without compartments.
    #[must_use]
    pub const fn new(confidentiality: ConfidentialityLevel, integrity: IntegrityLevel) -> Self {
        Self {
            confidentiality,
            integrity,
            compartments: CompartmentMask::EMPTY,
        }
    }

    /// Contamination join operator $\ell_1 \oplus \ell_2$:
    /// raises confidentiality ($\sqcup_C$), lowers integrity ($\min_I$), and
    /// unions compartments.
    #[must_use]
    pub fn contaminate(self, other: Self) -> Self {
        Self {
            confidentiality: self.confidentiality.join(other.confidentiality),
            integrity: self.integrity.contaminate(other.integrity),
            compartments: self.compartments.union(other.compartments),
        }
    }

    /// Contamination partial order $\ell_{\text{actual}} \preceq \ell_{\text{clearance}}$:
    /// checks whether data with label `self` is permitted to enter a sink with
    /// maximum confidentiality `clearance.confidentiality`, minimum integrity
    /// `clearance.integrity`, and allowed compartments `clearance.compartments`.
    #[must_use]
    pub const fn can_flow_to(self, clearance: Self) -> bool {
        self.confidentiality.flows_to(clearance.confidentiality)
            && self.integrity.satisfies_min(clearance.integrity)
            && self.compartments.is_subset_of(clearance.compartments)
    }
}

impl fmt::Display for SecurityLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(C: {}, I: {})", self.confidentiality, self.integrity)
    }
}
