//! JSON-ABI Data Transfer Objects for [`crate::SdkEngineRegistry`].

use ed25519_dalek::{SigningKey, VerifyingKey};
use limes_audit::AuditRecord;
use limes_efa::{BudgetSlotId, ReservationReceipt};
use limes_engine::{EngineOutcome, GrantToken};
use limes_types::{ActionEnvelope, BudgetDelta, FixedI64, StructuredViolation, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Configuration payload accepted by `create_engine`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateEngineConfig {
    /// Raw `.limes` policy source code to compile and enforce.
    pub policy_source: String,
    /// Optional 32-byte Ed25519 signing key encoded as 64 hex characters.
    /// When omitted, a deterministic/unique per-engine key is generated.
    #[serde(default)]
    pub signing_key_hex: Option<String>,
    /// Optional filesystem path to an append-only JSONL WAL for `principal`
    /// and `global` budget persistence.
    #[serde(default)]
    pub wal_path: Option<String>,
}

/// JSON response returned by `create_engine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEngineResponse {
    /// Whether engine creation succeeded.
    pub ok: bool,
    /// Opaque handle identifying the created engine instance (`None` on failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<u64>,
    /// Hex-encoded Ed25519 verifying key for audit logs and grant tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    /// Mandatory fail-closed verdict (`DENY`) when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// Diagnostic error message when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CreateEngineResponse {
    /// Constructs a successful engine-creation response.
    #[must_use]
    pub fn success(handle: u64, verifying_key: &VerifyingKey) -> Self {
        Self {
            ok: true,
            handle: Some(handle),
            verifying_key_hex: Some(hex::encode(verifying_key.as_bytes())),
            verdict: None,
            error: None,
        }
    }

    /// Constructs a fail-closed `DENY` creation error response.
    #[must_use]
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            handle: None,
            verifying_key_hex: None,
            verdict: Some(Verdict::Deny),
            error: Some(error.into()),
        }
    }
}

/// Serializable representation of a single two-phase budget reservation slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationSlotDto {
    /// Numeric budget slot identifier assigned during EFA lowering.
    pub slot_id: u16,
    /// Non-negative $10^{-4}$-scaled fixed-point delta reserved in `before_call`.
    pub raw_scaled: i64,
}

/// Serializable representation of [`ReservationReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReservationReceiptDto {
    /// Reserved `(slot_id, delta)` pairs to be committed or released in `after_call`.
    #[serde(default)]
    pub reservations: Vec<ReservationSlotDto>,
    /// Whether the matching response must redact short-secret diagnostics.
    #[serde(default)]
    pub tracked_short: bool,
}

impl ReservationReceiptDto {
    /// Converts an engine [`ReservationReceipt`] into its JSON-ABI DTO.
    #[must_use]
    pub fn from_receipt(receipt: &ReservationReceipt) -> Self {
        let reservations = receipt
            .reservations
            .iter()
            .map(|(slot_id, delta)| ReservationSlotDto {
                slot_id: slot_id.0,
                raw_scaled: delta.as_fixed().raw_scaled(),
            })
            .collect();
        Self {
            reservations,
            tracked_short: receipt.tracked_short,
        }
    }

    /// Converts this DTO back into a validated [`ReservationReceipt`].
    ///
    /// # Errors
    /// Returns an error if any reservation contains a negative budget delta
    /// (Invariant #6 fail-closed).
    pub fn try_into_receipt(&self) -> Result<ReservationReceipt, String> {
        let mut reservations = Vec::with_capacity(self.reservations.len());
        for slot in &self.reservations {
            let delta = BudgetDelta::try_new(FixedI64::from_scaled(slot.raw_scaled))
                .map_err(|err| err.to_string())?;
            reservations.push((BudgetSlotId(slot.slot_id), delta));
        }
        Ok(ReservationReceipt {
            reservations,
            tracked_short: self.tracked_short,
        })
    }
}

/// Serializable representation of a one-shot Ed25519 [`GrantToken`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantTokenDto {
    /// Session identifier bound to the grant.
    pub session_id: String,
    /// Envelope sequence number bound to the grant.
    pub sequence_no: u64,
    /// Hex-encoded 32-byte `BLAKE3(JCS(envelope binding))`.
    #[serde(alias = "envelope_hash_hex")]
    pub envelope_hash: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    #[serde(alias = "signature_hex")]
    pub signature: String,
}

impl GrantTokenDto {
    /// Converts a [`GrantToken`] into its JSON-serializable DTO.
    #[must_use]
    pub fn from_grant(grant: &GrantToken) -> Self {
        Self {
            session_id: grant.session_id.clone(),
            sequence_no: grant.sequence_no,
            envelope_hash: hex::encode(grant.envelope_hash),
            signature: hex::encode(grant.signature),
        }
    }

    /// Validates hex lengths and converts into [`GrantToken`].
    ///
    /// # Errors
    /// Returns an error if `envelope_hash` is not 32 hex bytes or `signature`
    /// is not 64 hex bytes.
    pub fn try_into_grant(&self) -> Result<GrantToken, String> {
        let hash_bytes = hex::decode(self.envelope_hash.trim())
            .map_err(|err| format!("invalid grant envelope_hash hex: {err}"))?;
        let envelope_hash: [u8; 32] = hash_bytes
            .try_into()
            .map_err(|_| "grant envelope_hash must be exactly 32 bytes".to_owned())?;

        let sig_bytes = hex::decode(self.signature.trim())
            .map_err(|err| format!("invalid grant signature hex: {err}"))?;
        let signature: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "grant signature must be exactly 64 bytes".to_owned())?;

        Ok(GrantToken {
            session_id: self.session_id.clone(),
            sequence_no: self.sequence_no,
            envelope_hash,
            signature,
        })
    }
}

/// Request payload accepted by `evaluate_call_with_grant`.
#[derive(Debug, Clone, Deserialize)]
pub struct EvaluateCallWithGrantRequest {
    /// Action envelope to evaluate after submitting the grant.
    pub envelope: ActionEnvelope,
    /// One-shot Ed25519 approval token bound to `envelope`.
    pub grant: GrantTokenDto,
}

/// Request payload accepted by `evaluate_response`.
#[derive(Debug, Clone, Deserialize)]
pub struct EvaluateResponseRequest {
    /// Inbound `after_call` action envelope containing the upstream result or error.
    pub envelope: ActionEnvelope,
    /// Two-phase budget reservation receipt returned by the matching `evaluate_call`.
    #[serde(default)]
    pub receipt: ReservationReceiptDto,
}

/// Unified JSON response returned by `evaluate_call`, `evaluate_call_with_grant`,
/// and `evaluate_response`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationOutcomeResponse {
    /// Whether the FFI request itself was structurally valid and executed.
    pub ok: bool,
    /// Final policy verdict (`ALLOW`, `MASK`, `REQUIRE_APPROVAL`, or `DENY`).
    pub verdict: Verdict,
    /// Identifiers of policy rules that fired.
    pub triggered_rules: Vec<String>,
    /// Hydrated request arguments or vault-masked/scrubbed response payload.
    pub payload: Value,
    /// Two-phase budget reservation receipt (empty on `DENY` or responses).
    pub receipt: ReservationReceiptDto,
    /// Structured violation details when `verdict` is `DENY` or `REQUIRE_APPROVAL`.
    pub violation: Option<StructuredViolation>,
    /// Optional FFI-level error message when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl EvaluationOutcomeResponse {
    /// Builds an FFI response from an [`EngineOutcome`].
    #[must_use]
    pub fn from_outcome(outcome: &EngineOutcome) -> Self {
        Self {
            ok: true,
            verdict: outcome.verdict,
            triggered_rules: outcome.triggered_rules.clone(),
            payload: outcome.payload.clone(),
            receipt: ReservationReceiptDto::from_receipt(&outcome.receipt),
            violation: outcome.violation.clone(),
            error: None,
        }
    }

    /// Builds a mandatory fail-closed `DENY` response for invalid inputs or handles.
    #[must_use]
    pub fn fail_closed(rule_id: &str, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            ok: false,
            verdict: Verdict::Deny,
            triggered_rules: vec![rule_id.to_owned()],
            payload: Value::Null,
            receipt: ReservationReceiptDto::default(),
            violation: Some(StructuredViolation {
                limes_decision: Verdict::Deny,
                rule_id: rule_id.to_owned(),
                retryable: false,
                remediation_hint: None,
                policy_message: msg.clone(),
            }),
            error: Some(msg),
        }
    }
}

/// JSON response returned by `export_audit_records`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditExportResponse {
    /// Whether the export succeeded.
    pub ok: bool,
    /// Hex-encoded Ed25519 verifying key for verifying signatures on the chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    /// Number of exported audit records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_count: Option<usize>,
    /// Ordered audit records emitted by the engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<AuditRecord>>,
    /// Fail-closed verdict (`DENY`) when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// Diagnostic error message when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AuditExportResponse {
    /// Constructs a successful audit export response.
    #[must_use]
    pub fn success(verifying_key: &VerifyingKey, records: Vec<AuditRecord>) -> Self {
        Self {
            ok: true,
            verifying_key_hex: Some(hex::encode(verifying_key.as_bytes())),
            record_count: Some(records.len()),
            records: Some(records),
            verdict: None,
            error: None,
        }
    }

    /// Constructs a fail-closed export error response.
    #[must_use]
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            verifying_key_hex: None,
            record_count: None,
            records: None,
            verdict: Some(Verdict::Deny),
            error: Some(error.into()),
        }
    }
}

/// Request payload accepted by `endorse_session` (M6.1/M9).
#[derive(Debug, Clone, Deserialize)]
pub struct EndorseSessionRequest {
    /// Target session identifier.
    pub session_id: String,
    /// Authenticated principal recording the endorsement.
    pub principal_id: String,
    /// Monotonic endorsement sequence number.
    pub sequence_no: u64,
    /// Target integrity level (`UNTRUSTED`, `EXTERNAL_VERIFIED`, `INTERNAL`, `TRUSTED_USER`, `SYSTEM`).
    pub target_integrity: limes_types::IntegrityLevel,
    /// Bitmask of compartments to clear (`0` keeps all).
    #[serde(default)]
    pub clear_compartments: u32,
    /// Audit reason string.
    pub reason: String,
    /// Host timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// 128-character hex-encoded Ed25519 signature over the endorsement payload.
    pub signature_hex: String,
}

/// Request payload accepted by `fork_session` (M6.1/M9).
#[derive(Debug, Clone, Deserialize)]
pub struct ForkSessionRequest {
    /// Parent session identifier whose confidentiality is inherited.
    pub parent_session_id: String,
    /// New child session identifier isolated in integrity.
    pub child_session_id: String,
}

/// Response returned by `endorse_session`, `fork_session`, and `session_label`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLabelResponse {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// Ambient confidentiality level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidentiality: Option<String>,
    /// Ambient integrity level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    /// Active compartment bitmask.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compartments: Option<u32>,
    /// Fail-closed verdict on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// Diagnostic error message on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SessionLabelResponse {
    /// Builds a successful label response.
    #[must_use]
    pub fn success(label: limes_types::SecurityLabel) -> Self {
        Self {
            ok: true,
            confidentiality: Some(label.confidentiality.as_str().to_owned()),
            integrity: Some(label.integrity.as_str().to_owned()),
            compartments: Some(label.compartments.0),
            verdict: None,
            error: None,
        }
    }

    /// Builds a fail-closed error response.
    #[must_use]
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            confidentiality: None,
            integrity: None,
            compartments: None,
            verdict: Some(Verdict::Deny),
            error: Some(error.into()),
        }
    }
}

/// Parses a 64-character hex string into an Ed25519 [`SigningKey`].
///
/// # Errors
/// Returns an error if the string is invalid hex or not 32 bytes.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<SigningKey, String> {
    let bytes =
        hex::decode(hex_str.trim()).map_err(|err| format!("invalid signing_key_hex: {err}"))?;
    let key_bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing_key_hex must decode to exactly 32 bytes".to_owned())?;
    Ok(SigningKey::from_bytes(&key_bytes))
}
