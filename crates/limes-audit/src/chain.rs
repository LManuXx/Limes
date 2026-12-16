//! BLAKE3 hash chain and Ed25519 signatures for LIMES audit records.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use base64::Engine;
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::jcs::{jcs_string, to_jcs_bytes};

/// One canonical audit record (`audit-log-schema-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// 1-based position in the log.
    pub sequence: u64,
    /// Host timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Session identifier.
    pub session_id: String,
    /// Authenticated principal.
    pub principal_id: String,
    /// Lowercase hex SHA-256 of `policy.wasm`.
    pub policy_wasm_sha256: String,
    /// Capability category (`tool`, `resource`, `prompt`, `sampling`).
    pub capability_kind: String,
    /// Qualified target (`ns::tool`).
    pub target: String,
    /// `before_call`, `after_call`, `session_close`, or `schema_drift`.
    pub phase: String,
    /// Ambient confidentiality and integrity at decision time.
    pub ambient_lattice: AmbientLattice,
    /// Verdict name (`ALLOW`, `MASK`, `REQUIRE_APPROVAL`, `DENY`).
    pub verdict: String,
    /// Triggered rule identifiers.
    pub triggered_rules: Vec<String>,
    /// Hex BLAKE3 of the previous record (`64` zero hex digits for genesis).
    pub prev_hash_blake3: String,
    /// Hex BLAKE3 of this record.
    pub record_hash_blake3: String,
    /// Base64 Ed25519 signature. Empty for non-critical allow/mask events.
    pub ed25519_signature: String,
}

/// Ambient lattice fragment stored in an [`AuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmbientLattice {
    /// Confidentiality keyword.
    pub confidentiality: String,
    /// Integrity keyword.
    pub integrity: String,
}

/// Fields supplied by the engine; the logger fills the chain fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Host timestamp.
    pub timestamp_ms: u64,
    /// Session identifier.
    pub session_id: String,
    /// Principal identifier.
    pub principal_id: String,
    /// Capability kind.
    pub capability_kind: String,
    /// Qualified target.
    pub target: String,
    /// Phase name.
    pub phase: String,
    /// Ambient confidentiality keyword.
    pub confidentiality: String,
    /// Ambient integrity keyword.
    pub integrity: String,
    /// Verdict keyword.
    pub verdict: String,
    /// Triggered rules.
    pub triggered_rules: Vec<String>,
}

/// Why [`verify_audit_log`] rejected a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerifyError {
    /// Sequence numbers are not `1..=len` with no gaps.
    SequenceGap {
        /// Expected sequence.
        expected: u64,
        /// Sequence found.
        found: u64,
    },
    /// `prev_hash_blake3` does not match the previous record.
    BrokenLink {
        /// Sequence of the broken record.
        sequence: u64,
    },
    /// Recomputed BLAKE3 does not match `record_hash_blake3`.
    HashMismatch {
        /// Sequence of the mutated record.
        sequence: u64,
    },
    /// A critical event has no signature.
    UnsignedCritical {
        /// Sequence of the unsigned record.
        sequence: u64,
    },
    /// An Ed25519 signature is malformed or does not verify.
    BadSignature {
        /// Sequence of the record.
        sequence: u64,
    },
    /// The anchored tip does not match this log.
    Truncated {
        /// Expected record count.
        expected: u64,
        /// Actual record count.
        found: u64,
    },
    /// A raw vault secret would have been persisted.
    RawSecret {
        /// Sequence that was refused.
        sequence: u64,
    },
    /// The configured JSONL sink rejected the record. The chain is unchanged.
    SinkWrite {
        /// Sequence that was refused.
        sequence: u64,
    },
}

impl core::fmt::Display for AuditVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SequenceGap { expected, found } => {
                write!(f, "audit sequence gap: expected {expected}, found {found}")
            }
            Self::BrokenLink { sequence } => write!(f, "audit prev_hash broken at {sequence}"),
            Self::HashMismatch { sequence } => write!(f, "audit hash mismatch at {sequence}"),
            Self::UnsignedCritical { sequence } => {
                write!(f, "critical audit event {sequence} is unsigned")
            }
            Self::BadSignature { sequence } => write!(f, "audit signature invalid at {sequence}"),
            Self::Truncated { expected, found } => {
                write!(f, "audit log truncated: expected {expected}, found {found}")
            }
            Self::RawSecret { sequence } => {
                write!(
                    f,
                    "refusing to persist raw vault secret at sequence {sequence}"
                )
            }
            Self::SinkWrite { sequence } => {
                write!(f, "audit sink rejected record {sequence}")
            }
        }
    }
}

impl std::error::Error for AuditVerifyError {}

/// Signed tip used to detect suffix truncation of an otherwise valid prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAnchor {
    /// Number of records covered by the signed tip.
    pub length: u64,
    /// Hex BLAKE3 tip.
    pub tip_hex: String,
    /// Base64 Ed25519 signature over `tip_bytes || length_le`.
    pub signature_b64: String,
}

/// Append-only BLAKE3 chain signed with Ed25519 on critical events.
///
/// Supports optional streaming JSONL disk persistence and bounded in-memory
/// retention (`set_max_in_memory`) so long-running gateways never OOM while
/// preserving full cryptographic chain continuity and anchored verification.
pub struct AuditLogger {
    signing_key: SigningKey,
    policy_wasm_sha256: String,
    wasm_hash: [u8; 32],
    prev_hash: [u8; 32],
    sequence: u64,
    records: Vec<AuditRecord>,
    max_in_memory: Option<usize>,
    sink: Option<File>,
}

impl AuditLogger {
    /// Starts a log bound to the SHA-256 of `policy_wasm`.
    #[must_use]
    pub fn new(signing_key: SigningKey, policy_wasm: &[u8]) -> Self {
        let wasm_hash = sha256(policy_wasm);
        Self {
            signing_key,
            policy_wasm_sha256: hex::encode(wasm_hash),
            wasm_hash,
            prev_hash: [0_u8; 32],
            sequence: 0,
            records: Vec::new(),
            max_in_memory: None,
            sink: None,
        }
    }

    /// Limits the number of [`AuditRecord`]s retained in RAM (bounding memory
    /// in 24/7 production gateways without affecting `prev_hash`, `sequence`,
    /// `anchor()`, or the streamed disk sink).
    pub fn set_max_in_memory(&mut self, max_records: Option<usize>) {
        self.max_in_memory = max_records;
        self.trim_memory_buffer();
    }

    /// Whether a JSONL sink is attached. A failed append then fails the call.
    #[must_use]
    pub const fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// Attaches an append-only JSONL file sink that receives every appended
    /// [`AuditRecord`] immediately with flush.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if `path` cannot be opened for appending.
    pub fn attach_jsonl_sink(&mut self, path: impl AsRef<Path>) -> Result<(), std::io::Error> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        self.sink = Some(file);
        Ok(())
    }

    /// Total number of audit records appended since logger creation (even when
    /// older records have been evicted from RAM via [`Self::set_max_in_memory`]).
    #[must_use]
    pub const fn total_appended(&self) -> u64 {
        self.sequence
    }

    fn trim_memory_buffer(&mut self) {
        if let Some(cap) = self.max_in_memory
            && self.records.len() > cap
        {
            let excess = self.records.len().saturating_sub(cap);
            let _ = self.records.drain(..excess);
        }
    }

    /// Verifying key paired with this logger.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Signs `message` with the logger key. The key itself is not exported.
    #[must_use]
    pub fn sign_message(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Updates the bound `policy.wasm` SHA-256 digest after an atomic hot-reload
    /// without resetting `prev_hash` or `sequence` (preserving hash-chain continuity).
    pub fn update_policy_wasm(&mut self, policy_wasm: &[u8]) {
        let wasm_hash = sha256(policy_wasm);
        self.policy_wasm_sha256 = hex::encode(wasm_hash);
        self.wasm_hash = wasm_hash;
    }

    /// Records appended so far.
    #[must_use]
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    /// Anchor covering the current tip. A shorter prefix will not verify.
    #[must_use]
    pub fn anchor(&self) -> AuditAnchor {
        let mut message = self.prev_hash.to_vec();
        message.extend_from_slice(&self.sequence.to_le_bytes());
        let signature = self.signing_key.sign(&message);
        AuditAnchor {
            length: self.sequence,
            tip_hex: hex::encode(self.prev_hash),
            signature_b64: b64(&signature.to_bytes()),
        }
    }

    /// Appends `event` after rejecting any raw vault secret that would land in the record.
    ///
    /// # Errors
    /// Returns [`AuditVerifyError::RawSecret`] when `secrets` appears as a JSON string
    /// in the canonical record. The log is left unchanged.
    pub fn append(
        &mut self,
        event: AuditEvent,
        secrets: &[String],
    ) -> Result<AuditRecord, AuditVerifyError> {
        let sequence = self.sequence.saturating_add(1);
        let body = event_body(&self.policy_wasm_sha256, sequence, &self.prev_hash, &event);
        let jcs = to_jcs_bytes(&body);
        for secret in secrets {
            if !secret.is_empty() && contains_slice(&jcs, &jcs_string(secret)) {
                return Err(AuditVerifyError::RawSecret { sequence });
            }
        }
        let record_hash = chain_hash(&self.prev_hash, &self.wasm_hash, &jcs);
        let critical = is_critical(&event.verdict, &event.phase);
        let signature = if critical {
            b64(&self.signing_key.sign(&record_hash).to_bytes())
        } else {
            String::new()
        };
        let record = AuditRecord {
            schema_version: 1,
            sequence,
            timestamp_ms: event.timestamp_ms,
            session_id: event.session_id,
            principal_id: event.principal_id,
            policy_wasm_sha256: self.policy_wasm_sha256.clone(),
            capability_kind: event.capability_kind,
            target: event.target,
            phase: event.phase,
            ambient_lattice: AmbientLattice {
                confidentiality: event.confidentiality,
                integrity: event.integrity,
            },
            verdict: event.verdict,
            triggered_rules: event.triggered_rules,
            prev_hash_blake3: hex::encode(self.prev_hash),
            record_hash_blake3: hex::encode(record_hash),
            ed25519_signature: signature,
        };
        if self.sink.is_some() {
            let mut line = serde_json::to_string(&record)
                .map_err(|_| AuditVerifyError::SinkWrite { sequence })?;
            line.push('\n');
            let sink = self
                .sink
                .as_mut()
                .ok_or(AuditVerifyError::SinkWrite { sequence })?;
            sink.write_all(line.as_bytes())
                .map_err(|_| AuditVerifyError::SinkWrite { sequence })?;
            sink.flush()
                .map_err(|_| AuditVerifyError::SinkWrite { sequence })?;
        }
        self.prev_hash = record_hash;
        self.sequence = sequence;
        self.records.push(record.clone());
        self.trim_memory_buffer();
        Ok(record)
    }
}

/// Checks linkage, sequence continuity, hashes, and critical-event signatures.
///
/// Suffix truncation of a valid prefix still verifies here. Use
/// [`verify_audit_log_anchored`] to reject it.
///
/// # Errors
/// Returns the first [`AuditVerifyError`] found.
pub fn verify_audit_log(
    records: &[AuditRecord],
    verifying_key: &VerifyingKey,
) -> Result<(), AuditVerifyError> {
    verify_audit_log_inner(records, Some(verifying_key))
}

/// Checks sequence continuity, BLAKE3 hash-chain linkage, and presence of
/// critical-event signatures without requiring the Ed25519 verifying key.
///
/// Use [`verify_audit_log`] when the Ed25519 public key is available for full
/// cryptographic signature verification.
///
/// # Errors
/// Returns the first [`AuditVerifyError`] found.
pub fn verify_audit_log_hashes(records: &[AuditRecord]) -> Result<(), AuditVerifyError> {
    verify_audit_log_inner(records, None)
}

fn verify_audit_log_inner(
    records: &[AuditRecord],
    verifying_key: Option<&VerifyingKey>,
) -> Result<(), AuditVerifyError> {
    let mut prev = [0_u8; 32];
    for (offset, record) in records.iter().enumerate() {
        let expected = u64::try_from(offset).unwrap_or(0).saturating_add(1);
        prev = verify_next_record(record, expected, &prev, verifying_key)?;
    }
    Ok(())
}

/// Checks one record against `expected_sequence` and `prev_hash`.
///
/// Returns the record digest, which is the previous hash of the next record.
/// Callers that tail a log keep this digest and the next sequence number
/// instead of the whole chain.
///
/// # Errors
/// Returns the first [`AuditVerifyError`] for this record.
pub fn verify_next_record(
    record: &AuditRecord,
    expected_sequence: u64,
    prev_hash: &[u8; 32],
    verifying_key: Option<&VerifyingKey>,
) -> Result<[u8; 32], AuditVerifyError> {
    if record.sequence != expected_sequence {
        return Err(AuditVerifyError::SequenceGap {
            expected: expected_sequence,
            found: record.sequence,
        });
    }
    if record.prev_hash_blake3 != hex::encode(prev_hash) {
        return Err(AuditVerifyError::BrokenLink {
            sequence: record.sequence,
        });
    }
    let wasm_hash = match hex::decode(&record.policy_wasm_sha256) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0_u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => {
            return Err(AuditVerifyError::HashMismatch {
                sequence: record.sequence,
            });
        }
    };
    let body = json!({
        "schema_version": record.schema_version,
        "sequence": record.sequence,
        "timestamp_ms": record.timestamp_ms,
        "session_id": record.session_id,
        "principal_id": record.principal_id,
        "policy_wasm_sha256": record.policy_wasm_sha256,
        "capability_kind": record.capability_kind,
        "target": record.target,
        "phase": record.phase,
        "ambient_lattice": {
            "confidentiality": record.ambient_lattice.confidentiality,
            "integrity": record.ambient_lattice.integrity,
        },
        "verdict": record.verdict,
        "triggered_rules": record.triggered_rules,
        "prev_hash_blake3": record.prev_hash_blake3,
    });
    let jcs = to_jcs_bytes(&body);
    let digest = chain_hash(prev_hash, &wasm_hash, &jcs);
    if hex::encode(digest) != record.record_hash_blake3 {
        return Err(AuditVerifyError::HashMismatch {
            sequence: record.sequence,
        });
    }
    if is_critical(&record.verdict, &record.phase) && record.ed25519_signature.is_empty() {
        return Err(AuditVerifyError::UnsignedCritical {
            sequence: record.sequence,
        });
    }
    if !record.ed25519_signature.is_empty()
        && let Some(vk) = verifying_key
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&record.ed25519_signature)
            .map_err(|_| AuditVerifyError::BadSignature {
                sequence: record.sequence,
            })?;
        let sig_bytes: [u8; 64] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| AuditVerifyError::BadSignature {
                    sequence: record.sequence,
                })?;
        let signature = Signature::from_bytes(&sig_bytes);
        vk.verify(&digest, &signature)
            .map_err(|_| AuditVerifyError::BadSignature {
                sequence: record.sequence,
            })?;
    }
    Ok(digest)
}

/// Verifies the chain and that `anchor` signs this exact tip and length.
///
/// # Errors
/// Returns a chain error, or [`AuditVerifyError::Truncated`] when the anchor
/// describes a different length or tip.
pub fn verify_audit_log_anchored(
    records: &[AuditRecord],
    verifying_key: &VerifyingKey,
    anchor: &AuditAnchor,
) -> Result<(), AuditVerifyError> {
    verify_audit_log(records, verifying_key)?;
    let found = u64::try_from(records.len()).unwrap_or(0);
    if anchor.length != found {
        return Err(AuditVerifyError::Truncated {
            expected: anchor.length,
            found,
        });
    }
    let tip = hex::decode(&anchor.tip_hex).unwrap_or_default();
    if records.is_empty() {
        if tip.as_slice() != [0_u8; 32] {
            return Err(AuditVerifyError::Truncated {
                expected: anchor.length,
                found,
            });
        }
    } else if let Some(last) = records.last()
        && last.record_hash_blake3 != anchor.tip_hex
    {
        return Err(AuditVerifyError::Truncated {
            expected: anchor.length,
            found,
        });
    }
    let mut tip_bytes = [0_u8; 32];
    if tip.len() == 32 {
        tip_bytes.copy_from_slice(&tip);
    }
    let mut message = tip_bytes.to_vec();
    message.extend_from_slice(&anchor.length.to_le_bytes());
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&anchor.signature_b64)
        .map_err(|_| AuditVerifyError::BadSignature { sequence: found })?;
    let sig_bytes: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| AuditVerifyError::BadSignature { sequence: found })?;
    verifying_key
        .verify(&message, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| AuditVerifyError::BadSignature { sequence: found })?;
    Ok(())
}

fn event_body(wasm_hex: &str, sequence: u64, prev: &[u8; 32], event: &AuditEvent) -> Value {
    json!({
        "schema_version": 1,
        "sequence": sequence,
        "timestamp_ms": event.timestamp_ms,
        "session_id": event.session_id,
        "principal_id": event.principal_id,
        "policy_wasm_sha256": wasm_hex,
        "capability_kind": event.capability_kind,
        "target": event.target,
        "phase": event.phase,
        "ambient_lattice": {
            "confidentiality": event.confidentiality,
            "integrity": event.integrity,
        },
        "verdict": event.verdict,
        "triggered_rules": event.triggered_rules,
        "prev_hash_blake3": hex::encode(prev),
    })
}

fn is_critical(verdict: &str, phase: &str) -> bool {
    verdict == "DENY"
        || verdict == "REQUIRE_APPROVAL"
        || phase == "session_close"
        || phase == "schema_drift"
        || phase == "integrity_endorse"
}

fn chain_hash(prev: &[u8; 32], wasm: &[u8; 32], jcs: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(prev);
    hasher.update(wasm);
    hasher.update(jcs);
    let mut out = [0_u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    for start in 0..=last {
        let mut same = true;
        for (offset, byte) in needle.iter().enumerate() {
            if haystack.get(start + offset) != Some(byte) {
                same = false;
                break;
            }
        }
        if same {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn event(verdict: &str, phase: &str) -> AuditEvent {
        AuditEvent {
            timestamp_ms: 10,
            session_id: "sess".to_owned(),
            principal_id: "user:support".to_owned(),
            capability_kind: "tool".to_owned(),
            target: "banking::sepa_payout".to_owned(),
            phase: phase.to_owned(),
            confidentiality: "PUBLIC".to_owned(),
            integrity: "TRUSTED_USER".to_owned(),
            verdict: verdict.to_owned(),
            triggered_rules: vec!["EscalateUntrustedOrHighValue".to_owned()],
        }
    }

    #[test]
    fn chain_detects_mutation_reorder_and_interior_truncation() {
        let key = SigningKey::generate(&mut OsRng);
        let mut logger = AuditLogger::new(key.clone(), b"policy-wasm");
        logger.append(event("ALLOW", "before_call"), &[]).unwrap();
        logger.append(event("DENY", "before_call"), &[]).unwrap();
        logger.append(event("MASK", "after_call"), &[]).unwrap();
        let records = logger.records().to_vec();
        let vk = key.verifying_key();
        verify_audit_log(&records, &vk).unwrap();

        let mut mutated = records.clone();
        mutated[1].verdict = "ALLOW".to_owned();
        assert!(matches!(
            verify_audit_log(&mutated, &vk),
            Err(AuditVerifyError::HashMismatch { .. })
        ));

        let mut reordered = records.clone();
        reordered.swap(0, 1);
        assert!(verify_audit_log(&reordered, &vk).is_err());

        let interior = vec![records[0].clone(), records[2].clone()];
        assert!(matches!(
            verify_audit_log(&interior, &vk),
            Err(AuditVerifyError::SequenceGap { .. } | AuditVerifyError::BrokenLink { .. })
        ));

        let anchor = logger.anchor();
        verify_audit_log_anchored(&records, &vk, &anchor).unwrap();
        let prefix = &records[..records.len() - 1];
        assert!(matches!(
            verify_audit_log_anchored(prefix, &vk, &anchor),
            Err(AuditVerifyError::Truncated { .. })
        ));
    }

    #[test]
    fn refuses_raw_secret_in_a_string_field() {
        let key = SigningKey::generate(&mut OsRng);
        let mut logger = AuditLogger::new(key, b"wasm");
        let mut ev = event("DENY", "before_call");
        ev.target = "ES9121000418450200051332".to_owned();
        let err = logger
            .append(ev, &["ES9121000418450200051332".to_owned()])
            .unwrap_err();
        assert!(matches!(err, AuditVerifyError::RawSecret { .. }));
        assert!(logger.records().is_empty());
    }

    #[test]
    fn streaming_sink_and_bounded_ram_preserve_anchored_verification() {
        let path =
            std::env::temp_dir().join(format!("limes-audit-stream-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let key = SigningKey::generate(&mut OsRng);
        let vk = key.verifying_key();
        let mut logger = AuditLogger::new(key, b"wasm-stream");
        logger.attach_jsonl_sink(&path).unwrap();
        logger.set_max_in_memory(Some(10));

        for i in 0..80_u64 {
            let verdict = if i % 5 == 0 { "DENY" } else { "ALLOW" };
            logger.append(event(verdict, "before_call"), &[]).unwrap();
        }
        assert_eq!(logger.total_appended(), 80);
        assert_eq!(logger.records().len(), 10);
        let anchor = logger.anchor();
        assert_eq!(anchor.length, 80);

        let disk = std::fs::read_to_string(&path).unwrap();
        let parsed: Vec<AuditRecord> = disk
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(parsed.len(), 80);
        verify_audit_log_anchored(&parsed, &vk, &anchor).unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
