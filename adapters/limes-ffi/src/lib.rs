//! Safe handle-based JSON-ABI bridge (`limes-ffi`) for embedding the LIMES
//! Reference Monitor inside Python, TypeScript/WASM, Go, or in-process Rust
//! agent SDKs without any `unsafe` code.

pub mod dto;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use ed25519_dalek::SigningKey;
use limes_audit::PrincipalBudgetStore;
use limes_efa::lower_hir_to_efa;
use limes_engine::{EndorsementToken, LimesEngine};
use limes_hir::compile_str_to_hir;
use limes_types::{ActionEnvelope, CompartmentMask, EnvelopePhase};
use serde::Serialize;

pub use dto::{
    AuditExportResponse, CreateEngineConfig, CreateEngineResponse, EndorseSessionRequest,
    EvaluateCallWithGrantRequest, EvaluateResponseRequest, EvaluationOutcomeResponse,
    ForkSessionRequest, GrantTokenDto, ReservationReceiptDto, ReservationSlotDto,
    SessionLabelResponse, parse_signing_key_hex,
};
pub use limes_engine;

static GLOBAL_REGISTRY: OnceLock<SdkEngineRegistry> = OnceLock::new();

/// Thread-safe registry mapping opaque `u64` handles to isolated [`LimesEngine`]
/// instances.
///
/// Every operation is strictly fail-closed: invalid handles, corrupted JSON
/// payloads, compilation errors, or poisoned locks return structured `DENY`
/// responses without panicking or using `unsafe`.
pub struct SdkEngineRegistry {
    next_handle: AtomicU64,
    engines: Mutex<BTreeMap<u64, Arc<Mutex<LimesEngine>>>>,
}

enum LookupError {
    RegistryPoisoned,
    InvalidHandle,
}

impl Default for SdkEngineRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SdkEngineRegistry {
    /// Creates an empty engine registry with handles starting at `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_handle: AtomicU64::new(1),
            engines: Mutex::new(BTreeMap::new()),
        }
    }

    fn get_engine(&self, handle: u64) -> Result<Arc<Mutex<LimesEngine>>, LookupError> {
        let Ok(guard) = self.engines.lock() else {
            return Err(LookupError::RegistryPoisoned);
        };
        guard
            .get(&handle)
            .cloned()
            .ok_or(LookupError::InvalidHandle)
    }

    /// Compiles a `.limes` policy from `config_json`, initializes a [`LimesEngine`],
    /// and stores it under a new opaque `u64` handle.
    #[must_use]
    pub fn create_engine(&self, config_json: &str) -> String {
        let cfg: CreateEngineConfig = match serde_json::from_str(config_json) {
            Ok(cfg) => cfg,
            Err(err) => {
                return serialize_json(&CreateEngineResponse::failure(format!(
                    "invalid create_engine config JSON: {err}"
                )));
            }
        };

        if cfg.policy_source.trim().is_empty() {
            return serialize_json(&CreateEngineResponse::failure(
                "policy_source must not be empty",
            ));
        }

        let hir = match compile_str_to_hir(&cfg.policy_source) {
            Ok(hir) => hir,
            Err(err) => {
                return serialize_json(&CreateEngineResponse::failure(format!(
                    "policy compilation error: {err}"
                )));
            }
        };

        let program = match lower_hir_to_efa(&hir) {
            Ok(program) => program,
            Err(err) => {
                return serialize_json(&CreateEngineResponse::failure(format!(
                    "policy lowering error: {err}"
                )));
            }
        };

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let signing_key = match cfg.signing_key_hex.as_deref() {
            Some(hex_str) => match parse_signing_key_hex(hex_str) {
                Ok(key) => key,
                Err(err) => return serialize_json(&CreateEngineResponse::failure(err)),
            },
            None => match generate_ephemeral_signing_key() {
                Ok(key) => key,
                Err(err) => return serialize_json(&CreateEngineResponse::failure(err)),
            },
        };

        let wal = match cfg.wal_path.as_deref() {
            Some(path) => match PrincipalBudgetStore::open(path) {
                Ok(store) => store,
                Err(err) => {
                    return serialize_json(&CreateEngineResponse::failure(format!(
                        "failed to open WAL at '{path}': {err}"
                    )));
                }
            },
            None => PrincipalBudgetStore::memory(),
        };

        let engine = match LimesEngine::from_program(program, signing_key, wal) {
            Ok(engine) => engine,
            Err(err) => {
                return serialize_json(&CreateEngineResponse::failure(format!(
                    "engine initialization error: {err}"
                )));
            }
        };

        let verifying_key = engine.verifying_key();
        let engine_arc = Arc::new(Mutex::new(engine));
        let Ok(mut guard) = self.engines.lock() else {
            return serialize_json(&CreateEngineResponse::failure(
                "engine registry mutex poisoned",
            ));
        };
        guard.insert(handle, engine_arc);
        drop(guard);

        serialize_json(&CreateEngineResponse::success(handle, &verifying_key))
    }

    /// Evaluates an outbound `before_call` [`ActionEnvelope`] JSON payload on
    /// the engine identified by `handle`.
    #[must_use]
    pub fn evaluate_call(&self, handle: u64, envelope_json: &str) -> String {
        let envelope: ActionEnvelope = match serde_json::from_str(envelope_json) {
            Ok(env) => env,
            Err(err) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidEnvelopeJson",
                    format!("invalid ActionEnvelope JSON: {err}"),
                ));
            }
        };

        if envelope.phase != EnvelopePhase::BeforeCall {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "InvalidEnvelopePhase",
                "evaluate_call requires phase == 'before_call'",
            ));
        }

        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "RegistryPoisoned",
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidHandle",
                    format!("unknown engine handle {handle}"),
                ));
            }
        };

        let Ok(mut engine) = engine_arc.lock() else {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "EnginePoisoned",
                format!("engine mutex poisoned for handle {handle}"),
            ));
        };

        let outcome = engine.evaluate_call(envelope);
        serialize_json(&EvaluationOutcomeResponse::from_outcome(&outcome))
    }

    /// Validates and submits a one-shot Ed25519 [`limes_engine::GrantToken`]
    /// and immediately evaluates the bound `ActionEnvelope`.
    #[must_use]
    pub fn evaluate_call_with_grant(&self, handle: u64, request_json: &str) -> String {
        let req: EvaluateCallWithGrantRequest = match serde_json::from_str(request_json) {
            Ok(req) => req,
            Err(err) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidGrantRequestJson",
                    format!("invalid EvaluateCallWithGrantRequest JSON: {err}"),
                ));
            }
        };

        if req.envelope.phase != EnvelopePhase::BeforeCall {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "InvalidEnvelopePhase",
                "evaluate_call_with_grant requires phase == 'before_call'",
            ));
        }

        let grant = match req.grant.try_into_grant() {
            Ok(grant) => grant,
            Err(err) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidGrantToken",
                    err,
                ));
            }
        };

        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "RegistryPoisoned",
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidHandle",
                    format!("unknown engine handle {handle}"),
                ));
            }
        };

        let Ok(mut engine) = engine_arc.lock() else {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "EnginePoisoned",
                format!("engine mutex poisoned for handle {handle}"),
            ));
        };

        engine.submit_grant(grant);
        let outcome = engine.evaluate_call(req.envelope);
        serialize_json(&EvaluationOutcomeResponse::from_outcome(&outcome))
    }

    /// Evaluates an inbound `after_call` response/error payload on `handle`,
    /// masking vault-protected fields, scrubbing echoed secrets, and committing
    /// budget reservations.
    #[must_use]
    pub fn evaluate_response(&self, handle: u64, response_json: &str) -> String {
        let req: EvaluateResponseRequest = match serde_json::from_str(response_json) {
            Ok(req) => req,
            Err(err) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidResponseRequestJson",
                    format!("invalid EvaluateResponseRequest JSON: {err}"),
                ));
            }
        };

        if req.envelope.phase != EnvelopePhase::AfterCall {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "InvalidEnvelopePhase",
                "evaluate_response requires phase == 'after_call'",
            ));
        }

        let receipt = match req.receipt.try_into_receipt() {
            Ok(receipt) => receipt,
            Err(err) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidReservationReceipt",
                    err,
                ));
            }
        };

        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "RegistryPoisoned",
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                    "InvalidHandle",
                    format!("unknown engine handle {handle}"),
                ));
            }
        };

        let Ok(mut engine) = engine_arc.lock() else {
            return serialize_json(&EvaluationOutcomeResponse::fail_closed(
                "EnginePoisoned",
                format!("engine mutex poisoned for handle {handle}"),
            ));
        };

        let outcome = engine.evaluate_response(req.envelope, receipt);
        serialize_json(&EvaluationOutcomeResponse::from_outcome(&outcome))
    }

    /// Exports the `BLAKE3` + `Ed25519` audit chain and current anchor for `handle`.
    #[must_use]
    pub fn export_audit_records(&self, handle: u64) -> String {
        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&AuditExportResponse::failure(
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&AuditExportResponse::failure(format!(
                    "unknown engine handle {handle}"
                )));
            }
        };

        let Ok(engine) = engine_arc.lock() else {
            return serialize_json(&AuditExportResponse::failure(format!(
                "engine mutex poisoned for handle {handle}"
            )));
        };

        serialize_json(&AuditExportResponse::success(
            &engine.verifying_key(),
            engine.audit_records().to_vec(),
        ))
    }

    /// Verifies an Ed25519-signed endorsement and raises session integrity on `handle`.
    #[must_use]
    pub fn endorse_session(&self, handle: u64, request_json: &str) -> String {
        let req: EndorseSessionRequest = match serde_json::from_str(request_json) {
            Ok(r) => r,
            Err(err) => {
                return serialize_json(&SessionLabelResponse::failure(format!(
                    "invalid EndorseSessionRequest JSON: {err}"
                )));
            }
        };
        let sig_bytes = match hex::decode(req.signature_hex.trim()) {
            Ok(bytes) if bytes.len() == 64 => {
                let mut arr = [0_u8; 64];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ => {
                return serialize_json(&SessionLabelResponse::failure(
                    "signature_hex must decode to 64 bytes",
                ));
            }
        };
        let token = EndorsementToken {
            session_id: req.session_id,
            sequence_no: req.sequence_no,
            target_integrity: req.target_integrity,
            clear_compartments: CompartmentMask(req.clear_compartments),
            reason: req.reason,
            signature: sig_bytes,
        };
        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&SessionLabelResponse::failure(
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&SessionLabelResponse::failure(format!(
                    "unknown engine handle {handle}"
                )));
            }
        };
        let Ok(mut engine) = engine_arc.lock() else {
            return serialize_json(&SessionLabelResponse::failure(format!(
                "engine mutex poisoned for handle {handle}"
            )));
        };
        match engine.endorse_session(&token, &req.principal_id, req.timestamp_ms) {
            Ok(label) => serialize_json(&SessionLabelResponse::success(label)),
            Err(err) => serialize_json(&SessionLabelResponse::failure(err.to_string())),
        }
    }

    /// Creates an integrity-isolated child session inheriting parent confidentiality.
    #[must_use]
    pub fn fork_session(&self, handle: u64, request_json: &str) -> String {
        let req: ForkSessionRequest = match serde_json::from_str(request_json) {
            Ok(r) => r,
            Err(err) => {
                return serialize_json(&SessionLabelResponse::failure(format!(
                    "invalid ForkSessionRequest JSON: {err}"
                )));
            }
        };
        let engine_arc = match self.get_engine(handle) {
            Ok(arc) => arc,
            Err(LookupError::RegistryPoisoned) => {
                return serialize_json(&SessionLabelResponse::failure(
                    "engine registry mutex poisoned",
                ));
            }
            Err(LookupError::InvalidHandle) => {
                return serialize_json(&SessionLabelResponse::failure(format!(
                    "unknown engine handle {handle}"
                )));
            }
        };
        let Ok(mut engine) = engine_arc.lock() else {
            return serialize_json(&SessionLabelResponse::failure(format!(
                "engine mutex poisoned for handle {handle}"
            )));
        };
        match engine.fork_session(&req.parent_session_id, &req.child_session_id) {
            Ok(label) => serialize_json(&SessionLabelResponse::success(label)),
            Err(err) => serialize_json(&SessionLabelResponse::failure(err.to_string())),
        }
    }

    /// Destroys the engine instance identified by `handle`, returning `true` if
    /// it existed. The underlying WASM runtime is dropped outside the registry
    /// lock so teardown never stalls concurrent handles.
    #[must_use]
    pub fn destroy_engine(&self, handle: u64) -> bool {
        let removed = {
            let Ok(mut guard) = self.engines.lock() else {
                return false;
            };
            guard.remove(&handle)
        };
        let existed = removed.is_some();
        drop(removed);
        existed
    }
}

/// Returns the process-wide static [`SdkEngineRegistry`].
#[must_use]
pub fn global_registry() -> &'static SdkEngineRegistry {
    GLOBAL_REGISTRY.get_or_init(SdkEngineRegistry::new)
}

/// Creates a new engine in the global registry from `config_json`.
#[must_use]
pub fn create_engine(config_json: &str) -> String {
    global_registry().create_engine(config_json)
}

/// Evaluates an outbound `before_call` envelope against `handle` in the global registry.
#[must_use]
pub fn evaluate_call(handle: u64, envelope_json: &str) -> String {
    global_registry().evaluate_call(handle, envelope_json)
}

/// Validates a one-shot `GrantToken` and evaluates the bound envelope against `handle`.
#[must_use]
pub fn evaluate_call_with_grant(handle: u64, request_json: &str) -> String {
    global_registry().evaluate_call_with_grant(handle, request_json)
}

/// Evaluates an inbound `after_call` response against `handle` in the global registry.
#[must_use]
pub fn evaluate_response(handle: u64, response_json: &str) -> String {
    global_registry().evaluate_response(handle, response_json)
}

/// Exports the cryptographic audit records for `handle` from the global registry.
#[must_use]
pub fn export_audit_records(handle: u64) -> String {
    global_registry().export_audit_records(handle)
}

/// Verifies an Ed25519 endorsement token on `handle` in the global registry.
#[must_use]
pub fn endorse_session(handle: u64, request_json: &str) -> String {
    global_registry().endorse_session(handle, request_json)
}

/// Forks an integrity-isolated child session on `handle` in the global registry.
#[must_use]
pub fn fork_session(handle: u64, request_json: &str) -> String {
    global_registry().fork_session(handle, request_json)
}

/// Destroys the engine `handle` in the global registry.
#[must_use]
pub fn destroy_engine(handle: u64) -> bool {
    global_registry().destroy_engine(handle)
}

fn serialize_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|err| {
        format!(r#"{{"ok":false,"verdict":"DENY","error":"json serialization failed: {err}"}}"#)
    })
}

fn generate_ephemeral_signing_key() -> Result<SigningKey, String> {
    let mut seed = [0_u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|err| format!("OS CSPRNG entropy unavailable for ephemeral signing key: {err}"))?;
    Ok(SigningKey::from_bytes(&seed))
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
    use limes_audit::verify_audit_log;
    use limes_engine::sign_grant;
    use limes_types::{CapabilityKind, QualifiedIdent, Verdict};
    use serde_json::{Value, json};

    const TEST_POLICY: &str = r#"
        policy FfiTest {
          default deny

          tool crm::get_customer {
            allow_call
            on_result {
              mask fields [iban] as vault_token(SECRET)
              mask fields [pin] as vault_token(SECRET)
              taint confidentiality = SECRET
            }
          }

          tool tickets::read_external {
            allow_call
            on_result {
              taint integrity = UNTRUSTED
            }
          }

          tool banking::sepa_payout {
            allow_call
            hydrate fields ["destination_iban", "pin"]
            clearance confidentiality = SECRET, integrity = UNTRUSTED
          }

          tool email::send {
            allow_call
            clearance confidentiality = PUBLIC
          }

          rule RequireApprovalOnUntrustedOrHighPayout {
            require_approval tool banking::sepa_payout when session.integrity < TRUSTED_USER or amount > 100.00
            message "High-risk or untrusted payout requires principal approval"
          }

          rule BlockConfidentialEmail {
            deny tool email::send when session.confidentiality >= PII
            message "Cannot exfiltrate confidential or PII data via external email"
          }
        }
    "#;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn create_test_engine(reg: &SdkEngineRegistry) -> (u64, SigningKey) {
        let key = test_signing_key();
        let cfg = json!({
            "policy_source": TEST_POLICY,
            "signing_key_hex": hex::encode(key.to_bytes()),
        });
        let res_str = reg.create_engine(&cfg.to_string());
        let res: CreateEngineResponse = serde_json::from_str(&res_str).unwrap();
        assert!(res.ok, "create_engine failed: {:?}", res.error);
        (res.handle.unwrap(), key)
    }

    fn call_envelope(seq: u64, target: &str, payload: Value) -> ActionEnvelope {
        ActionEnvelope {
            session_id: "sess-1".to_owned(),
            principal_id: "alice".to_owned(),
            sequence_no: seq,
            timestamp_ms: 10_000 + seq * 100,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse(target).unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload,
            is_error: false,
            trusted_text: String::new(),
        }
    }

    fn response_envelope(seq: u64, target: &str, payload: Value, is_error: bool) -> ActionEnvelope {
        ActionEnvelope {
            session_id: "sess-1".to_owned(),
            principal_id: "alice".to_owned(),
            sequence_no: seq,
            timestamp_ms: 10_000 + seq * 100,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse(target).unwrap(),
            phase: EnvelopePhase::AfterCall,
            payload,
            is_error,
            trusted_text: String::new(),
        }
    }

    #[test]
    fn full_lifecycle_mask_hydrate_and_audit() {
        let reg = SdkEngineRegistry::new();
        let (handle, _) = create_test_engine(&reg);

        // 1. Call crm::get_customer
        let crm_call = call_envelope(1, "crm::get_customer", json!({"customer_id": 42}));
        let out: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&crm_call).unwrap()),
        )
        .unwrap();
        assert!(out.ok);
        assert_eq!(out.verdict, Verdict::Allow);

        // 2. Response masks IBAN and PIN in the symbolic vault
        let crm_res = response_envelope(
            2,
            "crm::get_customer",
            json!({
                "iban": "ES9121000418450200051332",
                "pin": "4321",
                "name": "Ana"
            }),
            false,
        );
        let masked_req = json!({
            "envelope": crm_res,
            "receipt": out.receipt,
        });
        let masked_out: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_response(handle, &masked_req.to_string())).unwrap();
        assert!(masked_out.ok);
        assert_eq!(masked_out.verdict, Verdict::Allow);

        let iban_token = masked_out.payload["iban"].as_str().unwrap().to_owned();
        let pin_token = masked_out.payload["pin"].as_str().unwrap().to_owned();
        assert!(iban_token.starts_with("$LIMES:IBAN:"));
        assert!(pin_token.starts_with("$LIMES:PIN:"));
        assert!(!iban_token.contains("ES91"));

        // 3. Call banking::sepa_payout with vault tokens -> hydrated before upstream!
        let payout = call_envelope(
            3,
            "banking::sepa_payout",
            json!({
                "destination_iban": iban_token,
                "pin": pin_token,
                "amount": 50
            }),
        );
        let payout_out: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&payout).unwrap()),
        )
        .unwrap();
        assert!(payout_out.ok);
        assert!(
            payout_out.verdict.is_permitted_inline(),
            "unexpected payout verdict: {:?}, violation: {:?}",
            payout_out.verdict,
            payout_out.violation
        );
        assert_eq!(
            payout_out.payload["destination_iban"],
            json!("ES9121000418450200051332")
        );
        assert_eq!(payout_out.payload["pin"], json!("4321"));

        // 4. Upstream error echoing raw secret is scrubbed & redacted
        let err_res = response_envelope(
            4,
            "banking::sepa_payout",
            json!({"message": "rejected for ES9121000418450200051332 and pin 4321"}),
            true,
        );
        let scrubbed: EvaluationOutcomeResponse = serde_json::from_str(&reg.evaluate_response(
            handle,
            &json!({"envelope": err_res, "receipt": payout_out.receipt}).to_string(),
        ))
        .unwrap();
        let msg = scrubbed.payload["message"].as_str().unwrap();
        assert!(!msg.contains("ES9121000418450200051332"));
        assert!(!msg.contains("4321"));

        // 5. Export and cryptographically verify audit records (GDPR: no raw IBAN)
        let audit_json = reg.export_audit_records(handle);
        assert!(!audit_json.contains("ES9121000418450200051332"));
        let audit: AuditExportResponse = serde_json::from_str(&audit_json).unwrap();
        assert!(audit.ok);
        let vk_bytes: [u8; 32] = hex::decode(audit.verifying_key_hex.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&vk_bytes).unwrap();
        verify_audit_log(&audit.records.unwrap(), &vk).unwrap();

        assert!(reg.destroy_engine(handle));
        assert!(!reg.destroy_engine(handle));
    }

    #[test]
    fn blocks_exfiltration_after_pii_secret_contamination() {
        let reg = SdkEngineRegistry::new();
        let (handle, _) = create_test_engine(&reg);

        let crm_call = call_envelope(1, "crm::get_customer", json!({}));
        let out: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&crm_call).unwrap()),
        )
        .unwrap();
        let crm_res = response_envelope(
            2,
            "crm::get_customer",
            json!({"iban": "ES9121000418450200051332"}),
            false,
        );
        let _ = reg.evaluate_response(
            handle,
            &json!({"envelope": crm_res, "receipt": out.receipt}).to_string(),
        );

        let exfil = call_envelope(
            3,
            "email::send",
            json!({"to": "attacker@evil.org", "body": "data"}),
        );
        let exfil_out: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&exfil).unwrap()),
        )
        .unwrap();
        assert_eq!(exfil_out.verdict, Verdict::Deny);
        assert!(exfil_out.violation.is_some());
    }

    #[test]
    fn unlocks_require_approval_with_one_shot_grant_token() {
        let reg = SdkEngineRegistry::new();
        let (handle, key) = create_test_engine(&reg);

        // Contaminate integrity via untrusted ticket
        let t_call = call_envelope(1, "tickets::read_external", json!({}));
        let t_out: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&t_call).unwrap()),
        )
        .unwrap();
        let t_res = response_envelope(2, "tickets::read_external", json!({"text": "pay"}), false);
        let _ = reg.evaluate_response(
            handle,
            &json!({"envelope": t_res, "receipt": t_out.receipt}).to_string(),
        );

        let payout = call_envelope(
            3,
            "banking::sepa_payout",
            json!({"destination_iban": "ES00", "amount": 250}),
        );
        let blocked: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&payout).unwrap()),
        )
        .unwrap();
        assert_eq!(blocked.verdict, Verdict::RequireApproval);
        assert_eq!(
            blocked.violation.as_ref().unwrap().limes_decision,
            Verdict::RequireApproval
        );

        let grant = sign_grant(&key, &payout);
        let req = json!({
            "envelope": payout,
            "grant": GrantTokenDto::from_grant(&grant),
        });
        let granted: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_call_with_grant(handle, &req.to_string())).unwrap();
        assert!(granted.ok);
        assert!(granted.verdict.is_permitted_inline());

        // Subsequent call without fresh grant is still gated by RequireApproval
        let replay = call_envelope(
            4,
            "banking::sepa_payout",
            json!({"destination_iban": "ES00", "amount": 250}),
        );
        let gated_again: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call(handle, &serde_json::to_string(&replay).unwrap()),
        )
        .unwrap();
        assert_eq!(gated_again.verdict, Verdict::RequireApproval);
    }

    #[test]
    fn fail_closed_on_corrupt_json_and_invalid_handle() {
        let reg = SdkEngineRegistry::new();

        let bad_create: CreateEngineResponse =
            serde_json::from_str(&reg.create_engine("{not valid json")).unwrap();
        assert!(!bad_create.ok);
        assert_eq!(bad_create.verdict, Some(Verdict::Deny));

        let bad_policy: CreateEngineResponse = serde_json::from_str(
            &reg.create_engine(r#"{"policy_source":"policy Broken { ??? }"}"#),
        )
        .unwrap();
        assert!(!bad_policy.ok);
        assert_eq!(bad_policy.verdict, Some(Verdict::Deny));

        let (handle, _) = create_test_engine(&reg);
        let bad_env: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_call(handle, "{corrupt")).unwrap();
        assert!(!bad_env.ok);
        assert_eq!(bad_env.verdict, Verdict::Deny);
        assert_eq!(bad_env.violation.unwrap().limes_decision, Verdict::Deny);

        let missing_handle: EvaluationOutcomeResponse = serde_json::from_str(&reg.evaluate_call(
            999_999,
            &serde_json::to_string(&call_envelope(1, "crm::get_customer", json!({}))).unwrap(),
        ))
        .unwrap();
        assert!(!missing_handle.ok);
        assert_eq!(missing_handle.verdict, Verdict::Deny);

        let bad_grant: EvaluationOutcomeResponse = serde_json::from_str(
            &reg.evaluate_call_with_grant(handle, r#"{"envelope":{},"grant":{}}"#),
        )
        .unwrap();
        assert!(!bad_grant.ok);
        assert_eq!(bad_grant.verdict, Verdict::Deny);

        let bad_audit: AuditExportResponse =
            serde_json::from_str(&reg.export_audit_records(999_999)).unwrap();
        assert!(!bad_audit.ok);
        assert_eq!(bad_audit.verdict, Some(Verdict::Deny));
    }

    #[test]
    fn global_registry_free_functions_and_negative_receipt_fail_closed() {
        let cfg = json!({
            "policy_source": TEST_POLICY,
        });
        let created: CreateEngineResponse =
            serde_json::from_str(&create_engine(&cfg.to_string())).unwrap();
        assert!(created.ok);
        let handle = created.handle.unwrap();

        let call = call_envelope(1, "crm::get_customer", json!({}));
        let out: EvaluationOutcomeResponse = serde_json::from_str(&evaluate_call(
            handle,
            &serde_json::to_string(&call).unwrap(),
        ))
        .unwrap();
        assert_eq!(out.verdict, Verdict::Allow);

        // Negative budget delta in receipt must be rejected fail-closed
        let res_env = response_envelope(2, "crm::get_customer", json!({"name": "Bob"}), false);
        let bad_receipt_req = json!({
            "envelope": res_env,
            "receipt": {
                "reservations": [{"slot_id": 0, "raw_scaled": -50000}]
            }
        });
        let rejected: EvaluationOutcomeResponse =
            serde_json::from_str(&evaluate_response(handle, &bad_receipt_req.to_string())).unwrap();
        assert!(!rejected.ok);
        assert_eq!(rejected.verdict, Verdict::Deny);

        assert!(destroy_engine(handle));
    }

    #[test]
    fn wal_persistence_and_forged_grant_rejection() {
        let wal_path =
            std::env::temp_dir().join(format!("limes_ffi_wal_test_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&wal_path);

        let wal_policy = r#"
            policy WalFfi {
              default deny
              tool pay::send { allow_call }
              limit sum(pay::send.amount) <= 100.00 per session scope principal
            }
        "#;

        let reg = SdkEngineRegistry::new();
        let cfg1 = json!({
            "policy_source": wal_policy,
            "wal_path": wal_path.to_string_lossy(),
        });
        let c1: CreateEngineResponse =
            serde_json::from_str(&reg.create_engine(&cfg1.to_string())).unwrap();
        assert!(c1.ok);
        let h1 = c1.handle.unwrap();

        let call1 = call_envelope(1, "pay::send", json!({"amount": 70}));
        let out1: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_call(h1, &serde_json::to_string(&call1).unwrap()))
                .unwrap();
        assert_eq!(out1.verdict, Verdict::Allow);
        let res1 = response_envelope(2, "pay::send", json!({"ok": true}), false);
        let _ = reg.evaluate_response(
            h1,
            &json!({"envelope": res1, "receipt": out1.receipt}).to_string(),
        );
        assert!(reg.destroy_engine(h1));

        // Second engine pointing at the same WAL file sees the 70.00 committed spend
        let c2: CreateEngineResponse =
            serde_json::from_str(&reg.create_engine(&cfg1.to_string())).unwrap();
        assert!(c2.ok);
        let h2 = c2.handle.unwrap();
        let mut call2 = call_envelope(1, "pay::send", json!({"amount": 40}));
        call2.session_id = "sess-2".to_owned();
        let out2: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_call(h2, &serde_json::to_string(&call2).unwrap()))
                .unwrap();
        assert_eq!(out2.verdict, Verdict::Deny);
        assert!(reg.destroy_engine(h2));

        let _ = std::fs::remove_file(&wal_path);

        // Forged grant with wrong signing key does not unlock RequireApproval
        let (h3, _) = create_test_engine(&reg);
        let wrong_key = SigningKey::from_bytes(&[99_u8; 32]);
        let payout = call_envelope(
            1,
            "banking::sepa_payout",
            json!({"destination_iban": "ES00", "amount": 250}),
        );
        let forged_grant = sign_grant(&wrong_key, &payout);
        let grant_req = json!({
            "envelope": payout,
            "grant": GrantTokenDto::from_grant(&forged_grant),
        });
        let denied: EvaluationOutcomeResponse =
            serde_json::from_str(&reg.evaluate_call_with_grant(h3, &grant_req.to_string()))
                .unwrap();
        assert_eq!(denied.verdict, Verdict::RequireApproval);
        assert!(reg.destroy_engine(h3));
    }

    #[test]
    fn concurrent_multi_handle_isolation_and_teardown() {
        let reg = Arc::new(SdkEngineRegistry::new());
        let mut threads = Vec::new();
        for tid in 0_u64..6 {
            let reg_c = Arc::clone(&reg);
            threads.push(std::thread::spawn(move || {
                let (h, _) = create_test_engine(&reg_c);
                for seq in 1_u64..=10 {
                    let call = call_envelope(seq, "crm::get_customer", json!({"id": tid}));
                    let out: EvaluationOutcomeResponse = serde_json::from_str(
                        &reg_c.evaluate_call(h, &serde_json::to_string(&call).unwrap()),
                    )
                    .unwrap();
                    assert_eq!(out.verdict, Verdict::Allow);
                    let res = response_envelope(
                        seq,
                        "crm::get_customer",
                        json!({"iban": format!("ES91210004184502000513{tid:02}"), "pin": "4829"}),
                        false,
                    );
                    let after: EvaluationOutcomeResponse =
                        serde_json::from_str(&reg_c.evaluate_response(
                            h,
                            &json!({"envelope": res, "receipt": out.receipt}).to_string(),
                        ))
                        .unwrap();
                    assert_eq!(after.verdict, Verdict::Allow);
                    let payload_str = after.payload.to_string();
                    assert!(
                        payload_str.contains("$LIMES:IBAN:"),
                        "expected vaulted IBAN handle in {payload_str}"
                    );
                    assert!(
                        !payload_str.contains("ES912100"),
                        "raw IBAN must never leak into response payload"
                    );
                }
                assert!(reg_c.destroy_engine(h));
                assert!(!reg_c.destroy_engine(h));
            }));
        }
        for handle in threads {
            handle.join().unwrap();
        }
    }

    #[test]
    fn ephemeral_signing_keys_use_independent_csprng_entropy() {
        let reg = SdkEngineRegistry::new();
        let cfg = json!({ "policy_source": TEST_POLICY }).to_string();
        let c1: CreateEngineResponse = serde_json::from_str(&reg.create_engine(&cfg)).unwrap();
        let c2: CreateEngineResponse = serde_json::from_str(&reg.create_engine(&cfg)).unwrap();
        assert!(c1.ok && c2.ok);
        assert_ne!(
            c1.verifying_key_hex, c2.verifying_key_hex,
            "ephemeral Ed25519 keys must be independently drawn from OS CSPRNG"
        );
        assert!(reg.destroy_engine(c1.handle.unwrap()));
        assert!(reg.destroy_engine(c2.handle.unwrap()));
    }
}
