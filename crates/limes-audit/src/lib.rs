//! GDPR-conscious tamper-evident audit log (`BLAKE3` + `Ed25519`) and the
//! principal/global budget write-ahead log.

pub mod bundle;
pub mod chain;
pub mod jcs;
pub mod redis;
pub mod siem;
pub mod wal;

pub use bundle::{BUNDLE_FORMAT_VERSION, BundleError, SignedPolicyBundle};
pub use chain::{
    AmbientLattice, AuditAnchor, AuditEvent, AuditLogger, AuditRecord, AuditVerifyError,
    verify_audit_log, verify_audit_log_anchored, verify_audit_log_hashes, verify_next_record,
};
pub use jcs::to_jcs_bytes;
pub use redis::RedisBudgetBackend;
pub use siem::{SiemFormat, format_audit_record_siem, siem_hmac_hex};
pub use wal::{
    BudgetBackend, BudgetSnapshot, DEFAULT_INFLIGHT_STALE_TTL_MS, PrincipalBudgetStore, WalError,
};
