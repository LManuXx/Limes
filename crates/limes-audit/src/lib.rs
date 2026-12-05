//! GDPR-conscious tamper-evident audit log (`BLAKE3` + `Ed25519`) and the
//! principal/global budget write-ahead log.

pub mod chain;
pub mod jcs;
pub mod wal;

pub use chain::{
    AmbientLattice, AuditAnchor, AuditEvent, AuditLogger, AuditRecord, AuditVerifyError,
    verify_audit_log, verify_audit_log_anchored,
};
pub use jcs::to_jcs_bytes;
pub use wal::{BudgetSnapshot, PrincipalBudgetStore, WalError};
