//! Deterministic lowering and register allocation from [`HirPolicy`] to [`EfaProgram`].

use core::fmt;

use limes_hir::{HirExpr, HirPolicy};
use limes_types::{QualifiedIdent, WindowSpec};

use crate::model::{
    BudgetRegisterSpec, BudgetSlotId, EfaCapabilitySpec, EfaProgram, HistoryBitId,
    MAX_HISTORY_BITS, MAX_SESSION_STATE_BYTES, RegisterBankLayout, SESSION_HEADER_BYTES,
    WINDOW_RING_CAPACITY,
};

/// Error produced when a policy exceeds deterministic hardware register bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EfaError {
    /// Policy references more than 256 distinct `called_before` targets.
    TooManyHistoryBits {
        /// Number of distinct prerequisites requested.
        requested: usize,
    },
    /// Allocated `SessionState` registers exceed the `4096`-byte (`4 KiB`) WASM ABI cap.
    SessionStateTooLarge {
        /// Computed byte footprint.
        computed_bytes: usize,
        /// Hard maximum (`4096`).
        max_bytes: usize,
    },
}

impl fmt::Display for EfaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyHistoryBits { requested } => write!(
                f,
                "policy requires {requested} 'called_before' history bits (maximum is {MAX_HISTORY_BITS})"
            ),
            Self::SessionStateTooLarge {
                computed_bytes,
                max_bytes,
            } => write!(
                f,
                "compiled SessionState requires {computed_bytes} bytes, exceeding {max_bytes}-byte WASM ABI limit"
            ),
        }
    }
}

impl std::error::Error for EfaError {}

/// Lowers a validated [`HirPolicy`] into a deterministic [`EfaProgram`] with
/// cache-aligned register offsets inside `< 4 KiB` linear memory.
///
/// # Errors
/// Returns [`EfaError`] if register allocation exceeds `MAX_HISTORY_BITS` or
/// `MAX_SESSION_STATE_BYTES`.
pub fn lower_hir_to_efa(hir: &HirPolicy) -> Result<EfaProgram, EfaError> {
    // 1. Collect all distinct capabilities referenced by `called_before(...)` or `commit_history`
    let mut history_targets: Vec<QualifiedIdent> = Vec::new();
    for cap in &hir.capabilities {
        if cap.on_result.commit_history_guard.is_some() {
            push_unique_ident(&mut history_targets, &cap.target);
        }
        for cond in cap.allow_conditions.iter().flatten() {
            collect_called_before_targets(cond, &mut history_targets);
        }
        if let Some(Some(guard)) = &cap.on_result.commit_history_guard {
            collect_called_before_targets(guard, &mut history_targets);
        }
    }
    for rule in &hir.rules {
        if let Some(cond) = &rule.condition {
            collect_called_before_targets(cond, &mut history_targets);
        }
    }
    for limit in &hir.limits {
        if let Some(cond) = &limit.condition {
            collect_called_before_targets(cond, &mut history_targets);
        }
    }

    if history_targets.len() > MAX_HISTORY_BITS {
        return Err(EfaError::TooManyHistoryBits {
            requested: history_targets.len(),
        });
    }

    let mut history_bits = Vec::with_capacity(history_targets.len());
    for (idx, ident) in history_targets.into_iter().enumerate() {
        let bit_u16 = u16::try_from(idx).unwrap_or(0);
        history_bits.push((ident, HistoryBitId(bit_u16)));
    }

    // 2. Allocate 8-byte aligned budget register slots starting at offset 0x30 (48 bytes):
    //    - Session window slot: 16 bytes (`committed: i64` + `inflight: i64`)
    //    - Sliding window slot: 24 bytes header (`committed: i64`, `inflight: i64`, `head_len: u64`)
    //      + `WINDOW_RING_CAPACITY * 16` bytes (`(timestamp_ms: u64, delta: i64)`).
    let mut current_offset = SESSION_HEADER_BYTES;
    let mut budget_offsets = Vec::with_capacity(hir.limits.len());
    let mut budgets = Vec::with_capacity(hir.limits.len());

    for (idx, lim) in hir.limits.iter().enumerate() {
        let slot_size = match lim.window {
            WindowSpec::Session => 16_usize,
            WindowSpec::SlidingMs(_) => 24_usize + (WINDOW_RING_CAPACITY * 16_usize),
        };
        let byte_offset = current_offset;
        current_offset = current_offset.saturating_add(slot_size);

        if current_offset > MAX_SESSION_STATE_BYTES {
            return Err(EfaError::SessionStateTooLarge {
                computed_bytes: current_offset,
                max_bytes: MAX_SESSION_STATE_BYTES,
            });
        }

        let slot_u16 = u16::try_from(idx).unwrap_or(0);
        budget_offsets.push(byte_offset);
        budgets.push(BudgetRegisterSpec {
            slot_id: BudgetSlotId(slot_u16),
            metric: lim.metric.clone(),
            ceiling: lim.ceiling,
            window: lim.window,
            scope: lim.scope,
            condition: lim.condition.clone(),
            message: lim.message.clone(),
            byte_offset,
        });
    }

    let layout = RegisterBankLayout {
        total_bytes: current_offset,
        history_bits,
        budget_offsets,
    };

    // 3. Bind capabilities to their allocated history bits
    let mut capabilities = Vec::with_capacity(hir.capabilities.len());
    for cap in &hir.capabilities {
        let history_bit = layout.history_bit_for(&cap.target);
        capabilities.push(EfaCapabilitySpec {
            kind: cap.kind,
            target: cap.target.clone(),
            allow_conditions: cap.allow_conditions.clone(),
            explicit_clearance: cap.explicit_clearance,
            hydrated_fields: cap.hydrated_fields.clone(),
            history_bit,
            on_result: cap.on_result.clone(),
            on_error: cap.on_error.clone(),
        });
    }

    Ok(EfaProgram {
        name: hir.name.clone(),
        version: hir.version.clone(),
        default_posture: hir.default_posture,
        pin_schemas: hir.pin_schemas,
        compartment_names: hir.compartment_names.clone(),
        layout,
        capabilities,
        rules: hir.rules.clone(),
        budgets,
    })
}

fn collect_called_before_targets(expr: &HirExpr, out: &mut Vec<QualifiedIdent>) {
    match expr {
        HirExpr::CalledBefore(target) => push_unique_ident(out, target),
        HirExpr::Logical { left, right, .. } => {
            collect_called_before_targets(left, out);
            collect_called_before_targets(right, out);
        }
        HirExpr::Not(inner) => collect_called_before_targets(inner, out),
        _ => {}
    }
}

fn push_unique_ident(list: &mut Vec<QualifiedIdent>, candidate: &QualifiedIdent) {
    if !list.iter().any(|existing| existing == candidate) {
        list.push(candidate.clone());
    }
}
