//! Extended Finite Automaton (EFA) IR and `< 4 KB` session register bank layout
//! conforming to `docs/spec/wasm-abi-v1.md`.

use limes_hir::{HirEffects, HirExpr, HirLimitMetric, HirRule};
use limes_types::{
    BudgetDelta, BudgetScope, CapabilityKind, DefaultPosture, QualifiedIdent, SecurityLabel,
    WindowSpec,
};

/// Magic header constant `"LIMS"` (`0x4C494D53`) at offset `0x00` of `SessionState`.
pub const WASM_ABI_MAGIC: u32 = 0x4C49_4D53;

/// Supported `wasm-abi` version (`1`).
pub const WASM_ABI_VERSION: u16 = 1;

/// Fixed byte size of the `SessionState` header region (`0x00..0x30`, 48 bytes).
pub const SESSION_HEADER_BYTES: usize = 48;

/// Hard ceiling on per-session mutable register memory (`4096` bytes = `4 KiB`).
pub const MAX_SESSION_STATE_BYTES: usize = 4_096;

/// Maximum number of distinct `called_before(ns::tool)` prerequisites (`4 * 64`).
pub const MAX_HISTORY_BITS: usize = 256;

/// Ring-buffer entry capacity per sliding-window limit (`16` entries * `16` bytes = `256` bytes).
pub const WINDOW_RING_CAPACITY: usize = 16;

/// Number of aggregated sub-buckets spanning one full sliding window so that,
/// even with conservative upper-bound expiry, at most [`WINDOW_RING_CAPACITY`]
/// (`16`) buckets are active simultaneously.
pub const SLIDING_WINDOW_SUBBUCKETS: u64 = (WINDOW_RING_CAPACITY as u64) - 1;

/// Width in milliseconds of each aggregated sub-bucket for a sliding window of
/// `window_ms` milliseconds (`ceil(window_ms / 15)`, minimum `1`).
#[must_use]
pub const fn sliding_bucket_width_ms(window_ms: u64) -> u64 {
    if window_ms <= 1 {
        1
    } else {
        let width = window_ms.div_ceil(SLIDING_WINDOW_SUBBUCKETS);
        if width == 0 { 1 } else { width }
    }
}

/// Conservative inclusive upper-bound timestamp of the sub-bucket containing
/// `timestamp_ms` for a sliding window of `window_ms` milliseconds.
///
/// Storing the upper bound guarantees fail-closed expiry: an aggregated bucket
/// is evicted only once *every* event inside it is at least `window_ms` old.
#[must_use]
pub const fn sliding_bucket_end_ms(timestamp_ms: u64, window_ms: u64) -> u64 {
    let width = sliding_bucket_width_ms(window_ms);
    if width <= 1 {
        return timestamp_ms;
    }
    let bucket_start = (timestamp_ms / width).saturating_mul(width);
    bucket_start.saturating_add(width - 1)
}

/// Strongly-typed bit index (`0..256`) inside `history_bitmap: [u64; 4]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoryBitId(pub u16);

/// Strongly-typed index of a stateful `limit` register slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BudgetSlotId(pub u16);

/// Memory layout descriptor for a compiled policy's `SessionState` register bank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterBankLayout {
    /// Total contiguous byte size of `SessionState` (`<= 4096`).
    pub total_bytes: usize,
    /// Ordered mapping of tracked `called_before` capability identifiers to bit indices.
    pub history_bits: Vec<(QualifiedIdent, HistoryBitId)>,
    /// Byte offsets for each allocated [`BudgetRegisterSpec`].
    pub budget_offsets: Vec<usize>,
}

impl RegisterBankLayout {
    /// Looks up the [`HistoryBitId`] assigned to `target`, if tracked.
    #[must_use]
    pub fn history_bit_for(&self, target: &QualifiedIdent) -> Option<HistoryBitId> {
        if let Some((_, bit)) = self.history_bits.iter().find(|(ident, _)| ident == target) {
            return Some(*bit);
        }
        // A concrete call may satisfy `called_before(ns::*)`, but that wildcard
        // bit must not be the bit of a different concrete tool such as `ns::verify_mfa`.
        let limes_types::TargetName::Exact(_) = target.name else {
            return None;
        };
        self.history_bits
            .iter()
            .find(|(ident, _)| {
                matches!(ident.name, limes_types::TargetName::Wildcard)
                    && ident.namespace == target.namespace
            })
            .map(|(_, bit)| *bit)
    }
}

/// Lowered register specification for a `limit` clause (`count` or `sum`).
#[derive(Debug, Clone)]
pub struct BudgetRegisterSpec {
    /// Unique slot index.
    pub slot_id: BudgetSlotId,
    /// Tracked metric (`Count` or `Sum`).
    pub metric: HirLimitMetric,
    /// Non-negative ceiling in fixed-point $10^{-4}$ units.
    pub ceiling: BudgetDelta,
    /// Session or sliding millisecond window.
    pub window: WindowSpec,
    /// Isolation scope (`Session`, `Principal`, `Global`).
    pub scope: BudgetScope,
    /// Optional boolean filter guard.
    pub condition: Option<HirExpr>,
    /// Optional diagnostic violation message.
    pub message: Option<String>,
    /// Byte offset inside `SessionState` linear memory.
    pub byte_offset: usize,
}

/// Lowered EFA capability handler combining authorization, lattice clearance,
/// vault hydration allowlist, history commit bit, and post-call effects.
#[derive(Debug, Clone)]
pub struct EfaCapabilitySpec {
    /// Capability category (`tool`, `resource`, `prompt`, `sampling`).
    pub kind: CapabilityKind,
    /// Target identifier (`ns::tool` or `ns::*`).
    pub target: QualifiedIdent,
    /// Explicit `allow_call` guards (`None` element = unconditional allow).
    pub allow_conditions: Vec<Option<HirExpr>>,
    /// Optional explicit sink clearance ($\ell^{\text{req}}$).
    pub explicit_clearance: Option<SecurityLabel>,
    /// Exact scalar JSON field names authorized for symbolic vault hydration.
    pub hydrated_fields: Vec<String>,
    /// Assigned `history_bitmap` bit if any rule queries `called_before` on this capability.
    pub history_bit: Option<HistoryBitId>,
    /// Effects executed on non-error result (`!is_error`).
    pub on_result: HirEffects,
    /// Effects executed on error result (`is_error`).
    pub on_error: HirEffects,
}

/// Complete lowered Extended Finite Automaton (EFA) program ready for static
/// verification (`limes-verify`) and WASM bytecode emission (`limes-codegen-wasm`).
#[derive(Debug, Clone)]
pub struct EfaProgram {
    /// Policy name.
    pub name: String,
    /// Optional semantic version.
    pub version: Option<String>,
    /// Fallback Zero-Trust or opt-in posture.
    pub default_posture: DefaultPosture,
    /// Whether `limes.lock` MCP schema pinning is enforced.
    pub pin_schemas: bool,
    /// Ordered compartment names mapped to bit indices `0..32`.
    pub compartment_names: Vec<String>,
    /// Register bank memory layout (`<= 4096` bytes).
    pub layout: RegisterBankLayout,
    /// Lowered capability handlers.
    pub capabilities: Vec<EfaCapabilitySpec>,
    /// Conditional verdict rules evaluated under Most-Restrictive-Wins ($\bigsqcup_{\mathcal{D}}$).
    pub rules: Vec<HirRule>,
    /// Two-phase budget register specifications.
    pub budgets: Vec<BudgetRegisterSpec>,
}

impl EfaProgram {
    /// Finds all capability handlers matching a concrete `(kind, target)` invocation.
    #[must_use]
    pub fn matching_capabilities(
        &self,
        kind: CapabilityKind,
        concrete_target: &QualifiedIdent,
    ) -> Vec<&EfaCapabilitySpec> {
        self.capabilities
            .iter()
            .filter(|c| c.kind == kind && c.target.matches_concrete(concrete_target))
            .collect()
    }
}
