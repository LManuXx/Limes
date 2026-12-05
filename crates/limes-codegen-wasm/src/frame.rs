//! Host ↔ WASM fact frame, decision record, and canonical `SessionState` bytes.
//!
//! Layout matches `docs/spec/wasm-abi-v1.md`. Complex JSON atoms are
//! pre-evaluated by the host; the module consumes this fixed little-endian
//! frame and mutates `SessionState` with native `i32`/`i64` instructions.

use limes_efa::{BudgetSlotState, EfaProgram, EfaSessionState, WINDOW_RING_CAPACITY};
use limes_types::{FixedI64, WindowSpec};

use crate::CodegenError;

/// Guest address of `SessionState` inside the exported memory (page 1).
pub const WASM_STATE_ADDR: i32 = 65_536;
/// Guest address of the pre-extracted fact frame.
pub const WASM_FRAME_ADDR: i32 = 69_632;
/// Guest address of the decision output record.
pub const WASM_OUT_ADDR: i32 = 71_680;

/// Default wasmtime fuel budget per invocation (`wasm-abi-v1`).
pub const FUEL_PER_CALL: u64 = 500_000;

/// Maximum capabilities, rules, or budget slots packed into one `u64` mask.
pub(crate) const MAX_TRACKED: usize = 64;
/// Maximum host-evaluated atoms in one module.
pub(crate) const MAX_ATOMS: usize = 128;
/// Maximum triggered rule indices returned to the host.
pub(crate) const MAX_TRIG: usize = 64;
/// Maximum two-phase reservations carried in a frame.
pub(crate) const MAX_RES: usize = 64;

pub(crate) const OFF_CAP_MASK: usize = 0;
pub(crate) const OFF_RULE_MASK: usize = 8;
pub(crate) const OFF_BUDGET_MASK: usize = 16;
pub(crate) const OFF_TIMESTAMP: usize = 24;
pub(crate) const OFF_FLAGS: usize = 32;
pub(crate) const OFF_SPLIT: usize = 36;
pub(crate) const OFF_CLEAR_CONF: usize = 40;
pub(crate) const OFF_CLEAR_INTEG: usize = 44;
pub(crate) const OFF_CLEAR_COMP: usize = 48;
pub(crate) const OFF_TOK_CONF: usize = 52;
pub(crate) const OFF_TOK_INTEG: usize = 56;
pub(crate) const OFF_TOK_COMP: usize = 60;
pub(crate) const OFF_NRES_IN: usize = 64;
pub(crate) const OFF_ATOMS: usize = 80;
pub(crate) const OFF_DELTA_STATUS: usize = OFF_ATOMS + MAX_ATOMS;
pub(crate) const OFF_DELTAS: usize = OFF_DELTA_STATUS + MAX_TRACKED;
pub(crate) const OFF_RES_IN: usize = OFF_DELTAS + MAX_TRACKED * 8;

/// Byte length of every fact frame.
pub const FRAME_LEN: usize = OFF_RES_IN + MAX_RES * 16;

pub(crate) const OUT_VERDICT: usize = 0;
pub(crate) const OUT_WIN: usize = 4;
pub(crate) const OUT_FLAGS: usize = 8;
pub(crate) const OUT_NTRIG: usize = 12;
pub(crate) const OUT_TRIG: usize = 16;
pub(crate) const OUT_NRES: usize = OUT_TRIG + MAX_TRIG * 4;
pub(crate) const OUT_RES: usize = OUT_NRES + 8;

/// Byte length of the decision record written by `limes_eval_before_call`.
pub const OUT_LEN: usize = OUT_RES + MAX_RES * 16;

pub(crate) const FLAG_IS_ERROR: u32 = 1;
pub(crate) const FLAG_HAS_CLEARANCE: u32 = 2;
pub(crate) const FLAG_RETRYABLE: u32 = 1;
pub(crate) const FLAG_VIOLATION: u32 = 2;

pub(crate) const ATOM_FALSE: u8 = 0;
pub(crate) const ATOM_TRUE: u8 = 1;
pub(crate) const ATOM_ERROR: u8 = 2;

pub(crate) const DELTA_OK: u8 = 1;
pub(crate) const DELTA_ERR: u8 = 2;

pub(crate) const SPLIT_NONE: u32 = 0;
pub(crate) const SPLIT_HYDRATE: u32 = 1;
pub(crate) const SPLIT_DENY: u32 = 2;

pub(crate) const SYN_FAIL_GUARD: u32 = 0xFFFF_0001;
pub(crate) const SYN_FAIL_RULE: u32 = 0xFFFF_0002;
pub(crate) const SYN_FAIL_BUDGET: u32 = 0xFFFF_0003;
pub(crate) const SYN_DEFAULT: u32 = 0xFFFF_0004;
pub(crate) const SYN_SPLIT: u32 = 0xFFFF_0005;
pub(crate) const SYN_DELTA: u32 = 0xFFFF_0006;
pub(crate) const SYN_BUDGET: u32 = 0xFFFF_0007;
pub(crate) const SYN_OVERFLOW: u32 = 0xFFFF_0008;

/// One budget register projected out of `SessionState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotImage {
    /// Confirmed spend in `10^-4` units.
    pub committed: i64,
    /// Reserved in-flight spend in `10^-4` units.
    pub inflight: i64,
    /// Live sliding-window entries `(timestamp_ms, delta)`, oldest first.
    pub entries: Vec<(u64, i64)>,
}

/// Canonical projection of `SessionState` used for bit-exact comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionImage {
    /// Ambient confidentiality (`ConfidentialityLevel` discriminant).
    pub conf: u8,
    /// Ambient integrity (`IntegrityLevel` discriminant).
    pub integ: u8,
    /// Departmental compartment bitmask.
    pub compartments: u32,
    /// `called_before` bitmap (`[u64; 4]`).
    pub history: [u64; 4],
    /// Budget slots in program order.
    pub slots: Vec<SlotImage>,
}

/// Decision record decoded from the WASM output buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmDecision {
    /// Final verdict.
    pub verdict: limes_types::Verdict,
    /// Rule identifiers, matching `evaluate_before_call` on deny (winner only).
    pub triggered_rules: Vec<String>,
    /// `(slot_index, delta_raw)` reservations. Empty when the verdict is deny.
    pub reservations: Vec<(u16, i64)>,
    /// `StructuredViolation.retryable` for deny and require-approval.
    pub retryable: bool,
    /// Whether the host should surface a structured violation.
    pub needs_violation: bool,
    /// Winning rule index or synthetic id.
    pub winning_id: u32,
}

/// Fresh session image: `(PUBLIC, TRUSTED_USER)`, zeroed registers.
#[must_use]
pub fn fresh_session(program: &EfaProgram) -> SessionImage {
    let mut slots = Vec::with_capacity(program.budgets.len());
    for _ in &program.budgets {
        slots.push(SlotImage {
            committed: 0,
            inflight: 0,
            entries: Vec::new(),
        });
    }
    SessionImage {
        conf: 0,
        integ: 3,
        compartments: 0,
        history: [0; 4],
        slots,
    }
}

/// Projects the reference monitor's Rust session into [`SessionImage`].
#[must_use]
pub fn image_from_state(program: &EfaProgram, state: &EfaSessionState) -> SessionImage {
    let mut slots = Vec::with_capacity(program.budgets.len());
    for (idx, spec) in program.budgets.iter().enumerate() {
        let slot = state
            .budget_slots
            .get(idx)
            .cloned()
            .unwrap_or_else(BudgetSlotState::default);
        let entries = match spec.window {
            WindowSpec::SlidingMs(_) => slot
                .sliding_entries
                .iter()
                .map(|(ts, delta)| (*ts, delta.as_fixed().raw_scaled()))
                .collect(),
            WindowSpec::Session => Vec::new(),
        };
        slots.push(SlotImage {
            committed: slot.committed.as_fixed().raw_scaled(),
            inflight: slot.inflight.as_fixed().raw_scaled(),
            entries,
        });
    }
    SessionImage {
        conf: state.ambient_label.confidentiality as u8,
        integ: state.ambient_label.integrity as u8,
        compartments: state.ambient_label.compartments.0,
        history: state.history_bitmap,
        slots,
    }
}

/// Decodes a `SessionState` byte buffer produced by `policy.wasm` or [`write_image`].
///
/// # Errors
/// Returns [`CodegenError::TruncatedState`] when `bytes` is shorter than the
/// program's register bank.
pub fn image_from_bytes(program: &EfaProgram, bytes: &[u8]) -> Result<SessionImage, CodegenError> {
    if bytes.len() < program.layout.total_bytes {
        return Err(CodegenError::TruncatedState);
    }
    let conf = read_u8(bytes, 0x08);
    let integ = read_u8(bytes, 0x09);
    let compartments = read_u32(bytes, 0x0C);
    let mut history = [0_u64; 4];
    for (idx, word) in history.iter_mut().enumerate() {
        *word = read_u64(bytes, 0x10 + idx * 8);
    }
    let mut slots = Vec::with_capacity(program.budgets.len());
    for spec in &program.budgets {
        let base = spec.byte_offset;
        let committed = read_i64(bytes, base);
        let inflight = read_i64(bytes, base.saturating_add(8));
        let mut entries = Vec::new();
        if matches!(spec.window, WindowSpec::SlidingMs(_)) {
            let len = usize::try_from(read_u64(bytes, base.saturating_add(16))).unwrap_or(0);
            let capped = len.min(WINDOW_RING_CAPACITY);
            for i in 0..capped {
                let at = base.saturating_add(24).saturating_add(i.saturating_mul(16));
                entries.push((read_u64(bytes, at), read_i64(bytes, at.saturating_add(8))));
            }
        }
        slots.push(SlotImage {
            committed,
            inflight,
            entries,
        });
    }
    Ok(SessionImage {
        conf,
        integ,
        compartments,
        history,
        slots,
    })
}

/// Encodes [`SessionImage`] into the ABI `SessionState` byte layout.
#[must_use]
pub fn write_image(program: &EfaProgram, image: &SessionImage) -> Vec<u8> {
    let mut bytes = vec![0_u8; program.layout.total_bytes];
    put_u32(&mut bytes, 0x00, limes_efa::WASM_ABI_MAGIC);
    put_u16(&mut bytes, 0x04, limes_efa::WASM_ABI_VERSION);
    put_u8(&mut bytes, 0x08, image.conf);
    put_u8(&mut bytes, 0x09, image.integ);
    put_u32(&mut bytes, 0x0C, image.compartments);
    for (idx, word) in image.history.iter().enumerate() {
        put_u64(&mut bytes, 0x10 + idx * 8, *word);
    }
    for (idx, spec) in program.budgets.iter().enumerate() {
        let Some(slot) = image.slots.get(idx) else {
            continue;
        };
        let base = spec.byte_offset;
        put_i64(&mut bytes, base, slot.committed);
        put_i64(&mut bytes, base.saturating_add(8), slot.inflight);
        if matches!(spec.window, WindowSpec::SlidingMs(_)) {
            let len = slot.entries.len().min(WINDOW_RING_CAPACITY);
            put_u64(&mut bytes, base.saturating_add(16), len as u64);
            for (i, (ts, delta)) in slot.entries.iter().take(len).enumerate() {
                let at = base.saturating_add(24).saturating_add(i.saturating_mul(16));
                put_u64(&mut bytes, at, *ts);
                put_i64(&mut bytes, at.saturating_add(8), *delta);
            }
        }
    }
    bytes
}

/// Releases in-flight reservations without committing them or touching history.
///
/// Used when hydration fails before the upstream call, so a denied attempt
/// cannot pin the session budget forever.
pub fn release_inflight(program: &EfaProgram, bytes: &mut [u8], reservations: &[(u16, i64)]) {
    for &(slot, delta) in reservations {
        let Some(spec) = program.budgets.get(usize::from(slot)) else {
            continue;
        };
        let at = spec.byte_offset.saturating_add(8);
        let cur = read_i64(bytes, at);
        put_i64(bytes, at, floor_sub(cur, delta));
    }
}

/// Decodes a `limes_eval_before_call` output record.
///
/// # Errors
/// Returns [`CodegenError::TruncatedFrame`] when `out` is shorter than [`OUT_LEN`].
pub fn decode_decision(program: &EfaProgram, out: &[u8]) -> Result<WasmDecision, CodegenError> {
    if out.len() < OUT_LEN {
        return Err(CodegenError::TruncatedFrame);
    }
    let verdict_raw = read_u32(out, OUT_VERDICT);
    let verdict = match verdict_raw {
        1 => limes_types::Verdict::Mask,
        2 => limes_types::Verdict::RequireApproval,
        3 => limes_types::Verdict::Deny,
        _ => limes_types::Verdict::Allow,
    };
    let winning_id = read_u32(out, OUT_WIN);
    let flags = read_u32(out, OUT_FLAGS);
    let ntrig = usize::try_from(read_u32(out, OUT_NTRIG)).unwrap_or(0);
    let mut triggered_rules = Vec::new();
    let shown = ntrig.min(MAX_TRIG);
    for i in 0..shown {
        let id = read_u32(out, OUT_TRIG + i * 4);
        triggered_rules.push(rule_name(program, id));
    }
    let nres = usize::try_from(read_u32(out, OUT_NRES)).unwrap_or(0);
    let mut reservations = Vec::new();
    for i in 0..nres.min(MAX_RES) {
        let at = OUT_RES + i * 16;
        let slot = u16::try_from(read_u32(out, at)).unwrap_or(u16::MAX);
        let delta = read_i64(out, at.saturating_add(8));
        reservations.push((slot, delta));
    }
    let _ = FixedI64::from_scaled(0);
    Ok(WasmDecision {
        verdict,
        triggered_rules,
        reservations,
        retryable: flags & FLAG_RETRYABLE != 0,
        needs_violation: verdict == limes_types::Verdict::Deny || flags & FLAG_VIOLATION != 0,
        winning_id,
    })
}

pub(crate) fn rule_name(program: &EfaProgram, id: u32) -> String {
    match id {
        SYN_FAIL_GUARD => "FailClosedGuardError".to_owned(),
        SYN_FAIL_RULE => "FailClosedRuleError".to_owned(),
        SYN_FAIL_BUDGET => "FailClosedBudgetGuard".to_owned(),
        SYN_DEFAULT => "DefaultDenyZeroTrust".to_owned(),
        SYN_SPLIT => "SplitPlaneLatticeViolation".to_owned(),
        SYN_DELTA => "InvalidBudgetDelta".to_owned(),
        SYN_BUDGET => "StatefulBudgetExceeded".to_owned(),
        SYN_OVERFLOW => "BudgetArithmeticOverflow".to_owned(),
        other => program
            .rules
            .get(usize::try_from(other).unwrap_or(usize::MAX))
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "PolicyDeny".to_owned()),
    }
}

pub(crate) fn blank_frame() -> Vec<u8> {
    vec![0_u8; FRAME_LEN]
}

pub(crate) fn put_u8(buf: &mut [u8], off: usize, val: u8) {
    if let Some(slot) = buf.get_mut(off) {
        *slot = val;
    }
}

pub(crate) fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    put_bytes(buf, off, &val.to_le_bytes());
}

pub(crate) fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    put_bytes(buf, off, &val.to_le_bytes());
}

pub(crate) fn put_u64(buf: &mut [u8], off: usize, val: u64) {
    put_bytes(buf, off, &val.to_le_bytes());
}

pub(crate) fn put_i64(buf: &mut [u8], off: usize, val: i64) {
    put_bytes(buf, off, &val.to_le_bytes());
}

fn put_bytes(buf: &mut [u8], off: usize, bytes: &[u8]) {
    for (i, byte) in bytes.iter().enumerate() {
        if let Some(slot) = buf.get_mut(off.saturating_add(i)) {
            *slot = *byte;
        }
    }
}

pub(crate) fn read_u8(buf: &[u8], off: usize) -> u8 {
    buf.get(off).copied().unwrap_or(0)
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> u32 {
    let mut raw = [0_u8; 4];
    for (i, slot) in raw.iter_mut().enumerate() {
        *slot = buf.get(off.saturating_add(i)).copied().unwrap_or(0);
    }
    u32::from_le_bytes(raw)
}

pub(crate) fn read_u64(buf: &[u8], off: usize) -> u64 {
    let mut raw = [0_u8; 8];
    for (i, slot) in raw.iter_mut().enumerate() {
        *slot = buf.get(off.saturating_add(i)).copied().unwrap_or(0);
    }
    u64::from_le_bytes(raw)
}

pub(crate) fn read_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(read_u64(buf, off).to_le_bytes())
}

fn floor_sub(left: i64, right: i64) -> i64 {
    match left.checked_sub(right) {
        Some(diff) if diff >= 0 => diff,
        _ => 0,
    }
}
