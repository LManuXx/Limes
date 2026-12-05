//! Hermetic zero-WASI WebAssembly emitter (`wasm-abi-v1`).
//!
//! `compile_to_wasm` lowers an `EfaProgram` to a `wasm32-unknown-unknown`
//! module with no imports. The host ([`encode_before_frame`],
//! [`encode_after_frame`]) pre-evaluates JSON atoms; the module evaluates
//! rule structure, the dual lattice, `called_before`, and two-phase budgets.

mod emit;
mod facts;
mod frame;

use core::fmt;

pub use emit::compile_to_wasm;
pub use facts::{encode_after_frame, encode_before_frame};
pub use frame::{
    FRAME_LEN, FUEL_PER_CALL, OUT_LEN, SessionImage, SlotImage, WASM_FRAME_ADDR, WASM_OUT_ADDR,
    WASM_STATE_ADDR, WasmDecision, decode_decision, fresh_session, image_from_bytes,
    image_from_state, release_inflight, write_image,
};

/// Failure while compiling a policy or decoding a WASM frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodegenError {
    /// A fixed ABI table cannot hold the policy.
    TooLarge {
        /// Which table overflowed.
        what: &'static str,
        /// Requested entry count.
        count: usize,
        /// Hard maximum.
        max: usize,
    },
    /// `SessionState` buffer is shorter than the compiled layout.
    TruncatedState,
    /// Decision or fact frame is shorter than the ABI record.
    TruncatedFrame,
}

impl fmt::Display for CodegenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { what, count, max } => {
                write!(f, "{what} count {count} exceeds WASM ABI maximum {max}")
            }
            Self::TruncatedState => f.write_str("SessionState buffer is truncated"),
            Self::TruncatedFrame => f.write_str("WASM fact frame is truncated"),
        }
    }
}

impl std::error::Error for CodegenError {}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::float_arithmetic
)]
mod diff;
