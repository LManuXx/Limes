//! Fuel-metered reference monitor: `policy.wasm`, the symbolic vault, the
//! audit chain, and principal/global budget persistence.

mod engine;

pub use engine::{
    EngineError, EngineOutcome, GrantToken, LimesEngine, envelope_grant_hash, sign_grant,
};
