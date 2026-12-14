//! Fuel-metered reference monitor: `policy.wasm`, the symbolic vault, the
//! audit chain, and principal/global budget persistence.

mod engine;

pub use engine::{
    DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_IDLE_TTL_MS, EndorsementToken, EngineError,
    EngineOutcome, GrantToken, LimesEngine, envelope_grant_hash, sign_endorsement, sign_grant,
};
