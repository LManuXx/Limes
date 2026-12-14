//! Model Context Protocol firewall: JSON-RPC 2.0, `limes.lock`, stdio, and HTTP.

mod auth;
mod gateway;
mod hitl;
mod http;
mod lockfile;
mod multi;
mod protocol;
mod shadow;
mod stdio;

pub use auth::{AuthError, JwtEdDsaAuthenticator, VerifiedPrincipal, sign_jwt_eddsa};
pub use gateway::{
    GatewayConfig, GatewayError, McpGateway, McpUpstream, empty_params, reject_non_object,
};
pub use hitl::{
    ApprovalDecision, ApprovalHandler, ApprovalRequest, HttpWebhookApprover, InteractiveTtyApprover,
};
pub use http::{HttpUpstream, handle_http_body, http_roundtrip, serve_http, serve_http_listener};
pub use lockfile::{LockError, SchemaLock, fingerprint_tool};
pub use multi::{GatewayTopology, MultiUpstreamRouter, UpstreamEndpoint, UpstreamSpec};
pub use protocol::{CapabilityCall, Inbound, classify, split_inbound};
pub use stdio::{StdioUpstream, run_stdio_proxy, run_stdio_with_upstream};
