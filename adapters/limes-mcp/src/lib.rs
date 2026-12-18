//! Model Context Protocol firewall: JSON-RPC 2.0, `limes.lock`, stdio, and HTTP.

mod auth;
mod gateway;
mod hitl;
mod http;
mod lockfile;
mod metrics;
mod multi;
mod openai;
mod protocol;
mod shadow;
mod siem_sink;
mod stdio;
mod ui;
mod watch;

pub use auth::{AuthError, JwtEdDsaAuthenticator, VerifiedPrincipal, sign_jwt_eddsa};
pub use gateway::{
    GatewayConfig, GatewayError, McpGateway, McpUpstream, empty_params, reject_non_object,
};
pub use hitl::{
    ApprovalDecision, ApprovalHandler, ApprovalRequest, ChatPlatform, HttpWebhookApprover,
    InteractiveTtyApprover, SlackTeamsWebhookApprover, webhook_mac_hex,
};
pub use http::{
    DEFAULT_HTTP_READ_TIMEOUT, DEFAULT_HTTP_WRITE_TIMEOUT, HttpUpstream, MAX_CONCURRENT_HTTP,
    handle_http_body, http_roundtrip, post_http_json_checked, read_http_request, serve_http,
    serve_http_concurrent, serve_http_listener,
};
pub use lockfile::{LockError, SchemaLock, fingerprint_tool};
pub use metrics::{LimesMetrics, spawn_metrics_server};
pub use multi::{GatewayTopology, MultiUpstreamRouter, UpstreamEndpoint, UpstreamSpec};
pub use openai::{
    openai_http_roundtrip, screen_anthropic_message, screen_anthropic_sse_stream,
    screen_chat_completion, screen_chat_completion_with_trusted_text, screen_openai_response,
    screen_openai_sse_stream,
};
pub use protocol::{CapabilityCall, Inbound, classify, split_inbound};
pub use siem_sink::{AsyncSiemExporter, MAX_SIEM_QUEUE_DEPTH, SiemExporterConfig, SiemStats};
pub use stdio::{StdioUpstream, run_stdio_proxy, run_stdio_with_upstream};
pub use ui::{PendingApproval, UiEvent, WebUiApprover, WebUiState, spawn_web_ui};
pub use watch::PolicyWatcher;
