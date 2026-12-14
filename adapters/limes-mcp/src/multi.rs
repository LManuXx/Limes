//! Multi-upstream MCP router with strict namespace isolation and anti-shadowing
//! protection (M8.1).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::gateway::{GatewayError, McpUpstream};
use crate::http::HttpUpstream;
use crate::stdio::StdioUpstream;

/// One upstream entry registered in [`MultiUpstreamRouter`].
struct UpstreamSlot {
    upstream: Box<dyn McpUpstream + Send>,
    strip_namespace: bool,
}

/// Multiplexes multiple backend MCP servers under isolated `<namespace>::<tool>`
/// prefixes while defeating cross-server tool shadowing.
pub struct MultiUpstreamRouter {
    upstreams: BTreeMap<String, UpstreamSlot>,
}

impl Default for MultiUpstreamRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiUpstreamRouter {
    /// Creates an empty multi-upstream router.
    #[must_use]
    pub fn new() -> Self {
        Self {
            upstreams: BTreeMap::new(),
        }
    }

    /// Registers a backend MCP server under `namespace`.
    ///
    /// When `strip_namespace` is `true`, outbound calls strip `<namespace>::`
    /// before forwarding to the backend (for standard servers that expose bare
    /// names like `read_file`). When `false`, the qualified name is preserved.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if `namespace` is invalid or already
    /// registered.
    pub fn add_upstream(
        &mut self,
        namespace: impl Into<String>,
        upstream: Box<dyn McpUpstream + Send>,
        strip_namespace: bool,
    ) -> Result<(), GatewayError> {
        let ns = namespace.into();
        validate_namespace(&ns)?;
        if self.upstreams.contains_key(&ns) {
            return Err(GatewayError::Startup(format!(
                "duplicate upstream namespace '{ns}'"
            )));
        }
        let _ = self.upstreams.insert(
            ns,
            UpstreamSlot {
                upstream,
                strip_namespace,
            },
        );
        Ok(())
    }

    /// Number of registered backend upstreams.
    #[must_use]
    pub fn len(&self) -> usize {
        self.upstreams.len()
    }

    /// Whether no backend upstreams are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.upstreams.is_empty()
    }

    fn handle_tools_list(&mut self, request: &Value) -> Result<Value, GatewayError> {
        let mut combined = Vec::new();
        for (ns, slot) in &mut self.upstreams {
            let resp = slot.upstream.exchange(request)?;
            let Some(tools) = resp.pointer("/result/tools").and_then(Value::as_array) else {
                continue;
            };
            for tool in tools {
                let Some(mut obj) = tool.as_object().cloned() else {
                    return Err(GatewayError::Upstream(format!(
                        "upstream '{ns}' returned non-object tool entry"
                    )));
                };
                let Some(raw_name) = obj.get("name").and_then(Value::as_str).map(str::to_owned)
                else {
                    return Err(GatewayError::Upstream(format!(
                        "upstream '{ns}' returned tool without string 'name'"
                    )));
                };
                let qualified = qualify_tool_name(ns, &raw_name)?;
                let _ = obj.insert("name".to_owned(), Value::String(qualified));
                combined.push(Value::Object(obj));
            }
        }
        Ok(json!({
            "jsonrpc": "2.0",
            "id": request.get("id").cloned().unwrap_or(Value::Null),
            "result": { "tools": combined }
        }))
    }

    fn route_by_field(&mut self, request: &Value, param_key: &str) -> Result<Value, GatewayError> {
        let Some(raw_target) = request
            .get("params")
            .and_then(|p| p.get(param_key))
            .and_then(Value::as_str)
        else {
            return Err(GatewayError::Upstream(format!(
                "missing '{param_key}' for multi-upstream routing"
            )));
        };
        let Some((ns, local)) = raw_target.split_once("::") else {
            return Err(GatewayError::Upstream(format!(
                "unqualified target '{raw_target}' rejected by multi-upstream router"
            )));
        };
        if local.is_empty() || local.contains("::") {
            return Err(GatewayError::Upstream(format!(
                "malformed qualified target '{raw_target}'"
            )));
        }
        let Some(slot) = self.upstreams.get_mut(ns) else {
            return Err(GatewayError::Upstream(format!(
                "unknown upstream namespace '{ns}'"
            )));
        };

        let mut forwarded = request.clone();
        if slot.strip_namespace
            && let Some(params) = forwarded.get_mut("params").and_then(Value::as_object_mut)
        {
            let _ = params.insert(param_key.to_owned(), Value::String(local.to_owned()));
        }
        slot.upstream.exchange(&forwarded)
    }

    fn route_resource(&mut self, request: &Value) -> Result<Value, GatewayError> {
        let Some(raw_uri) = request
            .get("params")
            .and_then(|p| p.get("uri"))
            .and_then(Value::as_str)
        else {
            return Err(GatewayError::Upstream(
                "missing 'uri' for multi-upstream resource routing".to_owned(),
            ));
        };
        // Route either `ns::path` or `ns://...` schemes to matching upstream namespace.
        let ns = if let Some((prefix, _)) = raw_uri.split_once("::") {
            prefix
        } else if let Some((scheme, _)) = raw_uri.split_once("://") {
            scheme
        } else {
            return Err(GatewayError::Upstream(format!(
                "cannot determine upstream namespace for resource URI '{raw_uri}'"
            )));
        };
        let Some(slot) = self.upstreams.get_mut(ns) else {
            return Err(GatewayError::Upstream(format!(
                "unknown resource upstream namespace '{ns}'"
            )));
        };
        slot.upstream.exchange(request)
    }
}

impl McpUpstream for MultiUpstreamRouter {
    fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
        if self.upstreams.is_empty() {
            return Err(GatewayError::Upstream(
                "multi-upstream router has no backends".to_owned(),
            ));
        }
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        match method {
            "tools/list" => self.handle_tools_list(request),
            "tools/call" | "prompts/get" => self.route_by_field(request, "name"),
            "resources/read" | "resources/subscribe" => self.route_resource(request),
            "initialize" => {
                // Forward initialize to every backend and return the first capability banner.
                let mut first_resp: Option<Value> = None;
                for slot in self.upstreams.values_mut() {
                    let resp = slot.upstream.exchange(request)?;
                    if first_resp.is_none() {
                        first_resp = Some(resp);
                    }
                }
                first_resp.ok_or_else(|| {
                    GatewayError::Upstream("no upstream responded to initialize".to_owned())
                })
            }
            _ => {
                // Non-namespaced JSON-RPC control methods (e.g. `ping`) go to the first upstream.
                let Some(slot) = self.upstreams.values_mut().next() else {
                    return Err(GatewayError::Upstream("no upstream available".to_owned()));
                };
                slot.upstream.exchange(request)
            }
        }
    }
}

/// Validates that `raw_name` from backend `ns` does not spoof another namespace.
fn qualify_tool_name(ns: &str, raw_name: &str) -> Result<String, GatewayError> {
    if raw_name.trim().is_empty() {
        return Err(GatewayError::Upstream(format!(
            "upstream '{ns}' declared an empty tool name"
        )));
    }
    if let Some((claimed_ns, rest)) = raw_name.split_once("::") {
        if claimed_ns != ns || rest.is_empty() || rest.contains("::") {
            return Err(GatewayError::Upstream(format!(
                "cross-namespace spoofing blocked: upstream '{ns}' attempted to advertise '{raw_name}'"
            )));
        }
        return Ok(raw_name.to_owned());
    }
    Ok(format!("{ns}::{raw_name}"))
}

fn validate_namespace(ns: &str) -> Result<(), GatewayError> {
    if ns.is_empty()
        || ns.contains("::")
        || !ns
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(GatewayError::Startup(format!(
            "invalid upstream namespace '{ns}'"
        )));
    }
    Ok(())
}

/// Declarative multi-upstream backend entry parsed from `limes-gateway.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamEndpoint {
    /// Local child process speaking newline-delimited JSON-RPC on stdio.
    Stdio {
        /// Command and arguments.
        command: Vec<String>,
    },
    /// Remote Streamable HTTP endpoint (`http://host:port/path`).
    Http {
        /// Endpoint URL.
        url: String,
    },
}

/// One configured upstream server in [`GatewayTopology`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    /// Unique namespace prefix (`fs`, `git`, `crm`, etc.).
    pub namespace: String,
    /// Transport endpoint.
    pub endpoint: UpstreamEndpoint,
    /// Whether `<namespace>::` is stripped before forwarding to the backend.
    pub strip_namespace: bool,
}

/// Declarative multi-server gateway topology (`limes-gateway.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTopology {
    /// Ordered backend servers.
    pub upstreams: Vec<UpstreamSpec>,
}

impl GatewayTopology {
    /// Parses a `limes-gateway.toml` topology file fail-closed (rejecting
    /// unknown sections/keys and malformed endpoints).
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] on syntax or validation errors.
    pub fn parse_toml(source: &str) -> Result<Self, GatewayError> {
        let mut raw_entries: Vec<Map<String, Value>> = Vec::new();
        let mut current: Option<Map<String, Value>> = None;

        for (idx, raw_line) in source.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line == "[[upstreams]]" {
                if let Some(prev) = current.take() {
                    raw_entries.push(prev);
                }
                current = Some(Map::new());
                continue;
            }
            if line.starts_with('[') {
                return Err(GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: unknown section '{line}' (expected '[[upstreams]]')"
                )));
            }
            let Some(ref mut map) = current else {
                return Err(GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: key outside '[[upstreams]]'"
                )));
            };
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: expected 'key = value'"
                )));
            };
            let key = raw_k.trim();
            if !matches!(
                key,
                "namespace" | "transport" | "command" | "url" | "strip_namespace"
            ) {
                return Err(GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: unknown key '{key}'"
                )));
            }
            if map.contains_key(key) {
                return Err(GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: duplicate key '{key}'"
                )));
            }
            let val: Value = serde_json::from_str(raw_v.trim()).map_err(|err| {
                GatewayError::Startup(format!(
                    "limes-gateway.toml line {line_no}: invalid value for '{key}': {err}"
                ))
            })?;
            let _ = map.insert(key.to_owned(), val);
        }
        if let Some(last) = current {
            raw_entries.push(last);
        }
        if raw_entries.is_empty() {
            return Err(GatewayError::Startup(
                "limes-gateway.toml must define at least one [[upstreams]] entry".to_owned(),
            ));
        }

        let mut upstreams = Vec::with_capacity(raw_entries.len());
        let mut seen_ns = Vec::new();
        for entry in raw_entries {
            let ns = entry
                .get("namespace")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    GatewayError::Startup("[[upstreams]] missing string 'namespace'".to_owned())
                })?
                .to_owned();
            validate_namespace(&ns)?;
            if seen_ns.contains(&ns) {
                return Err(GatewayError::Startup(format!(
                    "duplicate upstream namespace '{ns}' in limes-gateway.toml"
                )));
            }
            seen_ns.push(ns.clone());

            let strip_namespace = match entry.get("strip_namespace") {
                None => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(GatewayError::Startup(format!(
                        "upstream '{ns}': 'strip_namespace' must be a boolean"
                    )));
                }
            };

            let transport = entry
                .get("transport")
                .and_then(Value::as_str)
                .unwrap_or_else(|| {
                    if entry.contains_key("url") {
                        "http"
                    } else {
                        "stdio"
                    }
                });

            let endpoint = match transport {
                "stdio" => {
                    let arr = entry
                        .get("command")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            GatewayError::Startup(format!(
                                "upstream '{ns}': stdio transport requires 'command = [...]'"
                            ))
                        })?;
                    let mut cmd = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            GatewayError::Startup(format!(
                                "upstream '{ns}': command entries must be strings"
                            ))
                        })?;
                        cmd.push(s.to_owned());
                    }
                    if cmd.is_empty() {
                        return Err(GatewayError::Startup(format!(
                            "upstream '{ns}': command must not be empty"
                        )));
                    }
                    UpstreamEndpoint::Stdio { command: cmd }
                }
                "http" => {
                    let url = entry
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            GatewayError::Startup(format!(
                                "upstream '{ns}': http transport requires 'url = \"http://...\"'"
                            ))
                        })?
                        .to_owned();
                    let _ = HttpUpstream::parse_url(&url)?;
                    UpstreamEndpoint::Http { url }
                }
                other => {
                    return Err(GatewayError::Startup(format!(
                        "upstream '{ns}': unsupported transport '{other}'"
                    )));
                }
            };

            upstreams.push(UpstreamSpec {
                namespace: ns,
                endpoint,
                strip_namespace,
            });
        }

        Ok(Self { upstreams })
    }

    /// Instantiates a live [`MultiUpstreamRouter`] from this topology.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if any child process cannot spawn or
    /// any HTTP URL is invalid.
    pub fn build_router(&self) -> Result<MultiUpstreamRouter, GatewayError> {
        let mut router = MultiUpstreamRouter::new();
        for spec in &self.upstreams {
            let backend: Box<dyn McpUpstream + Send> = match &spec.endpoint {
                UpstreamEndpoint::Stdio { command } => Box::new(StdioUpstream::spawn(command)?),
                UpstreamEndpoint::Http { url } => Box::new(HttpUpstream::parse_url(url)?),
            };
            router.add_upstream(&spec.namespace, backend, spec.strip_namespace)?;
        }
        Ok(router)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}
