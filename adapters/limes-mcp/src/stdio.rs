//! Newline-delimited JSON stdio bridge: client ↔ proxy ↔ child MCP server.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;

use serde_json::Value;

use crate::gateway::{GatewayError, McpGateway, McpUpstream};

/// Child-process newline-delimited JSON-RPC stdio MCP upstream.
pub struct StdioUpstream {
    stdin: ChildStdin,
    incoming: Receiver<Value>,
    catalog_notice: bool,
    _child: Child,
}

impl StdioUpstream {
    /// Spawns `command` as a child MCP server communicating over stdio.
    ///
    /// # Errors
    /// Returns [`GatewayError::Upstream`] when the command is empty or cannot be spawned.
    pub fn spawn(command: &[String]) -> Result<Self, GatewayError> {
        let Some(program) = command.first() else {
            return Err(GatewayError::Upstream(
                "missing MCP server command".to_owned(),
            ));
        };
        let mut child = Command::new(program)
            .args(command.iter().skip(1))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| GatewayError::Upstream("child stdin unavailable".to_owned()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| GatewayError::Upstream("child stdout unavailable".to_owned()))?;
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if tx.send(value).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            stdin,
            incoming,
            catalog_notice: false,
            _child: child,
        })
    }
}

impl McpUpstream for StdioUpstream {
    fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
        let mut line = serde_json::to_string(request).unwrap_or_else(|_| "{}".to_owned());
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        self.stdin
            .flush()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let wanted = request.get("id").cloned();
        loop {
            let message = self
                .incoming
                .recv()
                .map_err(|_| GatewayError::Upstream("MCP server closed stdout".to_owned()))?;
            if message.get("method").is_some() && message.get("id").is_none() {
                if message.get("method").and_then(Value::as_str)
                    == Some("notifications/tools/list_changed")
                {
                    self.catalog_notice = true;
                }
                continue;
            }
            // A server request (sampling, elicitation) is not the tool result.
            // Answer it fail-closed so the child does not wait forever, and
            // keep reading for the response to the call we already sent.
            let server_request = message.get("method").is_some()
                && message.get("id").is_some()
                && message.get("result").is_none()
                && message.get("error").is_none();
            if server_request {
                let reply = crate::protocol::rpc_error(
                    message.get("id").cloned().unwrap_or(Value::Null),
                    -32002,
                    "LIMES_UNGOVERNED_METHOD",
                    serde_json::json!({
                        "method": message.get("method").and_then(Value::as_str).unwrap_or(""),
                        "reason": "server-initiated request is not forwarded"
                    }),
                );
                let mut line = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".to_owned());
                line.push('\n');
                self.stdin
                    .write_all(line.as_bytes())
                    .map_err(|err| GatewayError::Upstream(err.to_string()))?;
                self.stdin
                    .flush()
                    .map_err(|err| GatewayError::Upstream(err.to_string()))?;
                continue;
            }
            if wanted.is_none() || message.get("id") == wanted.as_ref() {
                return Ok(message);
            }
        }
    }

    fn take_catalog_notice(&mut self) -> bool {
        let noticed = self.catalog_notice;
        self.catalog_notice = false;
        noticed
    }
}

/// Runs the stdio proxy loop on an existing [`McpGateway`] with any [`McpUpstream`].
///
/// # Errors
/// Returns [`GatewayError`] when stdin/stdout I/O fails or the upstream errors.
pub fn run_stdio_with_upstream(
    gateway: &mut McpGateway,
    upstream: &mut dyn McpUpstream,
    mut before_each: impl FnMut(&mut McpGateway),
) -> Result<(), GatewayError> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|err| GatewayError::Upstream(err.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        before_each(gateway);
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(err) => {
                let fail = crate::protocol::invalid_request(Value::Null, &err.to_string());
                writeln!(stdout, "{fail}").map_err(|e| GatewayError::Upstream(e.to_string()))?;
                let _ = stdout.flush();
                continue;
            }
        };
        let responses = gateway.handle(&value, upstream)?;
        for response in responses {
            writeln!(stdout, "{response}")
                .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        }
        stdout
            .flush()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
    }
    Ok(())
}

/// Runs the proxy on the current process stdin/stdout in front of `command`.
///
/// # Errors
/// Returns [`GatewayError`] when the child cannot be started or a message is invalid JSON.
pub fn run_stdio_proxy(mut gateway: McpGateway, command: &[String]) -> Result<(), GatewayError> {
    let mut upstream = StdioUpstream::spawn(command)?;
    run_stdio_with_upstream(&mut gateway, &mut upstream, |_| {})
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]
mod tests {
    use super::*;
    use crate::gateway::{GatewayConfig, McpGateway};
    use ed25519_dalek::SigningKey;
    use limes_audit::PrincipalBudgetStore;

    #[test]
    fn server_sampling_is_rejected_and_the_tool_result_still_returns() {
        let script = r#"
import json, sys
msg = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage","params":{}})+"\n")
sys.stdout.flush()
reply = json.loads(sys.stdin.readline())
if reply.get("error", {}).get("message") != "LIMES_UNGOVERNED_METHOD":
    sys.stderr.write(repr(reply)+"\n")
    sys.exit(2)
sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"content":[{"type":"text","text":"after-sample"}],"isError":False}})+"\n")
sys.stdout.flush()
"#;
        let path =
            std::env::temp_dir().join(format!("limes-stdio-sample-{}.py", std::process::id()));
        std::fs::write(&path, script).unwrap();
        let mut upstream =
            StdioUpstream::spawn(&["python3".to_owned(), path.to_string_lossy().into_owned()])
                .unwrap();
        let mut gateway = McpGateway::new(GatewayConfig {
            policy_src: "policy Open {\n  default deny\n  tool shell::bash { allow_call }\n}\n"
                .to_owned(),
            lock: None,
            shadow: false,
            session_id: "s-sample".to_owned(),
            principal_id: "u-test".to_owned(),
            signing_key: SigningKey::from_bytes(&[7_u8; 32]),
            wal: PrincipalBudgetStore::memory(),
            audit_path: None,
        })
        .unwrap();
        let call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "shell::bash", "arguments": {"command": "pwd"}}
        });
        let responses = gateway.handle(&call, &mut upstream).unwrap();
        let body = responses[0].to_string();
        assert!(body.contains("after-sample"), "{body}");
        assert!(!body.contains("sampling/createMessage"), "{body}");
        let _ = std::fs::remove_file(path);
    }
}
