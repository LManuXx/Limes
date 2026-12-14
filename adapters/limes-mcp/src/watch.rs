//! Deterministic SHA-256 policy file watcher for zero-downtime atomic
//! hot-reload of `.limes` and `limes.toml` files (M11.3).

use std::fs;
use std::path::{Path, PathBuf};

use limes_config::compile_toml_to_limes;
use sha2::{Digest, Sha256};

use crate::gateway::{GatewayError, McpGateway};

/// Tracks the SHA-256 digest of a policy file on disk and atomically reloads
/// [`McpGateway`] whenever the file changes cleanly.
#[derive(Debug, Clone)]
pub struct PolicyWatcher {
    path: PathBuf,
    last_sha256: [u8; 32],
}

impl PolicyWatcher {
    /// Initializes a watcher bound to `path` by hashing its current bytes.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if `path` cannot be read.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, GatewayError> {
        let path = path.as_ref().to_path_buf();
        let raw = fs::read(&path).map_err(|err| GatewayError::Startup(err.to_string()))?;
        Ok(Self {
            path,
            last_sha256: sha256_bytes(&raw),
        })
    }

    /// Checks whether the watched file changed on disk; if so, compiles (when
    /// `.toml`), verifies, and atomically reloads `gateway`.
    ///
    /// Returns `Ok(true)` if a reload was applied, `Ok(false)` if unchanged.
    /// If the modified file has syntax or verification errors, `gateway` keeps
    /// its previously active policy untouched and returns `Err`.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] on read, TOML, syntax, or verification failure.
    pub fn poll_reload(&mut self, gateway: &mut McpGateway) -> Result<bool, GatewayError> {
        let raw = fs::read(&self.path).map_err(|err| GatewayError::Startup(err.to_string()))?;
        let digest = sha256_bytes(&raw);
        if digest == self.last_sha256 {
            return Ok(false);
        }
        let text = String::from_utf8(raw).map_err(|err| {
            GatewayError::Startup(format!("policy file is not valid UTF-8: {err}"))
        })?;
        let limes_src = if self
            .path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        {
            compile_toml_to_limes(&text).map_err(|err| GatewayError::Startup(err.to_string()))?
        } else {
            text
        };

        match gateway.reload_policy(&limes_src) {
            Ok(()) => {
                self.last_sha256 = digest;
                if let Some(m) = gateway.metrics() {
                    m.record_hot_reload(true);
                }
                Ok(true)
            }
            Err(err) => {
                if let Some(m) = gateway.metrics() {
                    m.record_hot_reload(false);
                }
                Err(err)
            }
        }
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use ed25519_dalek::SigningKey;
    use limes_audit::PrincipalBudgetStore;
    use serde_json::{Value, json};

    use super::*;
    use crate::gateway::{GatewayConfig, McpUpstream};

    struct OkUpstream;
    impl McpUpstream for OkUpstream {
        fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
            Ok(json!({
                "jsonrpc": "2.0",
                "id": request.get("id").cloned().unwrap_or(Value::Null),
                "result": {"content": [{"type": "text", "text": "{}"}], "isError": false}
            }))
        }
    }

    #[test]
    fn policy_watcher_hot_reloads_valid_changes_and_rejects_broken_edits() {
        let path =
            std::env::temp_dir().join(format!("limes-watch-test-{}.limes", std::process::id()));
        let v1 = "policy W1 { default deny tool pay::send { allow_call } }\n";
        let v2 = "policy W2 { default deny tool pay::send { allow_call } rule Cap { deny tool pay::send(amount) when amount > 20.00 message \"v2 cap\" } }\n";
        fs::write(&path, v1).unwrap();

        let mut gw = McpGateway::new(GatewayConfig {
            policy_src: v1.to_owned(),
            lock: None,
            shadow: false,
            session_id: "s-w".to_owned(),
            principal_id: "u-w".to_owned(),
            signing_key: SigningKey::from_bytes(&[0x22; 32]),
            wal: PrincipalBudgetStore::memory(),
            audit_path: None,
        })
        .unwrap();
        let mut watcher = PolicyWatcher::new(&path).unwrap();
        assert!(!watcher.poll_reload(&mut gw).unwrap());

        // Broken edit must fail-closed and preserve v1!
        fs::write(&path, "policy Broken {{{{").unwrap();
        assert!(watcher.poll_reload(&mut gw).is_err());

        let mut up = OkUpstream;
        let call = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "pay::send", "arguments": {"amount": 50}}
        });
        assert_eq!(
            gw.handle(&call, &mut up).unwrap()[0]["result"]["isError"],
            false
        );

        // Valid v2 edit reloads atomically and immediately blocks amount=50!
        fs::write(&path, v2).unwrap();
        assert!(watcher.poll_reload(&mut gw).unwrap());
        assert!(!watcher.poll_reload(&mut gw).unwrap());

        let resp = gw.handle(&call, &mut up).unwrap();
        assert_eq!(resp[0]["result"]["isError"], true);
        assert!(resp[0].to_string().contains("v2 cap"));

        let _ = fs::remove_file(&path);
    }
}
