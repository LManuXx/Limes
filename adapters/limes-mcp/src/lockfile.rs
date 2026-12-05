//! `limes.lock` schema pins. Each tool fingerprint is
//! `SHA-256(JCS({name, description, inputSchema}))`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use limes_audit::to_jcs_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Cryptographic pin file for MCP tool schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaLock {
    /// Lock format version.
    pub schema_version: u32,
    /// Tool name → lowercase hex SHA-256.
    pub tools: BTreeMap<String, String>,
}

/// Why a lock file could not be read or written.
#[derive(Debug)]
pub enum LockError {
    /// Filesystem error.
    Io(std::io::Error),
    /// JSON did not match the lock schema.
    Parse(String),
}

impl core::fmt::Display for LockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "limes.lock io: {err}"),
            Self::Parse(msg) => write!(f, "limes.lock parse: {msg}"),
        }
    }
}

impl std::error::Error for LockError {}

impl SchemaLock {
    /// Empty pin set.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema_version: 1,
            tools: BTreeMap::new(),
        }
    }

    /// Builds a lock from a `tools/list` result or a bare `{ "tools": [...] }` document.
    #[must_use]
    pub fn from_tools_document(document: &Value) -> Self {
        let mut lock = Self::empty();
        let tools = document
            .get("tools")
            .or_else(|| document.pointer("/result/tools"))
            .and_then(Value::as_array);
        if let Some(tools) = tools {
            for tool in tools {
                if let Some((name, hash)) = fingerprint_tool(tool) {
                    lock.tools.insert(name, hash);
                }
            }
        }
        lock
    }

    /// Reads a lock file.
    ///
    /// # Errors
    /// Returns [`LockError`] when the file is missing or not valid JSON.
    pub fn load(path: &Path) -> Result<Self, LockError> {
        let text = fs::read_to_string(path).map_err(LockError::Io)?;
        serde_json::from_str(&text).map_err(|err| LockError::Parse(err.to_string()))
    }

    /// Writes canonical JSON.
    ///
    /// # Errors
    /// Returns [`LockError::Io`] when the file cannot be created.
    pub fn save(&self, path: &Path) -> Result<(), LockError> {
        let bytes = serde_json::to_vec_pretty(self).unwrap_or_else(|_| b"{}".to_vec());
        fs::write(path, bytes).map_err(LockError::Io)
    }
}

/// Fingerprint of one tool object.
#[must_use]
pub fn fingerprint_tool(tool: &Value) -> Option<(String, String)> {
    let name = tool.get("name").and_then(Value::as_str)?.to_owned();
    let description = tool
        .get("description")
        .cloned()
        .unwrap_or(Value::String(String::new()));
    let schema = tool
        .get("inputSchema")
        .cloned()
        .unwrap_or(Value::Object(serde_json::Map::new()));
    let canonical = serde_json::json!({
        "description": description,
        "inputSchema": schema,
        "name": name,
    });
    let digest = Sha256::digest(to_jcs_bytes(&canonical));
    Some((name, hex::encode(digest)))
}
