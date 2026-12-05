//! Append-only JSONL write-ahead log for principal and global budget counters.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jcs::to_jcs_bytes;

/// Error reading or durably appending the budget WAL.
#[derive(Debug)]
pub enum WalError {
    /// Filesystem failure.
    Io(std::io::Error),
    /// A WAL line was not valid JSON.
    Corrupt {
        /// 1-based line number.
        line: usize,
    },
}

impl core::fmt::Display for WalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "budget WAL io error: {err}"),
            Self::Corrupt { line } => write!(f, "budget WAL corrupt at line {line}"),
        }
    }
}

impl std::error::Error for WalError {}

impl From<std::io::Error> for WalError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Sliding-window image persisted for one `(scope key, slot)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BudgetSnapshot {
    /// Confirmed spend in `10^-4` units.
    pub committed: i64,
    /// Live window entries `(timestamp_ms, delta)`.
    pub entries: Vec<(u64, i64)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WalLine {
    scope_key: String,
    slot: u16,
    committed: i64,
    entries: Vec<(u64, i64)>,
}

/// In-memory budget map with an optional `fsync`'d JSONL file.
pub struct PrincipalBudgetStore {
    rows: std::collections::BTreeMap<(String, u16), BudgetSnapshot>,
    path: Option<PathBuf>,
    file: Option<File>,
}

impl PrincipalBudgetStore {
    /// Memory-only store.
    #[must_use]
    pub fn memory() -> Self {
        Self {
            rows: std::collections::BTreeMap::new(),
            path: None,
            file: None,
        }
    }

    /// Loads `path` if it exists and reopens it for append.
    ///
    /// # Errors
    /// Returns [`WalError`] on I/O failure or a corrupt line.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        let mut rows = std::collections::BTreeMap::new();
        if path.exists() {
            let reader = BufReader::new(File::open(&path)?);
            for (idx, line) in reader.lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let value: Value = serde_json::from_str(&line).map_err(|_| WalError::Corrupt {
                    line: idx.saturating_add(1),
                })?;
                let parsed: WalLine =
                    serde_json::from_value(value).map_err(|_| WalError::Corrupt {
                        line: idx.saturating_add(1),
                    })?;
                rows.insert(
                    (parsed.scope_key, parsed.slot),
                    BudgetSnapshot {
                        committed: parsed.committed,
                        entries: parsed.entries,
                    },
                );
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            rows,
            path: Some(path),
            file: Some(file),
        })
    }

    /// Returns the stored snapshot, or a zero snapshot when absent.
    #[must_use]
    pub fn get(&self, scope_key: &str, slot: u16) -> BudgetSnapshot {
        self.rows
            .get(&(scope_key.to_owned(), slot))
            .cloned()
            .unwrap_or_default()
    }

    /// Inserts `snapshot` and, when a file is configured, appends one JCS line and `fsync`s it.
    ///
    /// # Errors
    /// Returns [`WalError::Io`] when the append or sync fails. The in-memory map is still updated.
    pub fn put(
        &mut self,
        scope_key: &str,
        slot: u16,
        snapshot: BudgetSnapshot,
    ) -> Result<(), WalError> {
        self.rows
            .insert((scope_key.to_owned(), slot), snapshot.clone());
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let line = WalLine {
            scope_key: scope_key.to_owned(),
            slot,
            committed: snapshot.committed,
            entries: snapshot.entries,
        };
        let value = serde_json::to_value(&line).unwrap_or(Value::Null);
        let mut bytes = to_jcs_bytes(&value);
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    /// Path of the JSONL file, when this store is durable.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn memory_put_get_and_file_reload() {
        let mut store = PrincipalBudgetStore::memory();
        store
            .put(
                "user:ada",
                1,
                BudgetSnapshot {
                    committed: 80_0000,
                    entries: vec![(1_000, 80_0000)],
                },
            )
            .unwrap();
        assert_eq!(store.get("user:ada", 1).committed, 80_0000);
        assert_eq!(store.get("missing", 1).committed, 0);

        let path =
            std::env::temp_dir().join(format!("limes-wal-{}-{}.jsonl", std::process::id(), 42_u32));
        let _ = std::fs::remove_file(&path);
        let mut durable = PrincipalBudgetStore::open(&path).unwrap();
        durable
            .put(
                "*",
                0,
                BudgetSnapshot {
                    committed: 5,
                    entries: vec![(9, 5)],
                },
            )
            .unwrap();
        drop(durable);
        let reloaded = PrincipalBudgetStore::open(&path).unwrap();
        let snap = reloaded.get("*", 0);
        assert_eq!(snap.committed, 5);
        assert_eq!(snap.entries, vec![(9, 5)]);
        let _ = std::fs::remove_file(&path);
    }
}
