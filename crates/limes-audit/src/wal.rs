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

/// Default TTL after which an orphaned `inflight` reservation (e.g. from a
/// process crash between `before_call` and `after_call`) expires automatically.
pub const DEFAULT_INFLIGHT_STALE_TTL_MS: u64 = 60_000;

/// Sliding-window image persisted for one `(scope key, slot)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BudgetSnapshot {
    /// Confirmed spend in `10^-4` units.
    pub committed: i64,
    /// Spend reserved by in-flight calls and not yet committed.
    ///
    /// Shared across sessions for `principal` and `global` scopes so two
    /// sessions cannot each reserve the same remaining ceiling.
    #[serde(default)]
    pub inflight: i64,
    /// Unix timestamp (ms) when `inflight` was last updated (`0` if unset).
    ///
    /// Allows stale reservations left behind by a crashed worker to expire
    /// cleanly instead of permanently wedging a principal's ceiling.
    #[serde(default)]
    pub inflight_updated_ms: u64,
    /// Live window entries `(timestamp_ms, delta)`.
    pub entries: Vec<(u64, i64)>,
}

impl BudgetSnapshot {
    /// Clears `inflight` if it has been held longer than `ttl_ms` past
    /// `inflight_updated_ms`, returning `true` when an orphaned reservation was
    /// reconciled.
    pub fn expire_stale_inflight(&mut self, now_ms: u64, ttl_ms: u64) -> bool {
        if self.inflight > 0
            && ttl_ms > 0
            && self.inflight_updated_ms > 0
            && now_ms.saturating_sub(self.inflight_updated_ms) >= ttl_ms
        {
            self.inflight = 0;
            self.inflight_updated_ms = 0;
            return true;
        }
        false
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct WalLine {
    scope_key: String,
    slot: u16,
    committed: i64,
    #[serde(default)]
    inflight: i64,
    #[serde(default)]
    inflight_updated_ms: u64,
    entries: Vec<(u64, i64)>,
}

/// Pluggable persistence backend for `principal` and `global` budget counters
/// (JSONL WAL, Redis, or custom distributed store).
pub trait BudgetBackend: Send {
    /// Reads the latest snapshot for `(scope_key, slot)`.
    ///
    /// # Errors
    /// Returns [`WalError`] on transport or deserialization failure.
    fn get(&mut self, scope_key: &str, slot: u16) -> Result<BudgetSnapshot, WalError>;

    /// Persists `snapshot` for `(scope_key, slot)`.
    ///
    /// # Errors
    /// Returns [`WalError`] on I/O or transport failure.
    fn put(&mut self, scope_key: &str, slot: u16, snapshot: BudgetSnapshot)
    -> Result<(), WalError>;

    /// Atomically reads, mutates, and persists the snapshot for `(scope_key, slot)`.
    ///
    /// Distributed backends (such as Redis) override this using optimistic
    /// transactions (`WATCH`/`MULTI`/`EXEC`) to prevent lost updates across
    /// concurrent replicas.
    ///
    /// # Errors
    /// Returns [`WalError`] on transport, conflict-exhaustion, or validation failure.
    fn update_atomic(
        &mut self,
        scope_key: &str,
        slot: u16,
        mutate: &mut dyn FnMut(BudgetSnapshot) -> Result<BudgetSnapshot, WalError>,
    ) -> Result<BudgetSnapshot, WalError> {
        let current = self.get(scope_key, slot)?;
        let next = mutate(current)?;
        self.put(scope_key, slot, next.clone())?;
        Ok(next)
    }

    /// Compacts historical log entries if supported by the backend.
    ///
    /// # Errors
    /// Returns [`WalError`] on I/O failure.
    fn compact(&mut self) -> Result<(), WalError>;
}

/// Default number of JSONL WAL lines appended before automatic atomic compaction.
pub const DEFAULT_WAL_COMPACT_THRESHOLD: usize = 1_024;

/// In-memory budget map with an optional `fsync`'d JSONL WAL (with automatic
/// atomic compaction) or a pluggable external [`BudgetBackend`] such as Redis.
pub struct PrincipalBudgetStore {
    rows: std::collections::BTreeMap<(String, u16), BudgetSnapshot>,
    path: Option<PathBuf>,
    file: Option<File>,
    lines_written: usize,
    compact_threshold: usize,
    backend: Option<Box<dyn BudgetBackend>>,
}

impl PrincipalBudgetStore {
    /// Memory-only store.
    #[must_use]
    pub fn memory() -> Self {
        Self {
            rows: std::collections::BTreeMap::new(),
            path: None,
            file: None,
            lines_written: 0,
            compact_threshold: DEFAULT_WAL_COMPACT_THRESHOLD,
            backend: None,
        }
    }

    /// Creates a store backed by an external distributed [`BudgetBackend`]
    /// (for example [`crate::RedisBudgetBackend`]).
    #[must_use]
    pub fn with_backend(backend: Box<dyn BudgetBackend>) -> Self {
        Self {
            rows: std::collections::BTreeMap::new(),
            path: None,
            file: None,
            lines_written: 0,
            compact_threshold: DEFAULT_WAL_COMPACT_THRESHOLD,
            backend: Some(backend),
        }
    }

    /// Loads `path` if it exists and reopens it for append.
    ///
    /// # Errors
    /// Returns [`WalError`] on I/O failure or a corrupt line.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        let mut rows = std::collections::BTreeMap::new();
        let mut lines_written = 0_usize;
        if path.exists() {
            let reader = BufReader::new(File::open(&path)?);
            for (idx, line) in reader.lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                lines_written = lines_written.saturating_add(1);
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
                        inflight: parsed.inflight,
                        inflight_updated_ms: parsed.inflight_updated_ms,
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
            lines_written,
            compact_threshold: DEFAULT_WAL_COMPACT_THRESHOLD,
            backend: None,
        })
    }

    /// Overrides the automatic WAL compaction threshold (minimum `1`).
    pub fn set_compact_threshold(&mut self, lines: usize) {
        self.compact_threshold = lines.max(1);
    }

    /// Returns the stored snapshot.
    ///
    /// A missing key is a zero snapshot. A backend transport error or a
    /// negative counter is an error: callers must fail closed instead of
    /// treating the ceiling as unused.
    ///
    /// # Errors
    /// Returns [`WalError`] when the backend cannot be read or the snapshot is negative.
    pub fn try_get(&mut self, scope_key: &str, slot: u16) -> Result<BudgetSnapshot, WalError> {
        let snap = if let Some(backend) = self.backend.as_mut() {
            let snap = backend.get(scope_key, slot)?;
            self.rows.insert((scope_key.to_owned(), slot), snap.clone());
            snap
        } else {
            self.rows
                .get(&(scope_key.to_owned(), slot))
                .cloned()
                .unwrap_or_default()
        };
        if snap.committed < 0 || snap.inflight < 0 {
            return Err(WalError::Corrupt { line: 0 });
        }
        Ok(snap)
    }

    /// Returns the stored snapshot, or a zero snapshot when absent.
    ///
    /// Backend failures also yield a zero snapshot. Enforcement paths must use
    /// [`Self::try_get`] so a transport error cannot reset a ceiling.
    #[must_use]
    pub fn get(&mut self, scope_key: &str, slot: u16) -> BudgetSnapshot {
        self.try_get(scope_key, slot).unwrap_or_default()
    }

    /// Inserts `snapshot` and persists it to the external backend or `fsync`'d
    /// JSONL WAL (triggering atomic compaction when `compact_threshold` is met).
    ///
    /// # Errors
    /// Returns [`WalError::Io`] when the append, sync, or backend write fails.
    pub fn put(
        &mut self,
        scope_key: &str,
        slot: u16,
        snapshot: BudgetSnapshot,
    ) -> Result<(), WalError> {
        self.rows
            .insert((scope_key.to_owned(), slot), snapshot.clone());
        if let Some(backend) = self.backend.as_mut() {
            return backend.put(scope_key, slot, snapshot);
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let line = WalLine {
            scope_key: scope_key.to_owned(),
            slot,
            committed: snapshot.committed,
            inflight: snapshot.inflight,
            inflight_updated_ms: snapshot.inflight_updated_ms,
            entries: snapshot.entries,
        };
        let value = serde_json::to_value(&line).unwrap_or(Value::Null);
        let mut bytes = to_jcs_bytes(&value);
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()?;
        self.lines_written = self.lines_written.saturating_add(1);
        if self.lines_written >= self.compact_threshold {
            self.compact()?;
        }
        Ok(())
    }

    /// Atomically reads, transforms, and persists the snapshot for `(scope_key, slot)`.
    ///
    /// When an external [`BudgetBackend`] (such as Redis) is configured, delegates
    /// to [`BudgetBackend::update_atomic`] so concurrent replicas never lose updates.
    ///
    /// # Errors
    /// Returns [`WalError`] on backend conflict/transport failure or negative counters.
    pub fn update_atomic<F>(
        &mut self,
        scope_key: &str,
        slot: u16,
        mut mutate: F,
    ) -> Result<BudgetSnapshot, WalError>
    where
        F: FnMut(BudgetSnapshot) -> Result<BudgetSnapshot, WalError>,
    {
        if let Some(backend) = self.backend.as_mut() {
            let next = backend.update_atomic(scope_key, slot, &mut mutate)?;
            if next.committed < 0 || next.inflight < 0 {
                return Err(WalError::Corrupt { line: 0 });
            }
            self.rows.insert((scope_key.to_owned(), slot), next.clone());
            return Ok(next);
        }
        let current = self.try_get(scope_key, slot)?;
        let next = mutate(current)?;
        if next.committed < 0 || next.inflight < 0 {
            return Err(WalError::Corrupt { line: 0 });
        }
        self.put(scope_key, slot, next.clone())?;
        Ok(next)
    }

    /// Atomically rewrites the JSONL WAL to keep only the latest snapshot per
    /// `(scope_key, slot)` via temp-file `fsync` + POSIX rename.
    ///
    /// # Errors
    /// Returns [`WalError::Io`] on filesystem failure.
    pub fn compact(&mut self) -> Result<(), WalError> {
        if let Some(backend) = self.backend.as_mut() {
            return backend.compact();
        }
        let Some(ref path) = self.path else {
            return Ok(());
        };
        let tmp_path = path.with_extension("jsonl.compact.tmp");
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            for ((scope_key, slot), snap) in &self.rows {
                let line = WalLine {
                    scope_key: scope_key.clone(),
                    slot: *slot,
                    committed: snap.committed,
                    inflight: snap.inflight,
                    inflight_updated_ms: snap.inflight_updated_ms,
                    entries: snap.entries.clone(),
                };
                let value = serde_json::to_value(&line).unwrap_or(Value::Null);
                let mut bytes = to_jcs_bytes(&value);
                bytes.push(b'\n');
                tmp.write_all(&bytes)?;
            }
            tmp.sync_all()?;
        }
        // Drop old handle before atomic rename (portable across Linux/Windows).
        self.file = None;
        std::fs::rename(&tmp_path, path)?;
        self.file = Some(OpenOptions::new().create(true).append(true).open(path)?);
        self.lines_written = self.rows.len();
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
                    inflight: 0,
                    inflight_updated_ms: 0,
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
                    inflight: 0,
                    inflight_updated_ms: 0,
                    entries: vec![(9, 5)],
                },
            )
            .unwrap();
        drop(durable);
        let mut reloaded = PrincipalBudgetStore::open(&path).unwrap();
        let snap = reloaded.get("*", 0);
        assert_eq!(snap.committed, 5);
        assert_eq!(snap.entries, vec![(9, 5)]);

        // Automatic compaction shrinks 50 updates of the same key to 1 line on disk!
        reloaded.set_compact_threshold(10);
        for i in 1..=50_i64 {
            reloaded
                .put(
                    "user:compact",
                    0,
                    BudgetSnapshot {
                        committed: i * 10_000,
                        inflight: 0,
                        inflight_updated_ms: 0,
                        entries: vec![(i as u64, 10_000)],
                    },
                )
                .unwrap();
        }
        reloaded.compact().unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            raw.lines().count(),
            2,
            "compacted WAL should hold only 2 live keys"
        );
        let mut reloaded2 = PrincipalBudgetStore::open(&path).unwrap();
        assert_eq!(reloaded2.get("user:compact", 0).committed, 500_000);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stale_inflight_reservation_expires_after_ttl() {
        let mut snap = BudgetSnapshot {
            committed: 100_0000,
            inflight: 50_0000,
            inflight_updated_ms: 10_000,
            entries: Vec::new(),
        };
        assert!(!snap.expire_stale_inflight(40_000, DEFAULT_INFLIGHT_STALE_TTL_MS));
        assert_eq!(snap.inflight, 50_0000);
        assert!(snap.expire_stale_inflight(75_000, DEFAULT_INFLIGHT_STALE_TTL_MS));
        assert_eq!(snap.inflight, 0);
        assert_eq!(snap.committed, 100_0000);
    }
}
