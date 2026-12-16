//! Cross-process session image for `limes guard`.
//!
//! Each hook invocation is a new process. The session budget counters live in
//! the monitor image, so the image is stored under `.limes/state` and taken
//! back on the next call. A corrupt image fails closed.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use limes_efa::{WASM_ABI_MAGIC, WASM_ABI_VERSION};
use sha2::{Digest, Sha256};

const LOCK_STALE: Duration = Duration::from_secs(5);

/// Exclusive lock around one session image.
pub(crate) struct GuardSessionLock {
    dir: PathBuf,
    file_name: String,
    lock_path: PathBuf,
}

impl GuardSessionLock {
    /// Creates `dir` and holds `.lock` until dropped.
    ///
    /// # Errors
    /// Returns a message when the directory cannot be created or the lock is
    /// still held after the wait.
    pub(crate) fn acquire(dir: &Path, session: &str) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|err| format!("cannot create state dir: {err}"))?;
        let lock_path = dir.join(".lock");
        let mut waited = Duration::ZERO;
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    let _ = file.write_all(b"limes-guard\n");
                    let _ = file.sync_all();
                    let digest = Sha256::digest(session.as_bytes());
                    return Ok(Self {
                        dir: dir.to_path_buf(),
                        file_name: format!("{}.bin", hex::encode(digest)),
                        lock_path,
                    });
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    if lock_is_stale(&lock_path) {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if waited >= Duration::from_secs(2) {
                        return Err(
                            "session state lock is held; refusing to evaluate without it"
                                .to_owned(),
                        );
                    }
                    thread::sleep(Duration::from_millis(20));
                    waited = waited.saturating_add(Duration::from_millis(20));
                }
                Err(err) => return Err(format!("cannot lock session state: {err}")),
            }
        }
    }

    /// Reads the image when the file exists.
    ///
    /// # Errors
    /// Returns a message when the file exists but is not a session image of
    /// `expected_len` bytes for this ABI.
    pub(crate) fn load(&self, expected_len: usize) -> Result<Option<Vec<u8>>, String> {
        let path = self.dir.join(&self.file_name);
        match fs::read(&path) {
            Ok(bytes) => validate_image(&bytes, expected_len).map(Some),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("cannot read session state: {err}")),
        }
    }

    /// Atomically replaces the image.
    ///
    /// # Errors
    /// Returns a message when the temp file cannot be written or renamed.
    pub(crate) fn store(&self, bytes: &[u8]) -> Result<(), String> {
        let path = self.dir.join(&self.file_name);
        let tmp = self.dir.join(format!("{}.tmp", self.file_name));
        {
            let mut file =
                File::create(&tmp).map_err(|err| format!("cannot write state: {err}"))?;
            file.write_all(bytes)
                .map_err(|err| format!("cannot write state: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("cannot write state: {err}"))?;
        }
        fs::rename(&tmp, &path).map_err(|err| format!("cannot commit state: {err}"))?;
        Ok(())
    }
}

impl Drop for GuardSessionLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn lock_is_stale(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age > LOCK_STALE)
}

fn validate_image(bytes: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if bytes.len() != expected_len {
        return Err("session state length does not match this policy".to_owned());
    }
    let magic = bytes
        .get(..4)
        .ok_or_else(|| "session state is too short".to_owned())?;
    let mut magic_bytes = [0_u8; 4];
    magic_bytes.copy_from_slice(magic);
    if u32::from_le_bytes(magic_bytes) != WASM_ABI_MAGIC {
        return Err("session state magic does not match".to_owned());
    }
    let version = bytes
        .get(4..6)
        .ok_or_else(|| "session state is too short".to_owned())?;
    let mut version_bytes = [0_u8; 2];
    version_bytes.copy_from_slice(version);
    if u16::from_le_bytes(version_bytes) != WASM_ABI_VERSION {
        return Err("session state ABI version does not match".to_owned());
    }
    Ok(bytes.to_vec())
}
