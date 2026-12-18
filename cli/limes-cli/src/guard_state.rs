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
const INTEGRITY_TAG_BYTES: usize = 32;

/// Exclusive lock around one session image.
pub(crate) struct GuardSessionLock {
    dir: PathBuf,
    file_name: String,
    lock_path: PathBuf,
    binding_key: Vec<u8>,
}

impl GuardSessionLock {
    /// Creates `dir` and holds `.lock` until dropped.
    ///
    /// The state filename and BLAKE3 integrity tag both bind `session` and
    /// `policy_fingerprint` so updating a policy or tampering with bytes on
    /// disk fails closed.
    ///
    /// # Errors
    /// Returns a message when the directory cannot be created or the lock is
    /// still held after the wait.
    pub(crate) fn acquire(
        dir: &Path,
        session: &str,
        policy_fingerprint: &str,
    ) -> Result<Self, String> {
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
                    restrict_permissions(&lock_path);
                    let _ = file.write_all(b"limes-guard\n");
                    let _ = file.sync_all();
                    let mut hasher = Sha256::new();
                    hasher.update(session.as_bytes());
                    hasher.update(b"\0");
                    hasher.update(policy_fingerprint.as_bytes());
                    let digest = hasher.finalize();
                    let mut binding_key =
                        Vec::with_capacity(session.len() + policy_fingerprint.len() + 24);
                    binding_key.extend_from_slice(b"limes-guard-state-v1\0");
                    binding_key.extend_from_slice(session.as_bytes());
                    binding_key.push(0);
                    binding_key.extend_from_slice(policy_fingerprint.as_bytes());
                    return Ok(Self {
                        dir: dir.to_path_buf(),
                        file_name: format!("{}.bin", hex::encode(digest)),
                        lock_path,
                        binding_key,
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

    /// Removes the persisted image for this `(session, policy)` pair if present.
    ///
    /// # Errors
    /// Returns a message when an existing state file cannot be removed.
    pub(crate) fn reset(&self) -> Result<(), String> {
        let path = self.dir.join(&self.file_name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("cannot reset session state: {err}")),
        }
    }

    /// Reads the image when the file exists and verifies its BLAKE3 integrity tag.
    ///
    /// # Errors
    /// Returns a message when the file exists but is tampered or does not match
    /// `expected_len` bytes for this ABI.
    pub(crate) fn load(&self, expected_len: usize) -> Result<Option<Vec<u8>>, String> {
        let path = self.dir.join(&self.file_name);
        match fs::read(&path) {
            Ok(bytes) => validate_tagged_image(&bytes, expected_len, &self.binding_key).map(Some),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("cannot read session state: {err}")),
        }
    }

    /// Atomically replaces the image with `0600` permissions and a 32-byte
    /// BLAKE3 integrity tag bound to `(session, policy_fingerprint)`.
    ///
    /// # Errors
    /// Returns a message when the temp file cannot be written or renamed.
    pub(crate) fn store(&self, bytes: &[u8]) -> Result<(), String> {
        let path = self.dir.join(&self.file_name);
        let tmp = self.dir.join(format!("{}.tmp", self.file_name));
        let tag = compute_integrity_tag(&self.binding_key, bytes);
        {
            let mut file =
                File::create(&tmp).map_err(|err| format!("cannot write state: {err}"))?;
            restrict_permissions(&tmp);
            file.write_all(bytes)
                .map_err(|err| format!("cannot write state: {err}"))?;
            file.write_all(&tag)
                .map_err(|err| format!("cannot write state tag: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("cannot write state: {err}"))?;
        }
        fs::rename(&tmp, &path).map_err(|err| format!("cannot commit state: {err}"))?;
        restrict_permissions(&path);
        Ok(())
    }
}

fn compute_integrity_tag(binding_key: &[u8], image_bytes: &[u8]) -> [u8; INTEGRITY_TAG_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(binding_key);
    hasher.update(b"\0");
    hasher.update(image_bytes);
    *hasher.finalize().as_bytes()
}

fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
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

fn validate_tagged_image(
    bytes: &[u8],
    expected_len: usize,
    binding_key: &[u8],
) -> Result<Vec<u8>, String> {
    let total_expected = expected_len.saturating_add(INTEGRITY_TAG_BYTES);
    if bytes.len() != total_expected {
        return Err("session state length does not match this policy".to_owned());
    }
    let image = bytes
        .get(..expected_len)
        .ok_or_else(|| "session state image truncated".to_owned())?;
    let stored_tag = bytes
        .get(expected_len..total_expected)
        .ok_or_else(|| "session state integrity tag missing".to_owned())?;
    let expected_tag = compute_integrity_tag(binding_key, image);
    let mut diff = 0_u8;
    for (&a, &b) in stored_tag.iter().zip(expected_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err("session state integrity check failed (file tampered)".to_owned());
    }
    let magic = image
        .get(..4)
        .ok_or_else(|| "session state is too short".to_owned())?;
    let mut magic_bytes = [0_u8; 4];
    magic_bytes.copy_from_slice(magic);
    if u32::from_le_bytes(magic_bytes) != WASM_ABI_MAGIC {
        return Err("session state magic does not match".to_owned());
    }
    let version = image
        .get(4..6)
        .ok_or_else(|| "session state is too short".to_owned())?;
    let mut version_bytes = [0_u8; 2];
    version_bytes.copy_from_slice(version);
    if u16::from_le_bytes(version_bytes) != WASM_ABI_VERSION {
        return Err("session state ABI version does not match".to_owned());
    }
    Ok(image.to_vec())
}
