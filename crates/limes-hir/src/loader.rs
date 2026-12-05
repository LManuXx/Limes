//! Pluggable module loader abstraction for acyclic `import "..."` resolution.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Resolves imported `.limes` module paths into UTF-8 source text.
///
/// Keeping module loading behind a trait enables zero-I/O in-memory compilation
/// (for tests, SDKs, and browser WASM playgrounds) alongside standard filesystem
/// imports.
pub trait ModuleLoader {
    /// Loads the `.limes` source text corresponding to `import_path`.
    ///
    /// # Errors
    /// Returns a human-readable error message if loading fails or imports are disabled.
    fn load_module(&self, import_path: &str) -> Result<String, String>;
}

/// Default loader rejecting all external imports (hermetic single-file mode).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoImportsLoader;

impl ModuleLoader for NoImportsLoader {
    fn load_module(&self, import_path: &str) -> Result<String, String> {
        Err(format!(
            "external module imports are disabled in single-file mode (requested '{import_path}')"
        ))
    }
}

/// In-memory map loader for hermetic multi-module compilation and testing.
#[derive(Debug, Clone, Default)]
pub struct MemoryModuleLoader {
    modules: HashMap<String, String>,
}

impl MemoryModuleLoader {
    /// Creates an empty in-memory module registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a module path and its `.limes` source text.
    pub fn insert(&mut self, path: impl Into<String>, source: impl Into<String>) {
        let _ = self.modules.insert(path.into(), source.into());
    }
}

impl ModuleLoader for MemoryModuleLoader {
    fn load_module(&self, import_path: &str) -> Result<String, String> {
        self.modules
            .get(import_path)
            .cloned()
            .ok_or_else(|| format!("module '{import_path}' not found in memory loader"))
    }
}

/// Sandboxed filesystem loader resolving relative `.limes` imports inside a base directory.
#[derive(Debug, Clone)]
pub struct FsModuleLoader {
    base_dir: PathBuf,
}

impl FsModuleLoader {
    /// Creates a filesystem module loader anchored to `base_dir`.
    #[must_use]
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }
}

impl ModuleLoader for FsModuleLoader {
    fn load_module(&self, import_path: &str) -> Result<String, String> {
        if import_path.contains("..") || Path::new(import_path).is_absolute() {
            return Err(format!(
                "import path '{import_path}' must be relative without '..' traversal"
            ));
        }
        let target = self.base_dir.join(import_path);
        std::fs::read_to_string(&target).map_err(|err| {
            format!(
                "failed to read imported policy '{}': {err}",
                target.display()
            )
        })
    }
}
