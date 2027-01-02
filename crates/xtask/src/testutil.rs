//! Test-only helpers shared by the guard modules.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A scratch directory tree removed on drop.
pub struct TempTree {
    root: PathBuf,
}

impl TempTree {
    pub fn new(label: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("xtask-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&root).expect("create temp tree");
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes `contents` at the `/`-separated relative path `rel`, creating parent directories.
    pub fn write(&self, rel: &str, contents: &str) {
        let path = self.root.join(rel);
        fs::create_dir_all(path.parent().expect("relative path has a parent")).expect("mkdir");
        fs::write(path, contents).expect("write fixture");
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
