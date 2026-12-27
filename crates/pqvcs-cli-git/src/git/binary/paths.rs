//! Semantic path accessors on [`Git`] separating shared common-directory
//! artifacts from per-worktree artifacts.

use std::path::PathBuf;

use super::Git;

impl Git {
    /// Returns the shared `common_dir/info/exclude` path.
    pub fn info_exclude_path(&self) -> PathBuf {
        self.common_dir.join("info").join("exclude")
    }

    /// Returns the shared `common_dir/config` path.
    pub fn config_path(&self) -> PathBuf {
        self.common_dir.join("config")
    }

    /// Returns the shared `common_dir/hooks` directory path.
    pub fn hooks_dir(&self) -> PathBuf {
        self.common_dir.join("hooks")
    }

    /// Returns the per-worktree `git_dir/info/sparse-checkout` path.
    pub fn sparse_checkout_path(&self) -> PathBuf {
        self.git_dir.join("info").join("sparse-checkout")
    }

    /// Returns the per-worktree `git_dir/index` path.
    pub fn index_path(&self) -> PathBuf {
        self.git_dir.join("index")
    }

    /// Returns the per-worktree `git_dir/HEAD` path.
    pub fn head_path(&self) -> PathBuf {
        self.git_dir.join("HEAD")
    }
}
