//! Core working-copy data structures: portability, tree building, WC_State,
//! conflict rendering, 3-way text merge, ignore rules, and file-kind checks.

pub mod conflict;
pub mod file_kind;
pub mod ignore;
pub mod merge;
pub mod myers;
pub mod portable;
pub mod state;
/// Cached Merkle tree flattening, diffing, and splicing helpers.
pub mod tree;
mod tree_empty_diff;
mod tree_inspect;

/// Builds a hierarchical [`Tree`](pqvcs_kernel::history::Tree) from a flat
/// path map.
pub use tree::build_tree;

/// Description written on rescue commits created before destructive checkout
/// or bridge sync operations.
pub const RESCUE_DESCRIPTION: &[u8] = b"rescued by ord before checkout";

/// Maximum size for Git configuration files (`.git/config`, global/system configs).
pub const MAX_GIT_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size for Git exclude files (`.git/info/exclude`, `core.excludesFile`).
pub const MAX_EXCLUDE_FILE_BYTES: u64 = 4 * 1024 * 1024;

use std::path::PathBuf;

/// Git's working-copy rules for one Snapshot (Requirements 11.1, 11.3).
///
/// Computed by `pqvcs-cli-git` when a repository is colocated and passed into
/// `pqvcs-cli-wc`'s scanner so the working-copy engine has zero dependency on
/// the Git bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitWcRules {
    /// Read a plain file whose bytes equal a symlink's target back as that
    /// symlink: always on Windows, elsewhere when `core.symlinks` is false.
    pub symlinks_as_files: bool,
    /// Skip-worktree paths Git's sparse checkout marked, excluding the
    /// Bridge's own marks.
    pub sparse: Vec<Vec<u8>>,
    /// Pre-resolved `core.excludesFile` from `GitConfig::excludes_file`.
    ///
    /// - `None`: not pre-resolved; the scanner falls back to reading Git
    ///   config files via [`ignore::git_excludes`].
    /// - `Some(None)`: pre-resolved and disabled/absent; the scanner skips
    ///   reading Git config files and reads only `.git/info/exclude`.
    /// - `Some(Some(path))`: pre-resolved to `path`; the scanner skips reading
    ///   Git config files and reads `path` and `.git/info/exclude`.
    pub excludes_file: Option<Option<PathBuf>>,
}

#[allow(clippy::derivable_impls)]
impl Default for GitWcRules {
    fn default() -> Self {
        Self {
            symlinks_as_files: cfg!(windows),
            sparse: Vec::new(),
            excludes_file: None,
        }
    }
}
