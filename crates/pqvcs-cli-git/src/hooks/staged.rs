//! Synthetic temporary Git index and changed-files manifest for `pre-save` hooks.
//!
//! When `ord save` or `ord apply --save` invokes `pre-save` hooks:
//! - Native `.ord/hooks/pre-save`, configured `pre_save_hook`, and bridged Git
//!   `pre-commit` hooks receive `ORD_CHANGED_FILES_FILE` pointing to a private
//!   temporary file containing the sorted, newline-delimited repository-relative
//!   paths changed between the base tree and the candidate save tree.
//! - Bridged Git `pre-commit` hooks in colocated repositories additionally
//!   receive `GIT_INDEX_FILE` pointing to a private temporary Git index
//!   (`TempIndex` inside `.git/`) seeded from `HEAD` (or empty tree when `HEAD`
//!   is unborn) and updated with the candidate save tree's blobs, modes, and
//!   deletions — without touching `.git/index` or `.git/index.lock`.
//!
//! Both temporary artifacts are cleaned up automatically on `Drop`, including
//! on hook failure or timeout.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::private_fs::write_private_file;
use pqvcs_cli_core::wc::conflict;
use pqvcs_cli_core::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitLink, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::exec::{create_private_temp_dir, hook_failed};
use crate::git::binary::Git;
use crate::git::index::lock::TempIndex;
use crate::git::objects::{read_blob_source, LooseWriter};

/// Environment variable exporting the temporary changed-files manifest path to
/// `pre-save` hooks (native, configured, and bridged Git `pre-commit`).
pub(crate) const HOOK_CHANGED_FILES_FILE_ENV: &str = "ORD_CHANGED_FILES_FILE";

/// Environment variable overriding Git's index path for bridged `pre-commit` hooks.
pub(crate) const GIT_INDEX_FILE_ENV: &str = "GIT_INDEX_FILE";

/// A single index mutation needed to reflect a candidate save tree in a
/// synthetic Git index seeded from `HEAD` (or empty tree when unborn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedEntryUpdate {
    /// Add or update a blob entry (regular file, executable, symlink, or rendered conflict).
    Blob {
        /// Repository-relative path bytes (forward-slash separated).
        path: Vec<u8>,
        /// Git index mode (`0o100644`, `0o100755`, or `0o120000`).
        mode: u32,
        /// Raw blob content bytes to write as a Git blob object.
        content: Vec<u8>,
    },
    /// Add or update a submodule gitlink entry (`0o160000`).
    GitLink {
        /// Repository-relative path bytes (forward-slash separated).
        path: Vec<u8>,
        /// Target Git commit ID recorded by the submodule link.
        id: GitId,
    },
    /// Remove a path from the synthetic index.
    Delete {
        /// Repository-relative path bytes (forward-slash separated).
        path: Vec<u8>,
    },
}

/// Candidate save diff metadata passed to `pre-save` hooks so native hooks can
/// inspect `ORD_CHANGED_FILES_FILE` and bridged Git `pre-commit` hooks can run
/// `git diff --cached` against a synthetic temporary index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreSaveChanges {
    /// Sorted repository-relative paths changed between base tree and candidate save tree.
    pub changed_paths: Vec<Vec<u8>>,
    /// Index entry updates (additions, modifications, deletions) for synthesizing
    /// the temporary Git index when a colocated Git `pre-commit` hook runs.
    pub staged_updates: Vec<StagedEntryUpdate>,
}

impl PreSaveChanges {
    /// Computes changed paths (and optionally staged blob/mode/deletion updates)
    /// between `base_tree` (or `empty_tree` when `None`) and `candidate_tree`.
    pub fn from_tree_diff(
        store: &dyn ObjectStore,
        base_tree: Option<&ObjectId>,
        candidate_tree: &ObjectId,
        empty_tree: &ObjectId,
        include_staged_updates: bool,
    ) -> Result<Self, CliError> {
        let mut cache = TreeCache::new(store);
        cache.insert(empty_tree.clone(), Rc::new(Tree::empty()));
        let old_root = base_tree.unwrap_or(empty_tree);
        let diff = cache.diff_trees_with(old_root, candidate_tree, EmptyDirs::Omit)?;

        let mut changed_paths = Vec::with_capacity(diff.len());
        let mut staged_updates = if include_staged_updates {
            Vec::with_capacity(diff.len())
        } else {
            Vec::new()
        };

        for (path, entry) in diff {
            if entry.old.is_none() && entry.new.is_none() {
                continue;
            }
            changed_paths.push(path.clone());
            if !include_staged_updates {
                continue;
            }
            match entry.new {
                None => {
                    staged_updates.push(StagedEntryUpdate::Delete { path });
                }
                Some(tree_entry) => match tree_entry.kind {
                    EntryKind::File => {
                        let content = read_blob_source(store, &tree_entry.target)?;
                        staged_updates.push(StagedEntryUpdate::Blob {
                            path,
                            mode: 0o100644,
                            content,
                        });
                    }
                    EntryKind::Executable => {
                        let content = read_blob_source(store, &tree_entry.target)?;
                        staged_updates.push(StagedEntryUpdate::Blob {
                            path,
                            mode: 0o100755,
                            content,
                        });
                    }
                    EntryKind::Symlink => {
                        let content = read_blob_source(store, &tree_entry.target)?;
                        staged_updates.push(StagedEntryUpdate::Blob {
                            path,
                            mode: 0o120000,
                            content,
                        });
                    }
                    EntryKind::Conflict => {
                        let raw = store.get(&tree_entry.target)?;
                        let multi = MultiConflict::decode_any(&raw).map_err(KernelError::from)?;
                        if let Some(content) = conflict::render_multi(store, &multi)? {
                            staged_updates.push(StagedEntryUpdate::Blob {
                                path,
                                mode: 0o100644,
                                content,
                            });
                        } else {
                            staged_updates.push(StagedEntryUpdate::Delete { path });
                        }
                    }
                    EntryKind::Submodule => {
                        let raw = store.get(&tree_entry.target)?;
                        let link = GitLink::decode(&raw).map_err(KernelError::from)?;
                        staged_updates.push(StagedEntryUpdate::GitLink { path, id: link.id });
                    }
                    EntryKind::Directory => {}
                },
            }
        }

        Ok(Self {
            changed_paths,
            staged_updates,
        })
    }
}

/// Private temporary manifest listing sorted, newline-delimited changed paths
/// exported via `ORD_CHANGED_FILES_FILE`, cleaned up automatically on drop.
pub(super) struct TempChangedFilesManifest {
    dir: PathBuf,
    file: PathBuf,
}

impl TempChangedFilesManifest {
    pub(super) fn write(
        changed_paths: &[Vec<u8>],
        stage: &str,
        label: &str,
    ) -> Result<Self, CliError> {
        let dir = create_private_temp_dir("ord-hookfiles", "changed-files", stage, label)?;
        let file = dir.join("CHANGED_FILES");
        let total_len: usize = changed_paths
            .iter()
            .map(|p| p.len().saturating_add(1))
            .sum();
        let mut content = Vec::with_capacity(total_len);
        for path in changed_paths {
            content.extend_from_slice(path);
            content.push(b'\n');
        }
        if let Err(err) = write_private_file(&file, &content) {
            let _ = fs::remove_dir_all(&dir);
            return Err(hook_failed(
                stage,
                label,
                format!("cannot write temporary changed-files manifest: {err}"),
            ));
        }
        Ok(Self { dir, file })
    }

    pub(super) fn path(&self) -> &Path {
        &self.file
    }
}

impl Drop for TempChangedFilesManifest {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Private temporary Git index seeded from `HEAD` (or empty tree when unborn)
/// and updated with the candidate save tree, cleaned up automatically on drop.
pub(super) struct SyntheticGitIndex {
    temp: TempIndex,
}

impl SyntheticGitIndex {
    pub(super) fn build(
        repo_root: &Path,
        staged_updates: &[StagedEntryUpdate],
        stage: &str,
        label: &str,
    ) -> Result<Self, CliError> {
        let (git, object_format) = resolve_git_and_format(repo_root, stage, label)?;
        let temp = TempIndex::new(git.git_dir());

        let head_exists = git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("-q"),
                    OsStr::new("HEAD^{tree}"),
                ],
                b"",
            )
            .is_ok();

        let read_tree_args: [&OsStr; 2] = if head_exists {
            [OsStr::new("read-tree"), OsStr::new("HEAD")]
        } else {
            [OsStr::new("read-tree"), OsStr::new("--empty")]
        };
        git.run_in(git.work_tree(), &temp.path, &read_tree_args, b"")?;

        if !staged_updates.is_empty() {
            let writer = LooseWriter::new(git.common_dir().join("objects"), object_format);
            let zero_hex = "0".repeat(object_format.digest_len().saturating_mul(2));
            let mut payload = Vec::new();
            let mut wrote_any_blob = false;

            // Emit deletions first so directory/file replacements apply cleanly.
            for update in staged_updates {
                if let StagedEntryUpdate::Delete { path } = update {
                    payload.extend_from_slice(b"0 ");
                    payload.extend_from_slice(zero_hex.as_bytes());
                    payload.push(b'\t');
                    payload.extend_from_slice(path);
                    payload.push(0);
                }
            }

            for update in staged_updates {
                match update {
                    StagedEntryUpdate::Blob {
                        path,
                        mode,
                        content,
                    } => {
                        let id = writer.write(GitObjectType::Blob, content)?;
                        wrote_any_blob = true;
                        payload.extend_from_slice(format!("{mode:o} ").as_bytes());
                        payload.extend_from_slice(hex::encode(id.bytes()).as_bytes());
                        payload.push(b'\t');
                        payload.extend_from_slice(path);
                        payload.push(0);
                    }
                    StagedEntryUpdate::GitLink { path, id } => {
                        if id.format() != object_format {
                            return Err(CliError::GitData(
                                "submodule object format does not match Git",
                            ));
                        }
                        payload.extend_from_slice(b"160000 ");
                        payload.extend_from_slice(hex::encode(id.bytes()).as_bytes());
                        payload.push(b'\t');
                        payload.extend_from_slice(path);
                        payload.push(0);
                    }
                    StagedEntryUpdate::Delete { .. } => {}
                }
            }

            if wrote_any_blob {
                writer.flush()?;
            }

            if !payload.is_empty() {
                git.run_in(
                    git.work_tree(),
                    &temp.path,
                    &[
                        OsStr::new("update-index"),
                        OsStr::new("-z"),
                        OsStr::new("--index-info"),
                    ],
                    &payload,
                )?;
            }
        }

        Ok(Self { temp })
    }

    pub(super) fn path(&self) -> Cow<'_, Path> {
        strip_windows_verbatim_prefix(&self.temp.path)
    }
}

fn resolve_git_and_format(
    repo_root: &Path,
    stage: &str,
    label: &str,
) -> Result<(Git, ObjectFormat), CliError> {
    if let Some((git, cfg)) = crate::git::config::read_cache_valid_at(repo_root)? {
        return Ok((git, cfg.object_format));
    }
    let git = Git::find(repo_root)
        .map_err(|unavailable| hook_failed(stage, label, unavailable.0.to_owned()))?;
    let out = git.run(
        &[OsStr::new("rev-parse"), OsStr::new("--show-object-format")],
        b"",
    )?;
    let trimmed = std::str::from_utf8(&out).unwrap_or("sha1").trim();
    let format = match trimmed {
        "sha256" => ObjectFormat::Sha256,
        _ => ObjectFormat::Sha1,
    };
    Ok((git, format))
}
