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
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::private_fs::write_private_file;
use pqvcs_cli_core::wc::conflict;
use pqvcs_cli_core::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitId, GitLink, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::exec::{create_private_temp_dir, hook_failed};
use super::GitHookResolver;
use crate::git::binary::Git;
use crate::git::config::{GitConfig, RefStorage};
use crate::git::index::dirc::{
    is_valid_index_leaf_mode, serialize_dirc_with_checksum, DircEntry, StatFields, MAX_TREE_DEPTH,
};
use crate::git::index::empty_tree;
use crate::git::index::lock::TempIndex;
use crate::git::objects::{parse_tree, read_blob_source, CatFile, LooseWriter};
use crate::git::refs::files_read::{resolve_head_fast, ResolvedHead};
use crate::git::refs::txn::files_name_folding;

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
    pub(super) fn build_with_resolver(
        repo_root: &Path,
        staged_updates: &[StagedEntryUpdate],
        stage: &str,
        label: &str,
        resolver: Option<&GitHookResolver>,
    ) -> Result<Self, CliError> {
        let owned_cached: Option<(Git, GitConfig)>;
        let owned_git: Option<Git>;
        let (git, config, object_format) = if let Some((git, cfg)) =
            resolver.and_then(GitHookResolver::cached_git_config)
        {
            (git, Some(cfg), cfg.object_format)
        } else if let Some((git, cfg)) = crate::git::config::read_cache_valid_at(repo_root)? {
            owned_cached = Some((git, cfg));
            let Some((git, cfg)) = owned_cached.as_ref() else {
                unreachable!();
            };
            (git, Some(cfg), cfg.object_format)
        } else {
            let git = if let Some(git) = resolver.and_then(GitHookResolver::fallback_git) {
                git
            } else {
                let found = Git::find(repo_root)
                    .map_err(|unavailable| hook_failed(stage, label, unavailable.0.to_owned()))?;
                owned_git = Some(found);
                let Some(git) = owned_git.as_ref() else {
                    unreachable!();
                };
                git
            };
            let format = read_object_format_via_git(git)?;
            (git, None, format)
        };

        let temp = TempIndex::new(git.git_dir());
        if let Some(cfg) = config
            && try_build_in_process(git, cfg, object_format, staged_updates, &temp.path)?
        {
            return Ok(Self { temp });
        }

        build_via_git(git, object_format, staged_updates, &temp.path)?;
        Ok(Self { temp })
    }

    pub(super) fn path(&self) -> Cow<'_, Path> {
        strip_windows_verbatim_prefix(&self.temp.path)
    }
}

fn read_object_format_via_git(git: &Git) -> Result<ObjectFormat, CliError> {
    let out = git.run(
        &[OsStr::new("rev-parse"), OsStr::new("--show-object-format")],
        b"",
    )?;
    let trimmed = std::str::from_utf8(&out).unwrap_or("sha1").trim();
    Ok(match trimmed {
        "sha256" => ObjectFormat::Sha256,
        _ => ObjectFormat::Sha1,
    })
}

fn is_valid_staged_path(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.starts_with(b"/")
        && !path.ends_with(b"/")
        && !path.contains(&0)
        && !path.windows(2).any(|w| w == b"//")
}

/// Inserts `entry` into `entries` while enforcing Git's directory/file
/// replacement rules:
/// - Inserting a file removes any conflicting descendant paths (`<path>/...`).
/// - Inserting a nested path removes any conflicting ancestor file entries.
fn insert_dirc_entry(entries: &mut BTreeMap<Vec<u8>, DircEntry>, entry: DircEntry) {
    let path = &entry.path;
    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/'
            && idx > 0
            && let Some(ancestor) = path.get(..idx)
        {
            entries.remove(ancestor);
        }
    }

    let mut dir_prefix = Vec::with_capacity(path.len().saturating_add(1));
    dir_prefix.extend_from_slice(path);
    dir_prefix.push(b'/');
    let descendants: Vec<Vec<u8>> = entries
        .range::<[u8], _>((Bound::Included(dir_prefix.as_slice()), Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(&dir_prefix))
        .map(|(k, _)| k.clone())
        .collect();
    for key in descendants {
        entries.remove(&key);
    }

    entries.insert(entry.path.clone(), entry);
}

fn seed_entries_from_head_commit(
    cat_file: &mut CatFile,
    format: ObjectFormat,
    commit_id: &GitId,
) -> Option<BTreeMap<Vec<u8>, DircEntry>> {
    if commit_id.format() != format {
        return None;
    }
    let (kind, commit_body) = cat_file.read_in_process(commit_id)?;
    if kind != GitObjectType::Commit {
        return None;
    }
    let parsed_commit = parse_commit_body(format, &commit_body).ok()?;
    let root_tree = parsed_commit.tree;
    let mut entries = BTreeMap::new();
    let empty_tree_id = empty_tree(format);
    if root_tree == empty_tree_id {
        return Some(entries);
    }

    let mut stack = vec![(Vec::<u8>::new(), root_tree, 0usize)];
    while let Some((prefix, tree_id, depth)) = stack.pop() {
        if depth > MAX_TREE_DEPTH {
            return None;
        }
        let (obj_kind, body) = cat_file.read_in_process(&tree_id)?;
        if obj_kind != GitObjectType::Tree {
            return None;
        }
        let tree_entries = parse_tree(format, &body).ok()?;
        let next_depth = depth.checked_add(1)?;
        for entry in tree_entries {
            if entry.name.is_empty()
                || entry.name == b"."
                || entry.name == b".."
                || entry.name.contains(&b'/')
                || entry.name.contains(&0)
            {
                return None;
            }
            let mut full_path = Vec::with_capacity(
                prefix
                    .len()
                    .saturating_add(usize::from(!prefix.is_empty()))
                    .saturating_add(entry.name.len()),
            );
            if !prefix.is_empty() {
                full_path.extend_from_slice(&prefix);
                full_path.push(b'/');
            }
            full_path.extend_from_slice(&entry.name);

            if entry.mode & 0o170000 == 0o040000 {
                if next_depth > MAX_TREE_DEPTH {
                    return None;
                }
                if entry.id == empty_tree_id {
                    continue;
                }
                stack.push((full_path, entry.id, next_depth));
            } else {
                let mode = u32::try_from(entry.mode).ok()?;
                if !is_valid_index_leaf_mode(mode) {
                    return None;
                }
                entries.insert(
                    full_path.clone(),
                    DircEntry {
                        stat: StatFields::ZERO,
                        mode,
                        oid: entry.id.bytes().to_vec(),
                        skip_worktree: false,
                        path: full_path,
                    },
                );
            }
        }
    }

    Some(entries)
}

/// Attempts to build the synthetic temporary Git index completely in process.
///
/// Returns `Ok(true)` when the index file at `index_path` was written, or
/// `Ok(false)` when any precondition requires falling back to Git subprocesses
/// (`RefStorage::Reftable`, active replacement refs, missing/promisor objects,
/// tree depth above `MAX_TREE_DEPTH`, or malformed Git objects/refs).
fn try_build_in_process(
    git: &Git,
    cfg: &GitConfig,
    object_format: ObjectFormat,
    staged_updates: &[StagedEntryUpdate],
    index_path: &Path,
) -> Result<bool, CliError> {
    if !matches!(cfg.ref_storage, RefStorage::Files) {
        return Ok(false);
    }

    let mut cat_file = CatFile::start_with_config(git, cfg)?;
    if !cat_file.allow_in_process() {
        return Ok(false);
    }

    // Validate updates before touching the object store so format mismatches
    // fail consistently and malformed paths fall back cleanly.
    for update in staged_updates {
        match update {
            StagedEntryUpdate::Blob { path, mode, .. } => {
                if !is_valid_staged_path(path) || !is_valid_index_leaf_mode(*mode) {
                    return Ok(false);
                }
            }
            StagedEntryUpdate::GitLink { path, id } => {
                if id.format() != object_format {
                    return Err(CliError::GitData(
                        "submodule object format does not match Git",
                    ));
                }
                if !is_valid_staged_path(path) {
                    return Ok(false);
                }
            }
            StagedEntryUpdate::Delete { path } => {
                if !is_valid_staged_path(path) {
                    return Ok(false);
                }
            }
        }
    }

    let Some(head) = resolve_head_fast(
        git.git_dir(),
        git.common_dir(),
        object_format,
        files_name_folding(cfg),
    )?
    else {
        return Ok(false);
    };

    let mut entries = match head {
        ResolvedHead::Unborn => BTreeMap::new(),
        ResolvedHead::Commit(commit_id) => {
            let Some(seeded) =
                seed_entries_from_head_commit(&mut cat_file, object_format, &commit_id)
            else {
                return Ok(false);
            };
            seeded
        }
    };

    if !staged_updates.is_empty() {
        // Apply deletions first so directory/file replacements apply cleanly.
        for update in staged_updates {
            if let StagedEntryUpdate::Delete { path } = update {
                entries.remove(path.as_slice());
            }
        }

        let writer = LooseWriter::new(git.common_dir().join("objects"), object_format);
        let mut wrote_any_blob = false;
        for update in staged_updates {
            match update {
                StagedEntryUpdate::Blob {
                    path,
                    mode,
                    content,
                } => {
                    let id = writer.write(GitObjectType::Blob, content)?;
                    wrote_any_blob = true;
                    insert_dirc_entry(
                        &mut entries,
                        DircEntry {
                            stat: StatFields::ZERO,
                            mode: *mode,
                            oid: id.bytes().to_vec(),
                            skip_worktree: false,
                            path: path.clone(),
                        },
                    );
                }
                StagedEntryUpdate::GitLink { path, id } => {
                    insert_dirc_entry(
                        &mut entries,
                        DircEntry {
                            stat: StatFields::ZERO,
                            mode: 0o160000,
                            oid: id.bytes().to_vec(),
                            skip_worktree: false,
                            path: path.clone(),
                        },
                    );
                }
                StagedEntryUpdate::Delete { .. } => {}
            }
        }
        if wrote_any_blob {
            writer.flush()?;
        }
    }

    let dirc_entries: Vec<DircEntry> = entries.into_values().collect();
    let Some((bytes, _checksum)) = serialize_dirc_with_checksum(object_format, &dirc_entries, None)
    else {
        return Ok(false);
    };
    write_private_file(index_path, &bytes).map_err(|e| CliError::io(index_path, e))?;
    Ok(true)
}

fn build_via_git(
    git: &Git,
    object_format: ObjectFormat,
    staged_updates: &[StagedEntryUpdate],
    index_path: &Path,
) -> Result<(), CliError> {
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
    git.run_in(git.work_tree(), index_path, &read_tree_args, b"")?;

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
                index_path,
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--index-info"),
                ],
                &payload,
            )?;
        }
    }

    Ok(())
}

#[cfg(all(test, not(windows)))]
mod tests;
