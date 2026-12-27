//! Read-only inspect (`status`, `log`, `file`, `who`, `doctor`, `orphan`, `verify`)
//! implementations for [`pqvcs_cli_bridge_api::BridgeProvider`].

use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pqvcs_cli_bridge_api::{
    BridgeContext, GitMappingView, GitOperationSummary, OrphanGitSnapshot, StatusGitObservation,
    StatusGitSession, StatusLfsMissingItem, StatusSubmoduleItem, StatusUpstream, VerifyBridgeWalk,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::state::FlatEntries;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use crate::bridge_context::BridgeContextGitExt;
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::git::convert::{self, Cleaned};
use crate::git::mapping::{self, Mapping};
use crate::git::refs::{self, GitState};
use crate::git::{
    colocate, import, index, lfs, submodule, validate, MAX_EXPORT_MARKER_BYTES,
    MAX_GIT_CONFIG_BYTES,
};

#[derive(Debug)]
struct MappingAdapter(Mapping);

impl GitMappingView for MappingAdapter {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn git_for_revision(&self, revision: &ObjectId) -> Option<&GitId> {
        self.0.git_for_revision(revision)
    }

    fn revision_for_git(&self, git_id: &GitId) -> Option<&ObjectId> {
        self.0.revision_for_git(git_id)
    }

    fn remote_branches(&self) -> BTreeMap<Vec<u8>, ObjectId> {
        self.0.remote_branches()
    }

    fn sync_point(&self) -> Option<&GitSyncRecord> {
        self.0.sync_point()
    }
}

pub(super) fn read_colocate_object_format(repo: &Repo) -> Result<Option<ObjectFormat>, CliError> {
    Ok(colocate::read_config(repo)?.map(|bridge| bridge.object_format))
}

pub(super) fn warn_if_git_stale(repo: &Repo, idx: &OpIndex) {
    import::warn_if_git_stale(repo, idx);
}

pub(super) fn warn_if_git_stale_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping_view: Option<&dyn GitMappingView>,
    format: ObjectFormat,
) {
    let concrete = mapping_view
        .and_then(|v| v.as_any().downcast_ref::<MappingAdapter>())
        .map(|a| &a.0);
    let bridge = colocate::BridgeConfig {
        object_format: format,
    };
    import::warn_if_git_stale_with_bridge(repo, idx, concrete, bridge);
}

pub(super) fn load_mapping_read_only(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    config_format: Option<Option<ObjectFormat>>,
) -> Result<Box<dyn GitMappingView>, CliError> {
    let loaded = match config_format {
        Some(fmt) => mapping::load_read_only_with_store_and_format(repo, store, idx, fmt)?,
        None => mapping::load_read_only_with_store(repo, store, idx)?,
    };
    Ok(Box::new(MappingAdapter(loaded)))
}

fn changed_git_refs(previous: Option<&GitSyncRecord>, current: &GitSyncRecord) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], &GitId> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], &GitId> = current
        .refs()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut refs: Vec<Vec<u8>> = after
        .iter()
        .filter(|(name, id)| before.get(*name) != Some(*id))
        .map(|(name, _)| (*name).to_vec())
        .chain(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (*name).to_vec()),
        )
        .collect();
    refs.sort();
    if previous.is_none_or(|sync| {
        sync.head != current.head || sync.workspace_heads() != current.workspace_heads()
    }) {
        let mut out = vec![b"HEAD".to_vec()];
        out.extend(refs);
        out
    } else {
        refs
    }
}

pub(super) fn load_mapping_and_git_operations(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<pqvcs_cli_bridge_api::inspect::GitMappingAndOps, CliError> {
    let git_op_positions: Vec<usize> = idx
        .ops()
        .iter()
        .filter(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|op| op.position)
        .collect();
    if git_op_positions.len() != idx.git_syncs().len() {
        return Err(CliError::GitData(
            "git sync operation has no Git_Sync_Record output",
        ));
    }
    let mut git_operations = HashMap::new();
    let loaded = mapping::load_single_pass_with_store(
        repo,
        store,
        idx,
        |sync_index, previous, sync| {
            let position = *git_op_positions.get(sync_index).ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
            git_operations.insert(
                position,
                GitOperationSummary {
                    commits: sync.commits.len(),
                    refs_since_previous_sync: changed_git_refs(previous, sync),
                },
            );
            Ok(())
        },
        |_sync, _commit_id, _commit| Ok(()),
    )?;
    Ok((Box::new(MappingAdapter(loaded)), git_operations))
}

#[derive(Debug)]
struct StatusSessionImpl {
    config: GitConfig,
    state: GitState,
    upstream: Option<StatusUpstream>,
    operation: Option<&'static str>,
    sparse: Vec<Vec<u8>>,
    pending_index: bool,
    loaded_attrs: Option<Option<Attributes>>,
}

impl StatusSessionImpl {
    fn ensure_attrs(
        &mut self,
        store: &dyn ObjectStore,
        repo: &Repo,
        entries: &FlatEntries,
    ) -> Result<Option<&Attributes>, CliError> {
        if self.loaded_attrs.is_none() {
            let attrs = match Attributes::from_entries_in(repo, store, entries.iter(), &self.config)
            {
                Ok(attrs) => Some(attrs),
                Err(CliError::GitData(_)) => None,
                Err(err) => return Err(err),
            };
            self.loaded_attrs = Some(attrs);
        }
        Ok(self.loaded_attrs.as_ref().and_then(Option::as_ref))
    }
}

impl StatusGitSession for StatusSessionImpl {
    fn head(&self) -> &HeadState {
        &self.state.head
    }

    fn head_commit(&self) -> Option<&GitId> {
        self.state.head_commit()
    }

    fn refs(&self) -> &BTreeMap<Vec<u8>, GitId> {
        &self.state.refs
    }

    fn upstream(&self) -> Option<&StatusUpstream> {
        self.upstream.as_ref()
    }

    fn operation(&self) -> Option<&'static str> {
        self.operation
    }

    fn sparse(&self) -> &[Vec<u8>] {
        &self.sparse
    }

    fn pending_index(&self) -> bool {
        self.pending_index
    }

    fn lfs_missing_objects(
        &mut self,
        store: &dyn ObjectStore,
        repo: &Repo,
        entries: &FlatEntries,
    ) -> Result<Vec<StatusLfsMissingItem>, CliError> {
        let lfs_storage = self.config.lfs_storage.clone();
        let Some(attrs) = self.ensure_attrs(store, repo, entries)? else {
            return Ok(Vec::new());
        };
        if !attrs.has_lfs_filter() {
            return Ok(Vec::new());
        }
        let lfs_git_dir = colocate::resolve_git_dirs(repo.root())
            .map(|d| d.common_dir)
            .unwrap_or_else(|_| repo.root().join(".git"));
        let storage_dir = lfs::storage_dir(&lfs_git_dir, repo.root(), lfs_storage.as_deref());
        let missing = lfs::missing_objects_in(store, &storage_dir, entries.iter(), attrs)?;
        Ok(missing
            .into_iter()
            .map(|item| StatusLfsMissingItem {
                path: item.path,
                oid: item.pointer.oid,
                size: item.pointer.size,
            })
            .collect())
    }

    fn clean_removes_difference(
        &mut self,
        store: &dyn ObjectStore,
        repo: &Repo,
        entries: &FlatEntries,
        path: &[u8],
        before: &[u8],
        after: &[u8],
    ) -> Result<Option<bool>, CliError> {
        let Some(attrs) = self.ensure_attrs(store, repo, entries)? else {
            return Ok(None);
        };
        let Ok(path_attrs) = attrs.for_path(path) else {
            return Ok(None);
        };
        let Ok(Cleaned::Bytes(before_clean)) =
            convert::clean(&path_attrs, &self.config, before, Some(&[]))
        else {
            return Ok(None);
        };
        let parent = convert::needs_parent(&path_attrs, &self.config, after).then_some(before);
        let Ok(Cleaned::Bytes(after_clean)) =
            convert::clean(&path_attrs, &self.config, after, parent)
        else {
            return Ok(None);
        };
        Ok(Some(before_clean == after_clean))
    }
}

#[cfg(unix)]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(name).ok().map(OsStr::new)
}

fn observe_upstream(git: &Git, state: &GitState) -> Option<StatusUpstream> {
    let HeadState::Attached(local_ref) = &state.head else {
        return None;
    };
    let local_oid = state.refs.get(local_ref)?;
    // Fast path: avoid spawning `git` on repositories with no branch upstream
    // tracking configured (preserves zero-child `ord status` on the no-change path).
    // Read `common_dir/config` so linked worktrees share the zero-child fast path.
    if let Ok(BoundedFile::Bytes(cfg)) = read_bounded(&git.config_path(), MAX_GIT_CONFIG_BYTES) {
        let lower = cfg.to_ascii_lowercase();
        let has_branch_section = lower.windows(b"[branch ".len()).any(|w| w == b"[branch ");
        let has_merge_key = lower.windows(b"merge".len()).any(|w| w == b"merge");
        if !has_branch_section || !has_merge_key {
            return None;
        }
    }
    let local_ref_os = os_ref_name(local_ref)?;
    let upstream_out = git
        .run(
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(upstream)"),
                OsStr::new("--"),
                local_ref_os,
            ],
            b"",
        )
        .ok()?;
    let upstream_ref = upstream_out
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    if upstream_ref.is_empty() {
        return None;
    }
    let upstream_oid = state.refs.get(upstream_ref)?;
    let display_name = upstream_ref
        .strip_prefix(b"refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
        .unwrap_or(upstream_ref)
        .to_vec();
    if local_oid == upstream_oid {
        return Some(StatusUpstream {
            name: display_name,
            ahead: 0,
            behind: 0,
        });
    }
    let range = format!(
        "{}...{}",
        hex::encode(local_oid.bytes()),
        hex::encode(upstream_oid.bytes())
    );
    let counts_out = git
        .run(
            &[
                OsStr::new("rev-list"),
                OsStr::new("--left-right"),
                OsStr::new("--count"),
                OsStr::new(&range),
            ],
            b"",
        )
        .ok()?;
    let line = std::str::from_utf8(&counts_out).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let ahead: u64 = parts.next()?.parse().ok()?;
    let behind: u64 = parts.next()?.parse().ok()?;
    Some(StatusUpstream {
        name: display_name,
        ahead,
        behind,
    })
}

fn pending_index_update(repo: &Repo) -> Result<bool, CliError> {
    let path = repo.dir().join("git").join("export-pending");
    match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"index = pending")),
        Ok(BoundedFile::NotFound) => Ok(false),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(
            ".ord/git/export-pending is not a regular file",
        )),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(
            ".ord/git/export-pending exceeds size limit",
        )),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

pub(super) fn observe_status_git(
    repo: &Repo,
    idx: &OpIndex,
    bridge: &mut BridgeContext,
) -> Result<Option<StatusGitObservation>, CliError> {
    if !bridge.is_colocated(repo) {
        return Ok(None);
    }
    let git_dirs = bridge.resolved_git_dirs(repo)?;
    let (git, config) = match (bridge.take_git(), bridge.take_config()) {
        (Some(git), Some(config)) => (git, config),
        (Some(git), None) => match config::read(&git, repo) {
            Ok(config) => (git, config),
            Err(CliError::GitOwnershipRefused(message)) => {
                bridge.set_git(git);
                return Ok(Some(StatusGitObservation::OwnershipRefused(message)));
            }
            Err(error) => {
                bridge.set_git(git);
                return Err(error);
            }
        },
        (None, Some(config)) => match Git::find(repo.root()) {
            Ok(git) => (git, config),
            Err(unavailable) => {
                bridge.set_config(config);
                return Ok(Some(StatusGitObservation::Unavailable(unavailable.0)));
            }
        },
        (None, None) => {
            let found = if repo.lock_mode() == LockMode::Read {
                config::find_and_read_read_only(repo)
            } else {
                config::find_and_read(repo)
            };
            match found {
                Ok(FoundGitConfig::Ready(git, config)) => (git, *config),
                Ok(FoundGitConfig::Unavailable(unavailable)) => {
                    return Ok(Some(StatusGitObservation::Unavailable(unavailable.0)));
                }
                Err(CliError::GitOwnershipRefused(message)) => {
                    return Ok(Some(StatusGitObservation::OwnershipRefused(message)));
                }
                Err(error) => return Err(error),
            }
        }
    };
    let state = match bridge.git_state() {
        Some(state) => state.clone(),
        None => {
            if bridge.mapping(idx).is_none() {
                let loaded = mapping::load(repo, idx)?;
                bridge.set_mapping(idx, loaded);
            }
            let mapping = bridge.mapping(idx);
            let state = refs::read_state_with_mapping(git.git_dir(), &config, &git, mapping)?;
            bridge.set_git_state(state.clone());
            state
        }
    };
    let upstream = observe_upstream(&git, &state);
    let operation = index::in_progress(git.git_dir())?;
    let sparse_file = bridge.sparse_checkout_exists(&git_dirs);
    let sparse = if !config.sparse_checkout && !sparse_file {
        Vec::new()
    } else {
        let loaded_marked;
        let bridge_marked = match bridge.bridge_marked() {
            Some(marked) => marked,
            None => {
                loaded_marked = index::bridge_marked(repo)?;
                &loaded_marked
            }
        };
        let mut sparse: Vec<Vec<u8>> = index::sparse_paths(&git, &config)?
            .into_iter()
            .filter(|path| !bridge_marked.contains(path))
            .collect();
        sparse.sort();
        if bridge.bridge_marked().is_none() {
            bridge.set_bridge_marked(bridge_marked.clone());
        }
        sparse
    };
    let pending_index = if bridge.export_pending(repo) {
        pending_index_update(repo)?
    } else {
        false
    };
    bridge.set_git(git);
    bridge.set_config(config.clone());
    Ok(Some(StatusGitObservation::Active(Box::new(
        StatusSessionImpl {
            config,
            state,
            upstream,
            operation,
            sparse,
            pending_index,
            loaded_attrs: None,
        },
    ))))
}

pub(super) fn status_submodule_report(
    store: &dyn ObjectStore,
    repo_root: &Path,
    entries: &FlatEntries,
) -> Result<Vec<StatusSubmoduleItem>, CliError> {
    let report = submodule::report(store, repo_root, entries.iter())?;
    Ok(report
        .into_iter()
        .filter(|state| {
            !matches!(&state.worktree, submodule::SubmoduleWorktree::At(head) if *head == state.recorded)
        })
        .map(|state| StatusSubmoduleItem {
            description: state.describe(),
            path: state.path,
        })
        .collect())
}

pub(super) fn find_git_version(dir: &Path) -> Result<String, String> {
    match Git::find(dir) {
        Ok(git) => {
            let v = git.version();
            Ok(format!("{}.{}.{}", v.0, v.1, v.2))
        }
        Err(unavailable) => Err(unavailable.0.to_owned()),
    }
}

pub(super) fn validate_dot_git_dir(root: &Path) -> Result<PathBuf, CliError> {
    colocate::validate_dot_git(root)
}

pub(super) fn orphan_git_snapshot(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<OrphanGitSnapshot, CliError> {
    let mapping = mapping::load_read_only(repo, idx)?;
    let live_state = match Git::find(repo.root()) {
        Ok(git) => match config::read(&git, repo) {
            Ok(cfg) => refs::read_state(git.git_dir(), &cfg, &git).ok(),
            Err(_) => None,
        },
        Err(_) => None,
    };
    let (live_refs, live_head) = match live_state {
        Some(state) => (Some(state.refs), Some(state.head)),
        None => (None, None),
    };
    Ok(OrphanGitSnapshot {
        mapping: Box::new(MappingAdapter(mapping)),
        live_refs,
        live_head,
    })
}

pub(super) fn verify_git_bridge(
    repo: &Repo,
    walk: &VerifyBridgeWalk<'_>,
) -> Result<Option<(usize, String)>, CliError> {
    let mut expected_format = match colocate::read_config(repo) {
        Ok(Some(bridge)) => Some(bridge.object_format),
        Ok(None) => None,
        Err(CliError::GitData(msg)) => {
            return Ok(Some((0, format!("bridge config is invalid: {msg}"))));
        }
        Err(err) => return Err(err),
    };
    let mut mapping = Mapping::empty();
    let mut claims: HashMap<GitId, ObjectId> = HashMap::new();
    let mut reachable_commits: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
    for (position, commit_id) in walk.git_commits {
        reachable_commits
            .entry(*position)
            .or_default()
            .push(commit_id);
    }
    let mut reachable_links: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
    for (position, link_id) in walk.git_links {
        reachable_links.entry(*position).or_default().push(link_id);
    }
    for (k, op) in walk.ops.iter().enumerate() {
        let mut in_sync: HashSet<&ObjectId> = HashSet::new();
        if matches!(op.operation_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT)
            && let Some(sync_id) = op.outputs.get(1)
        {
            let Some(sync) = walk.git_syncs.get(sync_id) else {
                return Ok(Some((k, format!("missing object {}", sync_id.render()))));
            };
            if let Err(violation) = validate::check_object_format(
                &mut expected_format,
                sync.format,
                format!("git sync record {}", sync_id.render()),
            ) {
                return Ok(Some((k, violation.to_string())));
            }
            let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
            let mut decoded_commits = Vec::with_capacity(sync.commits.len());
            for commit_id in &sync.commits {
                let Some(commit) = walk.git_commit_records.get(commit_id) else {
                    return Ok(Some((k, format!("missing object {}", commit_id.render()))));
                };
                sync_git_ids.insert(commit.id.clone());
                in_sync.insert(commit_id);
                decoded_commits.push(commit.clone());
            }
            if let Err(violation) =
                validate::validate_sync_revisions(op.operation_type, sync, &decoded_commits)
            {
                return Ok(Some((k, violation.to_string())));
            }
            let expected_origin = validate::expected_origin(op.operation_type);
            for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
                let Some(change) = walk.changes.get(&commit.revision) else {
                    return Ok(Some((
                        k,
                        format!("missing object {}", commit.revision.render()),
                    )));
                };
                if let Err(violation) = validate::validate_commit_record(
                    commit_id,
                    commit,
                    &mut expected_format,
                    expected_origin,
                    change,
                    &mapping,
                    Some(&claims),
                    Some(&sync_git_ids),
                ) {
                    return Ok(Some((k, violation.to_string())));
                }
                claims.insert(commit.id.clone(), commit.revision.clone());
                mapping.add_commit(commit_id, commit);
            }
        }
        if let Some(extra) = reachable_commits.get(&k) {
            for commit_id in extra {
                if in_sync.contains(commit_id) {
                    continue;
                }
                let Some(commit) = walk.git_commit_records.get(*commit_id) else {
                    return Ok(Some((k, format!("missing object {}", commit_id.render()))));
                };
                let Some(change) = walk.changes.get(&commit.revision) else {
                    return Ok(Some((
                        k,
                        format!("missing object {}", commit.revision.render()),
                    )));
                };
                if let Err(violation) = validate::validate_commit_record(
                    commit_id,
                    commit,
                    &mut expected_format,
                    None,
                    change,
                    &mapping,
                    Some(&claims),
                    None,
                ) {
                    return Ok(Some((k, violation.to_string())));
                }
                claims.insert(commit.id.clone(), commit.revision.clone());
            }
        }
        if let Some(links) = reachable_links.get(&k) {
            for link_id in links {
                let Some(link) = walk.git_link_records.get(*link_id) else {
                    return Ok(Some((k, format!("missing object {}", link_id.render()))));
                };
                if let Err(violation) =
                    validate::validate_git_link(link_id, link, &mut expected_format)
                {
                    return Ok(Some((k, violation.to_string())));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_cli_bridge_api::inspect::VerifyBridgeOp;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{
        git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
        Origin,
    };
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};

    #[test]
    fn verify_git_bridge_uses_cached_walk_records_without_reading_store() {
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Guard(
            pqvcs_cli_core::test_tmp::temp_root()
                .join(format!("verify-git-bridge-cache-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let repo = Repo::init(
            &dir.0,
            pqvcs_kernel::hash::HashAlgorithm::Sha384,
            pqvcs_kernel::crypto::Profile::Default,
        )
        .unwrap();
        let store = repo.store();

        let empty_tree = store
            .put(&Tree::new(vec![]).unwrap().encode().unwrap())
            .unwrap();
        let change1 = Change {
            id: ChangeId([1; 16]),
            parents: vec![],
            predecessors: vec![],
            tree: empty_tree.clone(),
            description: b"root".to_vec(),
            time: 1,
        };
        let change1_id = store.put(&change1.encode().unwrap()).unwrap();
        let change2 = Change {
            id: ChangeId([2; 16]),
            parents: vec![change1_id.clone()],
            predecessors: vec![],
            tree: empty_tree,
            description: b"child".to_vec(),
            time: 2,
        };
        let change2_id = store.put(&change2.encode().unwrap()).unwrap();

        let view1_id = store
            .put(
                &View::new(change1_id.clone(), vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let view2_id = store
            .put(
                &View::new(change2_id.clone(), vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();

        let body1 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author Test <test@example.invalid> 1 +0000\n\
committer Test <test@example.invalid> 1 +0000\n\
\n\
root\n"
            .to_vec();
        let git_id1 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body1);
        let body2 = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
parent {}\n\
author Test <test@example.invalid> 2 +0000\n\
committer Test <test@example.invalid> 2 +0000\n\
\n\
child\n",
            hex::encode(git_id1.bytes())
        )
        .into_bytes();
        let git_id2 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body2);

        let commit1 =
            GitCommitRecord::new(git_id1, body1, change1_id.clone(), Origin::Observed, vec![])
                .unwrap();
        let commit1_id = store.put(&commit1.encode().unwrap()).unwrap();
        let commit2 =
            GitCommitRecord::new(git_id2, body2, change2_id.clone(), Origin::Observed, vec![])
                .unwrap();
        let commit2_id = store.put(&commit2.encode().unwrap()).unwrap();

        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![commit1_id.clone(), commit2_id.clone()],
            vec![change1_id.clone(), change2_id.clone()],
        )
        .unwrap();
        let sync_id = store.put(&sync.encode().unwrap()).unwrap();

        let op0_outputs = vec![view1_id, change1_id.clone()];
        let op1_outputs = vec![view2_id, sync_id.clone()];
        let ops = vec![
            VerifyBridgeOp {
                operation_type: op_type::INIT,
                outputs: &op0_outputs,
            },
            VerifyBridgeOp {
                operation_type: op_type::GIT_IMPORT,
                outputs: &op1_outputs,
            },
        ];

        let git_commits = vec![(1, commit1_id.clone()), (1, commit2_id.clone())];
        let git_links = Vec::new();
        let mut git_syncs = HashMap::new();
        git_syncs.insert(sync_id.clone(), sync.clone());
        let mut git_commit_records = HashMap::new();
        git_commit_records.insert(commit1_id.clone(), commit1);
        git_commit_records.insert(commit2_id.clone(), commit2);
        let git_link_records = HashMap::new();
        let mut changes = HashMap::new();
        changes.insert(change1_id.clone(), change1);
        changes.insert(change2_id.clone(), change2);

        // Delete the entire on-disk object store before running verify_git_bridge
        // so any extra FsStore::get read would fail.
        std::fs::remove_dir_all(repo.dir().join("objects")).unwrap();

        let walk = VerifyBridgeWalk {
            ops: &ops,
            git_commits: &git_commits,
            git_links: &git_links,
            git_syncs: &git_syncs,
            git_commit_records: &git_commit_records,
            git_link_records: &git_link_records,
            changes: &changes,
        };
        assert_eq!(verify_git_bridge(&repo, &walk).unwrap(), None);

        // Negative check: child before parent in sync record.
        let bad_sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![commit2_id.clone(), commit1_id],
            vec![change2_id.clone(), change1_id],
        )
        .unwrap();
        git_syncs.insert(sync_id.clone(), bad_sync);
        let walk_bad_order = VerifyBridgeWalk {
            ops: &ops,
            git_commits: &git_commits,
            git_links: &git_links,
            git_syncs: &git_syncs,
            git_commit_records: &git_commit_records,
            git_link_records: &git_link_records,
            changes: &changes,
        };
        assert_eq!(
            verify_git_bridge(&repo, &walk_bad_order).unwrap(),
            Some((
                1,
                "git sync record lists a child before its parent".to_string()
            ))
        );

        // Negative check: ParentMismatch from cached walk data.
        git_syncs.insert(sync_id, sync);
        changes.get_mut(&change2_id).unwrap().parents.clear();
        let walk_mismatch = VerifyBridgeWalk {
            ops: &ops,
            git_commits: &git_commits,
            git_links: &git_links,
            git_syncs: &git_syncs,
            git_commit_records: &git_commit_records,
            git_link_records: &git_link_records,
            changes: &changes,
        };
        assert_eq!(
            verify_git_bridge(&repo, &walk_mismatch).unwrap(),
            Some((
                1,
                format!(
                    "git commit record {} has mapped parents that aren't the revision's parents in order",
                    commit2_id.render()
                )
            ))
        );
    }
}
