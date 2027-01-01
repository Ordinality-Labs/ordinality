//! Per-branch changed-path discovery and `CODEOWNERS` reviewer resolution for
//! `ord pr create --auto-reviewers` and `ord pr check`.
//!
//! All operations are strictly read-only and offline under `LockMode::Read`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::ffi::OsStr;

use pqvcs_cli_core::codeowners::Codeowners;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::forge::validate_handle;
use crate::git::binary::Git;
use crate::ops::OpIndex;
use crate::rehearse::paths::changed_paths;
use crate::repo::Repo;
use crate::revset;

/// Maximum number of ancestor revisions walked per side when locating a
/// merge-base between `base_ref` and `head_ref`.
const MAX_MERGE_BASE_WALK: usize = 16_384;

/// Computes the sorted, deduplicated repository-relative paths changed between
/// `base_ref` and `head_ref` using Ordinality trees (preferring the merge-base
/// of `base_ref` and `head_ref`) with a read-only colocated Git fallback.
pub fn changed_paths_for_branch_pair(
    repo: &Repo,
    idx: &OpIndex,
    git: Option<&Git>,
    base_ref: &str,
    head_ref: &str,
) -> Result<Vec<String>, CliError> {
    if let (Some(base_rev), Some(head_rev)) = (
        resolve_ref_revision(repo, idx, base_ref)?,
        resolve_ref_revision(repo, idx, head_ref)?,
    ) {
        let ancestor_rev = find_merge_base(repo.store(), &base_rev, &head_rev)?.unwrap_or(base_rev);
        let ancestor_change =
            Change::decode(&repo.store().get(&ancestor_rev)?).map_err(KernelError::from)?;
        let head_change =
            Change::decode(&repo.store().get(&head_rev)?).map_err(KernelError::from)?;
        let raw_paths = changed_paths(repo.store(), &ancestor_change.tree, &head_change.tree)?;
        let paths = raw_paths
            .into_iter()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect();
        return Ok(paths);
    }

    if let Some(git) = git {
        return git_diff_name_only(git, base_ref, head_ref);
    }

    Ok(Vec::new())
}

/// Resolves the final deduplicated reviewer list for a single `(base_ref, head_ref)`
/// branch pair by merging explicit `--reviewer` flags with matching `CODEOWNERS`
/// entries and validating every handle via [`validate_handle`].
pub(super) fn resolve_branch_reviewers(
    repo: &Repo,
    idx: &OpIndex,
    git: Option<&Git>,
    base_ref: &str,
    head_ref: &str,
    explicit_reviewers: &[String],
    codeowners: Option<&Codeowners>,
) -> Result<Vec<String>, CliError> {
    let mut merged = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for reviewer in explicit_reviewers {
        let key = normalize_handle_key(reviewer);
        if seen.insert(key) {
            merged.push(reviewer.clone());
        }
    }

    let Some(co) = codeowners else {
        return Ok(merged);
    };

    let paths = changed_paths_for_branch_pair(repo, idx, git, base_ref, head_ref)?;
    for path in &paths {
        if let Some(rule) = co.owners_for(path) {
            for owner in &rule.owners {
                validate_handle(owner, "reviewer")?;
                let key = normalize_handle_key(owner);
                if seen.insert(key) {
                    merged.push(owner.clone());
                }
            }
        }
    }

    Ok(merged)
}

fn normalize_handle_key(handle: &str) -> String {
    handle.trim_start_matches('@').to_owned()
}

fn resolve_ref_revision(
    repo: &Repo,
    idx: &OpIndex,
    ref_name: &str,
) -> Result<Option<ObjectId>, CliError> {
    if let Ok(id) = revset::resolve(repo, idx, ref_name) {
        return Ok(Some(id));
    }
    if let Some(view_id) = idx.current_view() {
        let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
        if let Some(id) = view.branch(ref_name.as_bytes()) {
            return Ok(Some(id.clone()));
        }
    }
    if crate::git::colocate::is_colocated(repo)
        && let Ok(mapping) = crate::git::mapping::load_read_only(repo, idx)
    {
        if let Some(id) = mapping.remote_branches().get(ref_name.as_bytes()) {
            return Ok(Some(id.clone()));
        }
        let origin_ref = format!("origin/{ref_name}");
        if let Some(id) = mapping.remote_branches().get(origin_ref.as_bytes()) {
            return Ok(Some(id.clone()));
        }
    }
    Ok(None)
}

fn find_merge_base(
    store: &dyn ObjectStore,
    base: &ObjectId,
    head: &ObjectId,
) -> Result<Option<ObjectId>, CliError> {
    if base == head {
        return Ok(Some(base.clone()));
    }

    let mut base_ancestors: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    base_ancestors.insert(base.clone());
    queue.push_back(base.clone());

    while let Some(id) = queue.pop_front() {
        if base_ancestors.len() >= MAX_MERGE_BASE_WALK {
            break;
        }
        let change = Change::decode(&store.get(&id)?).map_err(KernelError::from)?;
        for parent in change.parents {
            if base_ancestors.insert(parent.clone()) {
                queue.push_back(parent);
            }
        }
    }

    let mut visited_head: HashSet<ObjectId> = HashSet::new();
    let mut head_queue: VecDeque<ObjectId> = VecDeque::new();
    visited_head.insert(head.clone());
    head_queue.push_back(head.clone());

    while let Some(id) = head_queue.pop_front() {
        if base_ancestors.contains(&id) {
            return Ok(Some(id));
        }
        if visited_head.len() >= MAX_MERGE_BASE_WALK {
            break;
        }
        let change = Change::decode(&store.get(&id)?).map_err(KernelError::from)?;
        for parent in change.parents {
            if visited_head.insert(parent.clone()) {
                head_queue.push_back(parent);
            }
        }
    }

    Ok(None)
}

fn git_diff_name_only(git: &Git, base_ref: &str, head_ref: &str) -> Result<Vec<String>, CliError> {
    let three_dot = format!("{base_ref}...{head_ref}");
    let out = match git.run(
        &[
            OsStr::new("diff"),
            OsStr::new("--name-only"),
            OsStr::new("-z"),
            OsStr::new(three_dot.as_str()),
        ],
        b"",
    ) {
        Ok(bytes) => bytes,
        Err(_) => {
            let two_dot = format!("{base_ref}..{head_ref}");
            match git.run(
                &[
                    OsStr::new("diff"),
                    OsStr::new("--name-only"),
                    OsStr::new("-z"),
                    OsStr::new(two_dot.as_str()),
                ],
                b"",
            ) {
                Ok(bytes) => bytes,
                Err(_) => return Ok(Vec::new()),
            }
        }
    };

    let mut paths = BTreeSet::new();
    for entry in out.split(|&b| b == 0) {
        if !entry.is_empty() {
            paths.insert(String::from_utf8_lossy(entry).into_owned());
        }
    }
    Ok(paths.into_iter().collect())
}
