//! Delegated agent path-scope helpers and operation changed-path collection.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::identity::{delegation_covers, scope_covers_path, split_scope_patterns};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, DelegationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DelegationError, KernelError};

use crate::display::escape;
use crate::error::{CliError, ScopeViolationDisposition};
use crate::keys::{Signer, AGENT_ON_SCOPE_VIOLATION_VAR};
use crate::prefs::ScopeViolationAction;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

/// Filename inside `.ord/runs/<run_hex>/` recording rejected paths already
/// reported by a child `ord` command so `ord agent` does not print them twice.
const SCOPE_REPORTED_FILE: &str = "scope-reported";

/// Maximum size of `.ord/runs/<run_hex>/scope-reported` (64 KiB).
const MAX_SCOPE_REPORTED_BYTES: usize = 65_536;

/// Collects `(allow_patterns, deny_patterns)` for `repository` from a
/// [`DelegationRecord`], preserving order without duplicates.
pub fn delegation_scope_patterns(
    delegation: &DelegationRecord,
    repository: &[u8],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for scope in delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository)
    {
        let (a, d) = split_scope_patterns(&scope.patterns);
        for pat in a {
            let owned = pat.to_vec();
            if !allow.contains(&owned) {
                allow.push(owned);
            }
        }
        for pat in d {
            let owned = pat.to_vec();
            if !deny.contains(&owned) {
                deny.push(owned);
            }
        }
    }
    (allow, deny)
}

/// Returns the paths in `paths` that are not covered by any scope in
/// `delegation` for `repository` permitting `action_type`.
pub fn uncovered_paths(
    delegation: &DelegationRecord,
    repository: &[u8],
    action_type: ActionType,
    paths: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let matching_scopes: Vec<_> = delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository && s.actions.contains(&action_type))
        .collect();
    paths
        .iter()
        .filter(|path| !matching_scopes.iter().any(|s| scope_covers_path(s, path)))
        .cloned()
        .collect()
}

fn scope_reported_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join(SCOPE_REPORTED_FILE)
}

fn encode_reported_paths(paths: &[String]) -> Option<Vec<u8>> {
    let unique: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
    let count = u32::try_from(unique.len()).ok()?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_be_bytes());
    for path in unique {
        let len = u32::try_from(path.len()).ok()?;
        let next_len = out.len().checked_add(4)?.checked_add(path.len())?;
        if next_len > MAX_SCOPE_REPORTED_BYTES {
            return None;
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(path.as_bytes());
    }
    Some(out)
}

fn decode_reported_paths(bytes: &[u8]) -> Option<BTreeSet<String>> {
    if bytes.len() < 4 || bytes.len() > MAX_SCOPE_REPORTED_BYTES {
        return None;
    }
    let count = usize::try_from(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?)).ok()?;
    let mut cursor = 4usize;
    let mut paths = BTreeSet::new();
    for _ in 0..count {
        let len_end = cursor.checked_add(4)?;
        let len = usize::try_from(u32::from_be_bytes(
            bytes.get(cursor..len_end)?.try_into().ok()?,
        ))
        .ok()?;
        let str_end = len_end.checked_add(len)?;
        let text = std::str::from_utf8(bytes.get(len_end..str_end)?).ok()?;
        paths.insert(text.to_owned());
        cursor = str_end;
    }
    (cursor == bytes.len()).then_some(paths)
}

/// Best-effort persistence of rejected scope paths under `.ord/runs/<run_hex>/`
/// so the parent `ord agent` wrapper can avoid printing a duplicate violation.
fn record_reported_scope_violation(repo: &Repo, run: &[u8; 16], paths: &[String]) {
    let Some(bytes) = encode_reported_paths(paths) else {
        return;
    };
    let path = scope_reported_path(repo, run);
    let run_dir = path.parent().unwrap_or_else(|| Path::new("."));
    if !run_dir.is_dir() {
        return;
    }
    let _ = atomic_publish_file(
        &path,
        &bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix("scope-reported.tmp")
            .with_sync_parent_dir(false),
    );
}

/// Reads and removes `.ord/runs/<run_hex>/scope-reported` for an agent signer.
pub fn take_reported_scope_violation(repo: &Repo, agent: &Signer) -> Option<BTreeSet<String>> {
    let Signer::Agent { run, .. } = agent else {
        return None;
    };
    let path = scope_reported_path(repo, run);
    let result = (|| {
        let file = File::open(&path).ok()?;
        let limit = u64::try_from(MAX_SCOPE_REPORTED_BYTES).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .ok()?;
        decode_reported_paths(&bytes)
    })();
    let _ = fs::remove_file(&path);
    result
}

/// Enforces `pqvcs_kernel::identity::delegation_covers` for an agent signer
/// before minting a warrant or recording an operation. Fails closed with
/// [`CliError::AgentScopeViolation`] when any path is outside scope and records
/// the rejected paths in `.ord/runs/<run_hex>/scope-reported`.
pub fn enforce_agent_scope(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
) -> Result<(), CliError> {
    check_agent_scope(repo, signer, paths, now, true)
}

/// Same as [`enforce_agent_scope`], without recording the per-run deduplication
/// marker (used by `ord agent` end-of-run checks).
pub fn enforce_agent_scope_unrecorded(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
) -> Result<(), CliError> {
    check_agent_scope(repo, signer, paths, now, false)
}

fn child_scope_violation_disposition() -> ScopeViolationDisposition {
    match crate::env::var(AGENT_ON_SCOPE_VIOLATION_VAR)
        .ok()
        .as_deref()
        .and_then(ScopeViolationAction::parse)
    {
        Some(ScopeViolationAction::Revert) => ScopeViolationDisposition::PendingRevert,
        Some(ScopeViolationAction::Keep | ScopeViolationAction::Prompt) | None => {
            ScopeViolationDisposition::Kept
        }
    }
}

fn check_agent_scope(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
    record_marker: bool,
) -> Result<(), CliError> {
    let Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Ok(());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: key.key_id(),
        device: delegation_record.workload.clone(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: paths.to_vec(),
        },
        base: None,
        inputs: Vec::new(),
        outputs: Vec::new(),
        intent: None,
        client_time: now,
    };
    match delegation_covers(&delegation_record, &action, now) {
        Ok(()) => Ok(()),
        Err(DelegationError::OutsideWindow) => Err(CliError::AgentWindow),
        Err(DelegationError::NotCovered { reason: "paths" }) => {
            let rejected = uncovered_paths(
                &delegation_record,
                &repo.config().repository,
                ActionType::Land,
                paths,
            );
            let rejected_paths: Vec<String> = rejected.iter().map(|p| escape(p)).collect();
            let disposition = if record_marker {
                record_reported_scope_violation(repo, run, &rejected_paths);
                child_scope_violation_disposition()
            } else {
                ScopeViolationDisposition::Kept
            };
            let (allow, deny) =
                delegation_scope_patterns(&delegation_record, &repo.config().repository);
            Err(CliError::AgentScopeViolation {
                paths: rejected_paths,
                allow_patterns: allow.iter().map(|p| escape(p)).collect(),
                deny_patterns: deny.iter().map(|p| escape(p)).collect(),
                disposition,
            })
        }
        Err(err) => Err(KernelError::Delegation(err).into()),
    }
}

/// Checks the agent delegation window and path scope for one pending operation
/// in `record_batch`, failing closed on expiry or uncovered paths.
pub(crate) fn enforce_pending_op_scope(
    repo: &Repo,
    signer: &Signer,
    agent_window: (u64, u64),
    tree_cache: &mut TreeCache<'_>,
    previous_view: Option<&View>,
    effective_view: &View,
    created_changes: &[ObjectId],
) -> Result<(), CliError> {
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    if now < agent_window.0 || now >= agent_window.1 {
        return Err(CliError::AgentWindow);
    }
    let mut changed_paths = BTreeSet::new();
    collect_operation_changed_paths(
        repo.store(),
        tree_cache,
        previous_view,
        effective_view,
        created_changes,
        &mut changed_paths,
    )?;
    let paths: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    enforce_agent_scope(repo, signer, &paths, now)
}

/// Collects every repository-relative path modified by an operation into
/// `changed`.
///
/// Covers:
/// 1. The working-copy tree diff between `input_view` and `output_view`.
/// 2. Every branch tip added or changed between `input_view.branches()` and
///    `output_view.branches()` (diffed against its previous tip, or against
///    its first parent `Change` tree for new branches, or all paths in its
///    tree for root changes).
/// 3. Every created `Change` in `created_changes` (`op.outputs[1..]` for
///    non-Git-sync operations, or `GitSyncRecord::revisions` for Git sync
///    operations), diffed against its first parent `Change` tree (or all paths
///    in its tree when parentless).
pub fn collect_operation_changed_paths<S: ObjectStore + ?Sized>(
    store: &S,
    tree_cache: &mut TreeCache<'_>,
    input_view: Option<&View>,
    output_view: &View,
    created_changes: &[ObjectId],
    changed: &mut BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if let Some(before_view) = input_view {
        if before_view.working_copy != output_view.working_copy {
            let before_change = Change::decode(&store.get(&before_view.working_copy)?)
                .map_err(KernelError::from)?;
            let after_change = Change::decode(&store.get(&output_view.working_copy)?)
                .map_err(KernelError::from)?;
            tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, changed)?;
        }

        for (ws_name, after_wc) in output_view.workspaces() {
            match before_view.workspace(ws_name) {
                Some(before_wc) => {
                    if before_wc != after_wc {
                        let before_change =
                            Change::decode(&store.get(before_wc)?).map_err(KernelError::from)?;
                        let after_change =
                            Change::decode(&store.get(after_wc)?).map_err(KernelError::from)?;
                        tree_cache.diff_paths_into(
                            &before_change.tree,
                            &after_change.tree,
                            changed,
                        )?;
                    }
                }
                None => {
                    diff_change_against_parent(store, tree_cache, after_wc, changed)?;
                }
            }
        }

        let before_branches: HashMap<&[u8], &ObjectId> = before_view
            .branches()
            .iter()
            .map(|(name, tip)| (name.as_slice(), tip))
            .collect();
        for (name, after_tip) in output_view.branches() {
            match before_branches.get(name.as_slice()) {
                Some(&before_tip) => {
                    if before_tip != after_tip {
                        let before_change =
                            Change::decode(&store.get(before_tip)?).map_err(KernelError::from)?;
                        let after_change =
                            Change::decode(&store.get(after_tip)?).map_err(KernelError::from)?;
                        tree_cache.diff_paths_into(
                            &before_change.tree,
                            &after_change.tree,
                            changed,
                        )?;
                    }
                }
                None => {
                    diff_change_against_parent(store, tree_cache, after_tip, changed)?;
                }
            }
        }
    } else {
        diff_change_against_parent(store, tree_cache, &output_view.working_copy, changed)?;
        for (_, after_wc) in output_view.workspaces() {
            diff_change_against_parent(store, tree_cache, after_wc, changed)?;
        }
        for (_, after_tip) in output_view.branches() {
            diff_change_against_parent(store, tree_cache, after_tip, changed)?;
        }
    }

    for change_id in created_changes {
        if input_view.is_some() && change_id == &output_view.working_copy {
            continue;
        }
        diff_change_against_parent(store, tree_cache, change_id, changed)?;
    }

    Ok(())
}

fn diff_change_against_parent<S: ObjectStore + ?Sized>(
    store: &S,
    tree_cache: &mut TreeCache<'_>,
    change_id: &ObjectId,
    changed: &mut BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    let change = Change::decode(&store.get(change_id)?).map_err(KernelError::from)?;
    match change.parents.first() {
        Some(parent_id) => {
            let parent = Change::decode(&store.get(parent_id)?).map_err(KernelError::from)?;
            tree_cache.diff_paths_into(&parent.tree, &change.tree, changed)?;
        }
        None => {
            tree_cache.collect_paths_into(&change.tree, changed)?;
        }
    }
    Ok(())
}
