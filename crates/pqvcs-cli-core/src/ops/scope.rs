//! Delegated agent path-scope helpers and operation changed-path collection.

use std::collections::{BTreeSet, HashMap};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::identity::{delegation_covers, scope_covers_path, split_scope_patterns};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, DelegationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DelegationError, KernelError};

use crate::display::escape;
use crate::error::CliError;
use crate::keys::Signer;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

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

/// Enforces `pqvcs_kernel::identity::delegation_covers` for an agent signer
/// before minting a warrant or recording an operation. Fails closed with
/// [`CliError::AgentScopeViolation`] when any path is outside scope.
pub fn enforce_agent_scope(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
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
            let (allow, deny) =
                delegation_scope_patterns(&delegation_record, &repo.config().repository);
            Err(CliError::AgentScopeViolation {
                paths: rejected.iter().map(|p| escape(p)).collect(),
                allow_patterns: allow.iter().map(|p| escape(p)).collect(),
                deny_patterns: deny.iter().map(|p| escape(p)).collect(),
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
