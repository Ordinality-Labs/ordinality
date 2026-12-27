//! Conflict-preserving stack rebase helper used by `ord git pull --stack`.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::integrate::{
    descendants_of, ensure_no_existing_conflicts, load_change, reachable_children, rev_prefix,
    topo_sort,
};
use super::super::save::id_prefix;
use super::{replay_set, RebasePlan};
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Outcome of a conflict-preserving stack rebase executed via [`execute_stack_rebase`].
#[derive(Debug)]
pub struct StackRebaseOutcome {
    /// Number of revisions replayed onto the destination.
    pub rebased_count: usize,
    /// Revisions that ended with unresolved conflict paths.
    pub conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    /// Resulting working-copy revision ID.
    pub working_copy: ObjectId,
    /// Recorded operation ID, if any change was written.
    pub op_id: Option<ObjectId>,
    /// Whether the local trunk branch was fast-forwarded.
    pub trunk_fast_forwarded: bool,
}

/// Computes a single conflict-preserving rebase plan that replays all
/// revisions reachable from `stack_tips` not already in `destination` onto
/// `destination`, optionally fast-forwarding `trunk_ff` in the same `View`
/// and advancing the working copy to `destination` when requested.
#[allow(clippy::too_many_arguments)]
fn compute_stack_rebase(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    stack_tips: &[ObjectId],
    destination: &ObjectId,
    trunk_ff: Option<(&[u8], &ObjectId)>,
    advance_wc_to_dest: bool,
) -> Result<Option<(RebasePlan, bool)>, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;
    let destinations = vec![destination.clone()];

    let mut cache = TreeCache::new(store);
    let dest_change = load_change(store, destination)?;
    ensure_no_existing_conflicts(
        &mut cache,
        destination,
        &dest_change,
        &view.working_copy,
        "rebase onto",
    )?;

    let children = reachable_children(store, view)?;
    let now = SystemClock.now();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    if !stack_tips.is_empty() {
        let dest_ancestors = revset::ancestors_of_with(store, destinations.clone())?;
        let stack_ancestors = revset::ancestors_of_with(store, stack_tips.to_vec())?;
        let stack_only: HashSet<ObjectId> = stack_ancestors
            .difference(&dest_ancestors)
            .cloned()
            .collect();

        if !stack_only.is_empty() {
            let mut roots = HashSet::new();
            for rev_id in &stack_only {
                let change = load_change(store, rev_id)?;
                if !change.parents.iter().any(|p| stack_only.contains(p)) {
                    roots.insert(rev_id.clone());
                }
            }
            let mut to_rebase = descendants_of(roots.iter().cloned(), &children);
            to_rebase.extend(stack_only);

            if to_rebase.contains(destination) {
                return Err(CliError::Integrate(format!(
                    "cannot rebase stack onto its descendant {}",
                    rev_prefix(destination)
                )));
            }

            let order = topo_sort(store, &to_rebase)?;
            for rev_id in &order {
                let change = load_change(store, rev_id)?;
                ensure_no_existing_conflicts(
                    &mut cache,
                    rev_id,
                    &change,
                    &view.working_copy,
                    "rebase",
                )?;
            }

            let mut changes: HashMap<ObjectId, Change> = HashMap::new();
            replay_set(
                &mut cache,
                &mut changes,
                hash_alg,
                &order,
                &roots,
                &destinations,
                now,
                &mut rewritten,
                &mut created,
                &mut conflicted_revs,
            )?;
        }
    }

    let mut trunk_fast_forwarded = false;
    let mut next_branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .map(|(name, tip)| {
            if let Some((trunk_name, trunk_target)) = trunk_ff
                && name.as_slice() == trunk_name
                && tip != trunk_target
            {
                trunk_fast_forwarded = true;
                return (name.clone(), trunk_target.clone());
            }
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            (name.clone(), updated)
        })
        .collect();
    // Ensure deterministic order (View::new_with_workspaces sorts/validates).
    next_branches.sort_by(|(a, _), (b, _)| a.cmp(b));

    let rebased_count = created.len();
    let mut advanced_wc_id: Option<ObjectId> = None;
    if advance_wc_to_dest && !rewritten.contains_key(active_wc) {
        let new_wc_change = Change {
            id: pqvcs_kernel::history::ChangeId::random()?,
            parents: vec![destination.clone()],
            predecessors: vec![active_wc.clone()],
            tree: dest_change.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let new_wc_id = store.put(&new_wc_change.encode()?)?;
        created.push(new_wc_id.clone());
        advanced_wc_id = Some(new_wc_id);
    }

    if created.is_empty() && !trunk_fast_forwarded {
        return Ok(None);
    }

    let next_default_wc = if let Some(new_wc) = &advanced_wc_id
        && active_wc == &view.working_copy
    {
        new_wc.clone()
    } else {
        rewritten
            .get(&view.working_copy)
            .cloned()
            .unwrap_or_else(|| view.working_copy.clone())
    };
    let next_workspaces: Vec<(Vec<u8>, ObjectId)> = view
        .workspaces()
        .iter()
        .map(|(name, rev)| {
            if let Some(new_wc) = &advanced_wc_id
                && name.as_slice() == repo.workspace_name().as_bytes()
            {
                return (name.clone(), new_wc.clone());
            }
            let updated = rewritten.get(rev).cloned().unwrap_or_else(|| rev.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_workspaces(
        next_default_wc,
        next_branches,
        view.tags().to_vec(),
        next_workspaces,
    )?;
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    Ok(Some((
        RebasePlan {
            old_wc_tree: old_wc_change.tree,
            new_wc_tree: new_wc_change.tree,
            next_view,
            created,
            rebased_count,
            conflicted_revs,
        },
        trunk_fast_forwarded,
    )))
}

/// Executes a conflict-preserving stack rebase in a single signed
/// `op_type::REBASE` operation under an already-held repository write lock.
#[allow(clippy::too_many_arguments)]
pub fn execute_stack_rebase(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    view: &View,
    stack_tips: &[ObjectId],
    destination: &ObjectId,
    trunk_ff: Option<(&[u8], &ObjectId)>,
    advance_wc_to_dest: bool,
) -> Result<StackRebaseOutcome, CliError> {
    let Some((plan, trunk_fast_forwarded)) = repo.with_store_batch(|batch| {
        compute_stack_rebase(
            repo,
            batch,
            view,
            stack_tips,
            destination,
            trunk_ff,
            advance_wc_to_dest,
        )
    })?
    else {
        return Ok(StackRebaseOutcome {
            rebased_count: 0,
            conflicted_revs: Vec::new(),
            working_copy: view.working_copy.clone(),
            op_id: None,
            trunk_fast_forwarded: false,
        });
    };

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(repo, &plan.old_wc_tree, &plan.new_wc_tree)?;
    }

    let op = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::REBASE,
        &plan.next_view,
        &plan.created,
        None,
    )?;

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            repo,
            idx,
            signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    Ok(StackRebaseOutcome {
        rebased_count: plan.rebased_count,
        conflicted_revs: plan.conflicted_revs,
        working_copy: plan.next_view.working_copy,
        op_id: Some(op),
        trunk_fast_forwarded,
    })
}
