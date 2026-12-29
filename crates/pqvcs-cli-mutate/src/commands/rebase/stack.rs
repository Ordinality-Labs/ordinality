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
use super::{replay_set, RebasePlan};
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::Repo;
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Outcome of a conflict-preserving stack rebase executed via [`execute_stack_rebase`].
pub(crate) struct StackRebaseOutcome {
    pub(crate) rebased_count: usize,
    pub(crate) conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    pub(crate) auto_resolved_paths: Vec<Vec<u8>>,
    pub(crate) active_working_copy: ObjectId,
    pub(crate) op_id: Option<ObjectId>,
    pub(crate) trunk_fast_forwarded: bool,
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
    no_reuse_resolutions: bool,
) -> Result<Option<(RebasePlan, bool)>, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;
    let destinations = vec![destination.clone()];

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    let dest_change = load_change(store, destination)?;
    ensure_no_existing_conflicts(
        &mut cache,
        destination,
        &dest_change,
        active_wc,
        "rebase onto",
    )?;

    let children = reachable_children(store, view)?;
    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), no_reuse_resolutions);
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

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
                ensure_no_existing_conflicts(&mut cache, rev_id, &change, active_wc, "rebase")?;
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
                res_cache.as_ref(),
                &mut rewritten,
                &mut created,
                &mut conflicted_revs,
                &mut auto_resolved_paths,
            )?;
        }
    }
    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();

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

    let active_ws_name = repo.workspace_name().as_bytes();
    let next_view = view
        .with_branches(next_branches)?
        .remap_workspaces(|name, rev| {
            if let Some(new_wc) = &advanced_wc_id
                && name == active_ws_name
            {
                new_wc.clone()
            } else {
                rewritten.get(rev).cloned().unwrap_or_else(|| rev.clone())
            }
        });
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;
    cache.persist_local_stats(repo);

    Ok(Some((
        RebasePlan {
            old_wc_tree: old_wc_change.tree,
            new_wc_tree: new_wc_change.tree,
            next_view,
            created,
            rebased_count,
            conflicted_revs,
            auto_resolved_paths,
        },
        trunk_fast_forwarded,
    )))
}

/// Executes a conflict-preserving stack rebase in a single signed
/// `op_type::REBASE` operation under an already-held repository write lock.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_stack_rebase(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    view: &View,
    stack_tips: &[ObjectId],
    destination: &ObjectId,
    trunk_ff: Option<(&[u8], &ObjectId)>,
    advance_wc_to_dest: bool,
    no_reuse_resolutions: bool,
) -> Result<StackRebaseOutcome, CliError> {
    super::super::rebase_state::refuse_rebase_in_progress(repo)?;
    let Some((plan, trunk_fast_forwarded)) = repo.with_store_batch(|batch| {
        compute_stack_rebase(
            repo,
            batch,
            view,
            stack_tips,
            destination,
            trunk_ff,
            advance_wc_to_dest,
            no_reuse_resolutions,
        )
    })?
    else {
        return Ok(StackRebaseOutcome {
            rebased_count: 0,
            conflicted_revs: Vec::new(),
            auto_resolved_paths: Vec::new(),
            active_working_copy: repo.workspace_working_copy(view)?.clone(),
            op_id: None,
            trunk_fast_forwarded: false,
        });
    };

    let batch = repo.store().batch();
    let _ = batch.put(&plan.next_view.encode()?)?;
    let pending_op = PendingOp {
        op_type: op_type::REBASE,
        view: &plan.next_view,
        created: &plan.created,
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        repo,
        idx,
        signer,
        checkout::CheckoutTx {
            from: &plan.old_wc_tree,
            to: &plan.new_wc_tree,
            ops: std::slice::from_ref(&pending_op),
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: plan.old_wc_tree == plan.new_wc_tree,
        },
    )?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;

    Ok(StackRebaseOutcome {
        rebased_count: plan.rebased_count,
        conflicted_revs: plan.conflicted_revs,
        auto_resolved_paths: plan.auto_resolved_paths,
        active_working_copy: repo.workspace_working_copy(&plan.next_view)?.clone(),
        op_id: Some(op),
        trunk_fast_forwarded,
    })
}
