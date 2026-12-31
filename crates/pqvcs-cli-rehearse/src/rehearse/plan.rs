//! Unified full-stage rehearsal pipeline (`ord rehearse plan`):
//! inventory -> pairwise rehearsal -> bounded group/order simulation (R6) ->
//! conflict graph & deterministic greedy waves (R7) -> aggregate wave
//! verification & splitting, all in one in-memory `ScanOverlayStore` +
//! `CappedStore` session. Writes nothing.

use std::collections::BTreeMap;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ConflictOrigin;

use super::capped::CappedStore;
use super::git_probe::GitAccess;
use super::graph;
use super::groups;
use super::inventory::render_id;
use super::pairs::{self, cap_message, infos, PairsRequest, Rehearsed};
use super::pairs_types::{Completion, Rehearsal};
use super::plan_types::{GroupBudget, WavePlacement, WavePlan, WaveRow, WaveSplit};
use super::waves::{self, candidate_label};
use crate::commands::open_index_read_only;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees_deterministic;

/// Parameters for a full-stage `ord rehearse plan` run.
#[derive(Debug, Clone)]
pub(crate) struct PlanRequest {
    pub pairs: PairsRequest,
    pub group_budget: GroupBudget,
}

/// Runs the entire M9a rehearsal pipeline (pairs, groups, graph, waves, wave
/// verification) inside one read-only in-memory overlay session.
pub(crate) fn rehearse(repo: &Repo, request: &PlanRequest) -> Result<Rehearsal, CliError> {
    let idx = open_index_read_only(repo)?;
    let git = GitAccess::open(repo);
    rehearse_with(repo, &idx, &git, request)
}

/// Runs the entire M9a rehearsal pipeline using caller-owned `OpIndex` and
/// `GitAccess` instances.
pub(super) fn rehearse_with(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    request: &PlanRequest,
) -> Result<Rehearsal, CliError> {
    let hash = repo.config().hash;
    let backing = ScanOverlayStore::new(repo.store(), hash);
    let store = CappedStore::new(&backing, request.pairs.cap_bytes);
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);

    let session = pairs::run_pairs_in_session(repo, idx, git, &store, &mut cache, &request.pairs)?;
    let mut rehearsal = session.rehearsal;
    let pairs_stopped = matches!(rehearsal.completion, Completion::Incomplete(_));

    let group_outcome = groups::simulate(
        &mut cache,
        &groups::GroupSimInput {
            store: &store,
            hash,
            base_tree: &session.base_tree,
            candidates: &rehearsal.candidates,
            ready: &session.ready,
            pairs: &rehearsal.pairs,
            budget: &request.group_budget,
            cap_bytes: request.pairs.cap_bytes,
            already_stopped: pairs_stopped,
        },
    )?;

    if !pairs_stopped && let Some(reason) = group_outcome.incomplete_reason {
        rehearsal.completion = Completion::Incomplete(reason);
    }

    let conflict_graph = graph::build(
        &rehearsal.candidates,
        &rehearsal.pairs,
        &group_outcome.report,
    );
    let mut wave_plan = waves::assign(&rehearsal.candidates, &rehearsal.pairs, &conflict_graph);

    if !store.cap_reached()
        && let Some(cap_reason) = verify_and_split_waves(
            &store,
            &mut cache,
            hash,
            &session.base_tree,
            &rehearsal.candidates,
            &session.ready,
            &mut wave_plan,
            request.pairs.cap_bytes,
        )?
        && matches!(rehearsal.completion, Completion::Complete)
    {
        rehearsal.completion = Completion::Incomplete(cap_reason);
    }

    rehearsal.groups = Some(group_outcome.report);
    rehearsal.graph = Some(conflict_graph);
    rehearsal.waves = Some(wave_plan);
    Ok(rehearsal)
}

/// Verifies each proposed wave as one aggregate merge in the shared overlay.
/// Any wave that fails as a group is split into its clean prefix and a new
/// wave holding the failing member (and any remaining members), recording a
/// `WaveSplit` entry with the reason and conflicted paths.
#[allow(clippy::too_many_arguments)]
fn verify_and_split_waves(
    store: &CappedStore<'_>,
    cache: &mut TreeCache<'_>,
    hash: HashAlgorithm,
    base_tree: &ObjectId,
    candidates: &[super::pairs_types::CandidateRow],
    ready: &[Rehearsed],
    plan: &mut WavePlan,
    cap_bytes: u64,
) -> Result<Option<String>, CliError> {
    let tree_by_index: BTreeMap<usize, &ObjectId> =
        ready.iter().map(|item| (item.index, &item.tree)).collect();

    let mut wave_idx: usize = 0;
    while wave_idx < plan.waves.len() {
        if store.cap_reached() {
            return Ok(Some(cap_message(cap_bytes)));
        }
        let member_indices: Vec<usize> = plan
            .waves
            .get(wave_idx)
            .map(|w| w.members.iter().map(|m| m.index).collect())
            .unwrap_or_default();

        if member_indices.is_empty() {
            wave_idx = wave_idx.saturating_add(1);
            continue;
        }
        let Some(&first_idx) = member_indices.first() else {
            wave_idx = wave_idx.saturating_add(1);
            continue;
        };
        let Some(&first_tree) = tree_by_index.get(&first_idx) else {
            wave_idx = wave_idx.saturating_add(1);
            continue;
        };
        if member_indices.len() == 1 {
            if let Some(wave) = plan.waves.get_mut(wave_idx) {
                wave.verified = true;
                wave.tree = Some(render_id(first_tree));
            }
            wave_idx = wave_idx.saturating_add(1);
            continue;
        }

        let mut acc = first_tree.clone();
        let mut fail_pos: Option<(usize, String, Vec<super::pairs_types::ConflictInfo>)> = None;

        for (pos, &next_idx) in member_indices.iter().enumerate().skip(1) {
            if store.cap_reached() {
                return Ok(Some(cap_message(cap_bytes)));
            }
            let Some(&next_tree) = tree_by_index.get(&next_idx) else {
                fail_pos = Some((
                    pos,
                    format!("candidate #{next_idx} has no rehearsed tree"),
                    Vec::new(),
                ));
                break;
            };
            match merge_trees_deterministic(
                cache,
                hash,
                base_tree,
                &acc,
                next_tree,
                ConflictOrigin::Merge,
            ) {
                Ok(merged) if merged.conflicts.is_empty() => {
                    acc = merged.tree;
                }
                Ok(merged) => {
                    let c_infos = infos(store, &merged.tree, &merged.conflicts)?;
                    let path_list = c_infos
                        .iter()
                        .map(|c| c.path.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let cand_name = candidates
                        .get(next_idx)
                        .map_or_else(|| format!("#{next_idx}"), candidate_label);
                    let reason = if path_list.is_empty() {
                        format!(
                            "aggregate merge of wave {} conflicted when adding {cand_name}",
                            wave_idx.saturating_add(1)
                        )
                    } else {
                        format!(
                            "aggregate merge of wave {} conflicted when adding {cand_name} in {path_list}",
                            wave_idx.saturating_add(1)
                        )
                    };
                    fail_pos = Some((pos, reason, c_infos));
                    break;
                }
                Err(_) if store.cap_reached() => {
                    return Ok(Some(cap_message(cap_bytes)));
                }
                Err(err) => {
                    fail_pos = Some((
                        pos,
                        format!(
                            "aggregate merge of wave {} failed: {err}",
                            wave_idx.saturating_add(1)
                        ),
                        Vec::new(),
                    ));
                    break;
                }
            }
        }

        if let Some((split_at, reason, conflicts)) = fail_pos {
            let new_wave_num = plan.waves.len().saturating_add(1);
            let original_wave_num = wave_idx.saturating_add(1);
            let moved: Vec<WavePlacement> = if let Some(wave) = plan.waves.get_mut(wave_idx) {
                let tail = wave.members.split_off(split_at);
                wave.verified = true;
                wave.tree = Some(render_id(&acc));
                tail
            } else {
                Vec::new()
            };

            let moved_first_idx = moved.first().map_or(0, |m| m.index);
            let updated_moved: Vec<WavePlacement> = moved
                .into_iter()
                .enumerate()
                .map(|(i, mut placement)| {
                    if i == 0 {
                        placement.explanation = format!(
                            "wave {new_wave_num}: split from wave {original_wave_num} ({reason})"
                        );
                    } else {
                        placement.explanation = format!(
                            "wave {new_wave_num}: moved with split from wave {original_wave_num}"
                        );
                    }
                    placement
                })
                .collect();

            plan.splits.push(WaveSplit {
                original_wave: original_wave_num,
                moved_candidate: moved_first_idx,
                into_wave: new_wave_num,
                reason,
                conflicts,
            });
            plan.waves.push(WaveRow {
                wave: new_wave_num,
                members: updated_moved,
                verified: false,
                tree: None,
            });
            plan.real_conflict_waves = plan.waves.len();
        } else if let Some(wave) = plan.waves.get_mut(wave_idx) {
            wave.verified = true;
            wave.tree = Some(render_id(&acc));
        }

        wave_idx = wave_idx.saturating_add(1);
    }

    Ok(None)
}
