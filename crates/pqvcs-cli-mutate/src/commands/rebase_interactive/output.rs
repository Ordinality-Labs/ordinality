//! JSON output formatting and live conflict collection for stateful interactive rebase.

use std::collections::HashSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::integrate::load_change;
use crate::commands::rebase::REBASE_JSON_SCHEMA;
use crate::commands::rebase_state::RebaseState;
use crate::error::CliError;
use crate::json;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

pub(super) type RevisionConflicts = (ObjectId, Vec<Vec<u8>>);

pub(super) fn format_forced_abort_json(warning: &str) -> String {
    json::success_stream("rebase", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", REBASE_JSON_SCHEMA);
            obj.field_bool("aborted", true);
            obj.field_bool("forced", true);
            obj.field_bool("working_copy_unchanged", true);
            obj.field_str("warning", warning);
        });
    })
}

pub(super) fn format_aborted_rebase_json(op: &ObjectId, original_wc_rev: &ObjectId) -> String {
    json::success_stream("rebase", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", REBASE_JSON_SCHEMA);
            obj.field_bool("dry_run", false);
            obj.field_bool("noop", false);
            obj.field_bool("aborted", true);
            obj.field_str("state", "aborted");
            obj.field_str("op_id", &op.render());
            obj.field_u64("rebased_count", 0);
            obj.field_str("working_copy", &original_wc_rev.render());
            obj.field_array("created_revisions", |_| {});
            obj.field_array("conflicts", |_| {});
        });
    })
}

pub(super) fn format_paused_edit_json(
    op: &ObjectId,
    rebased_count: usize,
    working_copy: &ObjectId,
    remaining_steps: usize,
    created: &[ObjectId],
    auto_resolved_paths: &[Vec<u8>],
) -> String {
    json::success_stream("rebase", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", REBASE_JSON_SCHEMA);
            obj.field_bool("dry_run", false);
            obj.field_bool("noop", false);
            obj.field_bool("paused", true);
            obj.field_str("state", "paused");
            obj.field_str("op_id", &op.render());
            obj.field_u64("rebased_count", rebased_count as u64);
            obj.field_str("working_copy", &working_copy.render());
            obj.field_u64("remaining_steps", remaining_steps as u64);
            obj.field_array("created_revisions", |arr| {
                for rev in created {
                    arr.str(&rev.render());
                }
            });
            obj.field_array("conflicts", |_| {});
            obj.field_array("auto_resolved", |arr| {
                for p in auto_resolved_paths {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
        });
    })
}

pub(super) fn format_finished_rebase_json(
    op: &ObjectId,
    rebased_count: usize,
    next_wc: &ObjectId,
    created: &[ObjectId],
    conflicted_revs: &[RevisionConflicts],
    auto_resolved_paths: &[Vec<u8>],
) -> String {
    json::success_stream("rebase", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", REBASE_JSON_SCHEMA);
            obj.field_bool("dry_run", false);
            obj.field_bool("noop", false);
            obj.field_str("op_id", &op.render());
            obj.field_u64("rebased_count", rebased_count as u64);
            obj.field_str("working_copy", &next_wc.render());
            obj.field_array("created_revisions", |arr| {
                for rev in created {
                    arr.str(&rev.render());
                }
            });
            obj.field_array("conflicts", |arr| {
                for (rev, paths) in conflicted_revs {
                    arr.object(|c| {
                        c.field_str("revision", &rev.render());
                        c.field_bool("is_working_copy", rev == next_wc);
                        c.field_array("paths", |p_arr| {
                            for p in paths {
                                p_arr.str(&String::from_utf8_lossy(p));
                            }
                        });
                    });
                }
            });
            obj.field_array("auto_resolved", |arr| {
                for p in auto_resolved_paths {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
        });
    })
}

/// Checks each live revision created during the interactive rebase (excluding
/// intermediate revisions superseded by `--continue`, `squash`, or `fixup`) for
/// unresolved conflicts in its tree using a shared seeded [`TreeCache`].
pub(super) fn collect_live_conflicts(
    repo: &Repo,
    state: &RebaseState,
    final_wc_rev: &ObjectId,
) -> Result<Vec<RevisionConflicts>, CliError> {
    let mut cache = TreeCache::with_local_stats(repo.store(), repo);
    let conflicted_revs =
        collect_live_conflicts_with_cache(repo.store(), &mut cache, state, final_wc_rev)?;
    cache.persist_local_stats(repo);
    Ok(conflicted_revs)
}

pub(super) fn collect_live_conflicts_with_cache(
    store: &dyn ObjectStore,
    cache: &mut TreeCache<'_>,
    state: &RebaseState,
    final_wc_rev: &ObjectId,
) -> Result<Vec<RevisionConflicts>, CliError> {
    let live_targets: HashSet<&ObjectId> = state
        .rewritten
        .values()
        .chain(std::iter::once(&state.current_head))
        .chain(std::iter::once(final_wc_rev))
        .collect();
    let mut seen: HashSet<&ObjectId> = HashSet::new();
    let mut conflicted_revs = Vec::new();
    for rev in &state.created {
        if !live_targets.contains(rev) || !seen.insert(rev) {
            continue;
        }
        let change = load_change(store, rev)?;
        let paths = tree_merge::conflict_paths_with_cache(cache, &change.tree)?;
        if !paths.is_empty() {
            conflicted_revs.push((rev.clone(), paths));
        }
    }
    Ok(conflicted_revs)
}
