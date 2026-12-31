use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use super::{PlanCtx, TreeSide};
use crate::wc::tree::{TreeBudget, TreeStats};

/// Memoized submodule-scan summary for a directory [`Tree`].
#[derive(Clone, Copy)]
pub(super) enum SubmoduleSummary {
    /// Subtree contains an [`EntryKind::Submodule`] at `rel_depth` levels
    /// below this directory (`0` means a direct child entry is a submodule).
    HasSubmodule { rel_depth: usize },
    /// Subtree contains no submodules; stores its aggregated [`TreeStats`] so
    /// memo hits still enforce [`TreeBudget`] depth, entry, and path-byte limits.
    Clean(TreeStats),
}

/// Charges `budget` for a cached [`SubmoduleSummary`] mounted at `depth` and
/// `prefix_len`, returning whether the subtree contains a submodule.
fn charge_submodule_summary(
    budget: &mut TreeBudget,
    summary: SubmoduleSummary,
    depth: usize,
    prefix_len: usize,
) -> Result<bool, CliError> {
    match summary {
        SubmoduleSummary::HasSubmodule { rel_depth } => {
            budget.check_depth(depth.saturating_add(rel_depth))?;
            Ok(true)
        }
        SubmoduleSummary::Clean(stats) => {
            budget.charge_stats(stats, depth, prefix_len)?;
            Ok(false)
        }
    }
}

/// Returns whether `entry` is a submodule or a directory containing any
/// [`EntryKind::Submodule`] at any depth, respecting [`TreeBudget`].
pub(super) fn entry_contains_submodule(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    entry: &TreeEntry,
    prefix_len: usize,
    child_depth: usize,
) -> Result<bool, CliError> {
    if entry.kind == EntryKind::Submodule {
        return Ok(true);
    }
    if entry.kind != EntryKind::Directory {
        return Ok(false);
    }
    let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
    if let Some(&cached) = ctx.submodule_memo.get(&entry.target) {
        return charge_submodule_summary(
            ctx.submodule_budget_mut(side),
            cached,
            child_depth,
            child_prefix_len,
        );
    }
    let Some(sub) = ctx.cache.try_load(&entry.target)? else {
        let empty = TreeStats::default();
        ctx.submodule_budget_mut(side)
            .charge_stats(empty, child_depth, child_prefix_len)?;
        ctx.submodule_memo
            .insert(entry.target.clone(), SubmoduleSummary::Clean(empty));
        return Ok(false);
    };
    let summary = tree_contains_submodule(
        ctx,
        side,
        &entry.target,
        &sub,
        child_prefix_len,
        child_depth,
    )?;
    Ok(matches!(summary, SubmoduleSummary::HasSubmodule { .. }))
}

/// Returns a [`SubmoduleSummary`] for `tree`, enforcing [`TreeBudget`] depth,
/// entry-count, and path-byte limits and memoizing by [`ObjectId`].
fn tree_contains_submodule(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix_len: usize,
    depth: usize,
) -> Result<SubmoduleSummary, CliError> {
    if let Some(&cached) = ctx.submodule_memo.get(tree_id) {
        charge_submodule_summary(ctx.submodule_budget_mut(side), cached, depth, prefix_len)?;
        return Ok(cached);
    }
    ctx.submodule_budget_mut(side).enter_raw(
        depth,
        prefix_len,
        tree.entries().iter().map(|entry| entry.name.len()),
    )?;
    let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
    let child_depth = depth.saturating_add(1);
    let mut stats = TreeStats::default();
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Submodule => {
                let summary = SubmoduleSummary::HasSubmodule { rel_depth: 0 };
                ctx.submodule_memo.insert(tree_id.clone(), summary);
                return Ok(summary);
            }
            EntryKind::Directory => {
                let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                if let Some(&cached) = ctx.submodule_memo.get(&entry.target) {
                    match cached {
                        SubmoduleSummary::HasSubmodule { rel_depth } => {
                            ctx.submodule_budget_mut(side)
                                .check_depth(child_depth.saturating_add(rel_depth))?;
                            let summary = SubmoduleSummary::HasSubmodule {
                                rel_depth: rel_depth.saturating_add(1),
                            };
                            ctx.submodule_memo.insert(tree_id.clone(), summary);
                            return Ok(summary);
                        }
                        SubmoduleSummary::Clean(child_stats) => {
                            ctx.submodule_budget_mut(side).charge_stats(
                                child_stats,
                                child_depth,
                                child_prefix_len,
                            )?;
                            stats.add_entry(entry.name.len(), Some(child_stats))?;
                        }
                    }
                } else if let Some(sub) = ctx.cache.try_load(&entry.target)? {
                    match tree_contains_submodule(
                        ctx,
                        side,
                        &entry.target,
                        &sub,
                        child_prefix_len,
                        child_depth,
                    )? {
                        SubmoduleSummary::HasSubmodule { rel_depth } => {
                            let summary = SubmoduleSummary::HasSubmodule {
                                rel_depth: rel_depth.saturating_add(1),
                            };
                            ctx.submodule_memo.insert(tree_id.clone(), summary);
                            return Ok(summary);
                        }
                        SubmoduleSummary::Clean(child_stats) => {
                            stats.add_entry(entry.name.len(), Some(child_stats))?;
                        }
                    }
                } else {
                    let empty = TreeStats::default();
                    ctx.submodule_budget_mut(side).charge_stats(
                        empty,
                        child_depth,
                        child_prefix_len,
                    )?;
                    ctx.submodule_memo
                        .insert(entry.target.clone(), SubmoduleSummary::Clean(empty));
                    stats.add_entry(entry.name.len(), Some(empty))?;
                }
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Conflict => {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
    }
    let summary = SubmoduleSummary::Clean(stats);
    ctx.submodule_memo.insert(tree_id.clone(), summary);
    Ok(summary)
}
