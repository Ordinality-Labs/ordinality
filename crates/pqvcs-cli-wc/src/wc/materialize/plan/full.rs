//! Full-tree collection and per-directory clash-loser selection for
//! materialization planning.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use super::submodule::entry_contains_submodule;
use super::{PlanCtx, TreeRef, TreeSide};
use crate::wc::checkout::clash_losers;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::join;

pub(super) fn dir_clash_losers(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
) -> Result<BTreeSet<usize>, CliError> {
    let entries = tree.entries();
    if !folding.any() || entries.len() < 2 {
        return Ok(BTreeSet::new());
    }
    if !entries
        .iter()
        .any(|e| matches!(e.kind, EntryKind::Submodule | EntryKind::Directory))
    {
        let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
        return Ok(clash_losers(&names, folding));
    }

    // Group indices by folded key, preserving deterministic byte order within
    // each group (`Tree::entries` is sorted by raw name bytes, but we sort
    // explicitly as a defensive invariant).
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| {
        (
            entries
                .get(i)
                .map(|e| e.name.as_slice())
                .unwrap_or_default(),
            i,
        )
    });

    let mut groups: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for idx in order {
        let name = entries
            .get(idx)
            .map(|e| e.name.as_slice())
            .unwrap_or_default();
        groups.entry(folding.key(name)).or_default().push(idx);
    }

    let child_depth = depth.saturating_add(1);
    let mut losers = BTreeSet::new();
    for group in groups.into_values() {
        if group.len() < 2 {
            continue;
        }
        let winner = pick_clash_winner(ctx, side, entries, &group, prefix, child_depth)?;
        for idx in group {
            if idx != winner {
                losers.insert(idx);
            }
        }
    }
    Ok(losers)
}

/// Picks the winning entry index from a byte-ordered clash group of length >= 2.
///
/// Precedence (highest to lowest):
/// 1. `EntryKind::Submodule`
/// 2. `EntryKind::Directory` containing a nested submodule
/// 3. Any other entry
///
/// Within the same tier, the earliest entry in byte order wins.
/// Evaluated lazily so the byte-order first directory (`group[0]`) is not
/// loaded before directory prefetching unless a later candidate actually
/// contains a submodule.
fn pick_clash_winner(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    entries: &[TreeEntry],
    group: &[usize],
    prefix: &[u8],
    child_depth: usize,
) -> Result<usize, CliError> {
    let Some((&first_idx, rest)) = group.split_first() else {
        return Ok(0);
    };
    let Some(first_entry) = entries.get(first_idx) else {
        return Ok(first_idx);
    };
    if first_entry.kind == EntryKind::Submodule {
        return Ok(first_idx);
    }

    // Tier 0: earliest direct submodule in the remaining candidates.
    for &idx in rest {
        if entries
            .get(idx)
            .is_some_and(|e| e.kind == EntryKind::Submodule)
        {
            return Ok(idx);
        }
    }

    // Tier 1: check remaining directory candidates for nested submodules first.
    let mut later_nested_winner: Option<usize> = None;
    for &idx in rest {
        if let Some(entry) = entries.get(idx)
            && entry.kind == EntryKind::Directory
            && entry_contains_submodule(ctx, side, entry, prefix.len(), child_depth)?
        {
            later_nested_winner = Some(idx);
            break;
        }
    }

    let Some(later_idx) = later_nested_winner else {
        // No later candidate is a submodule or contains one; byte-order first
        // wins without needing to inspect `first_entry`.
        return Ok(first_idx);
    };

    // Only inspect `first_entry` if a later candidate actually contains a
    // submodule; if `first_entry` also contains one, byte order keeps it first.
    if first_entry.kind == EntryKind::Directory
        && entry_contains_submodule(ctx, side, first_entry, prefix.len(), child_depth)?
    {
        return Ok(first_idx);
    }
    Ok(later_idx)
}

struct FullTreeFrame<'a> {
    tree: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    losers: BTreeSet<usize>,
    idx: usize,
}

fn enter_full_tree_frame<'a>(
    ctx: &mut PlanCtx<'_>,
    tree: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    folding: NameFolding,
) -> Result<FullTreeFrame<'a>, CliError> {
    ctx.to_budget.enter(tree.as_tree(), &prefix)?;
    let losers = dir_clash_losers(ctx, TreeSide::To, tree.as_tree(), &prefix, depth, folding)?;
    let prefetch_ids: Vec<&ObjectId> = tree
        .as_tree()
        .entries()
        .iter()
        .enumerate()
        .filter(|(idx, entry)| entry.kind == EntryKind::Directory && !losers.contains(idx))
        .map(|(_, entry)| &entry.target)
        .collect();
    ctx.cache.prefetch_trees(&prefetch_ids);
    Ok(FullTreeFrame {
        tree,
        prefix,
        depth,
        losers,
        idx: 0,
    })
}

pub(super) fn collect_full_tree(
    ctx: &mut PlanCtx<'_>,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    writes: &mut Vec<(Vec<u8>, Entry)>,
) -> Result<(), CliError> {
    let mut stack = vec![enter_full_tree_frame(
        ctx,
        TreeRef::Borrowed(tree),
        prefix.to_vec(),
        depth,
        folding,
    )?];

    while let Some(frame) = stack.last_mut() {
        let next_child = {
            let idx = frame.idx;
            let Some(entry) = frame.tree.as_tree().entries().get(idx) else {
                stack.pop();
                continue;
            };
            frame.idx = frame.idx.saturating_add(1);
            if frame.losers.contains(&idx) || entry.kind == EntryKind::Submodule {
                None
            } else {
                let path = join(&frame.prefix, &entry.name);
                if entry.kind == EntryKind::Directory {
                    ctx.cache
                        .try_load(&entry.target)?
                        .map(|sub| (sub, path, frame.depth.saturating_add(1)))
                } else {
                    writes.push((
                        path,
                        Entry {
                            kind: entry.kind,
                            target: entry.target.clone(),
                        },
                    ));
                    None
                }
            }
        };

        if let Some((sub, path, child_depth)) = next_child {
            let child =
                enter_full_tree_frame(ctx, TreeRef::Owned(sub), path, child_depth, folding)?;
            stack.push(child);
        }
    }
    Ok(())
}
