//! `ord evolog [-r REV] [-n COUNT] [--no-graph] [--stat] [-p|--patch] [--json]`:
//! traces how a Change evolved across rewrites by walking `Change.predecessors`.
//!
//! Opens the repository with [`LockMode::Read`] and [`OpIndex::open_read_only`],
//! never taking a working-copy snapshot or mutating `.ord/`.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use clap::Args;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::diff::{
    diff_path_entries, render_patches_styled, render_stat_entries_styled,
    render_stat_summary_styled, FileDiff,
};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::log::{
    format_time, hex_prefix, prefix, type_name, warn_unreadable_key, Listing, CHANGE_PREFIX,
    HEX_PREFIX,
};
use super::log_graph::{self, GraphNode, NodeKind};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::print_paged;
use crate::wc::tree::TreeCache;

/// Revision tag for rescue or run-closed Operations.
fn revision_tag(t: u64) -> &'static str {
    match t {
        op_type::RESCUE => " [rescue]",
        op_type::RUN_CLOSED => " [run closed]",
        _ => "",
    }
}

/// Arguments of `ord evolog`.
#[derive(Debug, Args)]
pub struct EvologArgs {
    /// Revision whose evolution history to show (defaults to `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Show at most this many predecessor revisions.
    #[arg(short = 'n', value_name = "COUNT")]
    pub count: Option<u64>,
    /// Print flat revision lines without the ASCII DAG graph.
    #[arg(long = "no-graph")]
    pub no_graph: bool,
    /// Show paths changed between each revision and its first predecessor.
    #[arg(long)]
    pub stat: bool,
    /// Show unified diff patches between each revision and its first predecessor.
    #[arg(short = 'p', long = "patch")]
    pub patch: bool,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Lists the predecessor evolution history of a Change read-only.
pub fn evolog(args: &EvologArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;

    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let start_id = revset::resolve(&repo, &idx, rev_expr)?;
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));

    let view = listing.view()?;
    let working_copy = view.as_ref().map(|v| v.working_copy.clone());

    let changes = collect_predecessors(&listing, &start_id)?;
    let mut ordered = topo_sort_predecessors(&start_id, &changes, &idx);
    ordered.truncate(limit);

    let want_diffs = args.stat || args.patch;
    let mut tree_cache = want_diffs.then(|| TreeCache::new(repo.store()));
    let mut diffs_by_rev: HashMap<ObjectId, Vec<FileDiff>> = HashMap::new();
    if let Some(cache) = tree_cache.as_mut() {
        for id in &ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let step_diffs = if let Some(pred_id) = change.predecessors.first() {
                let pred_tree = if let Some(pred) = changes.get(pred_id) {
                    pred.tree.clone()
                } else {
                    listing.change(pred_id)?.tree
                };
                diff_tree_file_diffs(repo.store(), cache, &pred_tree, &change.tree, args.patch)?
            } else {
                Vec::new()
            };
            diffs_by_rev.insert(id.clone(), step_diffs);
        }
    }

    if args.json {
        let start_rev = start_id.render();
        return json::print_success_stream("evolog", |w| {
            w.object(|root| {
                root.field_str("revision", &start_rev);
                root.field_array("entries", |arr| {
                    for id in &ordered {
                        let Some(change) = changes.get(id) else {
                            continue;
                        };
                        let creator = idx.creator(id);
                        let signer = match creator {
                            Some(op) => listing.signer(op),
                            None => "unknown signer".to_owned(),
                        };
                        let op_id = creator.map(|op| op.op_id.render());
                        let op_type_name = creator.map(|op| type_name(op.op_type));
                        let tag = creator.and_then(|op| tag_label(op.op_type));
                        let change_id = change.id.render();
                        let rev_id = id.render();
                        let timestamp = format_time(change.time);
                        let desc = crate::display::escape_cow(&change.description);

                        arr.object(|obj| {
                            obj.field_str("change_id", &change_id);
                            obj.field_str("revision", &rev_id);
                            obj.field_u64("time", change.time);
                            obj.field_str("timestamp", &timestamp);
                            obj.field_str("signer", &signer);
                            obj.field_opt_str("op_id", op_id.as_deref());
                            obj.field_opt_str("op_type", op_type_name.as_deref());
                            obj.field_array("tags", |tags_arr| {
                                if let Some(t) = tag {
                                    tags_arr.str(t);
                                }
                            });
                            obj.field_str("description", &desc);
                            obj.field_array("predecessors", |pred_arr| {
                                for p in &change.predecessors {
                                    let p_str = p.render();
                                    pred_arr.str(&p_str);
                                }
                            });
                            obj.field_bool("is_working_copy", working_copy.as_ref() == Some(id));
                            if want_diffs {
                                obj.field_array("stat", |stat_arr| {
                                    if let Some(items) = diffs_by_rev.get(id) {
                                        for item in items {
                                            let path = crate::display::escape_cow(&item.path);
                                            stat_arr.object(|s| {
                                                s.field_str("status", item.change.as_str());
                                                s.field_str("path", &path);
                                                s.field_opt_u64(
                                                    "insertions",
                                                    item.insertions.map(|n| {
                                                        u64::try_from(n).unwrap_or(u64::MAX)
                                                    }),
                                                );
                                                s.field_opt_u64(
                                                    "deletions",
                                                    item.deletions.map(|n| {
                                                        u64::try_from(n).unwrap_or(u64::MAX)
                                                    }),
                                                );
                                                s.field_bool("binary", item.binary);
                                                if args.patch {
                                                    s.field_opt_str("patch", item.patch.as_deref());
                                                }
                                            });
                                        }
                                    }
                                });
                            }
                        });
                    }
                });
            });
        });
    }

    if ordered.is_empty() {
        return print_paged("", ctx.presentation());
    }

    let style = ctx.presentation().style();

    if args.no_graph {
        let mut out = String::new();
        for id in &ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let marker = if working_copy.as_ref() == Some(id) {
                '@'
            } else {
                ' '
            };
            let row = format_evolog_row(&mut listing, &idx, id, change);
            let _ = writeln!(out, "{marker} {row}");
            if let Some(diffs) = diffs_by_rev.get(id) {
                if !diffs.is_empty() {
                    if args.stat {
                        render_stat_entries_styled(&mut out, diffs, "    ", style);
                        let mut summary = String::new();
                        render_stat_summary_styled(&mut summary, diffs, style);
                        for line in summary.lines() {
                            let _ = writeln!(out, "    {line}");
                        }
                    }
                    if args.patch {
                        let mut patch_buf = String::new();
                        render_patches_styled(&mut patch_buf, diffs, style);
                        for line in patch_buf.lines() {
                            let _ = writeln!(out, "    {line}");
                        }
                    }
                }
            }
        }
        return print_paged(&out, ctx.presentation());
    }

    let position_of: HashMap<&ObjectId, usize> =
        ordered.iter().enumerate().map(|(i, id)| (id, i)).collect();
    let mut nodes = Vec::with_capacity(ordered.len());
    for (pos, id) in ordered.iter().enumerate() {
        let Some(change) = changes.get(id) else {
            continue;
        };
        let row = format_evolog_row(&mut listing, &idx, id, change);
        let parents: Vec<ObjectId> = change
            .predecessors
            .iter()
            .filter(|p| position_of.get(*p).is_some_and(|&p_pos| p_pos > pos))
            .cloned()
            .collect();
        let mut details = Vec::new();
        if let Some(diffs) = diffs_by_rev.get(id) {
            if !diffs.is_empty() {
                if args.stat {
                    let mut stat_buf = String::new();
                    render_stat_entries_styled(&mut stat_buf, diffs, "  ", style);
                    for line in stat_buf.lines() {
                        details.push(line.to_owned());
                    }
                    let mut summary = String::new();
                    render_stat_summary_styled(&mut summary, diffs, style);
                    for line in summary.lines() {
                        details.push(format!("  {line}"));
                    }
                }
                if args.patch {
                    let mut patch_buf = String::new();
                    render_patches_styled(&mut patch_buf, diffs, style);
                    for line in patch_buf.lines() {
                        details.push(format!("  {line}"));
                    }
                }
            }
        }
        let kind = if working_copy.as_ref() == Some(id) {
            NodeKind::WorkingCopy
        } else {
            NodeKind::Regular
        };
        nodes.push(GraphNode {
            id: id.clone(),
            parents,
            kind,
            has_conflict: false,
            row,
            details,
        });
    }
    print_paged(&log_graph::render(&nodes), ctx.presentation())
}

fn tag_label(op_type_value: u64) -> Option<&'static str> {
    match revision_tag(op_type_value) {
        " [rescue]" => Some("rescue"),
        " [run closed]" => Some("run closed"),
        _ => None,
    }
}

fn format_evolog_row(
    listing: &mut Listing<'_>,
    idx: &OpIndex,
    id: &ObjectId,
    change: &Change,
) -> String {
    let (signer, op_badge, tag) = match idx.creator(id) {
        Some(op) => {
            let signer = listing.signer(op);
            let badge = format!(
                " ({} {})",
                hex_prefix(op.op_id.digest(), HEX_PREFIX),
                type_name(op.op_type),
            );
            (signer, badge, revision_tag(op.op_type))
        }
        None => ("unknown signer".to_owned(), String::new(), ""),
    };
    let mut row = format!(
        "{} {} {} {}{}{}",
        prefix(&change.id.render(), CHANGE_PREFIX),
        hex_prefix(id.digest(), HEX_PREFIX),
        format_time(change.time),
        signer,
        op_badge,
        tag,
    );
    if !change.description.is_empty() {
        row.push_str("  ");
        row.push_str(&escape(&change.description));
    }
    row
}

fn diff_tree_file_diffs(
    store: &dyn ObjectStore,
    cache: &mut TreeCache<'_>,
    old_tree: &ObjectId,
    new_tree: &ObjectId,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    if old_tree == new_tree {
        return Ok(Vec::new());
    }
    let diff = cache.diff_trees(old_tree, new_tree)?;
    let mut out = Vec::with_capacity(diff.len());
    for (path, entry) in diff {
        if entry.old == entry.new || (entry.old.is_none() && entry.new.is_none()) {
            continue;
        }
        out.push(diff_path_entries(
            store,
            &path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            DEFAULT_CONTEXT_LINES,
            include_patch,
        )?);
    }
    Ok(out)
}

/// Walks `Change.predecessors` from `start` with a visited set to guard against cycles.
fn collect_predecessors(
    listing: &Listing<'_>,
    start: &ObjectId,
) -> Result<HashMap<ObjectId, Change>, CliError> {
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();

    visited.insert(start.clone());
    queue.push_back(start.clone());

    while let Some(id) = queue.pop_front() {
        let change = listing.change(&id)?;
        for pred in &change.predecessors {
            if visited.insert(pred.clone()) {
                queue.push_back(pred.clone());
            }
        }
        changes.insert(id, change);
    }
    Ok(changes)
}

#[derive(Clone, Eq, PartialEq)]
struct EvoKey {
    is_start: bool,
    time: u64,
    op_position: Option<usize>,
    id: ObjectId,
}

impl Ord for EvoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.is_start
            .cmp(&other.is_start)
            .then_with(|| self.time.cmp(&other.time))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for EvoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic topological sort (newer revisions before their predecessors),
/// with a cycle-safe fallback if a damaged repository contains a predecessor cycle.
fn topo_sort_predecessors(
    start: &ObjectId,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
) -> Vec<ObjectId> {
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::with_capacity(changes.len());
    for id in changes.keys() {
        in_degree.insert(id.clone(), 0);
    }
    for change in changes.values() {
        for pred in &change.predecessors {
            if let Some(deg) = in_degree.get_mut(pred) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let make_key = |id: &ObjectId| EvoKey {
        is_start: id == start,
        time: changes.get(id).map_or(0, |c| c.time),
        op_position: idx.creator(id).map(|op| op.position),
        id: id.clone(),
    };

    let mut heap: BinaryHeap<EvoKey> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            heap.push(make_key(id));
        }
    }

    let mut ordered = Vec::with_capacity(changes.len());
    while let Some(key) = heap.pop() {
        let id = key.id;
        ordered.push(id.clone());
        if let Some(change) = changes.get(&id) {
            for pred in &change.predecessors {
                if let Some(deg) = in_degree.get_mut(pred) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        heap.push(make_key(pred));
                    }
                }
            }
        }
    }

    if ordered.len() < changes.len() {
        let emitted: HashSet<&ObjectId> = ordered.iter().collect();
        let mut remaining: Vec<EvoKey> = changes
            .keys()
            .filter(|id| !emitted.contains(id))
            .map(make_key)
            .collect();
        remaining.sort_by(|a, b| b.cmp(a));
        ordered.extend(remaining.into_iter().map(|k| k.id));
    }

    ordered
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{ChangeId, Tree};
    use pqvcs_kernel::store::ObjectStore;

    use super::*;
    use crate::ops::test_support::{fixture, init};

    #[test]
    fn topo_sort_handles_predecessor_cycle_deterministically() {
        let mut f = fixture();
        let _ = init(&mut f);
        let tree = f
            .repo
            .store()
            .put(&Tree::empty().encode().unwrap())
            .unwrap();
        let cid = ChangeId::random().unwrap();

        let id_a = ObjectId::of_encoded(f.repo.config().hash, b"cycle-a");
        let id_b = ObjectId::of_encoded(f.repo.config().hash, b"cycle-b");

        let mut changes = HashMap::new();
        changes.insert(
            id_a.clone(),
            Change {
                id: cid,
                parents: vec![],
                predecessors: vec![id_b.clone()],
                tree: tree.clone(),
                description: b"a".to_vec(),
                time: 200,
            },
        );
        changes.insert(
            id_b.clone(),
            Change {
                id: cid,
                parents: vec![],
                predecessors: vec![id_a.clone()],
                tree,
                description: b"b".to_vec(),
                time: 100,
            },
        );

        let ordered = topo_sort_predecessors(&id_a, &changes, &f.idx);
        assert_eq!(ordered, vec![id_a, id_b]);
    }
}
