//! `ord evolog [-r REV] [-n COUNT] [--no-graph] [--stat] [--json]`:
//! traces how a Change evolved across rewrites by walking `Change.predecessors`.
//!
//! Opens the repository with [`LockMode::Read`] and [`OpIndex::open_read_only`],
//! never taking a working-copy snapshot or mutating `.ord/`.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, IsTerminal};

use clap::Args;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;

use super::log::{
    classify_node, collect_conflicts, empty_format_output, format_time, prefix, print, print_paged,
    render_export_format, resolve_render_options, type_name, warn_unreadable_key, ExportInput,
    GraphStyleArg, Listing, LogFormat, CHANGE_PREFIX, HEX_PREFIX,
};
use super::log_graph::{self, GraphNode};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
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
    /// Print flat revision lines without the DAG graph.
    #[arg(long = "no-graph")]
    pub no_graph: bool,
    /// Graph connector and glyph style (`auto`, `unicode`, or `ascii`).
    #[arg(
        long = "graph-style",
        value_enum,
        default_value_t = GraphStyleArg::Auto,
    )]
    pub graph_style: GraphStyleArg,
    /// Output format (`text`, `dot`, or `mermaid`).
    #[arg(
        long = "format",
        value_enum,
        default_value_t = LogFormat::Text,
        conflicts_with = "json"
    )]
    pub format: LogFormat,
    /// Show paths changed between each revision and its first predecessor.
    #[arg(long)]
    pub stat: bool,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathStatus {
    Added,
    Modified,
    Deleted,
}

impl PathStatus {
    fn styled_code(self, style: Style) -> String {
        match self {
            Self::Added => style.added("A"),
            Self::Modified => style.modified("M"),
            Self::Deleted => style.deleted("D"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone)]
struct PathStat {
    status: PathStatus,
    path: Vec<u8>,
}

/// Lists the predecessor evolution history of a Change read-only.
pub fn evolog(args: &EvologArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing =
        Listing::open_with_presentation(&repo, &idx, warn_unreadable_key, ctx.presentation())?;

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

    let mut tree_cache = (args.stat || !args.json).then(|| TreeCache::new(repo.store()));
    let mut stats_by_rev: HashMap<ObjectId, Vec<PathStat>> = HashMap::new();
    if args.stat {
        if let Some(cache) = tree_cache.as_mut() {
            for id in &ordered {
                let Some(change) = changes.get(id) else {
                    continue;
                };
                let step_stats = if let Some(pred_id) = change.predecessors.first() {
                    let pred_tree = if let Some(pred) = changes.get(pred_id) {
                        pred.tree.clone()
                    } else {
                        listing.change(pred_id)?.tree
                    };
                    diff_tree_stats(cache, &pred_tree, &change.tree)?
                } else {
                    Vec::new()
                };
                stats_by_rev.insert(id.clone(), step_stats);
            }
        }
    }

    if args.json {
        let mut entries = Vec::with_capacity(ordered.len());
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
            let tags: Vec<Json> = creator
                .and_then(|op| tag_label(op.op_type))
                .into_iter()
                .map(Json::text)
                .collect();
            let predecessors: Vec<Json> = change
                .predecessors
                .iter()
                .map(|p| Json::text(p.render()))
                .collect();

            let mut fields = vec![
                ("change_id", Json::text(change.id.render())),
                ("revision", Json::text(id.render())),
                ("time", Json::Number(change.time)),
                ("timestamp", Json::text(format_time(change.time))),
                ("signer", Json::text(signer)),
                ("op_id", Json::opt_text(op_id)),
                ("op_type", Json::opt_text(op_type_name)),
                ("tags", Json::Array(tags)),
                ("description", Json::text(escape(&change.description))),
                ("predecessors", Json::Array(predecessors)),
                (
                    "is_working_copy",
                    Json::Bool(working_copy.as_ref() == Some(id)),
                ),
            ];
            if args.stat {
                let stat_json = stats_by_rev.get(id).map_or_else(Vec::new, |items| {
                    items
                        .iter()
                        .map(|item| {
                            Json::Object(vec![
                                ("status", Json::text(item.status.as_str())),
                                ("path", Json::text(escape(&item.path))),
                            ])
                        })
                        .collect()
                });
                fields.push(("stat", Json::Array(stat_json)));
            }
            entries.push(Json::Object(fields));
        }
        let data = Json::Object(vec![
            ("revision", Json::text(start_id.render())),
            ("entries", Json::Array(entries)),
        ]);
        return print(&json::success("evolog", data));
    }

    if ordered.is_empty() {
        return print_paged(&empty_format_output(args.format), ctx);
    }

    let conflict_by_rev = match tree_cache.as_mut() {
        Some(cache) => collect_conflicts(cache, &ordered, &changes),
        None => HashMap::new(),
    };

    let position_of: HashMap<&ObjectId, usize> =
        ordered.iter().enumerate().map(|(i, id)| (id, i)).collect();

    if matches!(args.format, LogFormat::Dot | LogFormat::Mermaid) {
        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
            HashMap::with_capacity(ordered.len());
        for (pos, id) in ordered.iter().enumerate() {
            let parents = changes.get(id).map_or_else(Vec::new, |change| {
                change
                    .predecessors
                    .iter()
                    .filter(|p| position_of.get(*p).is_some_and(|&p_pos| p_pos > pos))
                    .cloned()
                    .collect()
            });
            effective_parents.insert(id.clone(), parents);
        }
        let mut branch_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        if let Some(view) = view.as_ref() {
            for (name, rev) in view.branches() {
                branch_map
                    .entry(rev.clone())
                    .or_default()
                    .push(escape(name));
            }
        }
        let exported = render_export_format(&ExportInput {
            format: args.format,
            ordered: &ordered,
            displayed_set: &displayed_set,
            effective_parents: &effective_parents,
            changes: &changes,
            conflict_by_rev: &conflict_by_rev,
            branch_map: &branch_map,
            working_copy: working_copy.as_ref(),
            idx: &idx,
        });
        return print_paged(&exported, ctx);
    }

    let style = listing.presentation().style();
    let change_id_strings: HashMap<&ObjectId, String> = ordered
        .iter()
        .filter_map(|id| changes.get(id).map(|c| (id, c.id.render())))
        .collect();
    let rev_hex_strings: HashMap<&ObjectId, String> = ordered
        .iter()
        .map(|id| (id, hex::encode(id.digest())))
        .collect();
    let op_hex_strings: HashMap<&ObjectId, String> = ordered
        .iter()
        .filter_map(|id| {
            idx.creator(id)
                .map(|op| (id, hex::encode(op.op_id.digest())))
        })
        .collect();
    let change_unique = shortest_unique_prefixes(
        change_id_strings.values().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rev_hex_strings.values().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );
    let op_unique = shortest_unique_prefixes(
        op_hex_strings.values().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );

    if args.no_graph {
        let mut out = String::new();
        for id in &ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let is_wc = working_copy.as_ref() == Some(id);
            let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
            let marker = if is_wc {
                if has_conflict {
                    style.conflict("@")
                } else {
                    style.working_copy("@")
                }
            } else {
                " ".to_owned()
            };
            let prefixes = RowUniquePrefixes {
                change: change_id_strings
                    .get(id)
                    .and_then(|s| change_unique.get(s))
                    .copied()
                    .unwrap_or(MIN_UNIQUE_PREFIX),
                rev: rev_hex_strings
                    .get(id)
                    .and_then(|s| rev_unique.get(s))
                    .copied()
                    .unwrap_or(MIN_UNIQUE_PREFIX),
                op: op_hex_strings
                    .get(id)
                    .and_then(|s| op_unique.get(s))
                    .copied()
                    .unwrap_or(MIN_UNIQUE_PREFIX),
            };
            let row = format_evolog_row(&mut listing, &idx, id, change, prefixes);
            let _ = writeln!(out, "{marker} {row}");
            if let Some(items) = stats_by_rev.get(id) {
                for item in items {
                    let _ = writeln!(
                        out,
                        "    {} {}",
                        item.status.styled_code(style),
                        escape(&item.path)
                    );
                }
            }
        }
        return print_paged(&out, ctx);
    }

    let is_terminal = io::stdout().is_terminal();
    let no_color_unset = crate::env::var_os("NO_COLOR").is_none();
    let render_options = resolve_render_options(
        args.graph_style,
        ctx.presentation().color,
        is_terminal,
        no_color_unset,
    );

    let mut nodes = Vec::with_capacity(ordered.len());
    for (pos, id) in ordered.iter().enumerate() {
        let Some(change) = changes.get(id) else {
            continue;
        };
        let prefixes = RowUniquePrefixes {
            change: change_id_strings
                .get(id)
                .and_then(|s| change_unique.get(s))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX),
            rev: rev_hex_strings
                .get(id)
                .and_then(|s| rev_unique.get(s))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX),
            op: op_hex_strings
                .get(id)
                .and_then(|s| op_unique.get(s))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX),
        };
        let row = format_evolog_row(&mut listing, &idx, id, change, prefixes);
        let parents: Vec<ObjectId> = change
            .predecessors
            .iter()
            .filter(|p| position_of.get(*p).is_some_and(|&p_pos| p_pos > pos))
            .cloned()
            .collect();
        let details = stats_by_rev.get(id).map_or_else(Vec::new, |items| {
            items
                .iter()
                .map(|item| {
                    format!(
                        "  {} {}",
                        item.status.styled_code(style),
                        escape(&item.path)
                    )
                })
                .collect()
        });
        let is_wc = working_copy.as_ref() == Some(id);
        let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
        let is_agent = idx.creator(id).is_some_and(|op| op.run.is_some());
        let kind = classify_node(is_wc, has_conflict, is_agent);
        nodes.push(GraphNode {
            id: id.clone(),
            parents,
            kind,
            has_conflict,
            row,
            details,
        });
    }
    let rendered = log_graph::render_with_options(&nodes, render_options);
    print_paged(&rendered, ctx)
}

#[derive(Debug, Clone, Copy)]
struct RowUniquePrefixes {
    change: usize,
    rev: usize,
    op: usize,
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
    prefixes: RowUniquePrefixes,
) -> String {
    let style = listing.presentation().style();
    let time_mode = listing.presentation().time;
    let now_ms = listing.now_ms();
    let (signer, op_badge, tag) = match idx.creator(id) {
        Some(op) => {
            let signer = listing.signer(op);
            let op_full = hex::encode(op.op_id.digest());
            let op_id_styled = style.format_unique_prefix(
                prefix(&op_full, HEX_PREFIX),
                prefixes.op,
                Style::revision_id_unique,
            );
            let badge = format!(" ({op_id_styled} {})", style.dim(&type_name(op.op_type)));
            (signer, badge, revision_tag(op.op_type))
        }
        None => ("unknown signer".to_owned(), String::new(), ""),
    };
    let change_full = change.id.render();
    let change_styled = style.format_unique_prefix(
        prefix(&change_full, CHANGE_PREFIX),
        prefixes.change,
        Style::change_id_unique,
    );
    let rev_full = hex::encode(id.digest());
    let rev_styled = style.format_unique_prefix(
        prefix(&rev_full, HEX_PREFIX),
        prefixes.rev,
        Style::revision_id_unique,
    );
    let time_styled = style.timestamp(&format_timestamp(change.time, time_mode, now_ms));
    let signer_styled = style.signer(&signer);
    let tag_styled = if tag.is_empty() {
        String::new()
    } else {
        format!(" {}", style.warning(tag.trim_start()))
    };
    let mut row = format!(
        "{change_styled} {rev_styled} {time_styled} {signer_styled}{op_badge}{tag_styled}",
    );
    if !change.description.is_empty() {
        row.push_str("  ");
        row.push_str(&escape(&change.description));
    }
    row
}

fn diff_tree_stats(
    cache: &mut TreeCache<'_>,
    old_tree: &ObjectId,
    new_tree: &ObjectId,
) -> Result<Vec<PathStat>, CliError> {
    let diff = cache.diff_trees(old_tree, new_tree)?;
    let mut out = Vec::with_capacity(diff.len());
    for (path, entry) in diff {
        let status = match (&entry.old, &entry.new) {
            (None, Some(_)) => PathStatus::Added,
            (Some(_), Some(_)) => PathStatus::Modified,
            (Some(_), None) => PathStatus::Deleted,
            (None, None) => continue,
        };
        out.push(PathStat { status, path });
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
