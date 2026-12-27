//! `ord log [-n N] [-r REV] [PATHS...] | [--ops]` (Requirements 15.1 to 15.3).
//!
//! Takes the repository's shared lock and takes no Snapshot, so it never
//! writes anything and can run next to other readers.
//!
//! - Without `--ops`: the Revisions from the Working_Copy_Change back along
//!   first parents, each with its Change_ID prefix, Revision prefix, time,
//!   signer and description. A Revision's signer is the signer of the
//!   Operation that created it.
//! - With `--ops`: every Operation, newest first, with its Op_ID prefix,
//!   time, type, signer and whether it is undone.
//!
//! A signer is shown as `you <Key_ID prefix>` for this computer's Device_Key,
//! `other device <Key_ID prefix>` for any other key, or `agent <Run_ID prefix>
//! <workload>` for an Operation signed under an Agent_Run. Rescue and run
//! closed Operations carry their name, and so do the Revisions they created.
//! Descriptions and workload IDs are untrusted bytes, so they are shown
//! through [`escape`] (Requirement 18.3).
//!
//! This command reads; it does not verify. A tampered Operation_Log can name
//! a signer it was not signed by, and `ord verify` is what finds that.

use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_bridge_api::inspect::{read_colocate_object_format, warn_if_git_stale_with_mapping};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::PatchRenderMode;
#[cfg(test)]
use super::log_graph::GraphStyle;
use super::log_graph::{self, GraphNode, RenderOptions};
use super::tree_path::{self, TreeEntry};
use super::RunContext;
use crate::diff_search::DiffFilter;
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, LogTemplate, PrefKey};
use crate::repo::{LockMode, Repo};
use crate::revset::{self, DateBound, RevsetContext};
#[cfg(test)]
use crate::term::Style;
use crate::term::{format_utc_time, shortest_unique_prefixes, MIN_UNIQUE_PREFIX};
use crate::wc::tree::TreeCache;

pub(crate) use pqvcs_cli_engine::commands::log_helpers::{
    hex_prefix, prefix, print, print_paged, warn_unreadable_key, Listing, RowDecorations,
};

mod format;
mod template;
mod topo;

use template::LOG_AFTER_HELP;

#[cfg(test)]
use format::format_stat_bar;
pub(super) use format::{
    classify_node, collect_conflicts, empty_format_output, render_export_format,
    render_git_operation, resolve_render_options, ExportInput,
};
use format::{normalize_op_type, revision_patch_lines};
pub use format::{GraphStyleArg, LogFormat};

use topo::{
    find_effective_parents, find_effective_parents_within_explored, make_topo_key,
    topo_sort_revisions, TopoKey,
};

pub(crate) use crate::term::{CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
/// Largest blob read for line-level `--stat` diffing before reporting `Bin`.
const MAX_STAT_BLOB_BYTES: usize = 1024 * 1024;

/// Arguments of `ord log`.
#[derive(Debug, Args)]
#[command(after_help = LOG_AFTER_HELP)]
pub struct LogArgs {
    /// Show at most this many entries.
    #[arg(short = 'n')]
    pub count: Option<u64>,
    /// List Operations instead of Revisions.
    #[arg(long)]
    pub ops: bool,
    /// Revision or revset expression to list (defaults to `@`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with = "ops"
    )]
    pub revision: Option<String>,
    /// Show revisions reachable from `@`, local branches, tags, and remote branches.
    #[arg(long, conflicts_with = "ops")]
    pub all: bool,
    /// Print flat revision lines without the DAG graph.
    #[arg(long = "no-graph", conflicts_with = "ops")]
    pub no_graph: bool,
    /// Graph connector and glyph style (`auto`, `unicode`, or `ascii`).
    #[arg(
        long = "graph-style",
        value_enum,
        default_value_t = GraphStyleArg::Auto,
        conflicts_with_all = ["ops", "json"]
    )]
    pub graph_style: GraphStyleArg,
    /// Output format (`text`, `dot`, `mermaid`, or `html`).
    #[arg(
        long = "format",
        value_enum,
        default_value_t = LogFormat::Text,
        conflicts_with = "ops"
    )]
    pub format: LogFormat,
    /// Show only revisions whose description contains TEXT.
    #[arg(long, value_name = "TEXT", conflicts_with = "ops")]
    pub grep: Option<String>,
    /// Show only revisions that change the occurrence count of literal TEXT in a changed text file.
    #[arg(short = 'S', value_name = "TEXT", conflicts_with = "ops")]
    pub pickaxe: Option<String>,
    /// Show only revisions with an inserted or deleted line matching REGEX in a changed text file.
    #[arg(short = 'G', value_name = "REGEX", conflicts_with = "ops")]
    pub diff_regex: Option<String>,
    /// Show only revisions or operations whose signer (or Git author) contains TEXT.
    #[arg(long, value_name = "TEXT")]
    pub author: Option<String>,
    /// Format each revision using TEMPLATE (overrides `log.template`).
    #[arg(
        short = 'T',
        long = "template",
        value_name = "TEMPLATE",
        conflicts_with_all = ["ops", "json"]
    )]
    pub template: Option<String>,
    /// With `--ops`, show only operations of this type (e.g. `rebase`, `save`, `run start`).
    #[arg(long = "op-type", value_name = "TYPE", requires = "ops")]
    pub op_type: Option<String>,
    /// Show only entries at or after this UTC date/time or relative duration (e.g. `2026-12-01`, `7d`).
    #[arg(long, value_name = "DATE")]
    pub since: Option<String>,
    /// Show only entries at or before this UTC date/time or relative duration.
    #[arg(long, value_name = "DATE")]
    pub until: Option<String>,
    /// Show per-revision changed-file statistics.
    #[arg(long, conflicts_with = "ops")]
    pub stat: bool,
    /// Show per-revision changed paths with status codes (A/M/D/C).
    #[arg(long = "name-status", conflicts_with = "ops")]
    pub name_status: bool,
    /// Show unified diff patches for each listed revision.
    #[arg(short = 'p', long = "patch", conflicts_with = "ops")]
    pub patch: bool,
    /// Reverse output order (oldest first).
    #[arg(long)]
    pub reverse: bool,
    /// Show only revisions where at least one of these paths changed.
    #[arg(value_name = "PATH", conflicts_with = "ops")]
    pub paths: Vec<PathBuf>,
}

/// Payload schema identifier for `ord log --json`.
pub(crate) const LOG_JSON_SCHEMA: &str = "pqvcs/log/v1";

/// Lists Revisions or Operations (Requirements 15.1 to 15.3).
pub fn log(args: &LogArgs, ctx: &RunContext) -> Result<(), CliError> {
    if ctx.is_json() && args.format != LogFormat::Text {
        return Err(
            KernelError::InvalidParams("--json cannot be combined with non-text --format").into(),
        );
    }
    let diff_filter = DiffFilter::compile(args.pickaxe.as_deref(), args.diff_regex.as_deref())?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let paths: Vec<Vec<Vec<u8>>> = args
        .paths
        .iter()
        .map(|path| {
            tree_path::repo_names(
                repo.root(),
                ctx.work_dir(),
                path,
                repo.config().case_insensitive,
            )
        })
        .collect::<Result<_, _>>()?;
    let now_ms = SystemClock.now();
    let since_ms = args
        .since
        .as_deref()
        .map(|raw| {
            Ok::<_, CliError>(revset::parse_date_spec(raw)?.to_millis(now_ms, DateBound::Start))
        })
        .transpose()?;
    let until_ms = args
        .until
        .as_deref()
        .map(|raw| {
            Ok::<_, CliError>(revset::parse_date_spec(raw)?.to_millis(now_ms, DateBound::End))
        })
        .transpose()?;
    let idx = super::open_index_read_only(&repo)?;
    let warn = |r: &Repo| warn_unreadable_key(r, ctx);
    let mut listing = Listing::open_with_presentation(&repo, &idx, warn, ctx.presentation())?;
    // Share `.ord/git/config` and (for revision listings) the read-only Git
    // mapping across the staleness check and rendering; skip decoding for `--ops`.
    if let Ok(Some(object_format)) = read_colocate_object_format(&repo) {
        let mapping = (!args.ops && !idx.git_sync_entries().is_empty())
            .then(|| listing.ensure_git_mapping_with_format(Some(object_format)))
            .transpose()?;
        warn_if_git_stale_with_mapping(&repo, &idx, mapping, object_format);
    }
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let text = if args.ops {
        let query = OpsQuery {
            limit,
            op_type: args.op_type.as_deref(),
            author: args.author.as_deref(),
            since_ms,
            until_ms,
            reverse: args.reverse,
        };
        if ctx.is_json() {
            json_output::operations_json(&mut listing, &query)?
        } else {
            operations(&mut listing, &query)?
        }
    } else {
        let prefs = LayeredPreferences::load(Some(repo.dir()))?;
        let (render_options, patch_mode) = if ctx.is_json() {
            (RenderOptions::ascii_plain(), PatchRenderMode::Raw)
        } else {
            let is_terminal = ctx.stdout_is_terminal();
            let mode = PatchRenderMode::from_presentation(is_terminal, ctx.presentation());
            let opts = resolve_render_options(
                args.graph_style,
                ctx.presentation().color,
                is_terminal,
                crate::env::var_os("NO_COLOR").is_none(),
            );
            (opts, mode)
        };
        let configured_revset = prefs
            .configured_get(&PrefKey::LogDefaultRevset)
            .map(|(v, _)| v.to_owned());
        let effective_revision = match args.revision.as_deref() {
            Some(rev) => Some(rev),
            None if !args.all => configured_revset.as_deref(),
            None => None,
        };
        let revset_aliases = effective_revision.is_some().then(|| prefs.revset_aliases());
        let template = if ctx.is_json() {
            None
        } else if let Some(raw) = args.template.as_deref() {
            Some(LogTemplate::parse_cli(raw)?)
        } else if let Some((raw, _)) = prefs.configured_get(&PrefKey::LogTemplate) {
            Some(LogTemplate::parse(raw)?)
        } else {
            None
        };
        let query = RevisionQuery {
            limit,
            revision: effective_revision,
            revset_aliases: revset_aliases.as_ref(),
            all: args.all,
            no_graph: args.no_graph,
            format: args.format,
            render_options,
            grep: args.grep.as_deref(),
            diff_filter: diff_filter.as_ref(),
            author: args.author.as_deref(),
            template: template.as_ref(),
            since_ms,
            until_ms,
            stat: args.stat,
            name_status: args.name_status,
            patch: args.patch,
            patch_mode,
            reverse: args.reverse,
            json: ctx.is_json(),
            paths: &paths,
        };
        revisions(&mut listing, &query)?
    };
    print_paged(&text, ctx)
}

struct RevisionQuery<'a> {
    limit: usize,
    revision: Option<&'a str>,
    revset_aliases: Option<&'a BTreeMap<String, String>>,
    all: bool,
    no_graph: bool,
    format: LogFormat,
    render_options: RenderOptions,
    grep: Option<&'a str>,
    diff_filter: Option<&'a DiffFilter>,
    author: Option<&'a str>,
    template: Option<&'a LogTemplate>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    stat: bool,
    name_status: bool,
    patch: bool,
    patch_mode: PatchRenderMode,
    reverse: bool,
    json: bool,
    paths: &'a [Vec<Vec<u8>>],
}

pub(super) struct OpsQuery<'a> {
    pub(super) limit: usize,
    pub(super) op_type: Option<&'a str>,
    pub(super) author: Option<&'a str>,
    pub(super) since_ms: Option<u64>,
    pub(super) until_ms: Option<u64>,
    pub(super) reverse: bool,
}

mod op_names;
pub(crate) use op_names::type_name;

/// Revisions matching `query` in deterministic topological DAG order,
/// rendered with an ASCII DAG graph by default or flat lines with
/// `--no-graph`.
fn revisions<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    query: &RevisionQuery<'_>,
) -> Result<String, CliError> {
    let view = listing.view()?;
    if query.revision.is_none() && query.limit < usize::MAX {
        if query.limit == 0 {
            return Ok(empty_revisions_output(query));
        }
        let Some(view) = view else {
            return Ok(empty_revisions_output(query));
        };
        return revisions_bounded(listing, &view, query);
    }

    let (repo, store, idx) = (listing.repo(), listing.store(), listing.idx);
    let empty_aliases = BTreeMap::new();
    let revset_aliases = query.revset_aliases.unwrap_or(&empty_aliases);
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut selected = if query.all {
        let mut set = revset::all_reachable_cached(repo, store, idx, &mut changes)?;
        if let Some(expr) = query.revision {
            let extra = revset::resolve_log_set_cached(
                repo,
                store,
                idx,
                expr,
                revset_aliases,
                listing,
                &mut changes,
            )?;
            set.extend(extra);
        }
        set
    } else if let Some(expr) = query.revision {
        revset::resolve_log_set_cached(
            repo,
            store,
            idx,
            expr,
            revset_aliases,
            listing,
            &mut changes,
        )?
    } else {
        match &view {
            Some(view) => {
                revset::ancestors_of_cached(store, [view.working_copy.clone()], &mut changes)?
            }
            None => return Ok(empty_revisions_output(query)),
        }
    };

    if query.limit == 0 || selected.is_empty() {
        return Ok(empty_revisions_output(query));
    }

    for id in &selected {
        ensure_change_cached(listing.store(), id, &mut changes)?;
    }

    if let Some(grep) = query.grep {
        let needle = grep.to_lowercase();
        selected.retain(|id| {
            changes.get(id).is_some_and(|change| {
                utf8_or_escape(&change.description)
                    .to_lowercase()
                    .contains(&needle)
            })
        });
    }

    if let Some(author) = query.author {
        let needle = author.to_lowercase();
        let mut kept = HashSet::with_capacity(selected.len());
        for id in selected {
            let fields = listing.author_fields(&id)?;
            if fields
                .iter()
                .any(|field| field.to_lowercase().contains(&needle))
            {
                kept.insert(id);
            }
        }
        selected = kept;
    }

    if let Some(since) = query.since_ms {
        selected.retain(|id| changes.get(id).is_some_and(|change| change.time >= since));
    }

    if let Some(until) = query.until_ms {
        selected.retain(|id| changes.get(id).is_some_and(|change| change.time <= until));
    }

    if !query.paths.is_empty() && !selected.is_empty() {
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut kept = HashSet::with_capacity(selected.len());
        for id in &selected {
            if matches_paths(
                listing.repo(),
                listing.store(),
                id,
                query.paths,
                &mut changes,
                &mut path_cache,
            )? {
                kept.insert(id.clone());
            }
        }
        selected = kept;
    }

    if let Some(df) = query.diff_filter
        && !selected.is_empty()
    {
        let ci = listing.repo().config().case_insensitive;
        selected =
            df.filter_revisions(listing.store(), &selected, &mut changes, query.paths, ci)?;
    }

    if selected.is_empty() {
        return Ok(empty_revisions_output(query));
    }

    // Compute effective parent edges within `selected` (nearest selected
    // ancestors), preserving edges when intermediate revisions are filtered.
    let mut effective_parents = HashMap::with_capacity(selected.len());
    for id in &selected {
        let parents = find_effective_parents(listing.store(), id, &selected, &mut changes)?;
        effective_parents.insert(id.clone(), parents);
    }

    let working_copy = view.as_ref().map(|v| v.working_copy.clone());
    let mut ordered = topo_sort_revisions(
        &selected,
        &effective_parents,
        &changes,
        listing.idx,
        working_copy.as_ref(),
    );
    ordered.truncate(query.limit);
    if query.reverse {
        ordered.reverse();
    }

    render_revisions(
        listing,
        &ordered,
        &effective_parents,
        &mut changes,
        view.as_ref(),
        query,
    )
}

/// Streams bounded root-based queries (`@` or `--all`) via a max-heap
/// frontier ordered by [`TopoKey`], decoding each visited `Change` once
/// and stopping once `query.limit` matching revisions are collected.
fn revisions_bounded<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    view: &View,
    query: &RevisionQuery<'_>,
) -> Result<String, CliError> {
    let active_wc = listing.repo().workspace_working_copy(view)?;
    let mut roots = Vec::with_capacity(if query.all {
        view.branches()
            .len()
            .saturating_add(view.tags().len())
            .saturating_add(view.workspaces().len())
            .saturating_add(1)
    } else {
        1
    });
    roots.push(active_wc.clone());
    if query.all {
        roots.push(view.working_copy.clone());
        for (_, rev) in view.workspaces() {
            roots.push(rev.clone());
        }
        for (_, rev) in view.branches() {
            roots.push(rev.clone());
        }
        for (_, rev) in view.tags() {
            roots.push(rev.clone());
        }
        for (_, rev) in listing.ensure_git_mapping()?.remote_branches() {
            roots.push(rev);
        }
    }

    let grep_needle = query.grep.map(str::to_lowercase);
    let author_needle = query.author.map(str::to_lowercase);
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
    let mut tree_cache = TreeCache::new(listing.store());
    let mut discovered: HashSet<ObjectId> = HashSet::new();
    let mut expanded: HashSet<ObjectId> = HashSet::new();
    let mut heap: BinaryHeap<TopoKey> = BinaryHeap::new();

    for root in roots {
        if discovered.insert(root.clone()) {
            ensure_change_cached(listing.store(), &root, &mut changes)?;
            heap.push(make_topo_key(&root, &changes, listing.idx, Some(active_wc)));
        }
    }

    let mut matched: Vec<ObjectId> = Vec::with_capacity(query.limit.min(64));
    while matched.len() < query.limit {
        let Some(key) = heap.pop() else {
            break;
        };
        let id = key.id;

        let mut keep = true;
        if let Some(needle) = &grep_needle {
            keep = changes.get(&id).is_some_and(|change| {
                utf8_or_escape(&change.description)
                    .to_lowercase()
                    .contains(needle)
            });
        }
        if keep && let Some(needle) = &author_needle {
            let fields = listing.author_fields(&id)?;
            keep = fields
                .iter()
                .any(|field| field.to_lowercase().contains(needle));
        }
        if keep && let Some(since) = query.since_ms {
            keep = changes.get(&id).is_some_and(|change| change.time >= since);
        }
        if keep && let Some(until) = query.until_ms {
            keep = changes.get(&id).is_some_and(|change| change.time <= until);
        }
        if keep && !query.paths.is_empty() {
            keep = matches_paths(
                listing.repo(),
                listing.store(),
                &id,
                query.paths,
                &mut changes,
                &mut path_cache,
            )?;
        }
        if keep && let Some(diff_filter) = query.diff_filter {
            keep = diff_filter.matches_revision_id(
                listing.store(),
                &id,
                &mut changes,
                &mut tree_cache,
                query.paths,
                listing.repo().config().case_insensitive,
            )?;
        }
        if keep {
            matched.push(id.clone());
        }

        if matched.len() < query.limit {
            expanded.insert(id.clone());
            let parents = changes
                .get(&id)
                .map_or_else(Vec::new, |c| c.parents.clone());
            for parent in parents {
                if discovered.insert(parent.clone()) {
                    ensure_change_cached(listing.store(), &parent, &mut changes)?;
                    heap.push(make_topo_key(
                        &parent,
                        &changes,
                        listing.idx,
                        Some(&view.working_copy),
                    ));
                }
            }
        }
    }

    if matched.is_empty() {
        return Ok(empty_revisions_output(query));
    }

    let selected: HashSet<ObjectId> = matched.into_iter().collect();
    let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(selected.len());
    for id in &selected {
        let parents = find_effective_parents_within_explored(id, &selected, &expanded, &changes);
        effective_parents.insert(id.clone(), parents);
    }

    let mut ordered = topo_sort_revisions(
        &selected,
        &effective_parents,
        &changes,
        listing.idx,
        Some(&view.working_copy),
    );
    if query.reverse {
        ordered.reverse();
    }
    render_revisions(
        listing,
        &ordered,
        &effective_parents,
        &mut changes,
        Some(view),
        query,
    )
}

/// Formats `ordered` revisions either as flat `--no-graph` rows or as an
/// ASCII DAG graph.
fn render_revisions<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    ordered: &[ObjectId],
    effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
    changes: &mut HashMap<ObjectId, Change>,
    view: Option<&View>,
    query: &RevisionQuery<'_>,
) -> Result<String, CliError> {
    if query.json {
        return json_output::render_revisions_json(
            listing,
            ordered,
            effective_parents,
            changes,
            view,
            query,
        );
    }

    let want_details = query.stat || query.name_status || query.patch;
    let mut tree_cache = TreeCache::new(listing.store());
    let mut details_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
    let style = listing.presentation().style();
    if want_details {
        let patch_filters: Vec<Vec<u8>> =
            query.paths.iter().map(|comps| comps.join(&b'/')).collect();
        for id in ordered {
            let Some(change) = changes.get(id).cloned() else {
                continue;
            };
            let mut details = if query.stat || query.name_status {
                revision_file_details(
                    listing.repo(),
                    &change,
                    changes,
                    &mut tree_cache,
                    query.name_status,
                    query.stat,
                    style,
                )?
            } else {
                Vec::new()
            };
            if query.patch {
                let patch_lines = revision_patch_lines(
                    listing.repo(),
                    listing.store(),
                    &change,
                    changes,
                    &patch_filters,
                    style,
                    query.patch_mode,
                )?;
                details.extend(patch_lines);
            }
            details_map.insert(id.clone(), details);
        }
    }

    let conflict_by_rev = collect_conflicts(&mut tree_cache, ordered, changes);
    let change_id_strings: HashMap<&ObjectId, String> = ordered
        .iter()
        .filter_map(|id| changes.get(id).map(|c| (id, c.id.render())))
        .collect();
    let rev_hex_strings: HashMap<&ObjectId, String> = ordered
        .iter()
        .map(|id| (id, hex::encode(id.digest())))
        .collect();
    let change_unique = shortest_unique_prefixes(
        change_id_strings.values().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rev_hex_strings.values().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );
    let working_copy = view.and_then(|v| listing.repo().workspace_working_copy(v).ok());
    let mut branch_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
    let mut remote_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
    let mut tag_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
    if let Some(view) = view {
        for (name, rev) in view.branches() {
            branch_map
                .entry(rev.clone())
                .or_default()
                .push(escape(name));
        }
        for (name, rev) in view.tags() {
            tag_map.entry(rev.clone()).or_default().push(escape(name));
        }
    }
    if !query.no_graph || query.format != LogFormat::Text {
        for (name, rev) in listing.ensure_git_mapping()?.remote_branches() {
            remote_map.entry(rev).or_default().push(escape(&name));
        }
    }

    let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
    if query.format != LogFormat::Text {
        return Ok(render_export_format(&ExportInput {
            format: query.format,
            ordered,
            displayed_set: &displayed_set,
            effective_parents,
            changes,
            conflict_by_rev: &conflict_by_rev,
            branch_map: &branch_map,
            tag_map: &tag_map,
            remote_map: &remote_map,
            working_copy,
            idx: listing.idx,
        }));
    }

    if query.no_graph {
        let mut out = String::new();
        for id in ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let is_wc = working_copy == Some(id);
            let change_u = change_id_strings
                .get(id)
                .and_then(|s| change_unique.get(s))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let rev_u = rev_hex_strings
                .get(id)
                .and_then(|s| rev_unique.get(s))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            if let Some(template) = query.template {
                let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
                let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
                let row = template::render_template(
                    listing, template, id, change, branches, tags, is_wc, change_u, rev_u,
                )?;
                let _ = writeln!(out, "{row}");
            } else {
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
                let row = listing.revision_row_with_prefixes(
                    id,
                    change,
                    RowDecorations {
                        has_conflict,
                        ..RowDecorations::default()
                    },
                    change_u,
                    rev_u,
                )?;
                let _ = writeln!(out, "{marker} {row}");
            }
            if let Some(details) = details_map.get(id) {
                for line in details {
                    let _ = writeln!(out, "  {line}");
                }
            }
        }
        return Ok(out);
    }

    let mut effective_children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    if query.reverse {
        for id in ordered {
            if let Some(ps) = effective_parents.get(id) {
                for p in ps {
                    if displayed_set.contains(p) {
                        effective_children
                            .entry(p.clone())
                            .or_default()
                            .push(id.clone());
                    }
                }
            }
        }
    }

    let mut nodes = Vec::with_capacity(ordered.len());
    for id in ordered {
        let Some(change) = changes.get(id) else {
            continue;
        };
        let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
        let is_wc = working_copy == Some(id);
        let is_agent = listing.idx.creator(id).is_some_and(|op| op.run.is_some());
        let kind = classify_node(is_wc, has_conflict, is_agent);
        let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
        let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
        let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
        let change_u = change_id_strings
            .get(id)
            .and_then(|s| change_unique.get(s))
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_hex_strings
            .get(id)
            .and_then(|s| rev_unique.get(s))
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let row = match query.template {
            Some(template) => template::render_template(
                listing, template, id, change, branches, tags, is_wc, change_u, rev_u,
            )?,
            None => listing.revision_row_with_prefixes(
                id,
                change,
                RowDecorations {
                    branches,
                    remotes,
                    tags,
                    has_conflict,
                },
                change_u,
                rev_u,
            )?,
        };
        let parents = if query.reverse {
            effective_children.get(id).cloned().unwrap_or_default()
        } else {
            effective_parents.get(id).map_or_else(Vec::new, |ps| {
                ps.iter()
                    .filter(|p| displayed_set.contains(*p))
                    .cloned()
                    .collect()
            })
        };
        let details = details_map.remove(id).unwrap_or_default();
        nodes.push(GraphNode {
            id: id.clone(),
            parents,
            kind,
            has_conflict,
            row,
            details,
        });
    }
    Ok(log_graph::render_with_options(&nodes, query.render_options))
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC), or `ms:<n>` when it is past the year 9999.
pub(crate) fn format_time(ms: u64) -> String {
    format_utc_time(ms)
}

mod details;
pub(super) use details::operations;
use details::{
    empty_revisions_output, ensure_change_cached, matches_paths, revision_file_details,
    ChangeStatus,
};
mod json_output;
#[cfg(test)]
mod tests;
