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

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitSyncRecord, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore, KeyStoreError};

use super::file_diff;
use super::log_export::{self, ExportNode};
use super::log_graph::{self, GraphNode, GraphStyle, NodeKind, RenderOptions};
use super::tree_path::{self, TreeEntry};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
use crate::keys::delegation_path;
use crate::ops::{IndexedOp, OpIndex};
use crate::prefs::{LayeredPreferences, LogPlaceholder, LogTemplate, PrefKey, TemplateSegment};
use crate::repo::{LockMode, Repo};
use crate::revset::{self, DateBound, RevsetContext};
use crate::wc::state::Entry;
use crate::wc::tree::{self, EmptyDirs, TreeCache};

mod topo;

use topo::{
    find_effective_parents, find_effective_parents_within_explored, make_topo_key,
    topo_sort_revisions, TopoKey,
};

/// Hex digits of a Revision, Op_ID or Key_ID prefix. Longer than the shortest
/// prefix `ord` accepts (Requirements 11.6, 12.3), so a shown prefix resolves.
pub(crate) const HEX_PREFIX: usize = 12;
/// Letters of a Change_ID prefix (at least 4 are accepted; Requirement 11.6).
pub(crate) const CHANGE_PREFIX: usize = 8;
/// Hex digits of a Run_ID prefix.
pub(crate) const RUN_PREFIX: usize = 8;
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;
/// Largest blob read for line-level `--stat` diffing before reporting `Bin`.
const MAX_STAT_BLOB_BYTES: usize = 1024 * 1024;
/// Maximum width of the `+/-` bar in `--stat` output.
const MAX_STAT_BAR_WIDTH: usize = 20;

/// Graph connector and glyph style for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GraphStyleArg {
    /// Use Unicode box-drawing connectors on an interactive terminal when `NO_COLOR` is unset, otherwise ASCII.
    Auto,
    /// Always use Unicode box-drawing connectors and glyphs.
    Unicode,
    /// Always use plain ASCII connectors and glyphs.
    Ascii,
}

/// ANSI color mode for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorArg {
    /// Emit ANSI colors only on an interactive terminal when `NO_COLOR` is unset.
    Auto,
    /// Always emit ANSI colors for graph lanes and semantic glyphs.
    Always,
    /// Never emit ANSI escape sequences.
    Never,
}

/// Output format for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable terminal listing with optional DAG graph.
    Text,
    /// Graphviz DOT digraph export.
    Dot,
    /// Mermaid top-down flowchart export.
    Mermaid,
}

/// Arguments of `ord log`.
#[derive(Debug, Args)]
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
    /// Show revisions reachable from `@` and all local branches.
    #[arg(long, conflicts_with = "ops")]
    pub all: bool,
    /// Print flat revision lines without the ASCII DAG graph.
    #[arg(long = "no-graph", conflicts_with = "ops")]
    pub no_graph: bool,
    /// Graph connector and glyph style (`auto`, `unicode`, or `ascii`).
    #[arg(
        long = "graph-style",
        value_enum,
        default_value_t = GraphStyleArg::Auto,
        conflicts_with = "ops"
    )]
    pub graph_style: GraphStyleArg,
    /// ANSI color output mode (`auto`, `always`, or `never`).
    #[arg(long = "color", value_enum, default_value_t = ColorArg::Auto)]
    pub color: ColorArg,
    /// Output format (`text`, `dot`, or `mermaid`).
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
    /// Show only revisions or operations whose signer (or Git author) contains TEXT.
    #[arg(long, value_name = "TEXT")]
    pub author: Option<String>,
    /// Format each revision using TEMPLATE (overrides `log.template`).
    #[arg(
        short = 'T',
        long = "template",
        value_name = "TEMPLATE",
        conflicts_with = "ops"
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
    /// Reverse output order (oldest first).
    #[arg(long)]
    pub reverse: bool,
    /// Show only revisions where at least one of these paths changed.
    #[arg(value_name = "PATH", conflicts_with = "ops")]
    pub paths: Vec<PathBuf>,
}

fn resolve_render_options(
    graph_style: GraphStyleArg,
    color: ColorArg,
    is_terminal: bool,
    no_color_unset: bool,
) -> RenderOptions {
    let auto_rich = is_terminal && no_color_unset;
    let style = match graph_style {
        GraphStyleArg::Auto => {
            if auto_rich {
                GraphStyle::Unicode
            } else {
                GraphStyle::Ascii
            }
        }
        GraphStyleArg::Unicode => GraphStyle::Unicode,
        GraphStyleArg::Ascii => GraphStyle::Ascii,
    };
    let use_color = match color {
        ColorArg::Auto => auto_rich,
        ColorArg::Always => true,
        ColorArg::Never => false,
    };
    RenderOptions { style, use_color }
}

fn empty_format_output(format: LogFormat) -> String {
    match format {
        LogFormat::Text => String::new(),
        LogFormat::Dot => log_export::render_dot(&[]),
        LogFormat::Mermaid => log_export::render_mermaid(&[]),
    }
}

/// Lists Revisions or Operations (Requirements 15.1 to 15.3).
pub fn log(args: &LogArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let paths: Vec<Vec<Vec<u8>>> = args
        .paths
        .iter()
        .map(|path| tree_path::repo_names(repo.root(), ctx.work_dir(), path))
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
    let idx = open_index(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;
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
        listing.operations(&query)?
    } else {
        let is_terminal = io::stdout().is_terminal();
        let no_color_unset = crate::env::var_os("NO_COLOR").is_none();
        let render_options =
            resolve_render_options(args.graph_style, args.color, is_terminal, no_color_unset);
        let configured_revset = prefs
            .configured_get(&PrefKey::LogDefaultRevset)
            .map(|(v, _)| v.to_owned());
        let effective_revision = match args.revision.as_deref() {
            Some(rev) => Some(rev),
            None if !args.all => configured_revset.as_deref(),
            None => None,
        };
        let configured_template = prefs
            .configured_get(&PrefKey::LogTemplate)
            .map(|(v, _)| v.to_owned());
        let template = match args.template.as_deref().or(configured_template.as_deref()) {
            Some(raw) => Some(LogTemplate::parse(raw)?),
            None => None,
        };
        let query = RevisionQuery {
            limit,
            revision: effective_revision,
            all: args.all,
            no_graph: args.no_graph,
            format: args.format,
            render_options,
            grep: args.grep.as_deref(),
            author: args.author.as_deref(),
            template: template.as_ref(),
            since_ms,
            until_ms,
            stat: args.stat,
            name_status: args.name_status,
            reverse: args.reverse,
            paths: &paths,
        };
        listing.revisions(&query)?
    };
    print(&text)
}

struct RevisionQuery<'a> {
    limit: usize,
    revision: Option<&'a str>,
    all: bool,
    no_graph: bool,
    format: LogFormat,
    render_options: RenderOptions,
    grep: Option<&'a str>,
    author: Option<&'a str>,
    template: Option<&'a LogTemplate>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    stat: bool,
    name_status: bool,
    reverse: bool,
    paths: &'a [Vec<Vec<u8>>],
}

struct OpsQuery<'a> {
    limit: usize,
    op_type: Option<&'a str>,
    author: Option<&'a str>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    reverse: bool,
}

/// Replays the Operation_Log for a listing without changing it, so it works
/// on a read-only repository. A missing or unreadable log is an error, not an
/// empty listing that would hide a damaged repository. A torn tail is left
/// for the next writing command to recover, with a warning.
pub(crate) fn open_index(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        eprintln!(
            "ord: warning: the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        );
    }
    Ok(idx)
}

/// What an Operation type is called in listings.
pub(crate) fn type_name(t: u64) -> String {
    match t {
        op_type::INIT => "init",
        op_type::SNAPSHOT => "snapshot",
        op_type::SAVE => "save",
        op_type::UNDO => "undo",
        op_type::RESTORE => "restore",
        op_type::RUN_START => "run start",
        op_type::RUN_END => "run end",
        op_type::UNDO_RUN => "undo run",
        op_type::RESCUE => "rescue",
        op_type::RUN_CLOSED => "run closed",
        op_type::GIT_IMPORT => "git import",
        op_type::GIT_EXPORT => "git export",
        op_type::REBASE => "rebase",
        op_type::MERGE => "merge",
        op_type::DUPLICATE => "duplicate",
        op_type::TAG => "tag",
        other => return format!("type {other}"),
    }
    .to_owned()
}

/// The first `n` characters of `s`, all of it when it is shorter. `s` is
/// ASCII (hex or Change_ID letters).
pub(crate) fn prefix(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

/// `bytes` as lowercase hex, cut to `n` digits.
pub(crate) fn hex_prefix(bytes: &[u8], n: usize) -> String {
    prefix(&hex::encode(bytes), n).to_owned()
}

/// The Device_Key entry's algorithm for `profile` in this build (as
/// `current_signer` picks it).
pub(crate) fn device_algorithm(profile: Profile) -> SigAlgorithm {
    match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    }
}

/// This computer's Device_Key for `repo`, if it has one: its Key_ID and
/// algorithm, with the key store it came from. Never creates a key.
pub(crate) fn device_key(
    repo: &Repo,
    store: &KeyStore,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    let entry = device_entry_name(device_algorithm(repo.config().profile));
    Ok(store
        .load(entry)?
        .map(|secret| (secret.key_id(), secret.alg())))
}

/// The Device_Key's Key_ID for labels, or `None` with a warning when the key
/// can't be read: a log is still worth showing without "you".
pub(crate) fn warn_unreadable_key(repo: &Repo) -> Option<KeyId> {
    let found = KeyStore::device_default().and_then(|store| device_key(repo, &store));
    match found {
        Ok(key) => key.map(|(id, _)| id),
        Err(e) => {
            eprintln!("ord: warning: can't read the device key, so no signer is shown as you: {e}");
            None
        }
    }
}

/// Writes `text` to standard output. A closed pipe (`ord log | head`) ends
/// the output quietly.
pub(crate) fn print(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            Err(io_err(PathBuf::from("standard output"), e))
        }
        _ => Ok(()),
    }
}

pub(crate) fn io_err(path: PathBuf, source: io::Error) -> CliError {
    CliError::Io { path, source }
}

struct OperationDetails {
    time: u64,
    delegation: Option<Vec<u8>>,
    outputs: Vec<ObjectId>,
}

struct ObservedIdentity {
    author: Vec<u8>,
    committer: Vec<u8>,
}

struct GitOperationInfo {
    commits: usize,
    /// Refs that differ from the previous Git_Sync_Record. A record holds
    /// every live ref, so this includes moves made in Git, not only the
    /// ref updates this Operation applied.
    refs_since_previous_sync: Vec<Vec<u8>>,
}

struct GitMetadata {
    /// The Git correspondence reconstructed from all Git sync Operations.
    mapping: Mapping,
    /// Git author and committer claims for Git_Observed_Revisions.
    observed: HashMap<ObjectId, ObservedIdentity>,
    /// Import/export information by Operation position.
    git_operations: HashMap<usize, GitOperationInfo>,
}

/// A repository opened for listing: the replayed Operation_Log, plus what
/// the index doesn't keep (each Operation's time, Delegation and outputs).
pub(crate) struct Listing<'a, S: ObjectStore = FsStore> {
    repo: &'a Repo,
    store: &'a S,
    idx: &'a OpIndex,
    /// This computer's Device_Key, when it has one.
    you: Option<KeyId>,
    /// Per Operation position: its client time, Delegation's Entry_ID and outputs.
    details: Vec<OperationDetails>,
    /// Workload IDs by Run_ID, `None` when the run's Delegation can't vouch
    /// for one.
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// Lazily loaded Git correspondence, observed identities, and sync op info.
    git: Option<GitMetadata>,
}

impl<'a> Listing<'a, FsStore> {
    /// Reads each Operation's time and Delegation from the index's replay;
    /// `find_you` supplies the Device_Key's Key_ID.
    pub(crate) fn open(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        Self::open_with_store(repo, repo.store(), idx, find_you)
    }
}

impl<'a, S: ObjectStore> Listing<'a, S> {
    /// Opens a listing backed by `store` without eagerly reading Git objects.
    pub(crate) fn open_with_store(
        repo: &'a Repo,
        store: &'a S,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        let mut details = Vec::with_capacity(idx.records().len());
        for (position, stored) in idx.records().iter().enumerate() {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .and_then(|signed| signed.decode_record())
                .map_err(|_| corrupt())?;
            let LocalOperationRecord {
                client_time,
                delegation,
                outputs,
                ..
            } = record;
            details.push(OperationDetails {
                time: client_time,
                delegation,
                outputs,
            });
        }
        Ok(Self {
            repo,
            store,
            idx,
            you: find_you(repo),
            details,
            workloads: HashMap::new(),
            git: None,
        })
    }

    /// Loads Git mapping, observed identities, and operation summaries once in
    /// a single pass over recorded Git sync operations.
    fn ensure_git_metadata(&mut self) -> Result<&GitMetadata, CliError> {
        if self.git.is_none() {
            let loaded = load_git_metadata(self.repo, self.store, self.idx)?;
            self.git = Some(loaded);
        }
        self.git
            .as_ref()
            .ok_or(CliError::GitData("git metadata not loaded"))
    }

    /// Revisions matching `query` in deterministic topological DAG order,
    /// rendered with an ASCII DAG graph by default or flat lines with
    /// `--no-graph`.
    fn revisions(&mut self, query: &RevisionQuery<'_>) -> Result<String, CliError> {
        let view = self.view()?;
        if query.revision.is_none() && query.limit < usize::MAX {
            if query.limit == 0 {
                return Ok(empty_format_output(query.format));
            }
            let Some(view) = view else {
                return Ok(empty_format_output(query.format));
            };
            return self.revisions_bounded(&view, query);
        }

        let (repo, store, idx) = (self.repo, self.store, self.idx);
        let mut changes: HashMap<ObjectId, Change> = HashMap::new();
        let mut selected = if query.all {
            let mut set = revset::all_reachable_cached(repo, store, idx, &mut changes)?;
            if let Some(expr) = query.revision {
                let extra =
                    revset::resolve_log_set_cached(repo, store, idx, expr, self, &mut changes)?;
                set.extend(extra);
            }
            set
        } else if let Some(expr) = query.revision {
            revset::resolve_log_set_cached(repo, store, idx, expr, self, &mut changes)?
        } else {
            match &view {
                Some(view) => {
                    revset::ancestors_of_cached(store, [view.working_copy.clone()], &mut changes)?
                }
                None => return Ok(empty_format_output(query.format)),
            }
        };

        if query.limit == 0 || selected.is_empty() {
            return Ok(empty_format_output(query.format));
        }

        for id in &selected {
            ensure_change_cached(self.store, id, &mut changes)?;
        }

        if let Some(grep) = query.grep {
            let needle = grep.to_lowercase();
            selected.retain(|id| {
                changes.get(id).is_some_and(|change| {
                    escape(&change.description).to_lowercase().contains(&needle)
                })
            });
        }

        if let Some(author) = query.author {
            let needle = author.to_lowercase();
            let mut kept = HashSet::with_capacity(selected.len());
            for id in selected {
                let fields = self.author_fields(&id)?;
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
                    self.repo,
                    self.store,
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

        if selected.is_empty() {
            return Ok(empty_format_output(query.format));
        }

        // Compute effective parent edges within `selected` (nearest selected
        // ancestors), preserving edges when intermediate revisions are filtered.
        let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
            HashMap::with_capacity(selected.len());
        for id in &selected {
            let parents = find_effective_parents(self.store, id, &selected, &mut changes)?;
            effective_parents.insert(id.clone(), parents);
        }

        let working_copy = view.as_ref().map(|v| v.working_copy.clone());
        let mut ordered = topo_sort_revisions(
            &selected,
            &effective_parents,
            &changes,
            self.idx,
            working_copy.as_ref(),
        );
        ordered.truncate(query.limit);
        if query.reverse {
            ordered.reverse();
        }

        self.render_revisions(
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
    fn revisions_bounded(
        &mut self,
        view: &View,
        query: &RevisionQuery<'_>,
    ) -> Result<String, CliError> {
        let mut roots = Vec::with_capacity(if query.all {
            view.branches()
                .len()
                .saturating_add(view.tags().len())
                .saturating_add(1)
        } else {
            1
        });
        roots.push(view.working_copy.clone());
        if query.all {
            for (_, rev) in view.branches() {
                roots.push(rev.clone());
            }
            for (_, rev) in view.tags() {
                roots.push(rev.clone());
            }
            for (_, rev) in self.ensure_git_metadata()?.mapping.remote_branches() {
                roots.push(rev);
            }
        }

        let grep_needle = query.grep.map(str::to_lowercase);
        let author_needle = query.author.map(str::to_lowercase);
        let mut changes: HashMap<ObjectId, Change> = HashMap::new();
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut discovered: HashSet<ObjectId> = HashSet::new();
        let mut expanded: HashSet<ObjectId> = HashSet::new();
        let mut heap: BinaryHeap<TopoKey> = BinaryHeap::new();

        for root in roots {
            if discovered.insert(root.clone()) {
                ensure_change_cached(self.store, &root, &mut changes)?;
                heap.push(make_topo_key(
                    &root,
                    &changes,
                    self.idx,
                    Some(&view.working_copy),
                ));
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
                    escape(&change.description).to_lowercase().contains(needle)
                });
            }
            if keep {
                if let Some(needle) = &author_needle {
                    let fields = self.author_fields(&id)?;
                    keep = fields
                        .iter()
                        .any(|field| field.to_lowercase().contains(needle));
                }
            }
            if keep {
                if let Some(since) = query.since_ms {
                    keep = changes.get(&id).is_some_and(|change| change.time >= since);
                }
            }
            if keep {
                if let Some(until) = query.until_ms {
                    keep = changes.get(&id).is_some_and(|change| change.time <= until);
                }
            }
            if keep && !query.paths.is_empty() {
                keep = matches_paths(
                    self.repo,
                    self.store,
                    &id,
                    query.paths,
                    &mut changes,
                    &mut path_cache,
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
                        ensure_change_cached(self.store, &parent, &mut changes)?;
                        heap.push(make_topo_key(
                            &parent,
                            &changes,
                            self.idx,
                            Some(&view.working_copy),
                        ));
                    }
                }
            }
        }

        if matched.is_empty() {
            return Ok(empty_format_output(query.format));
        }

        let selected: HashSet<ObjectId> = matched.into_iter().collect();
        let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
            HashMap::with_capacity(selected.len());
        for id in &selected {
            let parents =
                find_effective_parents_within_explored(id, &selected, &expanded, &changes);
            effective_parents.insert(id.clone(), parents);
        }

        let mut ordered = topo_sort_revisions(
            &selected,
            &effective_parents,
            &changes,
            self.idx,
            Some(&view.working_copy),
        );
        if query.reverse {
            ordered.reverse();
        }
        self.render_revisions(
            &ordered,
            &effective_parents,
            &mut changes,
            Some(view),
            query,
        )
    }

    /// Formats `ordered` revisions either as flat `--no-graph` rows or as an
    /// ASCII DAG graph.
    fn render_revisions(
        &mut self,
        ordered: &[ObjectId],
        effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
    ) -> Result<String, CliError> {
        let want_details = query.stat || query.name_status;
        let mut flat_cache: HashMap<ObjectId, BTreeMap<Vec<u8>, Entry>> = HashMap::new();
        let mut details_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        if want_details {
            for id in ordered {
                let Some(change) = changes.get(id).cloned() else {
                    continue;
                };
                let details = revision_file_details(
                    self.repo,
                    &change,
                    changes,
                    &mut flat_cache,
                    query.name_status,
                    query.stat,
                )?;
                details_map.insert(id.clone(), details);
            }
        }

        let mut tree_cache = TreeCache::new(self.store);
        let mut conflict_by_tree: HashMap<ObjectId, bool> = HashMap::with_capacity(ordered.len());
        let mut conflict_by_rev: HashMap<ObjectId, bool> = HashMap::with_capacity(ordered.len());
        for id in ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let has_conflict = if let Some(&cached) = conflict_by_tree.get(&change.tree) {
                cached
            } else {
                let found = tree_cache.has_conflict(&change.tree).unwrap_or(false);
                conflict_by_tree.insert(change.tree.clone(), found);
                found
            };
            conflict_by_rev.insert(id.clone(), has_conflict);
        }
        let working_copy = view.map(|v| &v.working_copy);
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
        if !query.no_graph {
            for (name, rev) in self.ensure_git_metadata()?.mapping.remote_branches() {
                remote_map.entry(rev).or_default().push(escape(&name));
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        if matches!(query.format, LogFormat::Dot | LogFormat::Mermaid) {
            let mut export_nodes = Vec::with_capacity(ordered.len());
            for id in ordered {
                let Some(change) = changes.get(id) else {
                    continue;
                };
                let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
                let is_wc = working_copy == Some(id);
                let is_agent = self.idx.creator(id).is_some_and(|op| op.run.is_some());
                let kind = classify_node(is_wc, has_conflict, is_agent);
                let branches = branch_map.get(id).cloned().unwrap_or_default();
                let parents = effective_parents.get(id).map_or_else(Vec::new, |ps| {
                    ps.iter()
                        .filter(|p| displayed_set.contains(*p))
                        .cloned()
                        .collect()
                });
                export_nodes.push(ExportNode {
                    id: id.clone(),
                    parents,
                    change_prefix: prefix(&change.id.render(), CHANGE_PREFIX).to_owned(),
                    rev_prefix: hex_prefix(id.digest(), HEX_PREFIX),
                    description: escape(&change.description),
                    branches,
                    kind,
                    has_conflict,
                });
            }
            return Ok(match query.format {
                LogFormat::Dot => log_export::render_dot(&export_nodes),
                LogFormat::Mermaid => log_export::render_mermaid(&export_nodes),
                LogFormat::Text => String::new(),
            });
        }

        if query.no_graph {
            let mut out = String::new();
            for id in ordered {
                let Some(change) = changes.get(id) else {
                    continue;
                };
                let is_wc = working_copy == Some(id);
                if let Some(template) = query.template {
                    let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
                    let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
                    let row = self.render_template(template, id, change, branches, tags, is_wc)?;
                    let _ = writeln!(out, "{row}");
                } else {
                    let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
                    let marker = if is_wc { '@' } else { ' ' };
                    let row =
                        self.revision_row_with_branches(id, change, &[], &[], &[], has_conflict)?;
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
            let is_agent = self.idx.creator(id).is_some_and(|op| op.run.is_some());
            let kind = classify_node(is_wc, has_conflict, is_agent);
            let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
            let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
            let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
            let row = match query.template {
                Some(template) => {
                    self.render_template(template, id, change, branches, tags, is_wc)?
                }
                None => self.revision_row_with_branches(
                    id,
                    change,
                    branches,
                    remotes,
                    tags,
                    has_conflict,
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

    /// Matching Operations, newest first (or oldest first with `--reverse`),
    /// at most `query.limit`.
    fn operations(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let mut tree_cache = TreeCache::new(self.repo.store());
        let mut rows: Vec<String> = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if rows.len() >= query.limit {
                break;
            }
            let op_type_label = type_name(op.op_type);
            if let Some(ref want) = want_op_type {
                if normalize_op_type(&op_type_label) != *want {
                    continue;
                }
            }
            let time = self.time(op);
            if let Some(since) = query.since_ms {
                if time < since {
                    continue;
                }
            }
            if let Some(until) = query.until_ms {
                if time > until {
                    continue;
                }
            }
            let signer = self.signer(op);
            if let Some(ref needle) = author_needle {
                let signer_matches = signer.to_lowercase().contains(needle);
                let run_matches = op
                    .run
                    .as_ref()
                    .is_some_and(|run| hex::encode(run).contains(needle));
                if !signer_matches && !run_matches {
                    continue;
                }
            }
            let detail = if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                self.ensure_git_metadata()?
                    .git_operations
                    .get(&op.position)
                    .map_or_else(String::new, |info| {
                        format!("  {}", render_git_operation(op.op_type, info))
                    })
            } else {
                let created: &[ObjectId] = if !op.created.is_empty() {
                    op.created.as_slice()
                } else {
                    self.details
                        .get(op.position)
                        .and_then(|d| d.outputs.get(1..))
                        .unwrap_or(&[])
                };
                render_local_operation(self.repo, &mut tree_cache, created)
                    .map_or_else(String::new, |summary| format!("  {summary}"))
            };
            let undone = if op.undone { "  (undone)" } else { "" };
            rows.push(format!(
                "{}  {}  {:<10}  {}{}{}",
                hex_prefix(op.op_id.digest(), HEX_PREFIX),
                format_time(time),
                op_type_label,
                signer,
                detail,
                undone
            ));
        }
        if query.reverse {
            rows.reverse();
        }
        let mut out = String::new();
        for row in rows {
            let _ = writeln!(out, "{row}");
        }
        Ok(out)
    }

    /// `<Change_ID prefix> <Revision prefix> <time> <signer>[ [tag]]  <description>`
    /// for a Revision.
    pub(crate) fn revision_row(
        &mut self,
        id: &ObjectId,
        change: &Change,
    ) -> Result<String, CliError> {
        self.revision_row_with_branches(id, change, &[], &[], &[], false)
    }

    /// Formats a revision row with optional escaped branch, remote-tracking,
    /// and tag decorations, plus an optional conflict badge.
    fn revision_row_with_branches(
        &mut self,
        id: &ObjectId,
        change: &Change,
        branches: &[String],
        remotes: &[String],
        tags: &[String],
        has_conflict: bool,
    ) -> Result<String, CliError> {
        let (time, signer, tag) = self.revision_origin(id, change);
        let git_meta = self.ensure_git_metadata()?;
        let git = git_meta
            .mapping
            .git_for_revision(id)
            .map_or_else(String::new, |git| {
                format!(" git:{}", hex_prefix(git.bytes(), HEX_PREFIX))
            });
        let conflict_badge = if has_conflict { " [conflict]" } else { "" };
        let branch_badge = if branches.is_empty() {
            String::new()
        } else {
            format!(" [{}]", branches.join(", "))
        };
        let remote_badge = if remotes.is_empty() {
            String::new()
        } else {
            format!(" [{}]", remotes.join(", "))
        };
        let tag_badge = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };
        let mut row = format!(
            "{} {}{} {} {}{}{}{}{}{}",
            prefix(&change.id.render(), CHANGE_PREFIX),
            hex_prefix(id.digest(), HEX_PREFIX),
            git,
            format_time(time),
            signer,
            tag,
            conflict_badge,
            branch_badge,
            remote_badge,
            tag_badge,
        );
        if let Some(identity) = git_meta.observed.get(id) {
            row.push_str("  git author ");
            row.push_str(&escape(&identity.author));
            row.push_str(" (unverified); git committer ");
            row.push_str(&escape(&identity.committer));
            row.push_str(" (unverified)");
        }
        // Nothing follows an empty description, so no line ends in spaces
        // that could be mistaken for part of one.
        if !change.description.is_empty() {
            row.push_str("  ");
            row.push_str(&escape(&change.description));
        }
        Ok(row)
    }

    /// The signer label of a Revision (without needing its `Change` object).
    fn revision_signer(&mut self, id: &ObjectId) -> String {
        match self.idx.creator(id) {
            Some(op) => self.signer(op),
            None => "unknown signer".to_owned(),
        }
    }

    /// Renders a revision using a parsed [`LogTemplate`], escaping all
    /// untrusted revision fields with [`crate::display::escape`].
    fn render_template(
        &mut self,
        template: &LogTemplate,
        id: &ObjectId,
        change: &Change,
        branches: &[String],
        tags: &[String],
        is_working_copy: bool,
    ) -> Result<String, CliError> {
        let (time, signer, raw_tag) = self.revision_origin(id, change);
        let change_full = change.id.render();
        let rev_full = hex::encode(id.digest());
        let mut out = String::new();
        for segment in template.segments() {
            match segment {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Placeholder(placeholder) => match placeholder {
                    LogPlaceholder::ChangeId => out.push_str(&change_full),
                    LogPlaceholder::ChangeIdShort => {
                        out.push_str(prefix(&change_full, CHANGE_PREFIX));
                    }
                    LogPlaceholder::Revision => out.push_str(&rev_full),
                    LogPlaceholder::RevisionShort => {
                        out.push_str(prefix(&rev_full, HEX_PREFIX));
                    }
                    LogPlaceholder::Time => out.push_str(&format_time(time)),
                    LogPlaceholder::Signer => out.push_str(&escape(signer.as_bytes())),
                    LogPlaceholder::Description => out.push_str(&escape(&change.description)),
                    LogPlaceholder::Branches => out.push_str(&branches.join(", ")),
                    LogPlaceholder::Tags => out.push_str(&tags.join(", ")),
                    LogPlaceholder::Git => {
                        if let Some(git) = self.ensure_git_metadata()?.mapping.git_for_revision(id)
                        {
                            out.push_str(&hex_prefix(git.bytes(), HEX_PREFIX));
                        }
                    }
                    LogPlaceholder::GitAuthor => {
                        if let Some(identity) = self.ensure_git_metadata()?.observed.get(id) {
                            out.push_str(&escape(&identity.author));
                        }
                    }
                    LogPlaceholder::GitCommitter => {
                        if let Some(identity) = self.ensure_git_metadata()?.observed.get(id) {
                            out.push_str(&escape(&identity.committer));
                        }
                    }
                    LogPlaceholder::OpTag => {
                        let trimmed = raw_tag.trim().trim_matches(['[', ']']);
                        out.push_str(trimmed);
                    }
                    LogPlaceholder::WorkingCopy => {
                        if is_working_copy {
                            out.push('@');
                        }
                    }
                },
            }
        }
        Ok(out)
    }

    /// The time, signer and tag of a Revision: its own time, and the signer
    /// of the Operation that created it. The tag names a rescue or run closed
    /// Operation.
    pub(crate) fn revision_origin(
        &mut self,
        id: &ObjectId,
        change: &Change,
    ) -> (u64, String, &'static str) {
        let Some(op) = self.idx.creator(id) else {
            return (change.time, "unknown signer".to_owned(), "");
        };
        let tag = match op.op_type {
            op_type::RESCUE => " [rescue]",
            op_type::RUN_CLOSED => " [run closed]",
            _ => "",
        };
        (change.time, self.signer(op), tag)
    }

    /// An Operation's signer as listings show it (Requirement 15.2).
    pub(crate) fn signer(&mut self, op: &IndexedOp) -> String {
        if let Some(run) = &op.run {
            let run_prefix = hex_prefix(run, RUN_PREFIX);
            return match self.workload(op, run) {
                Some(workload) => format!("agent {run_prefix} {}", escape(&workload)),
                None => format!("agent {run_prefix} (workload unknown)"),
            };
        }
        let key = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
        if self.you.as_ref() == Some(&op.signer) {
            format!("you {key}")
        } else {
            format!("other device {key}")
        }
    }

    /// The workload ID of the Delegation `op` names, read from the run's
    /// `delegation` file, if that file is the one `op` names.
    fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
        if let Some(known) = self.workloads.get(run) {
            return known.clone();
        }
        let named = self
            .details
            .get(op.position)
            .and_then(|d| d.delegation.as_ref());
        let found = named.and_then(|named| read_workload(self.repo, run, named));
        self.workloads.insert(run.to_vec(), found.clone());
        found
    }

    /// An Operation's client time.
    pub(crate) fn time(&self, op: &IndexedOp) -> u64 {
        self.details.get(op.position).map_or(0, |d| d.time)
    }

    /// The current View, or `None` when the log is empty.
    pub(crate) fn view(&self) -> Result<Option<View>, CliError> {
        let Some(id) = self.idx.current_view() else {
            return Ok(None);
        };
        let bytes = self.store.get(id)?;
        Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
    }

    /// The Change stored at `id`.
    pub(crate) fn change(&self, id: &ObjectId) -> Result<Change, CliError> {
        let bytes = self.store.get(id)?;
        Ok(Change::decode(&bytes).map_err(KernelError::from)?)
    }
}

/// Replays recorded Git sync operations once to populate mapping, observed
/// identities, and per-operation summaries.
fn load_git_metadata(
    repo: &Repo,
    store: &impl ObjectStore,
    idx: &OpIndex,
) -> Result<GitMetadata, CliError> {
    let git_op_positions: Vec<usize> = idx
        .ops()
        .iter()
        .filter(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|op| op.position)
        .collect();
    if git_op_positions.len() != idx.git_syncs().len() {
        return Err(CliError::GitData(
            "git sync operation has no Git_Sync_Record output",
        ));
    }
    let mut observed = HashMap::new();
    let mut git_operations = HashMap::new();
    let mapping = mapping::load_single_pass_with_store(
        repo,
        store,
        idx,
        |sync_index, previous, sync| {
            let position = *git_op_positions.get(sync_index).ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
            git_operations.insert(
                position,
                GitOperationInfo {
                    commits: sync.commits.len(),
                    refs_since_previous_sync: changed_git_refs(previous, sync),
                },
            );
            Ok(())
        },
        |sync, _commit_id, commit| {
            if commit.origin == Origin::Observed {
                let parsed =
                    parse_commit_body(sync.format, &commit.body).map_err(KernelError::from)?;
                observed
                    .entry(commit.revision.clone())
                    .or_insert(ObservedIdentity {
                        author: parsed.author.to_vec(),
                        committer: parsed.committer.to_vec(),
                    });
            }
            Ok(())
        },
    )?;
    Ok(GitMetadata {
        mapping,
        observed,
        git_operations,
    })
}

/// Ensures `id` is decoded and stored in `changes` using at most one store read.
fn ensure_change_cached(
    store: &impl ObjectStore,
    id: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<(), CliError> {
    if !changes.contains_key(id) {
        let bytes = store.get(id)?;
        let change = Change::decode(&bytes).map_err(KernelError::from)?;
        changes.insert(id.clone(), change);
    }
    Ok(())
}

/// Whether `id` changed at least one path in `paths` relative to every parent.
fn matches_paths(
    repo: &Repo,
    store: &impl ObjectStore,
    id: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    changes: &mut HashMap<ObjectId, Change>,
    path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<bool, CliError> {
    let Some((tree, parents)) = changes
        .get(id)
        .map(|change| (change.tree.clone(), change.parents.clone()))
    else {
        return Ok(false);
    };
    let here = cached_lookup_paths(repo, &tree, paths, path_cache)?;
    if parents.is_empty() {
        return Ok(here.iter().any(Option::is_some));
    }
    for parent_id in &parents {
        ensure_change_cached(store, parent_id, changes)?;
        let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
            continue;
        };
        let before = cached_lookup_paths(repo, &parent_tree, paths, path_cache)?;
        if !here.iter().zip(&before).any(|(h, b)| h != b) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Looks up every requested path in `root`, caching results by tree ID.
fn cached_lookup_paths(
    repo: &Repo,
    root: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<Vec<TreeEntry>, CliError> {
    if let Some(entries) = cache.get(root) {
        return Ok(entries.clone());
    }
    let entries: Vec<TreeEntry> = paths
        .iter()
        .map(|names| tree_path::lookup(repo, root, names))
        .collect::<Result<_, _>>()?;
    cache.insert(root.clone(), entries.clone());
    Ok(entries)
}

impl<S: ObjectStore> RevsetContext for Listing<'_, S> {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        let signer = self.revision_signer(id);
        let mut fields = vec![signer];
        if let Some(identity) = self.ensure_git_metadata()?.observed.get(id) {
            fields.push(escape(&identity.author));
        }
        Ok(fields)
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(false);
        };
        Ok(op.run.is_none() && self.you.as_ref() == Some(&op.signer))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(None);
        };
        let Some(run) = op.run.clone() else {
            return Ok(None);
        };
        let mut fields = vec![hex::encode(&run), self.signer(op)];
        if let Some(workload) = self.workload(op, &run) {
            fields.push(escape(&workload));
        }
        Ok(Some(fields))
    }
}

fn normalize_op_type(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Copy)]
enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Conflicted,
}

impl ChangeStatus {
    fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Modified => 'M',
            Self::Deleted => 'D',
            Self::Conflicted => 'C',
        }
    }
}

enum StatCounts {
    Text { insertions: usize, deletions: usize },
    Binary,
}

fn cached_flatten_tree(
    repo: &Repo,
    tree_id: &ObjectId,
    cache: &mut HashMap<ObjectId, BTreeMap<Vec<u8>, Entry>>,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    if let Some(flat) = cache.get(tree_id) {
        return Ok(flat.clone());
    }
    let bytes = repo.store().get(tree_id)?;
    let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    tree::flatten(repo.store(), &tree, &mut flat, None, EmptyDirs::Omit)?;
    cache.insert(tree_id.clone(), flat.clone());
    Ok(flat)
}

fn read_text_lines(repo: &Repo, entry: Option<&Entry>) -> Result<Option<Vec<Vec<u8>>>, CliError> {
    let Some(entry) = entry else {
        return Ok(Some(Vec::new()));
    };
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return Ok(None);
    }
    let bytes = read_file(repo.store(), &entry.target)?;
    if bytes.len() > MAX_STAT_BLOB_BYTES
        || bytes.contains(&0)
        || std::str::from_utf8(&bytes).is_err()
    {
        return Ok(None);
    }
    if bytes.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let lines = bytes
        .split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    Ok(Some(lines))
}

fn compute_stat_counts(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Result<StatCounts, CliError> {
    let Some(old_lines) = read_text_lines(repo, before)? else {
        return Ok(StatCounts::Binary);
    };
    let Some(new_lines) = read_text_lines(repo, after)? else {
        return Ok(StatCounts::Binary);
    };
    let old_refs: Vec<&[u8]> = old_lines.iter().map(Vec::as_slice).collect();
    let new_refs: Vec<&[u8]> = new_lines.iter().map(Vec::as_slice).collect();
    let matched = file_diff::match_lines(&old_refs, &new_refs).len();
    let deletions = old_refs.len().saturating_sub(matched);
    let insertions = new_refs.len().saturating_sub(matched);
    Ok(StatCounts::Text {
        insertions,
        deletions,
    })
}

fn format_stat_bar(insertions: usize, deletions: usize) -> String {
    let total = insertions.saturating_add(deletions);
    if total == 0 {
        return String::new();
    }
    let (plus_count, minus_count) = if total <= MAX_STAT_BAR_WIDTH {
        (insertions, deletions)
    } else {
        let mut plus = insertions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        let mut minus = deletions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        if insertions > 0 && plus == 0 {
            plus = 1;
            minus = minus.saturating_sub(1);
        }
        if deletions > 0 && minus == 0 {
            minus = 1;
            plus = plus.saturating_sub(1);
        }
        (plus, minus)
    };
    let mut bar = String::with_capacity(plus_count.saturating_add(minus_count));
    for _ in 0..plus_count {
        bar.push('+');
    }
    for _ in 0..minus_count {
        bar.push('-');
    }
    bar
}

/// Computes read-only `--name-status` and/or `--stat` summary lines for `change`,
/// comparing against its first parent (or an empty tree for root revisions).
fn revision_file_details(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    flat_cache: &mut HashMap<ObjectId, BTreeMap<Vec<u8>, Entry>>,
    show_name_status: bool,
    show_stat: bool,
) -> Result<Vec<String>, CliError> {
    let before = if let Some(parent_id) = change.parents.first() {
        let parent_tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = repo.store().get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if parent_tree == change.tree {
            return Ok(Vec::new());
        }
        cached_flatten_tree(repo, &parent_tree, flat_cache)?
    } else {
        BTreeMap::new()
    };

    let after = cached_flatten_tree(repo, &change.tree, flat_cache)?;
    let all_paths: BTreeSet<&[u8]> = before
        .keys()
        .chain(after.keys())
        .map(Vec::as_slice)
        .collect();

    struct ChangedFile<'a> {
        path: &'a [u8],
        status: ChangeStatus,
        before: Option<&'a Entry>,
        after: Option<&'a Entry>,
    }

    let mut changed: Vec<ChangedFile<'_>> = Vec::new();
    for path in all_paths {
        let b = before.get(path);
        let a = after.get(path);
        if b == a {
            continue;
        }
        let status = match (b, a) {
            (None, Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (None, Some(_)) => ChangeStatus::Added,
            (Some(_), None) => ChangeStatus::Deleted,
            (Some(_), Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (Some(_), Some(_)) => ChangeStatus::Modified,
            (None, None) => continue,
        };
        changed.push(ChangedFile {
            path,
            status,
            before: b,
            after: a,
        });
    }

    if changed.is_empty() {
        return Ok(Vec::new());
    }

    let mut lines = Vec::new();
    if show_name_status {
        for item in &changed {
            lines.push(format!("{} {}", item.status.code(), escape(item.path)));
        }
    }

    if show_stat {
        let mut entries_stat: Vec<(String, StatCounts)> = Vec::with_capacity(changed.len());
        let mut max_name_len = 0usize;
        let mut total_ins = 0usize;
        let mut total_del = 0usize;
        for item in &changed {
            let escaped = escape(item.path);
            max_name_len = max_name_len.max(escaped.len()).min(60);
            let counts = compute_stat_counts(repo, item.before, item.after)?;
            if let StatCounts::Text {
                insertions,
                deletions,
            } = counts
            {
                total_ins = total_ins.saturating_add(insertions);
                total_del = total_del.saturating_add(deletions);
            }
            entries_stat.push((escaped, counts));
        }
        for (escaped, counts) in entries_stat {
            match counts {
                StatCounts::Text {
                    insertions,
                    deletions,
                } => {
                    let total = insertions.saturating_add(deletions);
                    let bar = format_stat_bar(insertions, deletions);
                    if bar.is_empty() {
                        lines.push(format!("{escaped:<max_name_len$} | {total}"));
                    } else {
                        lines.push(format!("{escaped:<max_name_len$} | {total} {bar}"));
                    }
                }
                StatCounts::Binary => {
                    lines.push(format!("{escaped:<max_name_len$} | Bin"));
                }
            }
        }
        let file_count = changed.len();
        let file_word = if file_count == 1 { "file" } else { "files" };
        let ins_word = if total_ins == 1 {
            "insertion"
        } else {
            "insertions"
        };
        let del_word = if total_del == 1 {
            "deletion"
        } else {
            "deletions"
        };
        lines.push(format!(
            "{file_count} {file_word} changed, {total_ins} {ins_word}(+), {total_del} {del_word}(-)"
        ));
    }

    Ok(lines)
}

/// The refs whose state differs between the previous Git sync and `current`.
/// `HEAD` is included as a Managed_Ref. Without a previous sync, everything
/// the first record holds changed from nothing. Records hold every live ref,
/// so this is not limited to refs the Operation itself updated.
fn changed_git_refs(previous: Option<&GitSyncRecord>, current: &GitSyncRecord) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], _> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], _> = current
        .refs()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut refs: Vec<Vec<u8>> = after
        .iter()
        .filter(|(name, id)| before.get(*name) != Some(*id))
        .map(|(name, _)| (*name).to_vec())
        .chain(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (*name).to_vec()),
        )
        .collect();
    refs.sort();
    if previous.is_none_or(|sync| sync.head != current.head) {
        let mut out = vec![b"HEAD".to_vec()];
        out.extend(refs);
        out
    } else {
        refs
    }
}

fn classify_node(is_working_copy: bool, has_conflict: bool, is_agent: bool) -> NodeKind {
    if is_working_copy {
        NodeKind::WorkingCopy
    } else if has_conflict {
        NodeKind::Conflicted
    } else if is_agent {
        NodeKind::Agent
    } else {
        NodeKind::Regular
    }
}

/// Formats affected revision details for a non-Git operation:
/// `<Change_ID prefix> <Revision prefix> (<N> file(s))[ <escaped description>]`.
fn render_local_operation(
    repo: &Repo,
    tree_cache: &mut TreeCache<'_>,
    created: &[ObjectId],
) -> Option<String> {
    let primary_id = created.first()?;
    let bytes = repo.store().get(primary_id).ok()?;
    let change = Change::decode(&bytes).ok()?;
    let rendered_id = change.id.render();
    let change_prefix = prefix(&rendered_id, CHANGE_PREFIX);
    let rev_prefix = hex_prefix(primary_id.digest(), HEX_PREFIX);

    let file_count = if let Some(parent_id) = change.parents.first() {
        repo.store()
            .get(parent_id)
            .ok()
            .and_then(|parent_bytes| Change::decode(&parent_bytes).ok())
            .and_then(|parent| tree_cache.diff_trees(&parent.tree, &change.tree).ok())
            .map(|diff| diff.len())
    } else {
        tree_cache.leaf_count(&change.tree).ok()
    };

    let mut summary = format!("{change_prefix} {rev_prefix}");
    if let Some(count) = file_count {
        let word = if count == 1 { "file" } else { "files" };
        let _ = write!(summary, " ({count} {word})");
    }
    if !change.description.is_empty() {
        summary.push(' ');
        summary.push_str(&escape(&change.description));
    }
    Some(summary)
}

fn render_git_operation(op_type_value: u64, info: &GitOperationInfo) -> String {
    let verb = if op_type_value == op_type::GIT_IMPORT {
        "imported"
    } else {
        "exported"
    };
    let commits = if info.commits == 1 {
        "commit"
    } else {
        "commits"
    };
    let refs = if info.refs_since_previous_sync.is_empty() {
        "none".to_owned()
    } else {
        info.refs_since_previous_sync
            .iter()
            .map(|name| escape(name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} {} {}; ref changes since previous sync: {}",
        verb, info.commits, commits, refs
    )
}

/// The workload ID in `.sor/runs/<run>/delegation`, only if its Entry_ID is
/// `named`, the Delegation the Operation says it ran under.
pub(crate) fn read_workload(repo: &Repo, run: &[u8], named: &[u8]) -> Option<Vec<u8>> {
    let run: [u8; 16] = run.try_into().ok()?;
    let mut bytes = Vec::new();
    File::open(delegation_path(repo, &run))
        .ok()?
        .take(MAX_DELEGATION_FILE_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_DELEGATION_FILE_LEN {
        return None;
    }
    let signed = StoredRecord::decode(&bytes)
        .ok()?
        .to_signed::<DelegationRecord>()
        .ok()?;
    if signed.entry_id(repo.config().hash) != named {
        return None;
    }
    Some(signed.decode_record().ok()?.workload)
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC), or `ms:<n>` when it is past the year 9999.
pub(crate) fn format_time(ms: u64) -> String {
    civil(ms).unwrap_or_else(|| format!("ms:{ms}"))
}

/// The proleptic Gregorian date and time of `ms`, by Howard Hinnant's
/// days-to-civil algorithm, with checked arithmetic throughout.
fn civil(ms: u64) -> Option<String> {
    let secs = ms.checked_div(1000)?;
    let days = secs.checked_div(86_400)?;
    let in_day = secs.checked_rem(86_400)?;
    let hour = in_day.checked_div(3600)?;
    let minute = in_day.checked_rem(3600)?.checked_div(60)?;
    let second = in_day.checked_rem(60)?;

    // Days from 0000-03-01.
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let day_of_era = z.checked_rem(146_097)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era.checked_div(1460)?)?
        .checked_add(day_of_era.checked_div(36_524)?)?
        .checked_sub(day_of_era.checked_div(146_096)?)?
        .checked_div(365)?;
    let day_of_year = day_of_era.checked_sub(
        year_of_era
            .checked_mul(365)?
            .checked_add(year_of_era.checked_div(4)?)?
            .checked_sub(year_of_era.checked_div(100)?)?,
    )?;
    let mp = day_of_year
        .checked_mul(5)?
        .checked_add(2)?
        .checked_div(153)?;
    let day = day_of_year
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let month = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let mut year = year_of_era.checked_add(era.checked_mul(400)?)?;
    if month <= 2 {
        year = year.checked_add(1)?;
    }
    if year > 9999 {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "log_git_tests.rs"]
mod git_tests;
