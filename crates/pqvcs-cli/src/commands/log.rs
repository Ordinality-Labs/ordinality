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

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_git::git::mapping::{self, Mapping};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitSyncRecord, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore, KeyStoreError};

use super::file_diff;
#[cfg(test)]
use super::log_graph::GraphStyle;
use super::log_graph::{self, GraphNode, RenderOptions};
use super::tree_path::{self, TreeEntry};
use super::RunContext;
use crate::diff_search::DiffFilter;
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::json;
use crate::keys::delegation_path;
use crate::ops::{IndexedOp, OpIndex};
use crate::prefs::{LayeredPreferences, LogPlaceholder, LogTemplate, PrefKey, TemplateSegment};
use crate::repo::{LockMode, Repo};
use crate::revset::{self, DateBound, RevsetContext};
use crate::term::{
    format_timestamp, format_utc_time, print_direct, print_paged as term_print_paged,
    shortest_unique_prefixes, Presentation, Style, MIN_UNIQUE_PREFIX,
};
use crate::trust::TrustStore;
use crate::wc::merge::split_lines;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

mod format;
mod topo;

use format::{
    classify_node, collect_conflicts, empty_format_output, format_stat_bar, load_git_operations,
    normalize_op_type, render_export_format, render_local_operation, resolve_render_options,
    CachedReadStore, ExportInput, ObservedIdentity,
};
pub(super) use format::{render_git_operation, GitOperationInfo};
pub use format::{GraphStyleArg, LogFormat};

use topo::{
    find_effective_parents, find_effective_parents_within_explored, make_topo_key,
    topo_sort_revisions, TopoKey,
};

pub(crate) use crate::term::{CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;
/// Largest blob read for line-level `--stat` diffing before reporting `Bin`.
const MAX_STAT_BLOB_BYTES: usize = 1024 * 1024;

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
        conflicts_with = "ops"
    )]
    pub graph_style: GraphStyleArg,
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
    /// Show unified diff patches for each listed revision.
    #[arg(short = 'p', long = "patch", conflicts_with = "ops")]
    pub patch: bool,
    /// Reverse output order (oldest first).
    #[arg(long)]
    pub reverse: bool,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of human-readable text.
    #[arg(long, conflicts_with_all = ["template", "graph_style"])]
    pub json: bool,
    /// Show only revisions where at least one of these paths changed.
    #[arg(value_name = "PATH", conflicts_with = "ops")]
    pub paths: Vec<PathBuf>,
}

/// Payload schema identifier for `ord log --json`.
pub const LOG_JSON_SCHEMA: &str = "pqvcs/log/v1";

/// Lists Revisions or Operations (Requirements 15.1 to 15.3).
pub fn log(args: &LogArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.json && args.format != LogFormat::Text {
        return Err(
            KernelError::InvalidParams("--json cannot be combined with non-text --format").into(),
        );
    }
    let diff_filter = DiffFilter::compile(args.pickaxe.as_deref(), args.diff_regex.as_deref())?;
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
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
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mut listing =
        Listing::open_with_presentation(&repo, &idx, warn_unreadable_key, ctx.presentation())?;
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
        if args.json {
            listing.operations_json(&query)?
        } else {
            listing.operations(&query)?
        }
    } else {
        let is_terminal = io::stdout().is_terminal();
        let no_color_unset = crate::env::var_os("NO_COLOR").is_none();
        let render_options = resolve_render_options(
            args.graph_style,
            ctx.presentation().color,
            is_terminal,
            no_color_unset,
        );
        let configured_revset = prefs
            .configured_get(&PrefKey::LogDefaultRevset)
            .map(|(v, _)| v.to_owned());
        let effective_revision = match args.revision.as_deref() {
            Some(rev) => Some(rev),
            None if !args.all => configured_revset.as_deref(),
            None => None,
        };
        let template = if args.json {
            None
        } else {
            let configured_template = prefs
                .configured_get(&PrefKey::LogTemplate)
                .map(|(v, _)| v.to_owned());
            match args.template.as_deref().or(configured_template.as_deref()) {
                Some(raw) => Some(LogTemplate::parse(raw)?),
                None => None,
            }
        };
        let query = RevisionQuery {
            limit,
            revision: effective_revision,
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
            reverse: args.reverse,
            json: args.json,
            paths: &paths,
        };
        listing.revisions(&query)?
    };
    print_paged(&text, ctx)
}

struct RevisionQuery<'a> {
    limit: usize,
    revision: Option<&'a str>,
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
        op_type::OP_RESTORE => "op restore",
        op_type::UNDO_SELECTIVE => "undo selective",
        other => return format!("type {other}"),
    }
    .to_owned()
}

/// Escaped branch, remote-tracking, tag, and conflict badges attached to a revision row.
#[derive(Default, Clone, Copy)]
pub(crate) struct RowDecorations<'a> {
    pub(crate) branches: &'a [String],
    pub(crate) remotes: &'a [String],
    pub(crate) tags: &'a [String],
    pub(crate) has_conflict: bool,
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

/// Writes `text` directly to standard output. A closed pipe (`ord log | head`)
/// ends the output quietly.
pub(crate) fn print(text: &str) -> Result<(), CliError> {
    print_direct(text)
}

/// Writes `text` through a pager when enabled by `ctx.presentation()`, falling
/// back cleanly to direct standard output.
pub(crate) fn print_paged(text: &str, ctx: &RunContext) -> Result<(), CliError> {
    term_print_paged(text, ctx.presentation())
}

pub(crate) fn io_err(path: PathBuf, source: io::Error) -> CliError {
    CliError::Io { path, source }
}

struct OperationDetails {
    time: u64,
    delegation: Option<Vec<u8>>,
    outputs: Vec<ObjectId>,
}

/// A repository opened for listing: the replayed Operation_Log, plus what
/// the index doesn't keep (each Operation's time, Delegation and outputs).
pub(crate) struct Listing<'a, S: ObjectStore = FsStore> {
    repo: &'a Repo,
    store: &'a S,
    idx: &'a OpIndex,
    /// This computer's Device_Key, when it has one.
    you: Option<KeyId>,
    /// Merged user-global and repo-local signer labels and trust state.
    trust: TrustStore,
    /// Per Operation position: its client time, Delegation's Entry_ID and outputs.
    details: Vec<OperationDetails>,
    /// Workload IDs by Run_ID, `None` when the run's Delegation can't vouch
    /// for one.
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// Lazily loaded Git correspondence (reusing `.ord/git/mapping-cache`).
    git_mapping: Option<Mapping>,
    /// Decoded `GitSyncRecord` objects cached by `sync_id` for lazy identity lookups.
    git_sync_records: HashMap<ObjectId, GitSyncRecord>,
    /// Lazily resolved Git author and committer claims per revision.
    observed_identities: HashMap<ObjectId, Option<ObservedIdentity>>,
    /// Lazily loaded Git import/export summaries by Operation position.
    git_operations: Option<HashMap<usize, GitOperationInfo>>,
    /// Read-through cache of Git objects read by this listing so cold-cache
    /// fallbacks and lazy lookups never read the same object twice.
    git_object_cache: HashMap<ObjectId, Vec<u8>>,
    /// Terminal presentation settings (color, pager, timestamp format).
    presentation: Presentation,
    /// Reference timestamp in milliseconds since Unix epoch for relative times.
    now_ms: u64,
}

impl<'a> Listing<'a, FsStore> {
    /// Reads each Operation's time and Delegation from the index's replay;
    /// `find_you` supplies the Device_Key's Key_ID. Uses plain UTC presentation.
    pub(crate) fn open(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        Self::open_with_store(repo, repo.store(), idx, find_you)
    }

    /// Emits matching operations as a minified `ordinality.cli.v1` JSON envelope
    /// with payload schema `pqvcs/log/v1` (`mode: "operations"`).
    fn operations_json(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let mut matched: Vec<usize> = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if matched.len() >= query.limit {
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
            matched.push(op.position);
        }
        if query.reverse {
            matched.reverse();
        }
        let capacity = 160usize.saturating_add(matched.len().saturating_mul(512));
        json::try_success_stream("log", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "operations");
                data.field_array("operations", |arr| -> Result<(), CliError> {
                    for pos in matched {
                        let Some(op) = self.idx.ops().get(pos) else {
                            continue;
                        };
                        arr.object(|item| super::op::write_op_metadata_fields(item, self, op))?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// Reads each Operation's time and Delegation from the index's replay with
    /// explicit terminal presentation settings.
    pub(crate) fn open_with_presentation(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
        presentation: Presentation,
    ) -> Result<Self, CliError> {
        Self::open_with_store_and_presentation(repo, repo.store(), idx, find_you, presentation)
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
        Self::open_with_store_and_presentation(repo, store, idx, find_you, Presentation::plain())
    }

    /// Opens a listing backed by `store` with explicit terminal presentation
    /// settings without eagerly reading Git objects.
    pub(crate) fn open_with_store_and_presentation(
        repo: &'a Repo,
        store: &'a S,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
        presentation: Presentation,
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
        let trust = TrustStore::load_merged_or_warn(repo);
        Ok(Self {
            repo,
            store,
            idx,
            you: find_you(repo),
            trust,
            details,
            workloads: HashMap::new(),
            git_mapping: None,
            git_sync_records: HashMap::new(),
            observed_identities: HashMap::new(),
            git_operations: None,
            git_object_cache: HashMap::new(),
            presentation,
            now_ms: SystemClock.now(),
        })
    }

    /// The resolved terminal presentation settings for this listing.
    pub(crate) fn presentation(&self) -> Presentation {
        self.presentation
    }

    fn get_git_object(&mut self, id: &ObjectId) -> Result<Vec<u8>, CliError> {
        if let Some(bytes) = self.git_object_cache.get(id) {
            return Ok(bytes.clone());
        }
        let bytes = self.store.get(id)?;
        self.git_object_cache.insert(id.clone(), bytes.clone());
        Ok(bytes)
    }

    /// Loads the Git revision-to-commit mapping read-only, reusing
    /// `.ord/git/mapping-cache` in O(1) when current.
    fn ensure_git_mapping(&mut self) -> Result<&Mapping, CliError> {
        if self.git_mapping.is_none() {
            let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
            let loaded = mapping::load_read_only_with_store(self.repo, &cached_store, self.idx)?;
            self.git_mapping = Some(loaded);
        }
        self.git_mapping
            .as_ref()
            .ok_or(CliError::GitData("git mapping not loaded"))
    }

    /// Resolves unverified Git author and committer claims lazily for `id`
    /// using its creating `GIT_IMPORT` operation and positional `GitCommitRecord`.
    fn observed_identity(&mut self, id: &ObjectId) -> Result<Option<&ObservedIdentity>, CliError> {
        if self.observed_identities.contains_key(id) {
            return Ok(self.observed_identities.get(id).and_then(Option::as_ref));
        }
        let Some(op) = self.idx.creator(id) else {
            self.observed_identities.insert(id.clone(), None);
            return Ok(None);
        };
        if op.op_type != op_type::GIT_IMPORT {
            self.observed_identities.insert(id.clone(), None);
            return Ok(None);
        }
        let sync_id = self
            .details
            .get(op.position)
            .and_then(|d| d.outputs.get(1))
            .cloned()
            .ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
        if !self.git_sync_records.contains_key(&sync_id) {
            let bytes = self.get_git_object(&sync_id)?;
            let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
            self.git_sync_records.insert(sync_id.clone(), sync);
        }
        let (sync_format, commit_id) = {
            let sync = self
                .git_sync_records
                .get(&sync_id)
                .ok_or(CliError::GitData("git sync record not loaded"))?;
            if sync.revisions.len() != sync.commits.len() {
                return Err(CliError::GitData(
                    "git import sync record revisions do not match its commits in order",
                ));
            }
            let Some(pos) = sync.revisions.iter().position(|rev| rev == id) else {
                self.observed_identities.insert(id.clone(), None);
                return Ok(None);
            };
            let commit_id = sync.commits.get(pos).cloned().ok_or(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ))?;
            (sync.format, commit_id)
        };
        let commit_bytes = self.get_git_object(&commit_id)?;
        let commit = GitCommitRecord::decode(&commit_bytes).map_err(KernelError::from)?;
        if &commit.revision != id {
            return Err(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ));
        }
        let identity = if commit.origin == Origin::Observed {
            let parsed = parse_commit_body(sync_format, &commit.body).map_err(KernelError::from)?;
            Some(ObservedIdentity {
                author: parsed.author.to_vec(),
                committer: parsed.committer.to_vec(),
            })
        } else {
            None
        };
        self.observed_identities.insert(id.clone(), identity);
        Ok(self.observed_identities.get(id).and_then(Option::as_ref))
    }

    /// Loads operation-level Git import/export summaries lazily on demand.
    fn ensure_git_operations(&mut self) -> Result<&HashMap<usize, GitOperationInfo>, CliError> {
        if self.git_operations.is_none() {
            let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
            let (mapping, ops) = load_git_operations(self.repo, &cached_store, self.idx)?;
            if self.git_mapping.is_none() {
                self.git_mapping = Some(mapping);
            }
            self.git_operations = Some(ops);
        }
        self.git_operations
            .as_ref()
            .ok_or(CliError::GitData("git operations not loaded"))
    }

    pub(super) fn git_operation_info(
        &mut self,
        op: &IndexedOp,
    ) -> Result<Option<&GitOperationInfo>, CliError> {
        if !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            return Ok(None);
        }
        Ok(self.ensure_git_operations()?.get(&op.position))
    }

    /// Revisions matching `query` in deterministic topological DAG order,
    /// rendered with an ASCII DAG graph by default or flat lines with
    /// `--no-graph`.
    fn revisions(&mut self, query: &RevisionQuery<'_>) -> Result<String, CliError> {
        let view = self.view()?;
        if query.revision.is_none() && query.limit < usize::MAX {
            if query.limit == 0 {
                return Ok(empty_revisions_output(query));
            }
            let Some(view) = view else {
                return Ok(empty_revisions_output(query));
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
                None => return Ok(empty_revisions_output(query)),
            }
        };

        if query.limit == 0 || selected.is_empty() {
            return Ok(empty_revisions_output(query));
        }

        for id in &selected {
            ensure_change_cached(self.store, id, &mut changes)?;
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

        if let Some(diff_filter) = query.diff_filter {
            if !selected.is_empty() {
                selected = diff_filter.filter_revisions(
                    self.store,
                    &selected,
                    &mut changes,
                    query.paths,
                )?;
            }
        }

        if selected.is_empty() {
            return Ok(empty_revisions_output(query));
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
            for (_, rev) in self.ensure_git_mapping()?.remote_branches() {
                roots.push(rev);
            }
        }

        let grep_needle = query.grep.map(str::to_lowercase);
        let author_needle = query.author.map(str::to_lowercase);
        let mut changes: HashMap<ObjectId, Change> = HashMap::new();
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut tree_cache = TreeCache::new(self.store);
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
                    utf8_or_escape(&change.description)
                        .to_lowercase()
                        .contains(needle)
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
                if let Some(diff_filter) = query.diff_filter {
                    keep = diff_filter.matches_revision_id(
                        self.store,
                        &id,
                        &mut changes,
                        &mut tree_cache,
                        query.paths,
                    )?;
                }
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
            return Ok(empty_revisions_output(query));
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

    fn render_revisions_json(
        &mut self,
        ordered: &[ObjectId],
        effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
    ) -> Result<String, CliError> {
        let mut tree_cache = TreeCache::new(self.store);
        let conflict_by_rev = collect_conflicts(&mut tree_cache, ordered, changes);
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
        for (name, rev) in self.ensure_git_mapping()?.remote_branches() {
            remote_map.entry(rev).or_default().push(escape(&name));
        }

        let want_files = query.stat || query.name_status;
        let mut file_summaries: HashMap<ObjectId, RevisionFileSummary> = HashMap::new();
        if want_files {
            for id in ordered {
                let Some(change) = changes.get(id).cloned() else {
                    continue;
                };
                let summary = revision_file_summary(
                    self.repo,
                    &change,
                    changes,
                    &mut tree_cache,
                    query.stat,
                )?;
                file_summaries.insert(id.clone(), summary);
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        let capacity = 160usize.saturating_add(ordered.len().saturating_mul(512));
        json::try_success_stream("log", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "revisions");
                data.field_array("revisions", |arr| -> Result<(), CliError> {
                    for id in ordered {
                        let Some(change) = changes.get(id) else {
                            continue;
                        };
                        let (time, signer, raw_tag) = self.revision_origin(id, change);
                        let tag_clean = raw_tag.trim().trim_matches(['[', ']']);
                        let creator = self.idx.creator(id);
                        let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
                        let agent_run = creator.and_then(|op| op.run.as_deref()).map(hex::encode);
                        let is_wc = working_copy == Some(id);
                        let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
                        let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
                        let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
                        let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
                        let eff_parents = effective_parents.get(id).map_or(&[][..], Vec::as_slice);
                        let file_summary = file_summaries.get(id);

                        arr.object(|item| {
                            item.field_str("change_id", &change.id.render());
                            item.field_str("revision", &id.render());
                            item.field_array("parents", |ps| {
                                for parent in &change.parents {
                                    ps.str(&parent.render());
                                }
                            });
                            item.field_array("effective_parents", |ps| {
                                for parent in eff_parents {
                                    if displayed_set.contains(parent) {
                                        ps.str(&parent.render());
                                    }
                                }
                            });
                            item.field_u64("time", time);
                            item.field_str("timestamp", &format_time(time));
                            item.field_str("signer", &signer);
                            item.field_opt_str("signer_key_id", signer_key_id.as_deref());
                            item.field_opt_str("agent_run", agent_run.as_deref());
                            item.field_opt_str("tag", (!tag_clean.is_empty()).then_some(tag_clean));
                            item.field_str("description", &escape(&change.description));
                            item.field_bool("working_copy", is_wc);
                            item.field_bool("has_conflict", has_conflict);
                            item.field_array("branches", |bs| {
                                for b in branches {
                                    bs.str(b);
                                }
                            });
                            item.field_array("remotes", |rs| {
                                for r in remotes {
                                    rs.str(r);
                                }
                            });
                            item.field_array("tags", |ts| {
                                for t in tags {
                                    ts.str(t);
                                }
                            });
                            if let Some(summary) = file_summary {
                                item.field_array("files", |fs| {
                                    for f in &summary.files {
                                        fs.object(|fo| {
                                            fo.field_str("path", &f.path);
                                            fo.field_str("status", f.status.as_str());
                                            fo.field_str("code", &f.status.code().to_string());
                                            match f.counts {
                                                None => {
                                                    fo.field_null("binary");
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Binary) => {
                                                    fo.field_bool("binary", true);
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Text {
                                                    insertions,
                                                    deletions,
                                                }) => {
                                                    fo.field_bool("binary", false);
                                                    fo.field_u64(
                                                        "insertions",
                                                        u64::try_from(insertions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                    fo.field_u64(
                                                        "deletions",
                                                        u64::try_from(deletions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                }
                                            }
                                        });
                                    }
                                });
                                if let Some((ins, del)) = summary.stat_totals {
                                    item.field_object("stat", |st| {
                                        st.field_u64(
                                            "files_changed",
                                            u64::try_from(summary.files.len()).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "insertions",
                                            u64::try_from(ins).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "deletions",
                                            u64::try_from(del).unwrap_or(u64::MAX),
                                        );
                                    });
                                } else {
                                    item.field_null("stat");
                                }
                            } else {
                                item.field_null("files");
                                item.field_null("stat");
                            }
                        });
                    }
                    Ok(())
                })
            })
        })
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
        if query.json {
            return self.render_revisions_json(ordered, effective_parents, changes, view, query);
        }

        let want_details = query.stat || query.name_status || query.patch;
        let mut tree_cache = TreeCache::new(self.store);
        let mut details_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let style = self.presentation.style();
        if want_details {
            let patch_filters: Vec<Vec<u8>> =
                query.paths.iter().map(|comps| comps.join(&b'/')).collect();
            for id in ordered {
                let Some(change) = changes.get(id).cloned() else {
                    continue;
                };
                let mut details = if query.stat || query.name_status {
                    revision_file_details(
                        self.repo,
                        &change,
                        changes,
                        &mut tree_cache,
                        query.name_status,
                        query.stat,
                    )?
                } else {
                    Vec::new()
                };
                if query.patch {
                    let patch_lines = revision_patch_lines(
                        self.repo,
                        self.store,
                        &change,
                        changes,
                        &patch_filters,
                        style,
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
            for (name, rev) in self.ensure_git_mapping()?.remote_branches() {
                remote_map.entry(rev).or_default().push(escape(&name));
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        if matches!(query.format, LogFormat::Dot | LogFormat::Mermaid) {
            return Ok(render_export_format(&ExportInput {
                format: query.format,
                ordered,
                displayed_set: &displayed_set,
                effective_parents,
                changes,
                conflict_by_rev: &conflict_by_rev,
                branch_map: &branch_map,
                working_copy,
                idx: self.idx,
            }));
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
                    let marker = if is_wc {
                        if has_conflict {
                            style.conflict("@")
                        } else {
                            style.working_copy("@")
                        }
                    } else {
                        " ".to_owned()
                    };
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
                    let row = self.revision_row_with_prefixes(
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
            let is_agent = self.idx.creator(id).is_some_and(|op| op.run.is_some());
            let kind = classify_node(is_wc, has_conflict, is_agent);
            let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
            let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
            let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
            let row = match query.template {
                Some(template) => {
                    self.render_template(template, id, change, branches, tags, is_wc)?
                }
                None => {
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
                    self.revision_row_with_prefixes(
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
                    )?
                }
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
    pub(super) fn operations(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let mut tree_cache = TreeCache::new(self.repo.store());
        let mut matched = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if matched.len() >= query.limit {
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
                self.ensure_git_operations()?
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
            let op_hex = hex::encode(op.op_id.digest());
            matched.push((op_hex, time, op_type_label, signer, detail, op.undone));
        }
        if query.reverse {
            matched.reverse();
        }
        let op_unique =
            shortest_unique_prefixes(matched.iter().map(|m| m.0.as_str()), MIN_UNIQUE_PREFIX);
        let style = self.presentation.style();
        let time_mode = self.presentation.time;
        let now_ms = self.now_ms;
        let mut out = String::new();
        for (op_hex, time, op_type_label, signer, detail, is_undone) in &matched {
            let undone = if *is_undone {
                style.dim("  (undone)")
            } else {
                String::new()
            };
            let unique_len = op_unique.get(op_hex).copied().unwrap_or(MIN_UNIQUE_PREFIX);
            let op_id_styled = style.format_unique_prefix(
                prefix(op_hex, HEX_PREFIX),
                unique_len,
                Style::revision_id_unique,
            );
            let time_styled = style.timestamp(&format_timestamp(*time, time_mode, now_ms));
            let kind_padded = format!("{op_type_label:<10}");
            let kind_styled = style.header(&kind_padded);
            let signer_styled = style.signer(signer);
            let _ = writeln!(
                out,
                "{op_id_styled}  {time_styled}  {kind_styled}  {signer_styled}{detail}{undone}"
            );
        }
        Ok(out)
    }

    /// `<Change_ID prefix> <Revision prefix> <time> <signer>[ [tag]]  <description>`
    /// for a Revision.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn revision_row(
        &mut self,
        id: &ObjectId,
        change: &Change,
    ) -> Result<String, CliError> {
        self.revision_row_with_prefixes(
            id,
            change,
            RowDecorations::default(),
            MIN_UNIQUE_PREFIX,
            MIN_UNIQUE_PREFIX,
        )
    }

    /// Formats a revision row with optional escaped branch, remote-tracking,
    /// tag, and conflict decorations and precomputed shortest-unique prefix lengths.
    pub(crate) fn revision_row_with_prefixes(
        &mut self,
        id: &ObjectId,
        change: &Change,
        decorations: RowDecorations<'_>,
        change_unique_len: usize,
        rev_unique_len: usize,
    ) -> Result<String, CliError> {
        let RowDecorations {
            branches,
            remotes,
            tags,
            has_conflict,
        } = decorations;
        let (time, signer, tag) = self.revision_origin(id, change);
        let style = self.presentation.style();
        let time_mode = self.presentation.time;
        let now_ms = self.now_ms;
        let change_full = change.id.render();
        let change_styled = style.format_unique_prefix(
            prefix(&change_full, CHANGE_PREFIX),
            change_unique_len,
            Style::change_id_unique,
        );
        let rev_full = hex::encode(id.digest());
        let rev_styled = style.format_unique_prefix(
            prefix(&rev_full, HEX_PREFIX),
            rev_unique_len,
            Style::revision_id_unique,
        );
        let git = self
            .ensure_git_mapping()?
            .git_for_revision(id)
            .map_or_else(String::new, |git| {
                format!(
                    " {}",
                    style.dim(&format!("git:{}", hex_prefix(git.bytes(), HEX_PREFIX)))
                )
            });
        let time_styled = style.timestamp(&format_timestamp(time, time_mode, now_ms));
        let signer_styled = style.signer(&signer);
        let tag_styled = if tag.is_empty() {
            String::new()
        } else {
            format!(" {}", style.warning(tag.trim_start()))
        };
        let conflict_badge = if has_conflict {
            format!(" {}", style.conflict("[conflict]"))
        } else {
            String::new()
        };
        let branch_badge = if branches.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                style.branch_badge(&format!("[{}]", branches.join(", ")))
            )
        };
        let remote_badge = if remotes.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                style.branch_badge(&format!("[{}]", remotes.join(", ")))
            )
        };
        let tag_badge = if tags.is_empty() {
            String::new()
        } else {
            format!(" {}", style.branch_badge(&format!("[{}]", tags.join(", "))))
        };
        let mut row = format!(
            "{change_styled} {rev_styled}{git} {time_styled} {signer_styled}{tag_styled}{conflict_badge}{branch_badge}{remote_badge}{tag_badge}",
        );
        if let Some(identity) = self.observed_identity(id)? {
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
                        if let Some(git) = self.ensure_git_mapping()?.git_for_revision(id) {
                            out.push_str(&hex_prefix(git.bytes(), HEX_PREFIX));
                        }
                    }
                    LogPlaceholder::GitAuthor => {
                        if let Some(identity) = self.observed_identity(id)? {
                            out.push_str(&escape(&identity.author));
                        }
                    }
                    LogPlaceholder::GitCommitter => {
                        if let Some(identity) = self.observed_identity(id)? {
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
        let is_you = self.you.as_ref() == Some(&op.signer);
        if let Some(label) = self.trust.label(&op.signer) {
            let escaped = escape(label.as_bytes());
            if is_you {
                format!("you ({escaped}) {key}")
            } else {
                format!("{escaped} {key}")
            }
        } else if is_you {
            format!("you {key}")
        } else {
            format!("other device {key}")
        }
    }

    /// The workload ID of the Delegation `op` names, read from the run's
    /// `delegation` file, if that file is the one `op` names.
    pub(crate) fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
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
        if let Some(identity) = self.observed_identity(id)? {
            fields.push(utf8_or_escape(&identity.author).into_owned());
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
            fields.push(utf8_or_escape(&workload).into_owned());
        }
        Ok(Some(fields))
    }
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

    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Conflicted => "conflicted",
        }
    }
}

fn empty_revisions_output(query: &RevisionQuery<'_>) -> String {
    if query.json {
        json::success_stream("log", 128, |w| {
            w.object(|data| {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "revisions");
                data.field_array("revisions", |_| {});
            });
        })
    } else {
        empty_format_output(query.format)
    }
}

struct RevisionFileEntry {
    path: String,
    status: ChangeStatus,
    counts: Option<StatCounts>,
}

struct RevisionFileSummary {
    files: Vec<RevisionFileEntry>,
    stat_totals: Option<(usize, usize)>,
}

fn revision_file_summary(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
) -> Result<RevisionFileSummary, CliError> {
    let diff = if let Some(parent_id) = change.parents.first() {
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
            return Ok(RevisionFileSummary {
                files: Vec::new(),
                stat_totals: include_stat.then_some((0, 0)),
            });
        }
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    let mut files = Vec::new();
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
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
        let counts = if include_stat {
            let c = compute_stat_counts(repo, b, a)?;
            if let StatCounts::Text {
                insertions,
                deletions,
            } = c
            {
                total_ins = total_ins.saturating_add(insertions);
                total_del = total_del.saturating_add(deletions);
            }
            Some(c)
        } else {
            None
        };
        files.push(RevisionFileEntry {
            path: escape(path),
            status,
            counts,
        });
    }
    Ok(RevisionFileSummary {
        files,
        stat_totals: include_stat.then_some((total_ins, total_del)),
    })
}

enum StatCounts {
    Text { insertions: usize, deletions: usize },
    Binary,
}

fn read_text_blob(repo: &Repo, entry: Option<&Entry>) -> Result<Option<Vec<u8>>, CliError> {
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
    Ok(Some(bytes))
}

fn compute_stat_counts(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Result<StatCounts, CliError> {
    let Some(old_bytes) = read_text_blob(repo, before)? else {
        return Ok(StatCounts::Binary);
    };
    let Some(new_bytes) = read_text_blob(repo, after)? else {
        return Ok(StatCounts::Binary);
    };
    let old_refs = split_lines(&old_bytes);
    let new_refs = split_lines(&new_bytes);
    let matched = file_diff::match_lines(&old_refs, &new_refs).len();
    let deletions = old_refs.len().saturating_sub(matched);
    let insertions = new_refs.len().saturating_sub(matched);
    Ok(StatCounts::Text {
        insertions,
        deletions,
    })
}

/// Computes read-only `--name-status` and/or `--stat` summary lines for `change`,
/// comparing against its first parent (or an empty tree for root revisions).
fn revision_file_details(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    show_name_status: bool,
    show_stat: bool,
) -> Result<Vec<String>, CliError> {
    let diff = if let Some(parent_id) = change.parents.first() {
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
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    struct ChangedFile<'a> {
        path: &'a [u8],
        status: ChangeStatus,
        before: Option<&'a Entry>,
        after: Option<&'a Entry>,
    }

    let mut changed: Vec<ChangedFile<'_>> = Vec::new();
    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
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
            path: path.as_slice(),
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

/// Computes read-only unified diff lines for `change` compared against its
/// first parent (or an empty tree for root revisions), optionally filtered by
/// `path_filters`.
fn revision_patch_lines(
    repo: &Repo,
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    path_filters: &[Vec<u8>],
    style: Style,
) -> Result<Vec<String>, CliError> {
    let parent_tree = if let Some(parent_id) = change.parents.first() {
        let tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = store.get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if tree == change.tree {
            return Ok(Vec::new());
        }
        Some(tree)
    } else {
        None
    };

    let diffs = super::diff::compute_tree_diffs(
        store,
        parent_tree.as_ref(),
        &change.tree,
        path_filters,
        repo.config().case_insensitive,
        super::diff::DiffOptions::default(),
    )?;
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let mut rendered = String::new();
    super::diff::render_patches_styled(&mut rendered, &diffs, style);
    Ok(rendered.lines().map(str::to_owned).collect())
}

/// The decoded [`DelegationRecord`] in `.ord/runs/<run>/delegation`, only if
/// its Entry_ID is `named`, the Delegation the Operation says it ran under.
pub(crate) fn read_delegation_record(
    repo: &Repo,
    run: &[u8],
    named: &[u8],
) -> Option<DelegationRecord> {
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
    signed.decode_record().ok()
}

/// The workload ID in `.ord/runs/<run>/delegation`, only if its Entry_ID is
/// `named`, the Delegation the Operation says it ran under.
pub(crate) fn read_workload(repo: &Repo, run: &[u8], named: &[u8]) -> Option<Vec<u8>> {
    Some(read_delegation_record(repo, run, named)?.workload)
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC), or `ms:<n>` when it is past the year 9999.
pub(crate) fn format_time(ms: u64) -> String {
    format_utc_time(ms)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod git_tests;
