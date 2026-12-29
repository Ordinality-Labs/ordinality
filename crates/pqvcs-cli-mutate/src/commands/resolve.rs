//! `ord resolve` — inspect and resolve conflicts in the working copy or a targeted revision.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{ArgGroup, Args};
use pqvcs_cli_core::helpers::{classify_metadata_at, FsEntryKind};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    check_entry_name, Change, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, LazySigner, VerifiedKeyStore};
use crate::ops::{OpIndex, PendingOp};
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::conflict;
use crate::wc::file_kind::{self, ConflictSideKinds};
use crate::wc::portable::{is_hfs_repository_alias, NameFolding};
use crate::wc::scan;
use crate::wc::state::{mtime_ns, Entry, PathState, WcState};
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of_target_cached, load_change_cached,
    resolve_single, rev_prefix, topo_sort_cached,
};
use super::rebase::replay_revision;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::{mergetool, prepare_before_snapshot_allowing_rebase, RunContext};

/// Which side of a conflict to inspect or apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictSideArg {
    /// The working-copy / ours side of the conflict.
    Current,
    /// The base / after-agent-run side of the conflict.
    After,
    /// The other / theirs / before-agent-run side of the conflict.
    Before,
    /// Explicit 0-based index into added sides (`side-1`, `1`, ...).
    AddIndex(usize),
    /// Explicit 0-based index into base sides (`base-1`, ...).
    BaseIndex(usize),
}

impl FromStr for ConflictSideArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        match lower.as_str() {
            "current" | "ours" => Ok(Self::Current),
            "after" | "base" => Ok(Self::After),
            "before" | "theirs" => Ok(Self::Before),
            _ => {
                if let Some(rest) = lower
                    .strip_prefix("side-")
                    .or_else(|| lower.strip_prefix("add-"))
                {
                    if let Ok(n) = rest.parse::<usize>()
                        && let Some(idx) = n.checked_sub(1)
                    {
                        return Ok(Self::AddIndex(idx));
                    }
                } else if let Some(rest) = lower.strip_prefix("base-") {
                    if let Ok(n) = rest.parse::<usize>()
                        && let Some(idx) = n.checked_sub(1)
                    {
                        return Ok(Self::BaseIndex(idx));
                    }
                } else if let Ok(n) = lower.parse::<usize>()
                    && let Some(idx) = n.checked_sub(1)
                {
                    return Ok(Self::AddIndex(idx));
                }
                Err(format!(
                    "invalid conflict side '{s}': expected current/ours, after/base, before/theirs, side-<N>, or base-<N>"
                ))
            }
        }
    }
}

impl ConflictSideArg {
    fn label_for_origin(self, origin: ConflictOrigin) -> String {
        let (cur, base, oth) = conflict::side_labels(origin);
        match self {
            Self::Current => cur.to_owned(),
            Self::After => base.to_owned(),
            Self::Before => oth.to_owned(),
            Self::AddIndex(idx) => format!("side {}", idx.saturating_add(1)),
            Self::BaseIndex(idx) => format!("base {}", idx.saturating_add(1)),
        }
    }
}

/// Default number of surrounding context lines shown around each diff3 conflict
/// hunk in `ord resolve --show` and the interactive wizard preview.
const PREVIEW_CONTEXT_LINES: usize = 3;

/// Stable schema tag for `ord resolve --json` payloads.
pub(crate) const RESOLVE_JSON_SCHEMA: &str = "pqvcs/resolve/v1";

/// Arguments of `ord resolve`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("mode")
        .required(false)
        .args(["list", "show", "extract", "take", "mark_resolved", "tool", "cache_list", "cache_clear"])
))]
pub struct ResolveArgs {
    /// Target revision to inspect or resolve (defaults to the working copy `@`).
    #[arg(short = 'r', long, value_name = "REV")]
    pub revision: Option<String>,

    /// List all conflicted paths with their conflict kind, hunk counts, and sides.
    #[arg(long, conflicts_with_all = ["show", "extract", "side", "take", "mark_resolved", "tool", "all", "paths", "cache_list", "cache_clear"])]
    pub list: bool,

    /// Show bounded inline diff3 conflict hunks (or non-text summaries) for conflicted paths.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "tool", "cache_list", "cache_clear"])]
    pub show: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["list", "show", "take", "mark_resolved", "tool", "all", "cache_list", "cache_clear"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract): current/ours, after/base, before/theirs, side-<N>, or base-<N>.
    #[arg(long, value_name = "SIDE", requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side (current/ours, after/base, before/theirs, side-<N>, or base-<N>).
    #[arg(long, value_name = "SIDE", conflicts_with_all = ["list", "show", "extract", "side", "mark_resolved", "tool", "cache_list", "cache_clear"])]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(long, conflicts_with_all = ["list", "show", "extract", "side", "take", "tool", "cache_list", "cache_clear"])]
    pub mark_resolved: bool,

    /// Allow --mark-resolved when a text file still contains Ordinality conflict markers.
    #[arg(long, requires = "mark_resolved")]
    pub allow_markers: bool,

    /// Launch an external 3-way merge tool (defaults to configured mergetool, $ORD_MERGETOOL, or installed preset in PATH).
    #[arg(
        long,
        value_name = "TOOL",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with_all = ["list", "show", "extract", "side", "take", "mark_resolved", "json", "cache_list", "cache_clear"]
    )]
    pub tool: Option<String>,

    /// List locally cached conflict resolutions stored under `.ord/resolution-cache/`.
    #[arg(long, conflicts_with_all = ["revision", "list", "show", "extract", "side", "take", "mark_resolved", "tool", "all", "paths", "dry_run", "cache_clear"])]
    pub cache_list: bool,

    /// Clear all locally cached conflict resolutions under `.ord/resolution-cache/`.
    #[arg(long, conflicts_with_all = ["revision", "list", "show", "extract", "side", "take", "mark_resolved", "tool", "all", "paths", "dry_run", "cache_list"])]
    pub cache_clear: bool,

    /// Target all conflicted paths in the targeted revision.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "paths"])]
    pub all: bool,

    /// Allow resolve during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,

    /// Preview conflict resolution and descendant replays without mutating `.ord/` or the working copy.
    #[arg(long, conflicts_with_all = ["list", "show", "extract", "side", "tool"])]
    pub dry_run: bool,

    /// Conflicted paths to inspect or resolve.
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves conflicts in the working copy or a targeted revision.
pub fn resolve(args: &ResolveArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.cache_list {
        return cache::list_cache(ctx, ctx.is_json());
    }
    if args.cache_clear {
        return cache::clear_cache(ctx, ctx.is_json());
    }
    let rev_expr = args.revision.as_deref();
    if args.list {
        return list_conflicts(ctx, rev_expr, ctx.is_json());
    }
    if args.show {
        return show_conflicts(ctx, rev_expr, args.all, &args.paths, ctx.is_json());
    }
    if let (Some(dest), Some(side)) = (&args.extract, args.side) {
        return extract_side(ctx, rev_expr, dest, side, &args.paths, ctx.is_json());
    }
    if let Some(side) = args.take {
        if args.dry_run {
            return dry_run::apply_resolution_dry_run(
                ctx,
                rev_expr,
                args.force,
                args.all,
                &args.paths,
                ResolutionMode::Take(side),
                ctx.is_json(),
            );
        }
        return apply_resolution(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::Take(side),
            ctx.is_json(),
        );
    }
    if args.mark_resolved {
        let mode = ResolutionMode::MarkResolved {
            allow_markers: args.allow_markers,
        };
        if args.dry_run {
            return dry_run::apply_resolution_dry_run(
                ctx,
                rev_expr,
                args.force,
                args.all,
                &args.paths,
                mode,
                ctx.is_json(),
            );
        }
        return apply_resolution(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &args.paths,
            mode,
            ctx.is_json(),
        );
    }
    if args.dry_run {
        return Err(CliError::Resolve(
            "--dry-run requires --take or --mark-resolved".to_owned(),
        ));
    }
    if ctx.is_json() {
        return Err(CliError::Resolve(
            "--json requires an explicit non-interactive mode (--list, --show, --extract, --take, or --mark-resolved)".to_owned(),
        ));
    }
    if let Some(raw_tool) = args.tool.as_deref() {
        let (explicit_tool, effective_paths) =
            disambiguate_tool_arg(raw_tool, args.all, &args.paths);
        return apply_tool_workflow(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &effective_paths,
            explicit_tool,
            None,
        );
    }
    if args.all {
        let env_template = crate::env::var(mergetool::MERGETOOL_ENV)
            .ok()
            .filter(|s| !s.trim().is_empty());
        if env_template.is_some() {
            return apply_tool_workflow(
                ctx,
                rev_expr,
                args.force,
                args.all,
                &args.paths,
                None,
                None,
            );
        }
        let repo = ctx.open_repo(LockMode::Write)?;
        let prefs = LayeredPreferences::load(Some(repo.dir()))?;
        if prefs.configured_get(&PrefKey::MergeTool).is_some()
            || prefs.configured_get(&PrefKey::MergeToolCmd).is_some()
        {
            return apply_tool_workflow(
                ctx,
                rev_expr,
                args.force,
                args.all,
                &args.paths,
                None,
                Some((repo, Some(prefs))),
            );
        }
        drop(repo);
    }
    if rev_expr.is_some() {
        let mut out = render_conflict_list(ctx, rev_expr, &args.paths)?;
        let style = ctx.presentation().style();
        out.push_str(&format!(
            "{} interactive resolve targets `@` only; pass --take, --show, or --tool with -r\n",
            style.warning("note:"),
        ));
        return write_stdout(ctx, &out);
    }
    resolve_interactive(ctx, args.force, &args.paths)
}

/// Disambiguates `ord resolve --tool <path>` from `ord resolve --tool <TOOL> <path>`.
///
/// With `num_args = 0..=1`, clap consumes the first token after `--tool` as its
/// value. When `--all` is not set, `paths` is empty, and the captured token is
/// not a known merge tool selector (`PRESET_NAMES`, `custom`, or `env`), that
/// token is treated as the conflicted path and the merge tool is resolved from
/// config, `$ORD_MERGETOOL`, or `PATH`.
fn disambiguate_tool_arg<'a>(
    raw_tool: &'a str,
    all: bool,
    paths: &[PathBuf],
) -> (Option<&'a str>, Vec<PathBuf>) {
    let trimmed = raw_tool.trim();
    if trimmed.is_empty() {
        return (None, paths.to_vec());
    }
    if !all && paths.is_empty() && !mergetool::is_valid_tool_selector(trimmed) {
        return (None, vec![PathBuf::from(raw_tool)]);
    }
    (Some(trimmed), paths.to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionMode {
    Take(ConflictSideArg),
    MarkResolved { allow_markers: bool },
}

struct PreparedToolFile {
    conflict_id: ObjectId,
    base_bytes: Vec<u8>,
    current_bytes: Vec<u8>,
    other_bytes: Vec<u8>,
    initial_output: Vec<u8>,
    resolved_kind: EntryKind,
}

struct TargetRevision {
    view: View,
    rev_id: ObjectId,
    is_wc: bool,
    change: Change,
    flat: BTreeMap<Vec<u8>, Entry>,
}

struct RewritePlan {
    resolved_id: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
}

struct PreparedResolution {
    resolved_details: Vec<(Vec<u8>, String)>,
    cache_entries: Vec<cache::PendingCacheEntry>,
    rewrite: RewritePlan,
}

use format::{format_conflict_entry, render_partial_tool_summary, render_resolved};

fn render_conflict_list(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    raw_paths: &[PathBuf],
) -> Result<String, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    if conflicts.is_empty() {
        return Ok("no conflicts\n".to_owned());
    }
    let target_paths = if raw_paths.is_empty() {
        conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        let folding = repo.config().name_folding();
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&conflicts, req, folding)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };
    let wc_state = if target.is_wc {
        Some(WcState::load(&repo)?)
    } else {
        None
    };
    let mut out = String::new();
    for path in target_paths {
        let Some(entry) = conflicts.get(&path) else {
            continue;
        };
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let modified = match &wc_state {
            Some(state) => is_conflict_modified_on_disk(&repo, state, &path, &conflict)?,
            None => false,
        };
        out.push_str(&format_conflict_entry(&path, &summary, modified));
    }
    Ok(out)
}

fn list_conflicts(ctx: &RunContext, rev_expr: Option<&str>, as_json: bool) -> Result<(), CliError> {
    if !as_json {
        let out = render_conflict_list(ctx, rev_expr, &[])?;
        return write_stdout(ctx, &out);
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    let wc_state = if target.is_wc {
        Some(WcState::load(&repo)?)
    } else {
        None
    };
    let mut items = Vec::with_capacity(conflicts.len());
    for (path, entry) in &conflicts {
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let modified = match &wc_state {
            Some(state) => is_conflict_modified_on_disk(&repo, state, path, &conflict)?,
            None => false,
        };
        items.push((path.clone(), summary, modified));
    }
    let out = json_output::format_list_json(&target.rev_id, target.is_wc, &items);
    write_stdout(ctx, &out)
}

use json_output::write_conflict_summary_fields;

fn load_working_copy(repo: &Repo, idx: &OpIndex) -> Result<TargetRevision, CliError> {
    load_target_revision(repo, idx, None)
}

fn is_conflict_modified_on_disk(
    repo: &Repo,
    wc_state: &WcState,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<bool, CliError> {
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => Some(meta),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };

    if let Some(rec) = wc_state.records.get(path)
        && let PathState::ConflictWritten { written, .. } = &rec.state
    {
        return match (written, meta) {
            (None, None) => Ok(false),
            (None, Some(_)) | (Some(_), None) => Ok(true),
            (Some(written_id), Some(meta)) => {
                if !meta.file_type().is_file() {
                    return Ok(true);
                }
                if wc_state.is_fresh(
                    rec,
                    meta.len(),
                    mtime_ns(&meta),
                    crate::wc::state::fingerprint_of_metadata(&meta),
                ) {
                    return Ok(false);
                }
                let disk_bytes = fs::read(&abs).map_err(|source| CliError::Io {
                    path: abs.clone(),
                    source,
                })?;
                let expected_bytes = read_file(repo.store(), written_id)?;
                Ok(disk_bytes != expected_bytes)
            }
        };
    }

    let expected = conflict::render_multi(repo.store(), conflict)?;
    match (expected, meta) {
        (None, None) => Ok(false),
        (None, Some(_)) | (Some(_), None) => Ok(true),
        (Some(expected_bytes), Some(meta)) => {
            if !meta.file_type().is_file() {
                return Ok(true);
            }
            let disk_bytes = fs::read(&abs).map_err(|source| CliError::Io {
                path: abs.clone(),
                source,
            })?;
            Ok(disk_bytes != expected_bytes)
        }
    }
}

fn extract_side(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    dest: &Path,
    side_arg: ConflictSideArg,
    raw_paths: &[PathBuf],
    as_json: bool,
) -> Result<(), CliError> {
    if raw_paths.len() != 1 {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
    let Some(req_path) = paths.first() else {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    };
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    let resolved = resolve_conflict_path(&conflicts, req_path, repo.config().name_folding())?;
    let entry = conflicts
        .get(&resolved)
        .ok_or_else(|| not_conflicted_error(req_path, &conflicts))?;
    let conflict = load_conflict(&repo, &entry.target)?;
    let side = select_side(&conflict, side_arg, &resolved)?;
    let side_label = side_arg.label_for_origin(conflict.origin);
    let dest_abs = normalize_extract_path(ctx.external_dir(), dest);
    let trusted_anchor = extract_trusted_anchor(ctx.external_dir(), dest, &dest_abs);
    match (side.kind, &side.target) {
        (None, None) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {side_label} side of {}: side is absent",
                escape(&resolved)
            )));
        }
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let bytes = read_file(repo.store(), target)?;
            write_extracted_file(
                &dest_abs,
                &bytes,
                side.kind == Some(EntryKind::Executable),
                trusted_anchor,
            )?;
        }
        (Some(EntryKind::Symlink), Some(target)) => {
            let bytes = read_file(repo.store(), target)?;
            write_extracted_symlink(&dest_abs, &bytes, trusted_anchor)?;
        }
        (Some(EntryKind::Directory), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let tree = Tree::decode(&repo.store().get(target)?).map_err(KernelError::from)?;
            extract_tree(repo.store(), &tree, &dest_abs, trusted_anchor)?;
        }
        (Some(EntryKind::Submodule), Some(_)) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {side_label} side of {}: submodule entries cannot be extracted",
                escape(&resolved)
            )));
        }
        _ => {
            return Err(CliError::Resolve("invalid conflict side".to_owned()));
        }
    }

    if as_json {
        let out = json_output::format_extract_json(
            &target.rev_id,
            target.is_wc,
            &resolved,
            &side_label,
            dest,
            side.kind,
        );
        return write_stdout(ctx, &out);
    }

    let text = format!(
        "extracted {side_label} side of {} to {}\n",
        escape(&resolved),
        escape(dest.as_os_str().as_encoded_bytes())
    );
    write_stdout(ctx, &text)
}

fn apply_resolution(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    mode: ResolutionMode,
    as_json: bool,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        let flag = match mode {
            ResolutionMode::Take(_) => "--take",
            ResolutionMode::MarkResolved { .. } => "--mark-resolved",
        };
        return Err(CliError::Resolve(format!(
            "{flag} requires at least one conflicted path (or pass --all)"
        )));
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let paths = if all {
        Vec::new()
    } else {
        paths_for_repo(&repo, ctx.work_dir(), raw_paths)?
    };

    // Run recovery, dead-run cleanup, and Git import before inspecting conflicts.
    let mut bridge = prepare_before_snapshot_allowing_rebase(&repo, &mut idx, &signer, &signer)?;

    let pre_target = load_target_revision(&repo, &idx, rev_expr)?;
    if !pre_target.is_wc && matches!(mode, ResolutionMode::MarkResolved { .. }) {
        let prefix = rev_prefix(&pre_target.rev_id);
        return Err(CliError::Resolve(format!(
            "--mark-resolved only applies to the working copy (@); for revision {prefix}, use 'ord resolve -r {prefix} --take <side> <path>' or 'ord resolve -r {prefix} --tool <tool> <path>'"
        )));
    }

    let pre_conflicts = conflict_entries(&pre_target.flat);
    let folding = repo.config().name_folding();
    let resolved_paths = if all {
        if pre_conflicts.is_empty() {
            return Err(CliError::Resolve(
                "there are no conflicted paths to resolve".to_owned(),
            ));
        }
        pre_conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&pre_conflicts, req, folding)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };

    // Validate conflict sides / markers before snapshotting unrelated edits so
    // a refused resolution records no operation at all.
    match mode {
        ResolutionMode::MarkResolved {
            allow_markers: false,
        } => {
            for path in &resolved_paths {
                check_disk_markers(&repo, path)?;
            }
        }
        ResolutionMode::Take(side_arg) => {
            for path in &resolved_paths {
                let entry = pre_conflicts
                    .get(path)
                    .ok_or_else(|| not_conflicted_error(path, &pre_conflicts))?;
                let conflict = load_conflict(&repo, &entry.target)?;
                let _ = select_side(&conflict, side_arg, path)?;
            }
        }
        ResolutionMode::MarkResolved {
            allow_markers: true,
        } => {}
    }

    let report = scan::snapshot_preserving_conflicts_with_context(
        &repo,
        &mut idx,
        &signer,
        if pre_target.is_wc {
            &resolved_paths
        } else {
            &[]
        },
        &mut bridge,
    )?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let result = (|| -> Result<PreparedResolution, CliError> {
        let target = if pre_target.is_wc {
            load_target_revision(&repo, &idx, None)?
        } else {
            load_revision_by_id(&repo, &idx, &pre_target.rev_id)?
        };
        let conflicts = conflict_entries(&target.flat);
        let wc_state = match (mode, bridge.wc_state()) {
            (ResolutionMode::MarkResolved { .. }, Some(state)) => state.clone(),
            (ResolutionMode::MarkResolved { .. }, None) => WcState::load(&repo)?,
            (ResolutionMode::Take(_), _) => WcState::default(),
        };

        let mut target_flat = target.flat;
        let mut resolved_details = Vec::with_capacity(resolved_paths.len());
        let mut cache_entries = Vec::with_capacity(resolved_paths.len());
        let rewrite = repo.with_store_batch(|batch| {
            for path in &resolved_paths {
                let entry = conflicts
                    .get(path)
                    .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
                let conflict = load_conflict(&repo, &entry.target)?;
                let how = match mode {
                    ResolutionMode::Take(side_arg) => {
                        let side = select_side(&conflict, side_arg, path)?;
                        apply_conflict_side(batch, &mut target_flat, path, side)?;
                        format!("took {}", side_arg.label_for_origin(conflict.origin))
                    }
                    ResolutionMode::MarkResolved { allow_markers } => {
                        apply_disk_state(
                            &repo,
                            batch,
                            &mut target_flat,
                            path,
                            &conflict,
                            &wc_state,
                            allow_markers,
                        )?;
                        "marked resolved".to_owned()
                    }
                };
                let cached = cache::extract_cached_resolution(batch, &target_flat, path)?;
                cache_entries.push(cache::PendingCacheEntry {
                    conflict,
                    path: path.clone(),
                    resolution: cached,
                });
                resolved_details.push((path.clone(), how));
            }

            let target_tree = build_tree(batch, &target_flat)?;
            rewrite_and_replay_in(
                &repo,
                batch,
                &target.view,
                &target.rev_id,
                &target.change,
                target_tree,
            )
        })?;
        Ok(PreparedResolution {
            resolved_details,
            cache_entries,
            rewrite,
        })
    })();

    let PreparedResolution {
        resolved_details,
        cache_entries,
        rewrite,
    } = result.map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;

    let (op, checkout_report) = execute_rewrite_tx(&repo, &mut idx, &signer, &rewrite, &mut bridge)
        .map_err(|err| {
            if matches!(err, CliError::RecordedThenFailed { .. }) {
                err
            } else {
                after_snapshot(snapshot_op.as_ref(), err)
            }
        })?;
    cache::record_entries_best_effort(&repo, &cache_entries);

    if as_json {
        let out = json_output::format_apply_json(
            mode,
            &pre_target.rev_id,
            pre_target.is_wc,
            &op,
            &rewrite.resolved_id,
            &rewrite.created,
            &resolved_details,
            checkout_report.as_ref(),
        );
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let text = render_resolved(&resolved_details, checkout_report.as_ref());
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_tool_workflow(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    explicit_tool: Option<&str>,
    preopened: Option<(Repo, Option<LayeredPreferences>)>,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--tool requires at least one conflicted path (or pass --all)".to_owned(),
        ));
    }

    let key_store;
    let verified;
    let (tool, configured_cmd, mut current_target_rev, is_wc, resolved_paths, snapshot_op) = {
        let (repo, preloaded_prefs) = match preopened {
            Some((repo, prefs)) => (repo, prefs),
            None => (ctx.open_repo(LockMode::Write)?, None),
        };
        // Resolve and validate tool selection and $ORD_MERGETOOL / merge.tool_cmd before
        // snapshotting so mistyped/missing tools fail fast cleanly with zero history mutations.
        let (tool, configured_cmd) =
            resolve_configured_tool(&repo, explicit_tool, preloaded_prefs.as_ref())?;
        mergetool::validate_tool(&tool, configured_cmd.as_deref())?;

        key_store = crate::keys::device_key_store()?;
        super::undo::refuse_git_in_progress(&repo, force)?;
        let mut idx = super::open_index_write(&repo)?;
        verified = ensure_key_store_outside_repo(repo.root(), &key_store)?;
        let signer = LazySigner::from_verified(&repo, verified.clone(), SystemClock.now())?
            .with_notice(ctx.stderr_writer());
        let paths = if all {
            Vec::new()
        } else {
            paths_for_repo(&repo, ctx.work_dir(), raw_paths)?
        };

        let mut bridge =
            prepare_before_snapshot_allowing_rebase(&repo, &mut idx, &signer, &verified)?;

        let pre_target = load_target_revision(&repo, &idx, rev_expr)?;
        let pre_conflicts = conflict_entries(&pre_target.flat);
        let folding = repo.config().name_folding();
        let resolved_paths = if all {
            if pre_conflicts.is_empty() {
                return Err(CliError::Resolve(
                    "there are no conflicted paths to resolve".to_owned(),
                ));
            }
            pre_conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            let mut out = Vec::with_capacity(paths.len());
            let mut seen = BTreeSet::new();
            for req in &paths {
                let resolved = resolve_conflict_path(&pre_conflicts, req, folding)?;
                if seen.insert(resolved.clone()) {
                    out.push(resolved);
                }
            }
            out
        };

        // Validate every targeted conflict is a text file before snapshotting
        // unrelated edits so non-text conflicts fail without mutating history.
        for path in &resolved_paths {
            let entry = pre_conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &pre_conflicts))?;
            let conflict = load_conflict(&repo, &entry.target)?;
            validate_tool_conflict(repo.store(), path, &conflict)?;
        }

        let report = scan::snapshot_preserving_conflicts_with_context(
            &repo,
            &mut idx,
            &signer,
            if pre_target.is_wc {
                &resolved_paths
            } else {
                &[]
            },
            &mut bridge,
        )?;
        print_snapshot_warnings(ctx, &report);
        let target_rev = if pre_target.is_wc {
            load_target_revision(&repo, &idx, None)?.rev_id
        } else {
            pre_target.rev_id
        };
        (
            tool,
            configured_cmd,
            target_rev,
            pre_target.is_wc,
            resolved_paths,
            report.op,
        )
    };
    // `repo` and its OS file lock are now dropped before any external merge tool runs.

    let total = resolved_paths.len();
    let how = format!("merged with {}", escape(tool.as_bytes()));
    let mut committed_paths: Vec<Vec<u8>> = Vec::with_capacity(total);

    for (index, path) in resolved_paths.iter().enumerate() {
        let step_result = (|| -> Result<ObjectId, CliError> {
            let prepared = prepare_tool_file(ctx, &current_target_rev, is_wc, path)?;

            let progress = format!(
                "[{}/{}] merging {} with {}\n",
                index.saturating_add(1),
                total,
                escape(path),
                escape(tool.as_bytes()),
            );
            write_stdout(ctx, &progress)?;

            let merged_bytes = mergetool::run_merge_tool(
                &tool,
                configured_cmd.as_deref(),
                path,
                &prepared.base_bytes,
                &prepared.current_bytes,
                &prepared.other_bytes,
                &prepared.initial_output,
            )?;

            let (new_target_rev, checkout_report) = commit_tool_resolution(
                ctx,
                force,
                &verified,
                &current_target_rev,
                is_wc,
                path,
                &prepared.conflict_id,
                prepared.resolved_kind,
                &merged_bytes,
            )?;

            let text = render_resolved(&[(path.clone(), how.clone())], checkout_report.as_ref());
            write_stdout(ctx, &text)?;
            Ok(new_target_rev)
        })();

        match step_result {
            Ok(new_target_rev) => {
                current_target_rev = new_target_rev;
                committed_paths.push(path.clone());
            }
            Err(err) => {
                if !committed_paths.is_empty() {
                    let remaining = resolved_paths.get(index..).unwrap_or(&[]);
                    let summary = render_partial_tool_summary(&committed_paths, remaining);
                    let err = tool_mode::write_partial_summary(ctx, &summary, err);
                    return Err(err);
                }
                return Err(after_snapshot(snapshot_op.as_ref(), err));
            }
        }
    }

    Ok(())
}

fn prepare_tool_file(
    ctx: &RunContext,
    target_rev: &ObjectId,
    is_wc: bool,
    path: &[u8],
) -> Result<PreparedToolFile, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let target = load_revision_by_id(&repo, &idx, target_rev)?;
    let entry = target
        .flat
        .get(path)
        .filter(|e| e.kind == EntryKind::Conflict);
    let Some(entry) = entry else {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {}: conflict was already resolved or modified by another command; run 'ord status' to inspect the working copy",
            escape(path)
        )));
    };
    let conflict_id = entry.target.clone();
    let conflict = load_conflict(&repo, &conflict_id)?;
    validate_tool_conflict(repo.store(), path, &conflict)?;

    let absent = ConflictSide::absent();
    let base_side = conflict.bases.first().unwrap_or(&absent);
    let current_side = conflict.adds.first().unwrap_or(&absent);
    let other_side = conflict.adds.get(1).unwrap_or(&absent);

    let base_bytes = load_tool_side_bytes(repo.store(), base_side)?;
    let current_bytes = load_tool_side_bytes(repo.store(), current_side)?;
    let other_bytes = load_tool_side_bytes(repo.store(), other_side)?;
    let initial_output = if is_wc {
        let wc_state = WcState::load(&repo)?;
        load_tool_initial_output(&repo, &wc_state, path, &conflict)?
    } else {
        conflict::render_multi(repo.store(), &conflict)?.unwrap_or_default()
    };
    let resolved_kind = resolve_tool_entry_kind(&repo, is_wc, path, &conflict)?;

    Ok(PreparedToolFile {
        conflict_id,
        base_bytes,
        current_bytes,
        other_bytes,
        initial_output,
        resolved_kind,
    })
}

fn load_tool_initial_output(
    repo: &Repo,
    wc_state: &WcState,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<Vec<u8>, CliError> {
    if is_conflict_modified_on_disk(repo, wc_state, path, conflict)? {
        let abs = disk_path(repo.root(), path)?;
        match fs::symlink_metadata(&abs) {
            Ok(meta) if meta.file_type().is_file() => {
                return fs::read(&abs).map_err(|source| CliError::Io { path: abs, source });
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(source) => return Err(CliError::Io { path: abs, source }),
        }
    }
    Ok(conflict::render_multi(repo.store(), conflict)?.unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
fn commit_tool_resolution(
    ctx: &RunContext,
    force: bool,
    key_store: &VerifiedKeyStore<'_>,
    target_rev: &ObjectId,
    is_wc: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    resolved_kind: EntryKind,
    merged_bytes: &[u8],
) -> Result<(ObjectId, Option<CheckoutReport>), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::from_verified(&repo, key_store.clone(), SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    let mut bridge = prepare_before_snapshot_allowing_rebase(&repo, &mut idx, &signer, key_store)?;

    let target = if is_wc {
        load_target_revision(&repo, &idx, None)?
    } else {
        let reachable = crate::revset::all_reachable(&repo, &idx)?;
        if !reachable.contains(target_rev) {
            return Err(CliError::Resolve(format!(
                "cannot commit merge for {}: revision {} was rewritten by another command while the merge tool was open; run 'ord status' to inspect the repository",
                escape(path),
                rev_prefix(target_rev),
            )));
        }
        load_revision_by_id(&repo, &idx, target_rev)?
    };
    match target.flat.get(path) {
        Some(entry) if entry.kind == EntryKind::Conflict => {
            if &entry.target != expected_conflict_id {
                return Err(CliError::Resolve(format!(
                    "cannot commit merge for {}: conflict changed while the merge tool was open; run 'ord resolve --list' and re-run the merge tool",
                    escape(path)
                )));
            }
        }
        _ => {
            return Err(CliError::Resolve(format!(
                "cannot commit merge for {}: conflict was already resolved or modified by another command while the merge tool was open; run 'ord status' to inspect the working copy",
                escape(path)
            )));
        }
    }

    let conflict = load_conflict(&repo, expected_conflict_id)?;
    let mut target_flat = target.flat;
    let (rewrite, file_target) = repo.with_store_batch(|batch| {
        let file_target = store_file(
            batch,
            repo.config().hash,
            merged_bytes,
            &ChunkerParams::default(),
        )?;
        target_flat.insert(
            path.to_vec(),
            Entry {
                kind: resolved_kind,
                target: file_target.clone(),
            },
        );

        let target_tree = build_tree(batch, &target_flat)?;
        let rewrite = rewrite_and_replay_in(
            &repo,
            batch,
            &target.view,
            &target.rev_id,
            &target.change,
            target_tree,
        )?;
        Ok((rewrite, file_target))
    })?;

    let (op, checkout_report) =
        execute_rewrite_tx(&repo, &mut idx, &signer, &rewrite, &mut bridge)?;
    cache::record_entries_best_effort(
        &repo,
        &[cache::PendingCacheEntry {
            conflict,
            path: path.to_vec(),
            resolution: pqvcs_cli_wc::wc::resolution_cache::CachedResolution::Entry(Entry {
                kind: resolved_kind,
                target: file_target,
            }),
        }],
    );
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(|source| {
        CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }
    })?;
    Ok((rewrite.resolved_id, checkout_report))
}

fn execute_rewrite_tx(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl crate::keys::SignerProvider + ?Sized),
    rewrite: &RewritePlan,
    bridge: &mut super::BridgeContext,
) -> Result<(ObjectId, Option<checkout::CheckoutReport>), CliError> {
    let needs_checkout = rewrite.old_wc_tree != rewrite.new_wc_tree;
    let op_kind = if rewrite.created.len() == 1 {
        op_type::RESTORE
    } else {
        op_type::REBASE
    };
    let batch = repo.store().batch();
    batch.put(&rewrite.next_view.encode()?)?;
    let tx_result = checkout::execute_transaction(
        repo,
        idx,
        signer,
        checkout::CheckoutTx {
            from: &rewrite.old_wc_tree,
            to: &rewrite.new_wc_tree,
            ops: &[PendingOp {
                op_type: op_kind,
                view: &rewrite.next_view,
                created: &rewrite.created,
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: !needs_checkout,
        },
    )?;
    if let Some(wc_state) = tx_result.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_result.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    Ok((tx_result.op, needs_checkout.then_some(tx_result.report)))
}

fn rewrite_and_replay_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    target_rev: &ObjectId,
    target_change: &Change,
    target_tree: ObjectId,
) -> Result<RewritePlan, CliError> {
    let now = SystemClock.now();
    let mut changes = HashMap::from([(target_rev.clone(), target_change.clone())]);
    let old_wc = load_change_cached(store, repo.workspace_working_copy(view)?, &mut changes)?;
    let old_wc_tree = old_wc.tree.clone();
    let descendants = descendants_of_target_cached(store, view, target_rev, &mut changes)?;
    let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;

    let hash_alg = repo.config().hash;
    let mut cache = crate::wc::tree::TreeCache::new(store);

    let resolved_change = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_rev.clone()],
        tree: target_tree,
        description: target_change.description.clone(),
        time: now,
    };
    let resolved_id = store.put(&resolved_change.encode()?)?;

    let mut rewritten = HashMap::from([(target_rev.clone(), resolved_id.clone())]);
    let mut created: Vec<ObjectId> = vec![resolved_id.clone()];
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    for desc_id in desc_order {
        let desc_change = load_change_cached(store, &desc_id, &mut changes)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            &desc_id,
            desc_change,
            new_parents,
            now,
        )?;
        rewritten.insert(desc_id, new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    store.put(&next_view.encode()?)?;
    let new_wc_tree =
        super::integrate::load_change(store, repo.workspace_working_copy(&next_view)?)?.tree;

    Ok(RewritePlan {
        resolved_id,
        next_view,
        created,
        conflicted_revs,
        old_wc_tree,
        new_wc_tree,
    })
}

fn load_target_revision(
    repo: &Repo,
    idx: &OpIndex,
    rev_expr: Option<&str>,
) -> Result<TargetRevision, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    load_target_revision_in(repo, repo.store(), idx, &view, rev_expr)
}

fn load_target_revision_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    rev_expr: Option<&str>,
) -> Result<TargetRevision, CliError> {
    let rev_id = match rev_expr {
        None => repo.workspace_working_copy(view)?.clone(),
        Some(expr) => resolve_single(repo, store, idx, view, expr)?,
    };
    load_revision_by_id_in(repo, store, view.clone(), &rev_id)
}

fn load_revision_by_id(
    repo: &Repo,
    idx: &OpIndex,
    rev_id: &ObjectId,
) -> Result<TargetRevision, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    load_revision_by_id_in(repo, repo.store(), view, rev_id)
}

fn load_revision_by_id_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: View,
    rev_id: &ObjectId,
) -> Result<TargetRevision, CliError> {
    let is_wc = rev_id == repo.workspace_working_copy(&view)?;
    let change = Change::decode(&store.get(rev_id)?).map_err(KernelError::from)?;
    let root = Tree::decode(&store.get(&change.tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(TargetRevision {
        view,
        rev_id: rev_id.clone(),
        is_wc,
        change,
        flat,
    })
}

fn conflict_entries(flat: &BTreeMap<Vec<u8>, Entry>) -> BTreeMap<Vec<u8>, Entry> {
    flat.iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect()
}

fn load_conflict(repo: &Repo, id: &ObjectId) -> Result<MultiConflict, CliError> {
    load_conflict_in(repo.store(), id)
}

fn load_conflict_in(store: &dyn ObjectStore, id: &ObjectId) -> Result<MultiConflict, CliError> {
    Ok(MultiConflict::decode_any(&store.get(id)?).map_err(KernelError::from)?)
}

fn select_side<'a>(
    conflict: &'a MultiConflict,
    side: ConflictSideArg,
    path: &[u8],
) -> Result<&'a ConflictSide, CliError> {
    match side {
        ConflictSideArg::AddIndex(idx) => conflict.adds.get(idx).ok_or_else(|| {
            CliError::Resolve(format!(
                "side {} is out of range for {}: conflict has {} sides (use side-1..=side-{})",
                idx.saturating_add(1),
                escape(path),
                conflict.adds.len(),
                conflict.adds.len(),
            ))
        }),
        ConflictSideArg::BaseIndex(idx) => conflict.bases.get(idx).ok_or_else(|| {
            if conflict.bases.is_empty() {
                CliError::Resolve(format!(
                    "base {} is out of range for {}: conflict has no bases (use side-1..=side-{})",
                    idx.saturating_add(1),
                    escape(path),
                    conflict.adds.len(),
                ))
            } else {
                CliError::Resolve(format!(
                    "base {} is out of range for {}: conflict has {} bases (use base-1..=base-{})",
                    idx.saturating_add(1),
                    escape(path),
                    conflict.bases.len(),
                    conflict.bases.len(),
                ))
            }
        }),
        ConflictSideArg::Current | ConflictSideArg::After | ConflictSideArg::Before => {
            if conflict.is_multi_sided() {
                let index_hint = if conflict.bases.is_empty() {
                    format!("'side-1'..='side-{}'", conflict.adds.len())
                } else {
                    format!(
                        "'side-1'..='side-{}' or 'base-1'..='base-{}'",
                        conflict.adds.len(),
                        conflict.bases.len(),
                    )
                };
                return Err(CliError::Resolve(format!(
                    "cannot select '{}' on {}-sided conflict at {}: pass an explicit side index ({index_hint}), use '--extract <dest> --side side-<i>', or use '--tool <tool>'",
                    side.label_for_origin(conflict.origin),
                    conflict.adds.len(),
                    escape(path),
                )));
            }
            let selected = match side {
                ConflictSideArg::Current => conflict.adds.first(),
                ConflictSideArg::After => conflict.bases.first(),
                ConflictSideArg::Before => conflict.adds.get(1),
                ConflictSideArg::AddIndex(_) | ConflictSideArg::BaseIndex(_) => None,
            };
            selected.ok_or_else(|| CliError::Resolve("invalid conflict side".to_owned()))
        }
    }
}

fn resolve_conflict_path(
    conflicts: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    folding: NameFolding,
) -> Result<Vec<u8>, CliError> {
    if conflicts.contains_key(path) {
        return Ok(path.to_vec());
    }
    if folding.any() && !path.is_empty() {
        let key = |p: &[u8]| {
            p.split(|&b| b == b'/')
                .map(|c| folding.key(c))
                .collect::<Vec<_>>()
        };
        let wanted = key(path);
        let matches: Vec<&Vec<u8>> = conflicts.keys().filter(|c| key(c) == wanted).collect();
        match matches.as_slice() {
            [only] => return Ok((*only).clone()),
            [] => {}
            _ => {
                return Err(CliError::AmbiguousPath(path.to_vec()));
            }
        }
    }
    Err(not_conflicted_error(path, conflicts))
}

fn not_conflicted_error(path: &[u8], conflicts: &BTreeMap<Vec<u8>, Entry>) -> CliError {
    CliError::NotConflicted {
        path: escape(path),
        conflicted: conflicts.keys().map(|p| escape(p)).collect(),
    }
}

fn load_tool_side_bytes(
    store: &dyn ObjectStore,
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<Vec<u8>, CliError> {
    match (side.kind, &side.target) {
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            read_file(store, target).map_err(CliError::from)
        }
        (None, None) => Ok(Vec::new()),
        _ => Err(CliError::Resolve("invalid conflict side".to_owned())),
    }
}

fn apply_conflict_side(
    store: &dyn ObjectStore,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<(), CliError> {
    target_flat.remove(path);
    match (side.kind, &side.target) {
        (None, None) => Ok(()),
        (Some(EntryKind::Directory), Some(tree_id)) => {
            // Validate the stored tree before inserting it into the target tree.
            let _ = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind: EntryKind::Directory,
                    target: tree_id.clone(),
                },
            );
            Ok(())
        }
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => {
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind,
                    target: target.clone(),
                },
            );
            Ok(())
        }
        _ => Err(CliError::Resolve("invalid conflict side".to_owned())),
    }
}

fn conflict_markers_error(path: &[u8]) -> CliError {
    let escaped = escape(path);
    CliError::Resolve(format!(
        "refusing to mark {escaped} resolved: file still contains conflict markers; edit it to remove the markers, use 'ord resolve --take <side> {escaped}', or pass --allow-markers if the marker lines are intentional"
    ))
}

fn check_disk_markers(repo: &Repo, path: &[u8]) -> Result<(), CliError> {
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let bytes = fs::read(&abs).map_err(|source| CliError::Io {
        path: abs.clone(),
        source,
    })?;
    if conflict::contains_markers(&bytes) {
        return Err(conflict_markers_error(path));
    }
    Ok(())
}

use cache::{flatten_conflict_dir_sides, ConflictDirSides};

fn apply_disk_state(
    repo: &Repo,
    store: &dyn ObjectStore,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    conflict: &MultiConflict,
    wc_state: &WcState,
    allow_markers: bool,
) -> Result<(), CliError> {
    apply_disk_state_for_platform(
        repo,
        store,
        target_flat,
        path,
        conflict,
        wc_state,
        allow_markers,
        cfg!(unix),
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_disk_state_for_platform(
    repo: &Repo,
    store: &dyn ObjectStore,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    conflict: &MultiConflict,
    wc_state: &WcState,
    allow_markers: bool,
    is_unix: bool,
) -> Result<(), CliError> {
    target_flat.remove(path);
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    match classify_metadata_at(&abs, &meta) {
        FsEntryKind::Symlink => {
            let link = fs::read_link(&abs).map_err(|source| CliError::Io {
                path: abs.clone(),
                source,
            })?;
            let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
            ))?;
            let target = store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind: EntryKind::Symlink,
                    target,
                },
            );
            Ok(())
        }
        FsEntryKind::RealFile => {
            let bytes = fs::read(&abs).map_err(|source| CliError::Io {
                path: abs.clone(),
                source,
            })?;
            if !allow_markers && conflict::contains_markers(&bytes) {
                return Err(conflict_markers_error(path));
            }
            let kind = file_kind::classify_resolved_file_for_platform(
                is_unix,
                file_kind::owner_exec_bit(&meta),
                path,
                ConflictSideKinds::from_multi_conflict(conflict),
                wc_state.records.get(path).map(|r| &r.state),
            )?;
            let target = store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
            target_flat.insert(path.to_vec(), Entry { kind, target });
            Ok(())
        }
        FsEntryKind::RealDir => {
            let dir_sides = flatten_conflict_dir_sides(store, path, conflict)?;
            scan_dir_into_flat(
                repo,
                store,
                &abs,
                path,
                wc_state,
                &dir_sides,
                is_unix,
                target_flat,
            )
        }
        FsEntryKind::ReparsePoint | FsEntryKind::Other => Err(CliError::Resolve(format!(
            "cannot mark {} resolved: unsupported file type on disk",
            escape(path)
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_into_flat(
    repo: &Repo,
    store: &dyn ObjectStore,
    dir: &Path,
    prefix: &[u8],
    wc_state: &WcState,
    dir_sides: &ConflictDirSides,
    is_unix: bool,
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    let entries = fs::read_dir(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let os_name = entry.file_name();
        let name = os_bytes(&os_name).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        if name == b".ord" || name == b".git" {
            continue;
        }
        if check_entry_name(&name).is_err() {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a name a tree cannot hold",
            )));
        }
        if is_hfs_repository_alias(&name) {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a repository directory alias",
            )));
        }
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_abs) in children {
        let child_rel = join(prefix, &name);
        let meta = fs::symlink_metadata(&child_abs).map_err(|source| CliError::Io {
            path: child_abs.clone(),
            source,
        })?;
        match classify_metadata_at(&child_abs, &meta) {
            FsEntryKind::Symlink => {
                let link = fs::read_link(&child_abs).map_err(|source| CliError::Io {
                    path: child_abs.clone(),
                    source,
                })?;
                let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                    KernelError::InvalidParams(
                        "symlink target is not valid Unicode on this platform",
                    ),
                ))?;
                let target =
                    store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
                out.insert(
                    child_rel,
                    Entry {
                        kind: EntryKind::Symlink,
                        target,
                    },
                );
            }
            FsEntryKind::RealFile => {
                let bytes = fs::read(&child_abs).map_err(|source| CliError::Io {
                    path: child_abs.clone(),
                    source,
                })?;
                let kind = file_kind::classify_resolved_file_for_platform(
                    is_unix,
                    file_kind::owner_exec_bit(&meta),
                    &child_rel,
                    dir_sides.side_kinds(&child_rel),
                    wc_state.records.get(&child_rel).map(|r| &r.state),
                )?;
                let target =
                    store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
                out.insert(child_rel, Entry { kind, target });
            }
            FsEntryKind::RealDir => {
                scan_dir_into_flat(
                    repo, store, &child_abs, &child_rel, wc_state, dir_sides, is_unix, out,
                )?;
            }
            FsEntryKind::ReparsePoint | FsEntryKind::Other => {}
        }
    }
    Ok(())
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

mod cache;
mod dry_run;
mod extract;
use extract::{
    disk_path, extract_tree, extract_trusted_anchor, normalize_extract_path, reject_symlink_leaf,
    write_extracted_file, write_extracted_symlink,
};
#[cfg(test)]
use extract::{disk_path_for_platform, extract_tree_for_platform, DiskPathPlatform};
mod format;
mod interactive;
#[cfg(test)]
use interactive::resolve_interactive_in;
use interactive::{resolve_interactive, show_conflicts};

mod json_output;
mod tool_mode;
use tool_mode::{resolve_configured_tool, resolve_tool_entry_kind, validate_tool_conflict};
#[cfg(test)]
mod tests;
