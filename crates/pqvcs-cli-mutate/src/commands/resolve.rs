//! `ord resolve` — inspect and resolve conflicts in the working copy or a targeted revision.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use clap::{ArgGroup, Args};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, LazySigner, VerifiedKeyStore};
use crate::ops::{record, OpIndex};
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::conflict;
use crate::wc::portable::fold_key;
use crate::wc::scan;
use crate::wc::state::{mtime_ns, Entry, PathState, WcState};
#[cfg(test)]
use crate::wc::tree::{build_tree, join};
use crate::wc::tree::{flatten, EmptyDirs, TreeCache, TreePatch};

use super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, load_change, reachable_children,
    rev_prefix, topo_sort,
};
use super::mergetool;
use super::rebase::replay_revision;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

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
        .args(["list", "show", "extract", "take", "mark_resolved", "tool"])
))]
pub struct ResolveArgs {
    /// Target revision to inspect or resolve (defaults to the working copy `@`).
    #[arg(short = 'r', long, value_name = "REV")]
    pub revision: Option<String>,

    /// List all conflicted paths with their conflict kind, hunk counts, and sides.
    #[arg(long, conflicts_with_all = ["show", "extract", "side", "take", "mark_resolved", "tool", "all", "paths"])]
    pub list: bool,

    /// Show bounded inline diff3 conflict hunks (or non-text summaries) for conflicted paths.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "tool"])]
    pub show: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["list", "show", "take", "mark_resolved", "tool", "all"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract): current/ours, after/base, before/theirs, side-<N>, or base-<N>.
    #[arg(long, value_name = "SIDE", requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side (current/ours, after/base, before/theirs, side-<N>, or base-<N>).
    #[arg(long, value_name = "SIDE", conflicts_with_all = ["list", "show", "extract", "side", "mark_resolved", "tool"])]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(long, conflicts_with_all = ["list", "show", "extract", "side", "take", "tool"])]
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
        conflicts_with_all = ["list", "show", "extract", "side", "take", "mark_resolved", "json"]
    )]
    pub tool: Option<String>,

    /// Target all conflicted paths in the targeted revision.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "paths"])]
    pub all: bool,

    /// Allow resolve during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,

    /// Conflicted paths to inspect or resolve.
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves conflicts in the working copy or a targeted revision.
pub fn resolve(args: &ResolveArgs, ctx: &RunContext) -> Result<(), CliError> {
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
        return apply_resolution(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::MarkResolved {
                allow_markers: args.allow_markers,
            },
            ctx.is_json(),
        );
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
    rev_id: ObjectId,
    is_wc: bool,
    flat: BTreeMap<Vec<u8>, Entry>,
}

struct RewritePlan {
    resolved_id: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
}

struct PreparedResolution {
    resolved_details: Vec<(Vec<u8>, String)>,
    rewrite: RewritePlan,
}

fn format_conflict_entry(
    path: &[u8],
    summary: &conflict::ConflictSummary,
    modified: bool,
) -> String {
    let status = if modified { " (modified on disk)" } else { "" };
    let kind_desc = match conflict::origin_label(summary.origin) {
        Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
        None => summary.kind.as_str().to_owned(),
    };
    let mut out = if summary.is_multi_sided() {
        format!(
            "{} [{kind_desc}, {} sides]{status}\n",
            escape(path),
            summary.adds.len(),
        )
    } else {
        format!("{} [{kind_desc}]{status}\n", escape(path))
    };
    if let Some(hunks) = summary.hunk_count {
        let word = if hunks == 1 { "hunk" } else { "hunks" };
        out.push_str(&format!("  hunks:   {hunks} conflicting {word}\n"));
    }
    if summary.is_multi_sided() {
        for (idx, side) in summary.adds.iter().enumerate() {
            let prefix = format!("side {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", side.render_detailed()));
        }
        for (idx, base) in summary.bases.iter().enumerate() {
            let prefix = format!("base {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", base.render_detailed()));
        }
    } else {
        let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
        let cur_prefix = format!("{cur_label}:");
        let base_prefix = format!("{base_label}:");
        let oth_prefix = format!("{oth_label}:");
        out.push_str(&format!(
            "  {cur_prefix:<8} {}\n  {base_prefix:<8} {}\n  {oth_prefix:<8} {}\n",
            summary.current.render_detailed(),
            summary.after.render_detailed(),
            summary.before.render_detailed(),
        ));
    }
    out
}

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
        let case_insensitive = repo.config().case_insensitive;
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&conflicts, req, case_insensitive)?;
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

#[cfg(test)]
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
    let resolved = resolve_conflict_path(&conflicts, req_path, repo.config().case_insensitive)?;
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
            return Err(KernelError::InvalidParams("invalid conflict side").into());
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
    let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;

    let pre_target = load_target_revision_meta(&repo, &idx, rev_expr)?;
    if !pre_target.is_wc && matches!(mode, ResolutionMode::MarkResolved { .. }) {
        let prefix = rev_prefix(&pre_target.rev_id);
        return Err(CliError::Resolve(format!(
            "--mark-resolved only applies to the working copy (@); for revision {prefix}, use 'ord resolve -r {prefix} --take <side> <path>' or 'ord resolve -r {prefix} --tool <tool> <path>'"
        )));
    }

    let case_insensitive = repo.config().case_insensitive;
    let resolved_targets = resolve_conflict_paths_incremental(
        repo.store(),
        &pre_target.change.tree,
        all,
        &paths,
        case_insensitive,
    )?;
    let resolved_paths: Vec<Vec<u8>> = resolved_targets
        .iter()
        .map(|(path, _)| path.clone())
        .collect();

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
            for (path, entry) in &resolved_targets {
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
            load_target_revision_meta(&repo, &idx, None)?
        } else {
            load_revision_meta_by_id(&repo, &idx, &pre_target.rev_id)?
        };
        let wc_state = match (mode, bridge.wc_state()) {
            (ResolutionMode::MarkResolved { .. }, Some(state)) => state.clone(),
            (ResolutionMode::MarkResolved { .. }, None) => WcState::load(&repo)?,
            (ResolutionMode::Take(_), _) => WcState::default(),
        };

        let mut resolved_details = Vec::with_capacity(resolved_paths.len());
        let rewrite = repo.with_store_batch(|batch| {
            let mut tree_cache = TreeCache::new(batch);
            let mut patches = Vec::with_capacity(resolved_paths.len());
            for path in &resolved_paths {
                let Some(entry) = conflict_entry_at(&mut tree_cache, &target.change.tree, path)?
                else {
                    let conflicts = collect_conflicts_in_tree(batch, &target.change.tree)?;
                    return Err(not_conflicted_error(path, &conflicts));
                };
                let (patch, how) = match mode {
                    ResolutionMode::Take(side_arg) => {
                        let conflict = load_conflict(&repo, &entry.target)?;
                        let side = select_side(&conflict, side_arg, path)?;
                        let patch = patch_for_conflict_side(&mut tree_cache, side)?;
                        (
                            patch,
                            format!("took {}", side_arg.label_for_origin(conflict.origin)),
                        )
                    }
                    ResolutionMode::MarkResolved { allow_markers } => {
                        let conflict = load_conflict(&repo, &entry.target)?;
                        let patch = patch_for_disk_state(
                            &repo,
                            batch,
                            path,
                            &conflict,
                            &wc_state,
                            allow_markers,
                        )?;
                        (patch, "marked resolved".to_owned())
                    }
                };
                patches.push((path.clone(), patch));
                resolved_details.push((path.clone(), how));
            }

            let target_tree = tree_cache.splice_into(batch, &target.change.tree, &patches)?;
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
            rewrite,
        })
    })();

    let PreparedResolution {
        resolved_details,
        rewrite,
    } = result.map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;

    let needs_checkout = rewrite.old_wc_tree != rewrite.new_wc_tree;
    let op_kind = if rewrite.created.len() == 1 {
        op_type::RESTORE
    } else {
        op_type::REBASE
    };
    let op = (|| {
        if needs_checkout {
            checkout::begin(&repo, &rewrite.old_wc_tree, &rewrite.new_wc_tree)?;
        }
        record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_kind,
            &rewrite.next_view,
            &rewrite.created,
            None,
        )
    })()
    .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
    let checkout_report = if needs_checkout {
        let (report, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &rewrite.old_wc_tree,
            &rewrite.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
        Some(report)
    } else {
        None
    };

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

        let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, &verified)?;

        let pre_target = load_target_revision_meta(&repo, &idx, rev_expr)?;
        let case_insensitive = repo.config().case_insensitive;
        let resolved_targets = resolve_conflict_paths_incremental(
            repo.store(),
            &pre_target.change.tree,
            all,
            &paths,
            case_insensitive,
        )?;
        let resolved_paths: Vec<Vec<u8>> = resolved_targets
            .iter()
            .map(|(path, _)| path.clone())
            .collect();

        // Validate every targeted conflict is a text file before snapshotting
        // unrelated edits so non-text conflicts fail without mutating history.
        for (path, entry) in &resolved_targets {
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
            load_target_revision_meta(&repo, &idx, None)?.rev_id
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
                    let _ = write_stdout(ctx, &summary);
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
    let target = load_revision_meta_by_id(&repo, &idx, target_rev)?;
    let mut tree_cache = TreeCache::new(repo.store());
    let entry = conflict_entry_at(&mut tree_cache, &target.change.tree, path)?;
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
    let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, key_store)?;

    let target = if is_wc {
        load_target_revision_meta(&repo, &idx, None)?
    } else {
        let reachable = crate::revset::all_reachable(&repo, &idx)?;
        if !reachable.contains(target_rev) {
            return Err(CliError::Resolve(format!(
                "cannot commit merge for {}: revision {} was rewritten by another command while the merge tool was open; run 'ord status' to inspect the repository",
                escape(path),
                rev_prefix(target_rev),
            )));
        }
        load_revision_meta_by_id(&repo, &idx, target_rev)?
    };
    let mut verify_cache = TreeCache::new(repo.store());
    match verify_cache.flat_entry_at(&target.change.tree, path)? {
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

    let rewrite = repo.with_store_batch(|batch| {
        let file_target = store_file(
            batch,
            repo.config().hash,
            merged_bytes,
            &ChunkerParams::default(),
        )?;
        let patches = [(
            path.to_vec(),
            TreePatch::Set(Entry {
                kind: resolved_kind,
                target: file_target,
            }),
        )];
        let mut tree_cache = TreeCache::new(batch);
        let target_tree = tree_cache.splice_into(batch, &target.change.tree, &patches)?;
        rewrite_and_replay_in(
            &repo,
            batch,
            &target.view,
            &target.rev_id,
            &target.change,
            target_tree,
        )
    })?;

    let needs_checkout = rewrite.old_wc_tree != rewrite.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &rewrite.old_wc_tree, &rewrite.new_wc_tree)?;
    }
    let op_kind = if rewrite.created.len() == 1 {
        op_type::RESTORE
    } else {
        op_type::REBASE
    };
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_kind,
        &rewrite.next_view,
        &rewrite.created,
        None,
    )?;
    let checkout_report = if needs_checkout {
        let (report, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &rewrite.old_wc_tree,
            &rewrite.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
        Some(report)
    } else {
        None
    };
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(|source| {
        CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }
    })?;
    Ok((rewrite.resolved_id, checkout_report))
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
    let old_wc_tree = load_change(store, &view.working_copy)?.tree;
    let children = reachable_children(store, view)?;
    let descendants = descendants_of([target_rev.clone()], &children);
    let desc_order = topo_sort(store, &descendants)?;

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

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    rewritten.insert(target_rev.clone(), resolved_id.clone());
    let mut created: Vec<ObjectId> = vec![resolved_id.clone()];

    for desc_id in desc_order {
        let desc_change = super::integrate::load_change(store, &desc_id)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, _conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            &desc_id,
            &desc_change,
            new_parents,
            now,
        )?;
        rewritten.insert(desc_id, new_id.clone());
        created.push(new_id);
    }

    let remap = |id: &ObjectId| rewritten.get(id).cloned().unwrap_or_else(|| id.clone());
    let remap_entries = |entries: &[(Vec<u8>, ObjectId)]| {
        entries
            .iter()
            .map(|(n, id)| (n.clone(), remap(id)))
            .collect()
    };
    let next_view = View::new_with_workspaces(
        remap(&view.working_copy),
        remap_entries(view.branches()),
        view.tags().to_vec(),
        remap_entries(view.workspaces()),
    )?;
    store.put(&next_view.encode()?)?;
    let new_wc_tree =
        super::integrate::load_change(store, repo.workspace_working_copy(&next_view)?)?.tree;

    Ok(RewritePlan {
        resolved_id,
        next_view,
        created,
        old_wc_tree,
        new_wc_tree,
    })
}

fn render_partial_tool_summary(committed: &[Vec<u8>], remaining: &[Vec<u8>]) -> String {
    let saved_list: Vec<String> = committed.iter().map(|p| escape(p)).collect();
    let remaining_list: Vec<String> = remaining.iter().map(|p| escape(p)).collect();
    format!(
        "saved {} resolved file(s): {}\nremaining conflict(s) ({}): {}\n",
        committed.len(),
        saved_list.join(", "),
        remaining.len(),
        remaining_list.join(", "),
    )
}

fn load_target_revision(
    repo: &Repo,
    idx: &OpIndex,
    rev_expr: Option<&str>,
) -> Result<TargetRevision, CliError> {
    let meta = load_target_revision_meta(repo, idx, rev_expr)?;
    let root = Tree::decode(&repo.store().get(&meta.change.tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(TargetRevision {
        rev_id: meta.rev_id,
        is_wc: meta.is_wc,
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
    Ok(MultiConflict::decode_any(&repo.store().get(id)?).map_err(KernelError::from)?)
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
            selected.ok_or_else(|| KernelError::InvalidParams("invalid conflict side").into())
        }
    }
}

fn resolve_conflict_path(
    conflicts: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if conflicts.contains_key(path) {
        return Ok(path.to_vec());
    }
    if case_insensitive && !path.is_empty() {
        let wanted: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(fold_key).collect();
        let matches: Vec<&Vec<u8>> = conflicts
            .keys()
            .filter(|candidate| {
                let parts: Vec<Vec<u8>> = candidate.split(|&b| b == b'/').map(fold_key).collect();
                parts == wanted
            })
            .collect();
        match matches.as_slice() {
            [only] => return Ok((*only).clone()),
            [] => {}
            _ => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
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
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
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

#[cfg(test)]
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
    match patch_for_disk_state_for_platform(
        repo,
        store,
        path,
        conflict,
        wc_state,
        allow_markers,
        is_unix,
    )? {
        TreePatch::Remove => Ok(()),
        TreePatch::Set(entry) if entry.kind == EntryKind::Directory => {
            let tree = Tree::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
            let mut rel = BTreeMap::new();
            flatten(store, &tree, &mut rel, None, EmptyDirs::Keep)?;
            for (k, v) in rel {
                target_flat.insert(join(path, &k), v);
            }
            Ok(())
        }
        TreePatch::Set(entry) => {
            target_flat.insert(path.to_vec(), entry);
            Ok(())
        }
    }
}

fn extract_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    dest: &Path,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    let mut entries = BTreeMap::new();
    flatten(store, tree, &mut entries, None, EmptyDirs::Keep)?;
    ensure_dir_no_symlinks(dest, trusted_anchor)?;
    for (rel, entry) in entries {
        let full = disk_path(dest, &rel)?;
        match entry.kind {
            EntryKind::Directory => {
                ensure_dir_no_symlinks(&full, Some(dest))?;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_file(
                    &full,
                    &bytes,
                    entry.kind == EntryKind::Executable,
                    Some(dest),
                )?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_symlink(&full, &bytes, Some(dest))?;
            }
            EntryKind::Submodule | EntryKind::Conflict => {}
        }
    }
    Ok(())
}

fn write_extracted_file(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_no_symlinks(parent, trusted_anchor)?;
    }
    reject_symlink_leaf(dest)?;
    let mut file = open_extracted_file_nofollow(dest)?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        file.set_permissions(perms).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn write_extracted_symlink(
    dest: &Path,
    target_bytes: &[u8],
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_no_symlinks(parent, trusted_anchor)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(meta) = fs::symlink_metadata(dest)
            && !meta.file_type().is_dir()
        {
            fs::remove_file(dest).map_err(|source| CliError::Io {
                path: dest.to_path_buf(),
                source,
            })?;
        }
        let target = OsStr::from_bytes(target_bytes);
        std::os::unix::fs::symlink(target, dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_extracted_file(dest, target_bytes, false, trusted_anchor)
    }
}

/// Joins relative destinations against `cwd` and strips trailing slashes and
/// `.` components so `symlink_metadata` inspects the leaf itself rather than
/// following a symlink via POSIX trailing-slash resolution.
fn normalize_extract_path(cwd: &Path, dest: &Path) -> PathBuf {
    let raw = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    };
    let mut out = PathBuf::new();
    for comp in raw.components() {
        if comp != Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        cwd.to_path_buf()
    } else {
        out
    }
}

/// Returns `Some(cwd)` when `dest_abs` descends strictly beneath `cwd` without
/// `..` components, so walking components starts at `cwd` instead of re-checking
/// OS-level symlinks above `cwd`.
fn extract_trusted_anchor<'a>(cwd: &'a Path, dest: &Path, dest_abs: &Path) -> Option<&'a Path> {
    let has_parent_dir = dest.components().any(|c| matches!(c, Component::ParentDir));
    if has_parent_dir {
        return None;
    }
    dest_abs.starts_with(cwd).then_some(cwd)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn symlink_extract_error(path: &Path) -> CliError {
    CliError::Resolve(format!(
        "cannot extract through symlink {}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

fn reject_symlink_leaf(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(path.as_os_str().as_encoded_bytes())
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Rewrites macOS top-level OS symlinks (`/var`, `/tmp`, `/etc`) to their
/// canonical `/private/...` targets when they appear as a proper ancestor prefix.
#[cfg(target_os = "macos")]
fn rewrite_macos_os_prefix(path: &Path) -> PathBuf {
    for (alias, real) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias)
            && !rest.as_os_str().is_empty()
        {
            return Path::new(real).join(rest);
        }
    }
    path.to_path_buf()
}

/// Walks every component of `dir` (starting from `trusted_anchor` when
/// applicable) using `symlink_metadata`, rejecting any symlink or non-directory
/// component and creating missing directories one component at a time.
fn ensure_dir_no_symlinks(dir: &Path, trusted_anchor: Option<&Path>) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    let owned_dir;
    let (mut cur, remainder): (PathBuf, &Path) = match trusted_anchor
        .and_then(|anchor| dir.strip_prefix(anchor).ok().map(|rest| (anchor, rest)))
    {
        Some((anchor, rest)) if !rest.components().any(|c| matches!(c, Component::ParentDir)) => {
            (anchor.to_path_buf(), rest)
        }
        _ => {
            #[cfg(target_os = "macos")]
            {
                owned_dir = rewrite_macos_os_prefix(dir);
                (PathBuf::new(), owned_dir.as_path())
            }
            #[cfg(not(target_os = "macos"))]
            {
                (PathBuf::new(), dir)
            }
        }
    };

    for comp in remainder.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(symlink_extract_error(&cur));
                    }
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => {
                        return Err(CliError::Resolve(format!(
                            "cannot extract through non-directory {}",
                            escape(cur.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(create_err)
                                if create_err.kind() == io::ErrorKind::AlreadyExists =>
                            {
                                let meta =
                                    fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
                                        path: cur.clone(),
                                        source,
                                    })?;
                                if is_symlink_or_reparse(&meta) {
                                    return Err(symlink_extract_error(&cur));
                                }
                                if !meta.file_type().is_dir() {
                                    return Err(CliError::Resolve(format!(
                                        "cannot extract through non-directory {}",
                                        escape(cur.as_os_str().as_encoded_bytes())
                                    )));
                                }
                            }
                            Err(source) => {
                                return Err(CliError::Io { path: cur, source });
                            }
                        }
                    }
                    Err(source) => {
                        return Err(CliError::Io { path: cur, source });
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use rustix::fs::{open, Mode, OFlags};

    let fd = open(
        dest,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::TRUNC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|err| {
        if err == rustix::io::Errno::LOOP {
            CliError::Resolve(format!(
                "cannot extract to symlink {}",
                escape(dest.as_os_str().as_encoded_bytes())
            ))
        } else {
            CliError::Io {
                path: dest.to_path_buf(),
                source: io::Error::from(err),
            }
        }
    })?;
    let file = fs::File::from(fd);
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    file.set_len(0).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
}

fn disk_path(root: &Path, rel: &[u8]) -> Result<PathBuf, CliError> {
    let mut out = root.to_path_buf();
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        let os = bytes_to_os(comp).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        out.push(os);
    }
    Ok(out)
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

#[cfg(unix)]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

fn render_resolved(resolved: &[(Vec<u8>, String)], report: Option<&CheckoutReport>) -> String {
    let mut out = String::new();
    for (path, how) in resolved {
        out.push_str(&format!("resolved {} ({how})\n", escape(path)));
    }
    if let Some(report) = report {
        for rescue in &report.rescues {
            let change: String = rescue.change.render().chars().take(8).collect();
            out.push_str(&format!(
                "rescued {} files into {change}\n",
                rescue.paths.len()
            ));
        }
        for path in &report.unmaterialized {
            out.push_str(&format!("unmaterialized {}\n", escape(path)));
        }
        for path in &report.pending {
            out.push_str(&format!("pending {}\n", escape(path)));
        }
    }
    out
}

mod interactive;
#[cfg(test)]
use interactive::resolve_interactive_in;
use interactive::{resolve_interactive, show_conflicts};

mod json_output;
mod tool_mode;
use tool_mode::{resolve_configured_tool, resolve_tool_entry_kind, validate_tool_conflict};
mod tree_ops;
#[cfg(test)]
use tree_ops::patch_for_disk_state_for_platform;
use tree_ops::{
    collect_conflicts_in_tree, conflict_entry_at, load_revision_meta_by_id,
    load_target_revision_meta, load_working_copy_meta, patch_for_conflict_side,
    patch_for_disk_state, resolve_conflict_paths_incremental,
};
#[cfg(test)]
mod tests;
