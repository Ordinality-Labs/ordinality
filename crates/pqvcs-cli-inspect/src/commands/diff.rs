//! `ord diff`: read-only line-level diffs for the working copy or between
//! revisions.
//!
//! Opens the repository under [`LockMode::Read`], never takes a persisted
//! working-copy `Snapshot`, and never records an `Operation`. Whenever the
//! diff reads `@` or uses default arguments, unsaved working-copy edits are
//! scanned into an ephemeral [`ScanOverlayStore`] so pre-save review reflects
//! the live working tree without mutating `.ord/` or `.git/`.

use std::fmt::Write as _;
use std::path::PathBuf;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::difftool;
use super::integrate::load_change;
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset::{self, ResolvedRevision};
use crate::wc::overlay::ScanOverlayStore;
use pqvcs_cli_core::prefs::{
    resolve_diff_context, resolve_diff_layout, resolve_diff_side_by_side_overflow,
    resolve_diff_syntax, DiffLayoutMode, DiffSideBySideOverflowMode, DiffSyntaxMode,
    LayeredPreferences, PrefKey,
};
use pqvcs_cli_engine::wc::scan::scan_revision_with_store_scoped_from_view;

/// Value for the `--syntax` flag on diff-rendering commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyntaxChoice {
    /// Highlight syntax automatically when terminal color is active.
    Auto,
    /// Highlight syntax whenever ANSI styling is active.
    Always,
    /// Disable syntax highlighting even when terminal color is active.
    Never,
}

impl SyntaxChoice {
    pub(crate) const fn into_mode(self) -> DiffSyntaxMode {
        match self {
            Self::Auto => DiffSyntaxMode::Auto,
            Self::Always => DiffSyntaxMode::Always,
            Self::Never => DiffSyntaxMode::Never,
        }
    }
}

/// Value for the `--overflow` flag on side-by-side diff-rendering commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverflowChoice {
    /// Wrap long lines across aligned continuation rows.
    Wrap,
    /// Clip long lines at the pane edge with a visible overflow marker.
    Truncate,
}

impl OverflowChoice {
    pub(crate) const fn into_mode(self) -> DiffSideBySideOverflowMode {
        match self {
            Self::Wrap => DiffSideBySideOverflowMode::Wrap,
            Self::Truncate => DiffSideBySideOverflowMode::Truncate,
        }
    }
}

/// Whitespace-ignoring diff flags shared across `ord diff`, `ord show`,
/// `ord log`, and `ord range-diff`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiffWhitespaceArgs {
    /// Ignore all whitespace when comparing lines.
    pub(crate) ignore_all_space: bool,
    /// Ignore changes in the amount of whitespace.
    pub(crate) ignore_space_change: bool,
    /// Ignore changes whose lines are all blank.
    pub(crate) ignore_blank_lines: bool,
}

impl DiffWhitespaceArgs {
    /// Resolves the effective [`WhitespaceMode`] (`-w` takes precedence over `-b`).
    pub(crate) const fn whitespace_mode(self) -> WhitespaceMode {
        if self.ignore_all_space {
            WhitespaceMode::IgnoreAllSpace
        } else if self.ignore_space_change {
            WhitespaceMode::IgnoreSpaceChange
        } else {
            WhitespaceMode::Exact
        }
    }

    /// Converts CLI flags into [`WhitespaceOptions`] for the diff engine.
    pub(crate) const fn into_options(self) -> WhitespaceOptions {
        WhitespaceOptions {
            mode: self.whitespace_mode(),
            ignore_blank_lines: self.ignore_blank_lines,
        }
    }

    /// Returns `true` when any whitespace or blank-line ignoring flag is set.
    pub(crate) const fn is_active(self) -> bool {
        self.ignore_all_space || self.ignore_space_change || self.ignore_blank_lines
    }
}

/// Arguments of `ord diff`.
#[derive(Debug, Default)]
pub struct DiffArgs {
    /// Show changes introduced by a single revision (compared against its first parent).
    pub revision: Option<String>,
    /// Starting revision for a comparison (defaults to `@-`, or empty tree if `@` has no parent).
    pub from: Option<String>,
    /// Ending revision for a comparison (defaults to `@`).
    pub to: Option<String>,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    pub context: Option<usize>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    pub stat: bool,
    /// Show only the paths of changed files instead of unified hunks.
    pub name_only: bool,
    /// Show changed file paths with their status codes (A/M/D/R/C) instead of unified hunks.
    pub name_status: bool,
    /// Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks.
    pub word_diff: bool,
    /// Control built-in syntax highlighting on terminal diffs (`auto`, `always`, or `never`; defaults to `diff.syntax` or `auto`).
    pub(crate) syntax: Option<SyntaxChoice>,
    /// Show changes in a built-in two-column side-by-side layout (falls back to unified below 60 columns).
    pub side_by_side: bool,
    /// Show changes in single-column unified layout (overrides `diff.layout=side-by-side`).
    pub unified: bool,
    /// Target terminal width in columns for side-by-side output (defaults to `COLUMNS`, terminal width, or 80).
    pub width: Option<usize>,
    /// Control how long lines overflow side-by-side panes (`wrap` or `truncate`; defaults to `diff.side_by_side_overflow` or `wrap`).
    pub(crate) overflow: Option<OverflowChoice>,
    /// Detect renamed files (optional similarity percentage 0..=100, default 50).
    pub find_renames: Option<u8>,
    /// Detect copied files as well as renames (optional similarity percentage 0..=100, default 50).
    pub find_copies: Option<u8>,
    /// Launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or `env`).
    pub tool: Option<String>,
    /// Exit with status 1 if effective differences exist, 0 otherwise.
    pub exit_code: bool,
    /// Check added lines for trailing whitespace, space-before-tab indentation, and conflict markers.
    pub check: bool,
    /// Whitespace-ignoring diff flags.
    pub(crate) whitespace: DiffWhitespaceArgs,
    /// Limit diff output to these file or directory paths.
    pub paths: Vec<PathBuf>,
}

pub(crate) use pqvcs_cli_engine::commands::diff_core::{
    compute_tree_diffs, diff_path_entries, diff_planned_entry, is_regular_file, plan_tree_diffs,
    render_name_only, render_name_status_styled, render_patches_styled, render_patches_with_layout,
    render_stat_entries_styled, render_stat_summary_styled, write_diff_files, write_diff_summary,
    write_diff_summary_counts, DiffChangeKind, DiffDetail, DiffOptions, FileDiff, PatchLayout,
    PatchRenderMode, PlannedDiffEntry, SideBySideOverflow, WhitespaceMode, WhitespaceOptions,
    DEFAULT_SIDE_BY_SIDE_WIDTH,
};

/// Defers loading layered preferences until a flag, revset, or rendering mode
/// actually reads a preference key.
struct LazyPreferences<'a> {
    ctx: &'a RunContext,
    repo_dir: &'a std::path::Path,
    loaded: Option<LayeredPreferences>,
}

impl<'a> LazyPreferences<'a> {
    fn new(ctx: &'a RunContext, repo_dir: &'a std::path::Path) -> Self {
        Self {
            ctx,
            repo_dir,
            loaded: None,
        }
    }

    fn get(&mut self) -> Result<&LayeredPreferences, CliError> {
        if let Some(ref prefs) = self.loaded {
            return Ok(prefs);
        }
        let loaded = self.ctx.layered_preferences(Some(self.repo_dir))?;
        Ok(self.loaded.insert(loaded))
    }
}

/// Shows unified diffs or file stats for the working copy or between revisions
/// under a shared read lock.
pub fn diff(args: &DiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let mut prefs = LazyPreferences::new(ctx, repo.dir());
    let effective_tool = if ctx.is_json()
        || args.stat
        || args.name_only
        || args.name_status
        || args.word_diff
        || args.side_by_side
        || args.unified
        || args.check
        || args.exit_code
    {
        None
    } else {
        let loaded = prefs.get()?;
        let pref_tool = loaded.configured_get(&PrefKey::DiffTool).map(|(v, _)| v);
        let pref_cmd = loaded.configured_get(&PrefKey::DiffToolCmd).map(|(v, _)| v);
        difftool::resolve_effective_tool(args.tool.as_deref(), pref_tool, pref_cmd)
    };
    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        difftool::validate_tool(tool, env_tmpl.as_deref())?;
    }
    let explicit_layout = if args.side_by_side {
        Some(DiffLayoutMode::SideBySide)
    } else if args.unified {
        Some(DiffLayoutMode::Unified)
    } else {
        None
    };
    let mut layout_pref = explicit_layout;
    if args.width.is_some() || args.overflow.is_some() {
        let resolved_layout = match layout_pref {
            Some(mode) => mode,
            None => {
                let mode = resolve_diff_layout(None, prefs.get()?)?;
                layout_pref = Some(mode);
                mode
            }
        };
        if args.width.is_some() && resolved_layout != DiffLayoutMode::SideBySide {
            return Err(KernelError::InvalidParams(
                "--width requires --side-by-side or diff.layout=side-by-side",
            )
            .into());
        }
        if args.overflow.is_some() && resolved_layout != DiffLayoutMode::SideBySide {
            return Err(KernelError::InvalidParams(
                "--overflow requires --side-by-side or diff.layout=side-by-side",
            )
            .into());
        }
    }

    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "diff needs the init operation first",
    ))?;
    let persisted_view = View::decode(&overlay.get(view_id)?).map_err(KernelError::from)?;

    let mut endpoints =
        resolve_endpoints(&repo, &overlay, &idx, &persisted_view, args, &mut prefs)?;
    if endpoints.from_is_wc || endpoints.to_is_wc {
        let path_scope: &[Vec<u8>] = if args.find_renames.is_none() && args.find_copies.is_none() {
            &include
        } else {
            &[]
        };
        let scan = scan_revision_with_store_scoped_from_view(
            &repo,
            &idx,
            view_id,
            &persisted_view,
            &[],
            path_scope,
            &overlay,
        )?;
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        if let Some((_, new_wc_id)) = scan.changed {
            if endpoints.from_is_wc {
                endpoints.from_id = Some(new_wc_id.clone());
            }
            if endpoints.to_is_wc {
                endpoints.to_id = new_wc_id;
            }
        }
    }

    let (from_id, to_id) = (endpoints.from_id, endpoints.to_id);
    let to_change = load_change(&overlay, &to_id)?;
    let from_tree = match &from_id {
        Some(id) => Some(load_change(&overlay, id)?.tree),
        None => None,
    };

    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        return launch_external_difftool(
            &repo,
            &overlay,
            from_tree.as_ref(),
            &to_change.tree,
            &include,
            repo.config().name_folding(),
            args.find_renames,
            args.find_copies,
            tool,
            env_tmpl.as_deref(),
        );
    }

    let ws = args.whitespace.into_options();
    let detail = if !ctx.is_json() && !ws.is_active() && (args.name_only || args.name_status) {
        DiffDetail::MetadataOnly
    } else if args.stat || args.name_only || args.name_status {
        DiffDetail::StatsOnly
    } else {
        DiffDetail::FullPatch
    };
    let include_patch = detail == DiffDetail::FullPatch;
    let context = if include_patch {
        match args.context {
            Some(lines) => lines,
            None => resolve_diff_context(None, prefs.get()?)?,
        }
    } else {
        args.context.unwrap_or(3)
    };
    let options = DiffOptions {
        context,
        detail,
        word_diff: args.word_diff,
        find_renames: args.find_renames,
        find_copies: args.find_copies,
        whitespace: ws.mode,
        ignore_blank_lines: ws.ignore_blank_lines,
    };
    let mut planned = plan_tree_diffs(
        &overlay,
        from_tree.as_ref(),
        &to_change.tree,
        &include,
        repo.config().name_folding(),
        options.find_renames,
        options.find_copies,
    )?;
    if !planned.is_empty() {
        let mut equiv = pqvcs_cli_git::git::promisor::PromisorEquivalence::new(
            &repo,
            &overlay,
            from_tree.clone(),
            Some(to_change.tree.clone()),
        );
        let mut filtered = Vec::with_capacity(planned.len());
        for item in planned {
            if item.old_path.is_none()
                && let (Some(before), Some(after)) = (&item.before, &item.after)
                && equiv.entries_equivalent(&item.path, before, after)?
            {
                continue;
            }
            filtered.push(item);
        }
        planned = filtered;
    }
    if detail != DiffDetail::MetadataOnly {
        super::promisor_hydrate::hydrate_planned_diffs(
            &repo,
            &overlay,
            from_tree.as_ref(),
            &to_change.tree,
            &mut planned,
        )?;
    }

    if ctx.is_json() {
        if include_patch {
            let mut stream_err: Option<CliError> = None;
            let mut total_files = 0usize;
            let mut check_issues = Vec::new();
            json::print_success_stream(ctx, "diff", |w| {
                w.object(|obj| {
                    obj.field_opt_str("from", from_id.as_ref().map(ObjectId::render).as_deref());
                    obj.field_str("to", &to_id.render());
                    obj.field_str("to_tree", &to_change.tree.render());
                    let mut total_ins = 0usize;
                    let mut total_del = 0usize;
                    obj.field_array("files", |arr| {
                        for item in &planned {
                            match diff_planned_entry(&overlay, item, options) {
                                Ok(entry) => {
                                    if options.ignores_whitespace()
                                        && entry.is_empty_text_modification()
                                    {
                                        continue;
                                    }
                                    total_files = total_files.saturating_add(1);
                                    if let Some(ins) = entry.insertions {
                                        total_ins = total_ins.saturating_add(ins);
                                    }
                                    if let Some(del) = entry.deletions {
                                        total_del = total_del.saturating_add(del);
                                    }
                                    if args.check {
                                        check::scan_file_diff_check_issues(
                                            &entry,
                                            &mut check_issues,
                                        );
                                    }
                                    write_diff_files(arr, std::slice::from_ref(&entry), true);
                                }
                                Err(err) => {
                                    stream_err = Some(err);
                                    break;
                                }
                            }
                        }
                    });
                    obj.field_object("summary", |summary| {
                        write_diff_summary_counts(summary, total_files, total_ins, total_del);
                    });
                    if args.check {
                        check::write_check_issues_json(obj, &check_issues);
                    }
                });
            })?;
            if let Some(err) = stream_err {
                return Err(err);
            }
            return diff_exit_result(args, total_files > 0, !check_issues.is_empty());
        }
        let mut diffs = Vec::with_capacity(planned.len());
        for item in &planned {
            let entry = diff_planned_entry(&overlay, item, options)?;
            if options.ignores_whitespace() && entry.is_empty_text_modification() {
                continue;
            }
            diffs.push(entry);
        }
        json::print_success_stream(ctx, "diff", |w| {
            w.object(|obj| {
                obj.field_opt_str("from", from_id.as_ref().map(ObjectId::render).as_deref());
                obj.field_str("to", &to_id.render());
                obj.field_str("to_tree", &to_change.tree.render());
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, false));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        })?;
        return diff_exit_result(args, !diffs.is_empty(), false);
    }

    let style = ctx.presentation().style();
    let mut writer = ctx.paged_writer();
    if args.check {
        let mut has_effective_changes = false;
        let mut has_check_issues = false;
        let mut issues = Vec::new();
        let mut buf = String::new();
        for item in &planned {
            let entry = diff_planned_entry(&overlay, item, options)?;
            if options.ignores_whitespace() && entry.is_empty_text_modification() {
                continue;
            }
            has_effective_changes = true;
            issues.clear();
            check::scan_file_diff_check_issues(&entry, &mut issues);
            if !issues.is_empty() {
                has_check_issues = true;
                if !writer.is_closed() {
                    buf.clear();
                    check::render_check_issues(&mut buf, &issues);
                    writer.write_str(&buf)?;
                }
            }
        }
        writer.finish()?;
        return diff_exit_result(args, has_effective_changes, has_check_issues);
    }
    if args.stat {
        let mut out = String::new();
        let mut diffs = Vec::with_capacity(planned.len());
        for item in &planned {
            let entry = diff_planned_entry(&overlay, item, options)?;
            if options.ignores_whitespace() && entry.is_empty_text_modification() {
                continue;
            }
            diffs.push(entry);
        }
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
        writer.write_str(&out)?;
        writer.finish()?;
        return diff_exit_result(args, !diffs.is_empty(), false);
    }

    let render_mode = PatchRenderMode::from_context(ctx);
    let (layout_pref, overflow_pref, syntax_mode) = if args.name_only || args.name_status {
        (
            DiffLayoutMode::Unified,
            DiffSideBySideOverflowMode::Wrap,
            DiffSyntaxMode::Auto,
        )
    } else {
        let layout_pref = match layout_pref {
            Some(mode) => mode,
            None => resolve_diff_layout(None, prefs.get()?)?,
        };
        let overflow_pref = match args.overflow {
            Some(choice) => choice.into_mode(),
            None => resolve_diff_side_by_side_overflow(None, prefs.get()?)?,
        };
        let syntax_mode = match args.syntax {
            Some(choice) => choice.into_mode(),
            None => resolve_diff_syntax(None, prefs.get()?)?,
        };
        (layout_pref, overflow_pref, syntax_mode)
    };
    let use_side_by_side = args.side_by_side
        || (layout_pref == DiffLayoutMode::SideBySide
            && !args.word_diff
            && !args.unified
            && render_mode != PatchRenderMode::Raw);
    let patch_layout = if use_side_by_side {
        let width = args
            .width
            .or_else(crate::term::terminal_columns)
            .unwrap_or(DEFAULT_SIDE_BY_SIDE_WIDTH);
        let overflow = match overflow_pref {
            DiffSideBySideOverflowMode::Wrap => SideBySideOverflow::Wrap,
            DiffSideBySideOverflowMode::Truncate => SideBySideOverflow::Truncate,
        };
        PatchLayout::SideBySide { width, overflow }
    } else if args.word_diff {
        PatchLayout::WordDiff
    } else {
        PatchLayout::Unified
    };
    let mut has_effective_changes = false;
    let mut buf = String::new();
    for item in &planned {
        if writer.is_closed() {
            break;
        }
        let entry = diff_planned_entry(&overlay, item, options)?;
        if options.ignores_whitespace() && entry.is_empty_text_modification() {
            continue;
        }
        has_effective_changes = true;
        if args.name_only {
            buf.clear();
            render_name_only(&mut buf, std::slice::from_ref(&entry));
            writer.write_str(&buf)?;
        } else if args.name_status {
            buf.clear();
            render_name_status_styled(&mut buf, std::slice::from_ref(&entry), style);
            writer.write_str(&buf)?;
        } else if render_mode == PatchRenderMode::Raw && patch_layout == PatchLayout::Unified {
            if let Some(patch) = &entry.patch {
                writer.write_str(patch)?;
            }
        } else {
            buf.clear();
            render_patches_with_layout(
                &mut buf,
                std::slice::from_ref(&entry),
                style,
                patch_layout,
                syntax_mode.is_enabled(style.is_enabled()),
                render_mode,
            );
            writer.write_str(&buf)?;
        }
    }
    writer.finish()?;
    diff_exit_result(args, has_effective_changes, false)
}

fn diff_exit_result(
    args: &DiffArgs,
    has_effective_changes: bool,
    has_check_issues: bool,
) -> Result<(), CliError> {
    if args.check && has_check_issues {
        Err(CliError::DiffExit { exit_code: 2 })
    } else if args.exit_code && has_effective_changes {
        Err(CliError::DiffExit { exit_code: 1 })
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn launch_external_difftool(
    repo: &Repo,
    store: &ScanOverlayStore<'_>,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
    find_renames: Option<u8>,
    find_copies: Option<u8>,
    tool: &str,
    env_template: Option<&str>,
) -> Result<(), CliError> {
    let mut planned = plan_tree_diffs(
        store,
        from_tree,
        to_tree,
        include,
        folding,
        find_renames,
        find_copies,
    )?;
    super::promisor_hydrate::hydrate_planned_diffs(repo, store, from_tree, to_tree, &mut planned)?;
    for item in &planned {
        let left_bytes = match &item.before {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        let right_bytes = match &item.after {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        difftool::run_diff_tool(tool, env_template, &item.path, &left_bytes, &right_bytes)?;
    }
    Ok(())
}

struct ResolvedEndpoints {
    from_id: Option<ObjectId>,
    to_id: ObjectId,
    from_is_wc: bool,
    to_is_wc: bool,
}

fn resolve_endpoints(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    view: &View,
    args: &DiffArgs,
    prefs: &mut LazyPreferences<'_>,
) -> Result<ResolvedEndpoints, CliError> {
    if let Some(rev_expr) = &args.revision {
        let to: ResolvedRevision = revset::resolve_with_metadata_with_prefs(
            repo,
            store,
            idx,
            Some(view),
            rev_expr,
            prefs.get()?,
        )?;
        let to_change = load_change(store, &to.id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok(ResolvedEndpoints {
            from_id,
            to_id: to.id,
            from_is_wc: false,
            to_is_wc: to.targets_working_copy,
        });
    }

    if args.from.is_none() && args.to.is_none() {
        let to_id = repo.workspace_working_copy(view)?.clone();
        let to_change = load_change(store, &to_id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok(ResolvedEndpoints {
            from_id,
            to_id,
            from_is_wc: false,
            to_is_wc: true,
        });
    }

    let (from_id, from_is_wc) = match &args.from {
        Some(expr) => {
            let resolved = revset::resolve_with_metadata_with_prefs(
                repo,
                store,
                idx,
                Some(view),
                expr,
                prefs.get()?,
            )?;
            (resolved.id, resolved.targets_working_copy)
        }
        None => (repo.workspace_working_copy(view)?.clone(), true),
    };
    let (to_id, to_is_wc) = match &args.to {
        Some(expr) => {
            let resolved = revset::resolve_with_metadata_with_prefs(
                repo,
                store,
                idx,
                Some(view),
                expr,
                prefs.get()?,
            )?;
            (resolved.id, resolved.targets_working_copy)
        }
        None => (repo.workspace_working_copy(view)?.clone(), true),
    };
    Ok(ResolvedEndpoints {
        from_id: Some(from_id),
        to_id,
        from_is_wc,
        to_is_wc,
    })
}

mod check;
mod cli_args;
