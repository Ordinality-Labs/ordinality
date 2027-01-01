//! `ord show [REV] [PATHS...]`: inspect one revision's metadata, signer
//! provenance, and unified diff in a single read-only command.
//!
//! Opens the repository under [`LockMode::Read`], never writes snapshots or
//! operations, and scans unsaved working-copy edits into an ephemeral
//! [`ScanOverlayStore`] whenever the target revision expression resolves to `@`
//! (including the default `@`).

use std::fmt::Write as _;
use std::path::PathBuf;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    diff_planned_entry, plan_tree_diffs, render_patches_with_layout, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary, write_diff_summary_counts,
    DiffDetail, DiffOptions, DiffWhitespaceArgs, OverflowChoice, PatchLayout, PatchRenderMode,
    SideBySideOverflow, SyntaxChoice, DEFAULT_SIDE_BY_SIDE_WIDTH,
};
use super::integrate::load_change;
use super::log::{format_time, hex_prefix, prefix, warn_unreadable_key, Listing};
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::sig_verify::{
    render_sig_badge, render_trust_badge, write_trust_and_sig_json, OpSigVerifier, SigStatus,
};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::prefs::{
    resolve_diff_context, resolve_diff_layout, resolve_diff_side_by_side_overflow,
    resolve_diff_syntax, DiffLayoutMode, DiffSideBySideOverflowMode, DiffSyntaxMode,
    LayeredPreferences,
};
use crate::repo::LockMode;
use crate::revset;
use crate::term::{format_timestamp, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store_scoped;

/// Arguments of `ord show`.
#[derive(Debug, Default)]
pub struct ShowArgs {
    /// Revision or revset expression to inspect (defaults to `@`).
    pub revision: Option<String>,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    pub context: Option<usize>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    pub stat: bool,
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
    /// Cryptographically verify the creator operation signature and agent delegation chain.
    pub show_signature: bool,
    /// Whitespace-ignoring diff flags.
    pub(crate) whitespace: DiffWhitespaceArgs,
    /// Limit diff output to these file or directory paths.
    pub paths: Vec<PathBuf>,
}

fn load_show_prefs<'a>(
    slot: &'a mut Option<LayeredPreferences>,
    ctx: &RunContext,
    repo: &crate::repo::Repo,
) -> Result<&'a LayeredPreferences, CliError> {
    if slot.is_none() {
        *slot = Some(ctx.layered_preferences(Some(repo.dir()))?);
    }
    Ok(slot.as_ref().unwrap_or_else(|| unreachable!()))
}

/// Shows revision metadata, signer provenance, and unified diff under a shared
/// read lock.
pub fn show(args: &ShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let mut cached_prefs: Option<LayeredPreferences> = None;

    let context = if args.stat {
        3
    } else if let Some(lines) = args.context {
        lines
    } else {
        resolve_diff_context(None, load_show_prefs(&mut cached_prefs, ctx, &repo)?)?
    };

    let explicit_layout = if args.side_by_side {
        Some(DiffLayoutMode::SideBySide)
    } else if args.unified {
        Some(DiffLayoutMode::Unified)
    } else {
        None
    };
    let need_layout_validation = args.width.is_some() || args.overflow.is_some();
    let layout_pref = if !ctx.is_json() || need_layout_validation {
        match explicit_layout {
            Some(mode) => mode,
            None => resolve_diff_layout(None, load_show_prefs(&mut cached_prefs, ctx, &repo)?)?,
        }
    } else {
        DiffLayoutMode::Unified
    };
    if args.width.is_some() && layout_pref != DiffLayoutMode::SideBySide {
        return Err(KernelError::InvalidParams(
            "--width requires --side-by-side or diff.layout=side-by-side",
        )
        .into());
    }
    if args.overflow.is_some() && layout_pref != DiffLayoutMode::SideBySide {
        return Err(KernelError::InvalidParams(
            "--overflow requires --side-by-side or diff.layout=side-by-side",
        )
        .into());
    }
    let syntax_mode = if ctx.is_json() {
        DiffSyntaxMode::Auto
    } else {
        match args.syntax.map(SyntaxChoice::into_mode) {
            Some(mode) => mode,
            None => resolve_diff_syntax(None, load_show_prefs(&mut cached_prefs, ctx, &repo)?)?,
        }
    };
    let overflow_pref = if ctx.is_json() {
        DiffSideBySideOverflowMode::Wrap
    } else {
        match args.overflow.map(OverflowChoice::into_mode) {
            Some(mode) => mode,
            None => resolve_diff_side_by_side_overflow(
                None,
                load_show_prefs(&mut cached_prefs, ctx, &repo)?,
            )?,
        }
    };
    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let rev_expr = args.revision.as_deref().unwrap_or("@");

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "show needs the init operation first",
    ))?;
    let persisted_view = View::decode(&overlay.get(view_id)?).map_err(KernelError::from)?;
    let resolved = revset::resolve_with_metadata_lazy_prefs(
        &repo,
        &overlay,
        &idx,
        Some(&persisted_view),
        rev_expr,
        || ctx.layered_preferences(Some(repo.dir())),
    )?;

    let (effective_view, to_id) = if resolved.targets_working_copy {
        let path_scope: &[Vec<u8>] = if args.find_renames.is_none() && args.find_copies.is_none() {
            &include
        } else {
            &[]
        };
        let scan = scan_revision_with_store_scoped(&repo, &idx, &[], path_scope, &overlay)?;
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        match scan.changed {
            Some((view, new_wc_id)) => (view, new_wc_id),
            None => (persisted_view, resolved.id),
        }
    } else {
        (persisted_view, resolved.id)
    };
    let to_change = load_change(&overlay, &to_id)?;
    let from_id = to_change.parents.first().cloned();
    let from_tree = match &from_id {
        Some(id) => Some(load_change(&overlay, id)?.tree),
        None => None,
    };

    let mut listing = Listing::open_with_store_and_presentation(
        &repo,
        &overlay,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let (time, signer, raw_tag) = listing.revision_origin(&to_id, &to_change);
    let tag_clean = raw_tag.trim().trim_matches(['[', ']']);

    let creator = idx.creator(&to_id);
    let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
    let agent_run = creator.and_then(|op| op.run.as_deref()).map(hex::encode);
    let mut sig_verifier = OpSigVerifier::default();
    let trust_and_sig =
        sig_verifier.evaluate(&repo, &idx, listing.trust(), creator, args.show_signature);

    let branches: Vec<String> = effective_view
        .branches()
        .iter()
        .filter(|(_, rev)| *rev == to_id)
        .map(|(name, _)| escape(name))
        .collect();
    let tags: Vec<String> = effective_view
        .tags()
        .iter()
        .filter(|(_, rev)| *rev == to_id)
        .map(|(name, _)| escape(name))
        .collect();

    let include_patch = !args.stat;
    let ws = args.whitespace.into_options();
    let options = DiffOptions {
        context,
        detail: if include_patch {
            DiffDetail::FullPatch
        } else {
            DiffDetail::StatsOnly
        },
        word_diff: args.word_diff,
        find_renames: args.find_renames,
        find_copies: args.find_copies,
        whitespace: ws.mode,
        ignore_blank_lines: ws.ignore_blank_lines,
    };
    let planned = plan_tree_diffs(
        &overlay,
        from_tree.as_ref(),
        &to_change.tree,
        &include,
        repo.config().name_folding(),
        options.find_renames,
        options.find_copies,
    )?;

    let change_id_full = to_change.id.render();
    let rev_full = to_id.render();
    let description_escaped = escape(&to_change.description);

    if ctx.is_json() {
        if include_patch {
            let mut stream_err: Option<CliError> = None;
            json::print_success_stream(ctx, "show", |w| {
                w.object(|obj| {
                    obj.field_str("change_id", &change_id_full);
                    obj.field_str("revision", &rev_full);
                    obj.field_array("parents", |arr| {
                        for parent in &to_change.parents {
                            arr.str(&parent.render());
                        }
                    });
                    obj.field_str("time", &format_time(time));
                    obj.field_u64("time_ms", time);
                    obj.field_str("signer", &signer);
                    obj.field_opt_str("signer_key_id", signer_key_id.as_deref());
                    obj.field_opt_str("agent_run", agent_run.as_deref());
                    write_trust_and_sig_json(obj, &trust_and_sig);
                    obj.field_opt_str("tag", (!tag_clean.is_empty()).then_some(tag_clean));
                    obj.field_array("branches", |arr| {
                        for branch in &branches {
                            arr.str(branch);
                        }
                    });
                    obj.field_array("tags", |arr| {
                        for tag in &tags {
                            arr.str(tag);
                        }
                    });
                    obj.field_str("description", &description_escaped);
                    obj.field_opt_str("from", from_id.as_ref().map(|id| id.render()).as_deref());
                    obj.field_str("to", &rev_full);
                    let mut total_files = 0usize;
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
                });
            })?;
            if let Some(err) = stream_err {
                return Err(err);
            }
            return Ok(());
        }
        let mut diffs = Vec::with_capacity(planned.len());
        for item in &planned {
            let entry = diff_planned_entry(&overlay, item, options)?;
            if options.ignores_whitespace() && entry.is_empty_text_modification() {
                continue;
            }
            diffs.push(entry);
        }
        return json::print_success_stream(ctx, "show", |w| {
            w.object(|obj| {
                obj.field_str("change_id", &change_id_full);
                obj.field_str("revision", &rev_full);
                obj.field_array("parents", |arr| {
                    for parent in &to_change.parents {
                        arr.str(&parent.render());
                    }
                });
                obj.field_str("time", &format_time(time));
                obj.field_u64("time_ms", time);
                obj.field_str("signer", &signer);
                obj.field_opt_str("signer_key_id", signer_key_id.as_deref());
                obj.field_opt_str("agent_run", agent_run.as_deref());
                write_trust_and_sig_json(obj, &trust_and_sig);
                obj.field_opt_str("tag", (!tag_clean.is_empty()).then_some(tag_clean));
                obj.field_array("branches", |arr| {
                    for branch in &branches {
                        arr.str(branch);
                    }
                });
                obj.field_array("tags", |arr| {
                    for tag in &tags {
                        arr.str(tag);
                    }
                });
                obj.field_str("description", &description_escaped);
                obj.field_opt_str("from", from_id.as_ref().map(|id| id.render()).as_deref());
                obj.field_str("to", &rev_full);
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, false));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let style = ctx.presentation().style();
    let time_mode = ctx.presentation().time;
    let now_ms = SystemClock.now();
    let mut header = String::new();

    let change_short = prefix(&change_id_full, CHANGE_PREFIX);
    let rev_hex = hex::encode(to_id.digest());
    let rev_short = prefix(&rev_hex, HEX_PREFIX);
    let _ = writeln!(
        header,
        "{} {} ({})",
        style.header("Change:"),
        style.change_id_unique(change_short),
        style.dim(&change_id_full),
    );
    let _ = writeln!(
        header,
        "{} {} ({})",
        style.header("Revision:"),
        style.revision_id_unique(rev_short),
        style.dim(&rev_full),
    );
    if !to_change.parents.is_empty() {
        let parent_labels: Vec<String> = to_change
            .parents
            .iter()
            .map(|p| hex_prefix(p.digest(), HEX_PREFIX))
            .collect();
        let _ = writeln!(
            header,
            "{} {}",
            style.header("Parents:"),
            parent_labels.join(" ")
        );
    }
    if !branches.is_empty() {
        let _ = writeln!(
            header,
            "{} {}",
            style.header("Branches:"),
            style.branch_badge(&branches.join(", "))
        );
    }
    if !tags.is_empty() {
        let _ = writeln!(
            header,
            "{} {}",
            style.header("Tags:"),
            style.branch_badge(&tags.join(", "))
        );
    }
    let _ = writeln!(
        header,
        "{} {}",
        style.header("Date:"),
        style.timestamp(&format_timestamp(time, time_mode, now_ms))
    );
    let mut signer_line = if tag_clean.is_empty() {
        style.signer(&signer)
    } else {
        format!(
            "{} {}",
            style.signer(&signer),
            style.warning(&format!("[{tag_clean}]"))
        )
    };
    let trust_badge = render_trust_badge(&trust_and_sig.trust, style, !args.show_signature);
    if !trust_badge.is_empty() {
        signer_line.push(' ');
        signer_line.push_str(&trust_badge);
    }
    if let Some(ref sig_status) = trust_and_sig.signature {
        let sig_badge = render_sig_badge(sig_status, style);
        if !sig_badge.is_empty() {
            signer_line.push(' ');
            signer_line.push_str(&sig_badge);
        }
    }
    let _ = writeln!(header, "{} {signer_line}", style.header("Signer:"));
    if let Some(ref sig_status) = trust_and_sig.signature {
        match sig_status {
            SigStatus::Verified {
                algorithm,
                delegated_by,
                ..
            } => {
                if let Some(del) = delegated_by {
                    let _ = writeln!(
                        header,
                        "{} {} {} (delegated by {})",
                        style.header("Signature:"),
                        style.ok("[verified]"),
                        algorithm,
                        hex_prefix(del.as_bytes(), HEX_PREFIX),
                    );
                } else {
                    let _ = writeln!(
                        header,
                        "{} {} {}",
                        style.header("Signature:"),
                        style.ok("[verified]"),
                        algorithm,
                    );
                }
            }
            SigStatus::Invalid { reason } => {
                let _ = writeln!(
                    header,
                    "{} {} {}",
                    style.header("Signature:"),
                    style.warning("[invalid]"),
                    escape(reason.as_bytes()),
                );
            }
            SigStatus::Unsigned => {
                let _ = writeln!(
                    header,
                    "{} {}",
                    style.header("Signature:"),
                    style.dim("[unsigned]"),
                );
            }
        }
    }
    if let Some(op) = creator
        && let Some(run) = &op.run
    {
        let _ = writeln!(
            header,
            "{} {}",
            style.header("Agent run:"),
            hex_prefix(run, RUN_PREFIX)
        );
    }
    let _ = writeln!(header);
    if description_escaped.is_empty() {
        let _ = writeln!(header, "    {}", style.dim("(no description)"));
    } else {
        let _ = writeln!(header, "    {description_escaped}");
    }
    let _ = writeln!(header);

    let mut writer = ctx.paged_writer();
    writer.write_str(&header)?;

    if args.stat {
        let mut stat_out = String::new();
        let mut diffs = Vec::with_capacity(planned.len());
        for item in &planned {
            let entry = diff_planned_entry(&overlay, item, options)?;
            if options.ignores_whitespace() && entry.is_empty_text_modification() {
                continue;
            }
            diffs.push(entry);
        }
        if diffs.is_empty() {
            let _ = writeln!(stat_out, "no changes");
        } else {
            render_stat_entries_styled(&mut stat_out, &diffs, "", style);
            render_stat_summary_styled(&mut stat_out, &diffs, style);
        }
        writer.write_str(&stat_out)?;
        return writer.finish();
    }

    let render_mode = PatchRenderMode::from_context(ctx);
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
    let mut buf = String::new();
    for item in &planned {
        if writer.is_closed() {
            break;
        }
        let entry = diff_planned_entry(&overlay, item, options)?;
        if options.ignores_whitespace() && entry.is_empty_text_modification() {
            continue;
        }
        if render_mode == PatchRenderMode::Raw && patch_layout == PatchLayout::Unified {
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

    writer.finish()
}

impl clap::Args for ShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .value_name("REV")
                .help("Revision or revset expression to inspect (defaults to `@`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("context").short('U').long("context").value_name("N").help("Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file change kinds and line counts instead of unified hunks"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("word_diff").long("word-diff").conflicts_with("stat").help("Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<SyntaxChoice>("syntax").long("syntax").value_name("MODE").help("Control built-in syntax highlighting on terminal diffs (`auto`, `always`, or `never`; defaults to `diff.syntax` or `auto`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("side_by_side").short('y').long("side-by-side").conflicts_with_all(["unified", "stat", "word_diff"]).help("Show changes in a built-in two-column side-by-side layout (falls back to unified below 60 columns)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("unified").long("unified").conflicts_with_all(["side_by_side", "stat", "word_diff"]).help("Show changes in single-column unified layout (overrides `diff.layout=side-by-side`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("width").long("width").value_name("COLS").conflicts_with_all(["unified", "stat", "word_diff"]).help("Target terminal width in columns for side-by-side output (defaults to `COLUMNS`, terminal width, or 80)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<OverflowChoice>("overflow").long("overflow").value_name("MODE").conflicts_with_all(["unified", "stat", "word_diff"]).help("Control how long lines overflow side-by-side panes (`wrap` or `truncate`; defaults to `diff.side_by_side_overflow` or `wrap`)"));
        cmd = cmd.arg(
            clap::Arg::new("find_renames")
                .value_parser(clap::builder::RangedU64ValueParser::<u8>::new().range(0..=100))
                .short('M')
                .long("find-renames")
                .value_name("PERCENT")
                .num_args(0..=1)
                .default_missing_value("50")
                .help("Detect renamed files (optional similarity percentage 0..=100, default 50)"),
        );
        cmd = cmd.arg(clap::Arg::new("find_copies").value_parser(clap::builder::RangedU64ValueParser::<u8>::new().range(0..=100)).short('c').long("find-copies").value_name("PERCENT").num_args(0..=1).default_missing_value("50").help("Detect copied files as well as renames (optional similarity percentage 0..=100, default 50)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("show_signature").long("show-signature").help("Cryptographically verify the creator operation signature and agent delegation chain"));
        cmd = <DiffWhitespaceArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Limit diff output to these file or directory paths"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            word_diff: pqvcs_cli_runtime::cli_args::take_flag(matches, "word_diff"),
            syntax: pqvcs_cli_runtime::cli_args::take_opt(matches, "syntax")?,
            side_by_side: pqvcs_cli_runtime::cli_args::take_flag(matches, "side_by_side"),
            unified: pqvcs_cli_runtime::cli_args::take_flag(matches, "unified"),
            width: pqvcs_cli_runtime::cli_args::take_opt(matches, "width")?,
            overflow: pqvcs_cli_runtime::cli_args::take_opt(matches, "overflow")?,
            find_renames: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_renames")?,
            find_copies: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_copies")?,
            show_signature: pqvcs_cli_runtime::cli_args::take_flag(matches, "show_signature"),
            whitespace: <DiffWhitespaceArgs as clap::FromArgMatches>::from_arg_matches_mut(
                matches,
            )?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
