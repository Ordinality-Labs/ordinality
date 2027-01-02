//! Shared lock-free interactive operation picker for `ord undo -i` and
//! `ord op restore -i`.
//!
//! Collects candidate operations and a read-time drift baseline under
//! [`LockMode::Read`], drops the lock before prompting on `BufRead`/`Write`,
//! and verifies that neither the operation log nor the working copy drifted
//! once the caller acquires [`LockMode::Write`].

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::KernelError;

use crate::commands::diff_core::PatchRenderMode;
use crate::commands::dry_run::render_tree_diff_preview;
use crate::commands::log_helpers::{prefix, type_name, warn_unreadable_key, HEX_PREFIX};
use crate::commands::undo_helpers::{
    diff_branches, refuse_git_in_progress, working_copy_tree, write_branch_deltas,
};
use crate::commands::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::trust::TrustStore;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

mod summary;
use summary::OpSummaryFormatter;

const DEFAULT_PAGE_SIZE: usize = 10;

/// Operation-picker mode determining candidate eligibility, copy, hints, and
/// preview transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpPickerMode {
    /// `ord undo -i`: picks an undoable operation (`input_view.is_some()`).
    Undo,
    /// `ord op restore -i`: picks any recorded operation to restore its output state.
    Restore,
}

impl OpPickerMode {
    fn command_label(self) -> &'static str {
        match self {
            Self::Undo => "ord undo -i/--interactive",
            Self::Restore => "ord op restore -i/--interactive",
        }
    }

    fn non_interactive_hint(self) -> &'static str {
        match self {
            Self::Undo => {
                "pass '--op <OP>' with '--yes' to undo a specific operation non-interactively"
            }
            Self::Restore => {
                "pass '<OP>' with '--yes' to restore a specific operation non-interactively"
            }
        }
    }

    fn header_verb(self) -> &'static str {
        match self {
            Self::Undo => "undo",
            Self::Restore => "restore",
        }
    }

    fn cancel_message(self) -> &'static str {
        match self {
            Self::Undo => "not undoing; no changes applied",
            Self::Restore => "not restoring; no changes applied",
        }
    }

    fn drift_message(self) -> &'static str {
        match self {
            Self::Undo => {
                "working copy or repository state changed during interactive undo; please retry"
            }
            Self::Restore => {
                "working copy or repository state changed during interactive op restore; please retry"
            }
        }
    }
}

/// Snapshot of repository and working-copy state captured under [`LockMode::Read`]
/// before releasing the lock for interactive operation picking.
#[derive(Debug, Clone)]
pub struct OpPickerDriftBaseline {
    view_id: Option<ObjectId>,
    ops_len: usize,
    wc_tree: ObjectId,
}

/// Result of running the lock-free interactive operation picker.
#[derive(Debug)]
pub enum OpPickerOutcome {
    /// User chose an operation; caller must verify `baseline` after acquiring [`LockMode::Write`].
    Selected {
        /// Selected operation's `Op_ID`.
        op_id: ObjectId,
        /// Read-time drift baseline to verify under [`LockMode::Write`].
        baseline: OpPickerDriftBaseline,
    },
    /// User cancelled (`q`, empty input, or EOF) with zero repository writes.
    Cancelled,
}

#[derive(Debug, Clone)]
struct CandidateRow {
    op_id: ObjectId,
    op_hex: String,
    target_view_id: ObjectId,
    rendered: String,
    search_text: String,
}

/// Runs the shared lock-free interactive operation picker using standard input
/// and `ctx`'s stdout writer.
pub fn pick_operation(
    ctx: &RunContext,
    mode: OpPickerMode,
    force: bool,
) -> Result<OpPickerOutcome, CliError> {
    let is_terminal = ctx.stdin_is_interactive() && ctx.stdout_is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    pick_operation_with_terminal(ctx, mode, force, is_terminal, &mut input)
}

/// Same as [`pick_operation`], with explicit terminal state and input stream
/// for deterministic non-PTY unit and integration tests.
pub fn pick_operation_with_terminal(
    ctx: &RunContext,
    mode: OpPickerMode,
    force: bool,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<OpPickerOutcome, CliError> {
    let command = mode.command_label();
    let hint = mode.non_interactive_hint();
    if ctx.is_json() {
        return Err(CliError::interactive_required(
            format!("{command} cannot be used with --json"),
            hint,
        ));
    }
    if !ctx.is_interactive(is_terminal) {
        return Err(CliError::interactive_required(
            format!("{command} requires an interactive terminal"),
            hint,
        ));
    }

    let (candidates, baseline) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, force)?;
        let idx = open_index_read_only(&repo)?;
        let wc_tree = scan_current_wc_tree(&repo, &idx, mode)?;
        let baseline = OpPickerDriftBaseline {
            view_id: idx.current_view().cloned(),
            ops_len: idx.ops().len(),
            wc_tree,
        };
        let candidates = collect_candidates(&repo, &idx, ctx, mode)?;
        (candidates, baseline)
    };
    // `repo` and its `LockMode::Read` lock are dropped before prompting.

    let mut output = ctx.stdout_writer();
    let outcome = run_picker_loop(
        ctx,
        mode,
        force,
        &candidates,
        DEFAULT_PAGE_SIZE,
        input,
        &mut output,
    )?;
    Ok(match outcome {
        Some(op_id) => OpPickerOutcome::Selected { op_id, baseline },
        None => OpPickerOutcome::Cancelled,
    })
}

/// Verifies that neither the repository oplog/view nor the working-copy tree
/// changed since `baseline` was captured under [`LockMode::Read`].
pub fn verify_no_drift(
    repo: &Repo,
    idx: &OpIndex,
    baseline: &OpPickerDriftBaseline,
    mode: OpPickerMode,
) -> Result<(), CliError> {
    if idx.current_view() != baseline.view_id.as_ref() || idx.ops().len() != baseline.ops_len {
        return Err(CliError::Integrate(mode.drift_message().to_owned()));
    }
    let post_wc_tree = scan_current_wc_tree(repo, idx, mode)?;
    if post_wc_tree != baseline.wc_tree {
        return Err(CliError::Integrate(mode.drift_message().to_owned()));
    }
    Ok(())
}

fn scan_current_wc_tree(
    repo: &Repo,
    idx: &OpIndex,
    mode: OpPickerMode,
) -> Result<ObjectId, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store(repo, idx, &[], &overlay)?;
    let rev_id = match scan.changed {
        Some((_, snap_rev)) => snap_rev,
        None => {
            let missing_msg = match mode {
                OpPickerMode::Undo => "undo requires the init operation first",
                OpPickerMode::Restore => "op restore needs the init operation first",
            };
            let view_id = idx
                .current_view()
                .ok_or(KernelError::InvalidParams(missing_msg))?;
            let view = load_view(&overlay, view_id)?;
            repo.workspace_working_copy(&view)?.clone()
        }
    };
    Ok(load_change_from_store(&overlay, &rev_id)?.tree)
}

fn collect_candidates(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    mode: OpPickerMode,
) -> Result<Vec<CandidateRow>, CliError> {
    let mut eligible: Vec<&IndexedOp> = idx
        .ops()
        .iter()
        .rev()
        .filter(|op| match mode {
            OpPickerMode::Undo => op.input_view.is_some(),
            OpPickerMode::Restore => true,
        })
        .collect();

    if eligible.is_empty() {
        return Err(match mode {
            OpPickerMode::Undo => CliError::NothingToUndo,
            OpPickerMode::Restore => {
                KernelError::InvalidParams("op restore needs the init operation first").into()
            }
        });
    }

    let you = warn_unreadable_key(repo, ctx);
    let trust = TrustStore::load_merged_or_warn(repo);
    let mut formatter = OpSummaryFormatter::new(repo, idx, you, trust);
    let now_ms = SystemClock.now();
    let style = ctx.presentation().style();
    let time_mode = ctx.presentation().time;

    let mut raw_rows = Vec::with_capacity(eligible.len());
    for op in eligible.drain(..) {
        let target_view_id = match mode {
            OpPickerMode::Undo => op.input_view.clone().ok_or(CliError::NothingToUndo)?,
            OpPickerMode::Restore => op.output_view.clone(),
        };
        let op_hex = hex::encode(op.op_id.digest());
        let op_type_label = type_name(op.op_type);
        let signer = formatter.signer(op);
        let detail = formatter.detail(op)?;
        raw_rows.push((
            op.op_id.clone(),
            op_hex,
            target_view_id,
            op.client_time,
            op_type_label,
            signer,
            detail,
            op.undone,
        ));
    }

    let op_unique =
        shortest_unique_prefixes(raw_rows.iter().map(|r| r.1.as_str()), MIN_UNIQUE_PREFIX);

    let mut candidates = Vec::with_capacity(raw_rows.len());
    for (op_id, op_hex, target_view_id, time, op_type_label, signer, detail, is_undone) in raw_rows
    {
        let undone_plain = if is_undone { "  (undone)" } else { "" };
        let undone = if is_undone {
            style.dim(undone_plain)
        } else {
            String::new()
        };
        let unique_len = op_unique.get(&op_hex).copied().unwrap_or(MIN_UNIQUE_PREFIX);
        let op_id_styled = style.format_unique_prefix(
            prefix(&op_hex, HEX_PREFIX),
            unique_len,
            Style::revision_id_unique,
        );
        let time_styled = style.timestamp(&format_timestamp(time, time_mode, now_ms));
        let kind_padded = format!("{op_type_label:<10}");
        let kind_styled = style.header(&kind_padded);
        let signer_styled = style.signer(&signer);
        let rendered = format!(
            "{op_id_styled}  {time_styled}  {kind_styled}  {signer_styled}{detail}{undone}"
        );
        let search_text =
            format!("{op_hex}  {op_type_label}  {signer}{detail}{undone_plain}").to_lowercase();
        candidates.push(CandidateRow {
            op_id,
            op_hex,
            target_view_id,
            rendered,
            search_text,
        });
    }
    Ok(candidates)
}

fn run_picker_loop(
    ctx: &RunContext,
    mode: OpPickerMode,
    force: bool,
    candidates: &[CandidateRow],
    page_size: usize,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<Option<ObjectId>, CliError> {
    let style = ctx.presentation().style();
    let total = candidates.len();
    let mut active_filter: Option<String> = None;
    let mut visible: Vec<usize> = (0..total).collect();
    let mut shown = page_size.min(visible.len());
    let mut num_width = visible.len().max(1).to_string().len();
    let mut preview_cache: HashMap<(usize, bool), String> = HashMap::new();

    print_listing(
        output,
        mode,
        active_filter.as_deref(),
        candidates,
        &visible,
        shown,
        total,
        num_width,
        style,
    )?;

    let mut line = String::new();
    let cancel_line = format!("{}\n", mode.cancel_message());
    let empty_diff_line = format!("{}\n", style.dim("no working-copy path changes"));

    loop {
        let prompt = format_picker_prompt(shown, visible.len(), active_filter.is_some());
        write_bytes(output, prompt.as_bytes())?;
        line.clear();
        let bytes_read = input.read_line(&mut line).map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
        if bytes_read == 0 {
            write_bytes(output, cancel_line.as_bytes())?;
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("q")
            || trimmed.eq_ignore_ascii_case("quit")
        {
            write_bytes(output, cancel_line.as_bytes())?;
            return Ok(None);
        }
        if let Some(filter_cmd) = parse_filter_command(trimmed) {
            active_filter = match filter_cmd {
                FilterCommand::Clear => None,
                FilterCommand::Set(query) => Some(query.to_owned()),
            };
            visible = filter_candidate_indices(candidates, active_filter.as_deref());
            shown = page_size.min(visible.len());
            num_width = visible.len().max(1).to_string().len();
            print_listing(
                output,
                mode,
                active_filter.as_deref(),
                candidates,
                &visible,
                shown,
                total,
                num_width,
                style,
            )?;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("m") || trimmed.eq_ignore_ascii_case("more") {
            if shown < visible.len() {
                let next_shown = shown.saturating_add(page_size).min(visible.len());
                print_candidate_range(output, candidates, &visible, shown, next_shown, num_width)?;
                shown = next_shown;
            } else {
                write_bytes(output, b"no more operations to show\n")?;
            }
            continue;
        }
        if trimmed == "?"
            || trimmed.eq_ignore_ascii_case("h")
            || trimmed.eq_ignore_ascii_case("help")
        {
            let help = "  <n>       select operation by list number\n\
                        \x20 <prefix>  select operation by unique Op_ID prefix\n\
                        \x20 s <n>     show diffstat preview for operation <n>\n\
                        \x20 d <n>     show unified diff preview for operation <n>\n\
                        \x20 /<query>  filter operations by type, signer, summary, or ID\n\
                        \x20 /         clear active filter\n\
                        \x20 m         show more older operations\n\
                        \x20 q         cancel without making changes\n";
            write_bytes(output, help.as_bytes())?;
            continue;
        }
        if let Some((is_diff, idx_str)) = parse_preview_command(trimmed) {
            match parse_candidate_index(idx_str, shown)
                .and_then(|display_idx| visible.get(display_idx).copied())
                .and_then(|cand_idx| candidates.get(cand_idx).map(|cand| (cand_idx, cand)))
            {
                Some((cand_idx, candidate)) => {
                    let key = (cand_idx, is_diff);
                    let rendered = if let Some(cached) = preview_cache.get(&key) {
                        cached.as_str()
                    } else {
                        let text =
                            render_candidate_preview(ctx, mode, force, candidate, is_diff, style)?;
                        preview_cache.entry(key).or_insert(if text.is_empty() {
                            empty_diff_line.clone()
                        } else {
                            text
                        })
                    };
                    write_bytes(output, rendered.as_bytes())?;
                }
                None => {
                    let msg = if shown == 0 {
                        "no matching operations to preview; enter / to clear filter\n".to_owned()
                    } else {
                        let escaped = escape(idx_str.as_bytes());
                        format!("invalid operation number '{escaped}' (enter 1-{shown})\n")
                    };
                    write_bytes(output, msg.as_bytes())?;
                }
            }
            continue;
        }

        if let Some(candidate) = parse_candidate_index(trimmed, shown)
            .and_then(|display_idx| visible.get(display_idx).copied())
            .and_then(|cand_idx| candidates.get(cand_idx))
        {
            return Ok(Some(candidate.op_id.clone()));
        }

        match resolve_candidate_prefix(candidates, trimmed) {
            PrefixMatch::Unique(op_id) => return Ok(Some(op_id)),
            PrefixMatch::Ambiguous => {
                let escaped = escape(trimmed.as_bytes());
                let msg = if shown == 0 {
                    format!(
                        "ambiguous prefix '{escaped}'; enter more characters or / to clear filter\n"
                    )
                } else {
                    format!(
                        "ambiguous prefix '{escaped}'; enter more characters or a list number (1-{shown})\n"
                    )
                };
                write_bytes(output, msg.as_bytes())?;
            }
            PrefixMatch::None => {
                let escaped = escape(trimmed.as_bytes());
                let msg = if shown == 0 {
                    format!(
                        "unknown selection '{escaped}'; enter a unique Op_ID prefix, /<filter>, /, or q\n"
                    )
                } else {
                    format!(
                        "unknown selection '{escaped}'; enter 1-{shown}, a unique Op_ID prefix, s <n>, d <n>, /<filter>, m, or q\n"
                    )
                };
                write_bytes(output, msg.as_bytes())?;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterCommand<'a> {
    Clear,
    Set(&'a str),
}

fn parse_filter_command(trimmed: &str) -> Option<FilterCommand<'_>> {
    let rest = trimmed.strip_prefix('/')?;
    let query = rest.trim();
    if query.is_empty() {
        Some(FilterCommand::Clear)
    } else {
        Some(FilterCommand::Set(query))
    }
}

fn filter_candidate_indices(candidates: &[CandidateRow], query: Option<&str>) -> Vec<usize> {
    match query {
        None => (0..candidates.len()).collect(),
        Some(q) => {
            let needle = q.to_lowercase();
            candidates
                .iter()
                .enumerate()
                .filter(|(_, row)| row.search_text.contains(&needle))
                .map(|(idx, _)| idx)
                .collect()
        }
    }
}

fn format_picker_prompt(shown: usize, visible_len: usize, has_filter: bool) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(8);
    if shown > 0 {
        parts.push(format!("1-{shown}"));
    }
    parts.push("<prefix>".to_owned());
    if shown > 0 {
        parts.push("s <n>".to_owned());
        parts.push("d <n>".to_owned());
    }
    parts.push("/<filter>".to_owned());
    if has_filter {
        parts.push("/ (clear)".to_owned());
    }
    if shown < visible_len {
        parts.push("m (more)".to_owned());
    }
    parts.push("q".to_owned());
    format!("Pick operation [{}]: ", parts.join(", "))
}

#[allow(clippy::too_many_arguments)]
fn print_listing(
    output: &mut dyn Write,
    mode: OpPickerMode,
    active_filter: Option<&str>,
    candidates: &[CandidateRow],
    visible: &[usize],
    shown: usize,
    total: usize,
    num_width: usize,
    style: Style,
) -> Result<(), CliError> {
    let matching = visible.len();
    let header = match active_filter {
        None if shown == 0 => format!(
            "Select operation to {} (0 of {total}):\n",
            mode.header_verb()
        ),
        None => format!(
            "Select operation to {} (showing 1..{shown} of {total}):\n",
            mode.header_verb()
        ),
        Some(query) => {
            let escaped = escape(query.as_bytes());
            if shown == 0 {
                format!(
                    "Select operation to {} (filter '{escaped}': 0 of {total} matching):\n",
                    mode.header_verb()
                )
            } else {
                format!(
                    "Select operation to {} (filter '{escaped}': showing 1..{shown} of {matching} matching, {total} total):\n",
                    mode.header_verb()
                )
            }
        }
    };
    write_bytes(output, style.header(&header).as_bytes())?;
    if shown == 0 && active_filter.is_some() {
        let msg = format!(
            "{}\n",
            style.dim("no matching operations; enter / to clear filter")
        );
        write_bytes(output, msg.as_bytes())?;
        return Ok(());
    }
    print_candidate_range(output, candidates, visible, 0, shown, num_width)
}

fn print_candidate_range(
    output: &mut dyn Write,
    candidates: &[CandidateRow],
    visible: &[usize],
    start: usize,
    end: usize,
    num_width: usize,
) -> Result<(), CliError> {
    let mut buf = String::new();
    for (display_idx, &cand_idx) in visible.iter().enumerate().take(end).skip(start) {
        if let Some(row) = candidates.get(cand_idx) {
            let num = display_idx.saturating_add(1);
            let _ = writeln!(buf, "  {num:>num_width$}. {}", row.rendered);
        }
    }
    write_bytes(output, buf.as_bytes())
}

fn parse_preview_command(trimmed: &str) -> Option<(bool, &str)> {
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next()?;
    let arg = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if cmd.eq_ignore_ascii_case("s") || cmd.eq_ignore_ascii_case("stat") {
        Some((false, arg))
    } else if cmd.eq_ignore_ascii_case("d") || cmd.eq_ignore_ascii_case("diff") {
        Some((true, arg))
    } else {
        None
    }
}

fn parse_candidate_index(raw: &str, shown: usize) -> Option<usize> {
    if raw.starts_with('0') || raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: usize = raw.parse().ok()?;
    if (1..=shown).contains(&n) {
        n.checked_sub(1)
    } else {
        None
    }
}

enum PrefixMatch {
    Unique(ObjectId),
    Ambiguous,
    None,
}

fn resolve_candidate_prefix(candidates: &[CandidateRow], raw: &str) -> PrefixMatch {
    let lower = raw.to_ascii_lowercase();
    let (alg_filter, digits) = match lower.split_once(':') {
        Some((alg, hex_part)) => (Some(alg), hex_part),
        None => (None, lower.as_str()),
    };
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return PrefixMatch::None;
    }
    let mut matched: Option<&ObjectId> = None;
    for row in candidates {
        if let Some(alg) = alg_filter
            && row.op_id.alg().name() != alg
        {
            continue;
        }
        if row.op_hex.starts_with(digits) {
            if matched.is_some() {
                return PrefixMatch::Ambiguous;
            }
            matched = Some(&row.op_id);
        }
    }
    match matched {
        Some(id) => PrefixMatch::Unique(id.clone()),
        None => PrefixMatch::None,
    }
}

fn render_candidate_preview(
    ctx: &RunContext,
    mode: OpPickerMode,
    force: bool,
    candidate: &CandidateRow,
    is_diff: bool,
    style: Style,
) -> Result<String, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    refuse_git_in_progress(&repo, force)?;
    let idx = open_index_read_only(&repo)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let missing_msg = match mode {
        OpPickerMode::Undo => "undo requires the init operation first",
        OpPickerMode::Restore => "op restore needs the init operation first",
    };
    let current = idx
        .current_view()
        .ok_or(KernelError::InvalidParams(missing_msg))?;
    let current_view = load_view(&overlay, current)?;
    let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
    let from_tree = match scan.changed {
        Some((_, snap_rev)) => load_change_from_store(&overlay, &snap_rev)?.tree,
        None => working_copy_tree(&repo, &overlay, &current_view)?,
    };
    let target_view = load_view(&overlay, &candidate.target_view_id)?;
    let branch_deltas = diff_branches(Some(&current_view), &target_view);
    let to_tree = working_copy_tree(&repo, &overlay, &target_view)?;
    let tree_preview = render_tree_diff_preview(
        &overlay,
        &from_tree,
        &to_tree,
        !is_diff,
        is_diff,
        style,
        PatchRenderMode::TerminalSanitized,
    )?;
    let mut out = String::new();
    if !branch_deltas.is_empty() {
        write_branch_deltas(&mut out, &branch_deltas, style);
    }
    out.push_str(&tree_preview);
    Ok(out)
}

fn write_bytes(output: &mut dyn Write, bytes: &[u8]) -> Result<(), CliError> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

#[cfg(test)]
mod tests;
