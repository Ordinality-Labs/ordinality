//! `ord file search` streaming execution, highlighting, context, and summary modes.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::ops::{ControlFlow, Range};

use pqvcs_kernel::chunk::open_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use super::super::file_search::{
    is_binary_content, PatternMatcher, PatternScratch, BINARY_SNIFF_LEN,
};
use super::super::integrate::load_change;
use super::super::log::print_paged;
use super::super::wc_overlay::resolve_read_only_revision;
use super::super::{open_index_read_only, RunContext};
use super::{
    bytes_to_json_str, flatten_revision_tree_scoped, matches_any_filter, normalize_path_filters,
    resolve_path_filters, FileSearchArgs,
};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::json;
use crate::repo::LockMode;
use crate::term::Style;
use crate::wc::portable::NameFolding;

/// Searches tracked text files in a revision tree for a pattern.
pub fn search(args: &FileSearchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if ctx.is_json() {
        if args.context.is_some() || args.before_context.is_some() || args.after_context.is_some() {
            return Err(CliError::InvalidUsage(
                "--json cannot be combined with context flags (-C, -A, -B)".to_owned(),
            ));
        }
        if args.files_with_matches || args.count {
            return Err(CliError::InvalidUsage(
                "--json cannot be combined with -l/--files-with-matches or -c/--count".to_owned(),
            ));
        }
    }
    let matcher = PatternMatcher::compile(&args.pattern, args.fixed_strings, args.ignore_case)?;
    let mut scratch = matcher.new_scratch();
    let repo = ctx.open_repo(LockMode::Read)?;
    let folding = repo.config().name_folding();
    let filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths, folding)?;
    let idx = open_index_read_only(&repo)?;
    let bridge = super::super::warn_if_git_stale(ctx, &repo, &idx);
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.revision.as_deref(), &filters, bridge)?;
    search_from_store(
        &resolved.overlay,
        &resolved.rev_id,
        args,
        &matcher,
        &mut scratch,
        &filters,
        folding,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn search_from_store(
    store: &dyn ObjectStore,
    rev_id: &ObjectId,
    args: &FileSearchArgs,
    matcher: &PatternMatcher,
    scratch: &mut PatternScratch,
    filters: &[Vec<u8>],
    folding: NameFolding,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let change = load_change(store, rev_id)?;
    let entries = flatten_revision_tree_scoped(store, &change.tree, filters, folding)?;
    let resolved_filters = resolve_path_filters(&entries, filters, folding)?;

    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let capacity = 4096usize.saturating_add(args.pattern.len());
        let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
        let out = json::try_success_stream("file search", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("revision", &rev_hex);
                data.field_str("pattern", &args.pattern);
                data.field_array("matches", |arr| -> Result<(), CliError> {
                    for (path, entry) in entries.iter() {
                        if !matches_any_filter(path, &resolved_filters) {
                            continue;
                        }
                        if entry.kind == EntryKind::Conflict {
                            skipped_conflicted.push(path);
                            continue;
                        }
                        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                            continue;
                        }
                        let path_str = bytes_to_json_str(path);
                        search_file_streaming_with_scratch(
                            store,
                            &entry.target,
                            matcher,
                            scratch,
                            |line_no, line| {
                                let line_no = u64::try_from(line_no).unwrap_or(0);
                                let line_str = bytes_to_json_str(line);
                                arr.object(|m| {
                                    m.field_str("path", &path_str);
                                    m.field_u64("line_number", line_no);
                                    m.field_str("line", &line_str);
                                });
                            },
                        )?;
                    }
                    Ok(())
                })?;
                data.field_array("skipped_conflicted", |arr| {
                    for path in &skipped_conflicted {
                        let path_str = bytes_to_json_str(path);
                        arr.str(&path_str);
                    }
                });
                Ok(())
            })
        })?;
        for path in &skipped_conflicted {
            let escaped = escape(path);
            let quoted = shell_quote(&escaped);
            ctx.write_warning(&format!(
                "skipping conflicted path {escaped}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {quoted}` to inspect conflict sides"
            ));
        }
        return ctx.print_stdout(&out);
    }

    let style = ctx.presentation().style();
    let before_ctx = args.before_context.or(args.context).unwrap_or(0);
    let after_ctx = args.after_context.or(args.context).unwrap_or(0);
    let has_context = before_ctx > 0 || after_ctx > 0;
    let group_sep = style.dim("--");
    let mut out = String::new();
    let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
    let mut emitted_any_group = false;
    let mut spans: Vec<Range<usize>> = Vec::new();

    for (path, entry) in entries.iter() {
        if !matches_any_filter(path, &resolved_filters) {
            continue;
        }
        if entry.kind == EntryKind::Conflict {
            skipped_conflicted.push(path);
            continue;
        }
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let styled_path = style.path(&escape(path));
        if args.files_with_matches {
            let mut matched = false;
            stream_text_lines(store, &entry.target, |_line_no, line| {
                if matcher.is_match_with_scratch(line, scratch) {
                    matched = true;
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })?;
            if matched {
                let _ = writeln!(out, "{styled_path}");
            }
        } else if args.count {
            let mut match_count = 0usize;
            stream_text_lines(store, &entry.target, |_line_no, line| {
                if matcher.is_match_with_scratch(line, scratch) {
                    match_count = match_count.saturating_add(1);
                }
                ControlFlow::Continue(())
            })?;
            if match_count > 0 {
                let _ = writeln!(
                    out,
                    "{}:{}",
                    styled_path,
                    style.line_number(&match_count.to_string())
                );
            }
        } else {
            let mut before_buf: VecDeque<(usize, Vec<u8>)> =
                VecDeque::with_capacity(before_ctx.min(1024));
            let mut after_remaining = 0usize;
            let mut last_emitted_line: Option<usize> = None;

            stream_text_lines(store, &entry.target, |line_no, line| {
                let matched = if style.is_enabled() {
                    matcher.match_and_find_spans(line, scratch, &mut spans)
                } else {
                    matcher.is_match_with_scratch(line, scratch)
                };
                if matched {
                    let first_block_line = before_buf.front().map_or(line_no, |(n, _)| *n);
                    let need_sep = if has_context {
                        match last_emitted_line {
                            Some(last) => first_block_line > last.saturating_add(1),
                            None => emitted_any_group,
                        }
                    } else {
                        false
                    };
                    if need_sep {
                        let _ = writeln!(out, "{group_sep}");
                    }
                    while let Some((ctx_no, ctx_line)) = before_buf.pop_front() {
                        let _ = writeln!(
                            out,
                            "{}-{}-{}",
                            styled_path,
                            style.line_number(&ctx_no.to_string()),
                            escape(&ctx_line)
                        );
                        last_emitted_line = Some(ctx_no);
                    }
                    let rendered = if style.is_enabled() {
                        highlight_spans(line, &spans, style)
                    } else {
                        escape(line)
                    };
                    let _ = writeln!(
                        out,
                        "{}:{}:{}",
                        styled_path,
                        style.line_number(&line_no.to_string()),
                        rendered
                    );
                    last_emitted_line = Some(line_no);
                    emitted_any_group = true;
                    after_remaining = after_ctx;
                } else if after_remaining > 0 {
                    let _ = writeln!(
                        out,
                        "{}-{}-{}",
                        styled_path,
                        style.line_number(&line_no.to_string()),
                        escape(line)
                    );
                    last_emitted_line = Some(line_no);
                    after_remaining = after_remaining.saturating_sub(1);
                } else if before_ctx > 0 {
                    if before_buf.len() == before_ctx {
                        before_buf.pop_front();
                    }
                    before_buf.push_back((line_no, line.to_vec()));
                }
                ControlFlow::Continue(())
            })?;
        }
    }

    for path in &skipped_conflicted {
        let escaped = escape(path);
        let quoted = shell_quote(&escaped);
        ctx.write_warning(&format!(
            "skipping conflicted path {escaped}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {quoted}` to inspect conflict sides"
        ));
    }
    print_paged(&out, ctx)
}

/// Escapes `line` and wraps each precomputed non-overlapping match span with
/// [`Style::search_match`]. Every untrusted slice passes through [`escape`]
/// before ANSI SGR wrapping so `strip_ansi(colored) == escape(line)` always
/// holds.
pub(super) fn highlight_spans(line: &[u8], spans: &[Range<usize>], style: Style) -> String {
    if !style.is_enabled() || spans.is_empty() {
        return escape(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    for span in spans {
        if span.start < cursor || span.start >= span.end || span.end > line.len() {
            continue;
        }
        if let Some(before) = line.get(cursor..span.start)
            && !before.is_empty()
        {
            out.push_str(&escape(before));
        }
        if let Some(matched) = line.get(span.start..span.end) {
            let escaped = escape(matched);
            out.push_str(&style.search_match(&escaped));
        }
        cursor = span.end;
    }
    if let Some(tail) = line.get(cursor..)
        && !tail.is_empty()
    {
        out.push_str(&escape(tail));
    }
    out
}

/// Escapes `line` and wraps each non-overlapping match span with
/// [`Style::search_match`]. Every untrusted slice passes through [`escape`]
/// before ANSI SGR wrapping so `strip_ansi(colored) == escape(line)` always
/// holds.
#[cfg(test)]
pub(super) fn highlight_search_line(line: &[u8], matcher: &PatternMatcher, style: Style) -> String {
    if !style.is_enabled() {
        return escape(line);
    }
    let spans = matcher.find_matches(line);
    highlight_spans(line, &spans, style)
}

/// Streams a tracked file chunk-by-chunk, skipping binary files after
/// inspecting at most [`BINARY_SNIFF_LEN`] leading bytes, and matching text
/// lines across chunk boundaries with identical line-splitting semantics to
/// [`split_lines`].
#[cfg(test)]
pub(super) fn search_file_streaming(
    store: &dyn ObjectStore,
    target: &ObjectId,
    matcher: &PatternMatcher,
    on_match: impl FnMut(usize, &[u8]),
) -> Result<(), CliError> {
    let mut scratch = matcher.new_scratch();
    search_file_streaming_with_scratch(store, target, matcher, &mut scratch, on_match)
}

fn search_file_streaming_with_scratch(
    store: &dyn ObjectStore,
    target: &ObjectId,
    matcher: &PatternMatcher,
    scratch: &mut PatternScratch,
    mut on_match: impl FnMut(usize, &[u8]),
) -> Result<(), CliError> {
    stream_text_lines(store, target, |line_no, line| {
        if matcher.is_match_with_scratch(line, scratch) {
            on_match(line_no, line);
        }
        ControlFlow::Continue(())
    })
}

/// Streams a tracked text file chunk-by-chunk, skipping binary files after
/// inspecting at most [`BINARY_SNIFF_LEN`] leading bytes and invoking
/// `on_line` for each line (with identical splitting semantics to
/// [`split_lines`]). Returning [`ControlFlow::Break`] stops reading remaining
/// chunks immediately.
pub(super) fn stream_text_lines(
    store: &dyn ObjectStore,
    target: &ObjectId,
    mut on_line: impl FnMut(usize, &[u8]) -> ControlFlow<()>,
) -> Result<(), CliError> {
    let mut reader = open_file(store, target)?;
    let Some(first) = reader.next_chunk()? else {
        return Ok(());
    };

    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_no: usize = 0;

    if first.len() >= BINARY_SNIFF_LEN {
        if is_binary_content(first) {
            return Ok(());
        }
        if feed_text_chunk(first, &mut line_buf, &mut line_no, &mut on_line).is_break() {
            return Ok(());
        }
    } else {
        let mut prefix = first.to_vec();
        while prefix.len() < BINARY_SNIFF_LEN {
            let Some(chunk) = reader.next_chunk()? else {
                break;
            };
            prefix.extend_from_slice(chunk);
        }
        if is_binary_content(&prefix) {
            return Ok(());
        }
        if feed_text_chunk(&prefix, &mut line_buf, &mut line_no, &mut on_line).is_break() {
            return Ok(());
        }
    }

    while let Some(chunk) = reader.next_chunk()? {
        if feed_text_chunk(chunk, &mut line_buf, &mut line_no, &mut on_line).is_break() {
            return Ok(());
        }
    }

    if !line_buf.is_empty() {
        let line = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
        line_no = line_no.saturating_add(1);
        let _ = on_line(line_no, line);
    }
    Ok(())
}

fn feed_text_chunk(
    chunk: &[u8],
    line_buf: &mut Vec<u8>,
    line_no: &mut usize,
    on_line: &mut impl FnMut(usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let mut rest = chunk;
    while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
        let (head, after_nl) = match rest.split_at_checked(pos) {
            Some((h, tail)) => (h, tail.get(1..).unwrap_or_default()),
            None => break,
        };
        *line_no = line_no.saturating_add(1);
        let flow = if line_buf.is_empty() {
            let line = head.strip_suffix(b"\r").unwrap_or(head);
            on_line(*line_no, line)
        } else {
            line_buf.extend_from_slice(head);
            let line = line_buf.strip_suffix(b"\r").unwrap_or(line_buf);
            let flow = on_line(*line_no, line);
            line_buf.clear();
            flow
        };
        if flow.is_break() {
            return ControlFlow::Break(());
        }
        rest = after_nl;
    }
    if !rest.is_empty() {
        line_buf.extend_from_slice(rest);
    }
    ControlFlow::Continue(())
}
