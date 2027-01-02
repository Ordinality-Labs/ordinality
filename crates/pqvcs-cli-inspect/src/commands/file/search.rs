//! `ord file search` streaming execution, highlighting, context, and summary modes.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::ops::{ControlFlow, Range};
use std::sync::Arc;

use pqvcs_kernel::chunk::open_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::{worker_budget, BatchWorkerPool, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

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
use pqvcs_cli_wc::wc::overlay::ReadOnlyOverlayStore;

/// Upper bound on concurrent file-search workers to match the workspace's
/// bounded object-read concurrency pattern.
const MAX_SEARCH_WORKERS: usize = 8;
/// Maximum number of candidate files dispatched in a single parallel batch so
/// peak buffered match output stays bounded per batch window.
const SEARCH_BATCH_SIZE: usize = 64;
/// Minimum number of candidate files before allocating a [`BatchWorkerPool`]
/// instead of scanning inline on the calling thread.
const PARALLEL_SEARCH_THRESHOLD: usize = 16;

struct SearchCandidate {
    path: Vec<u8>,
    target: ObjectId,
}

struct JsonFileMatches {
    path: String,
    matches: Vec<(u64, Vec<u8>)>,
}

struct WorkerScratch {
    pattern: PatternScratch,
    spans: Vec<Range<usize>>,
}

impl WorkerScratch {
    fn new(matcher: &PatternMatcher) -> Self {
        Self {
            pattern: matcher.new_scratch(),
            spans: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct TextRenderConfig {
    style: Style,
    mode: TextSearchMode,
}

#[derive(Clone, Copy)]
enum TextSearchMode {
    FilesWithMatches,
    Count,
    Lines { before_ctx: usize, after_ctx: usize },
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct SearchDispatchStats {
    pub(super) parallel_batches_dispatched: usize,
}

/// Searches tracked text files in a revision tree for a pattern.
pub fn search(args: &FileSearchArgs, ctx: &RunContext) -> Result<(), CliError> {
    #[cfg(test)]
    let mut _stats = SearchDispatchStats::default();
    search_with_workers(
        args,
        ctx,
        worker_budget(MAX_SEARCH_WORKERS),
        #[cfg(test)]
        &mut _stats,
    )
}

#[cfg(test)]
pub(super) fn search_with_workers_for_test(
    args: &FileSearchArgs,
    ctx: &RunContext,
    max_workers: usize,
) -> Result<SearchDispatchStats, CliError> {
    let mut stats = SearchDispatchStats::default();
    search_with_workers(args, ctx, max_workers, &mut stats)?;
    Ok(stats)
}

fn search_with_workers(
    args: &FileSearchArgs,
    ctx: &RunContext,
    max_workers: usize,
    #[cfg(test)] stats: &mut SearchDispatchStats,
) -> Result<(), CliError> {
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
    let matcher = Arc::new(PatternMatcher::compile(
        &args.pattern,
        args.fixed_strings,
        args.ignore_case,
    )?);
    let repo = ctx.open_repo(LockMode::Read)?;
    let folding = repo.config().name_folding();
    let filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths, folding)?;
    let idx = open_index_read_only(&repo)?;
    let bridge = super::super::warn_if_git_stale(ctx, &repo, &idx);
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.revision.as_deref(), &filters, bridge)?;
    let rev_id = resolved.rev_id;
    // Freeze the overlay into a lock-free `Sync` read-only view now that no
    // further overlay writes will occur.
    let store: Arc<ReadOnlyOverlayStore<FsStore>> =
        Arc::new(resolved.overlay.into_read_only(repo.store().clone()));
    search_from_store(
        store,
        &rev_id,
        args,
        matcher,
        &filters,
        folding,
        max_workers,
        ctx,
        #[cfg(test)]
        stats,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn search_from_store<S: ObjectStore + Send + Sync + 'static>(
    store: Arc<S>,
    rev_id: &ObjectId,
    args: &FileSearchArgs,
    matcher: Arc<PatternMatcher>,
    filters: &[Vec<u8>],
    folding: NameFolding,
    max_workers: usize,
    ctx: &RunContext,
    #[cfg(test)] stats: &mut SearchDispatchStats,
) -> Result<(), CliError> {
    let change = load_change(store.as_ref(), rev_id)?;
    let entries = flatten_revision_tree_scoped(store.as_ref(), &change.tree, filters, folding)?;
    let resolved_filters = resolve_path_filters(&entries, filters, folding)?;

    // Pre-filter sorted tree entries into ordered scan candidates and
    // conflicted paths before dispatching parallel batches.
    let mut candidates: Vec<SearchCandidate> = Vec::new();
    let mut skipped_conflicted: Vec<Vec<u8>> = Vec::new();
    for (path, entry) in entries.iter() {
        if !matches_any_filter(path, &resolved_filters) {
            continue;
        }
        if entry.kind == EntryKind::Conflict {
            skipped_conflicted.push(path.to_vec());
            continue;
        }
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        candidates.push(SearchCandidate {
            path: path.to_vec(),
            target: entry.target.clone(),
        });
    }

    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let capacity = 4096usize.saturating_add(args.pattern.len());
        let out = json::try_success_stream("file search", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("revision", &rev_hex);
                data.field_str("pattern", &args.pattern);
                data.field_array("matches", |arr| -> Result<(), CliError> {
                    run_candidate_batches(
                        Arc::clone(&store),
                        Arc::clone(&matcher),
                        candidates,
                        max_workers,
                        scan_candidate_json,
                        |file_matches| {
                            if let Some(JsonFileMatches { path, matches }) = file_matches {
                                for (line_no, line) in matches {
                                    let line_str = bytes_to_json_str(&line);
                                    arr.object(|m| {
                                        m.field_str("path", &path);
                                        m.field_u64("line_number", line_no);
                                        m.field_str("line", &line_str);
                                    });
                                }
                            }
                        },
                        #[cfg(test)]
                        stats,
                    )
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
        emit_conflicted_warnings(ctx, &skipped_conflicted);
        return ctx.print_stdout(&out);
    }

    let style = ctx.presentation().style();
    let before_ctx = args.before_context.or(args.context).unwrap_or(0);
    let after_ctx = args.after_context.or(args.context).unwrap_or(0);
    let has_context = before_ctx > 0 || after_ctx > 0;
    let group_sep = style.dim("--");
    let mode = if args.files_with_matches {
        TextSearchMode::FilesWithMatches
    } else if args.count {
        TextSearchMode::Count
    } else {
        TextSearchMode::Lines {
            before_ctx,
            after_ctx,
        }
    };
    let render_cfg = TextRenderConfig { style, mode };
    let mut out = String::new();
    let mut emitted_any_group = false;

    run_candidate_batches(
        store,
        matcher,
        candidates,
        max_workers,
        move |store, candidate, matcher, scratch| {
            scan_candidate_text(store, candidate, matcher, render_cfg, scratch)
        },
        |file_out| {
            if !file_out.is_empty() {
                if matches!(mode, TextSearchMode::Lines { .. }) && has_context && emitted_any_group
                {
                    let _ = writeln!(out, "{group_sep}");
                }
                out.push_str(&file_out);
                emitted_any_group = true;
            }
        },
        #[cfg(test)]
        stats,
    )?;

    emit_conflicted_warnings(ctx, &skipped_conflicted);
    print_paged(&out, ctx)
}

fn emit_conflicted_warnings(ctx: &RunContext, skipped_conflicted: &[Vec<u8>]) {
    for path in skipped_conflicted {
        let escaped = escape(path);
        let quoted = shell_quote(&escaped);
        ctx.write_warning(&format!(
            "skipping conflicted path {escaped}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {quoted}` to inspect conflict sides"
        ));
    }
}

fn run_candidate_batches<S, U, F>(
    store: Arc<S>,
    matcher: Arc<PatternMatcher>,
    candidates: Vec<SearchCandidate>,
    max_workers: usize,
    scan_fn: F,
    mut on_result: impl FnMut(U),
    #[cfg(test)] stats: &mut SearchDispatchStats,
) -> Result<(), CliError>
where
    S: ObjectStore + Send + Sync + 'static,
    U: Send + 'static,
    F: Fn(&S, &SearchCandidate, &PatternMatcher, &mut WorkerScratch) -> Result<U, KernelError>
        + Send
        + Sync
        + Clone
        + 'static,
{
    let pool = (candidates.len() >= PARALLEL_SEARCH_THRESHOLD && max_workers > 1)
        .then(|| BatchWorkerPool::with_exact_workers(max_workers));

    let Some(pool) = pool else {
        let mut scratch = WorkerScratch::new(&matcher);
        for candidate in &candidates {
            let result = scan_fn(store.as_ref(), candidate, &matcher, &mut scratch)?;
            on_result(result);
        }
        return Ok(());
    };

    let mut iter = candidates.into_iter();
    loop {
        let batch: Vec<SearchCandidate> = iter.by_ref().take(SEARCH_BATCH_SIZE).collect();
        if batch.is_empty() {
            break;
        }
        #[cfg(test)]
        {
            stats.parallel_batches_dispatched = stats.parallel_batches_dispatched.saturating_add(1);
        }
        let batch_store = Arc::clone(&store);
        let batch_matcher = Arc::clone(&matcher);
        let init_matcher = Arc::clone(&matcher);
        let batch_scan = scan_fn.clone();
        let results = pool.try_map_owned_with_init(
            batch,
            move || WorkerScratch::new(&init_matcher),
            move |scratch, candidate| {
                batch_scan(batch_store.as_ref(), candidate, &batch_matcher, scratch)
            },
        )?;
        for result in results {
            on_result(result);
        }
    }
    Ok(())
}

fn scan_candidate_json<S: ObjectStore>(
    store: &S,
    candidate: &SearchCandidate,
    matcher: &PatternMatcher,
    scratch: &mut WorkerScratch,
) -> Result<Option<JsonFileMatches>, KernelError> {
    let mut matches: Vec<(u64, Vec<u8>)> = Vec::new();
    stream_text_lines_kernel(store, &candidate.target, |line_no, line| {
        if matcher.is_match_with_scratch(line, &mut scratch.pattern) {
            let line_no = u64::try_from(line_no).unwrap_or(0);
            matches.push((line_no, line.to_vec()));
        }
        ControlFlow::Continue(())
    })?;
    if matches.is_empty() {
        Ok(None)
    } else {
        Ok(Some(JsonFileMatches {
            path: bytes_to_json_str(&candidate.path).into_owned(),
            matches,
        }))
    }
}

fn scan_candidate_text<S: ObjectStore>(
    store: &S,
    candidate: &SearchCandidate,
    matcher: &PatternMatcher,
    cfg: TextRenderConfig,
    scratch: &mut WorkerScratch,
) -> Result<String, KernelError> {
    match cfg.mode {
        TextSearchMode::FilesWithMatches => {
            let mut matched = false;
            stream_text_lines_kernel(store, &candidate.target, |_line_no, line| {
                if matcher.is_match_with_scratch(line, &mut scratch.pattern) {
                    matched = true;
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })?;
            if matched {
                let styled_path = cfg.style.path(&escape(&candidate.path));
                let mut out = String::with_capacity(styled_path.len().saturating_add(1));
                let _ = writeln!(out, "{styled_path}");
                Ok(out)
            } else {
                Ok(String::new())
            }
        }
        TextSearchMode::Count => {
            let mut match_count = 0usize;
            stream_text_lines_kernel(store, &candidate.target, |_line_no, line| {
                if matcher.is_match_with_scratch(line, &mut scratch.pattern) {
                    match_count = match_count.saturating_add(1);
                }
                ControlFlow::Continue(())
            })?;
            if match_count > 0 {
                let styled_path = cfg.style.path(&escape(&candidate.path));
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{}:{}",
                    styled_path,
                    cfg.style.line_number(&match_count.to_string())
                );
                Ok(out)
            } else {
                Ok(String::new())
            }
        }
        TextSearchMode::Lines {
            before_ctx,
            after_ctx,
        } => {
            let has_context = before_ctx > 0 || after_ctx > 0;
            let mut before_buf: VecDeque<(usize, Vec<u8>)> =
                VecDeque::with_capacity(before_ctx.min(1024));
            let mut after_remaining = 0usize;
            let mut last_emitted_line: Option<usize> = None;
            let mut styled_path: Option<String> = None;
            let mut group_sep: Option<String> = None;
            let mut out = String::new();

            stream_text_lines_kernel(store, &candidate.target, |line_no, line| {
                let matched = if cfg.style.is_enabled() {
                    matcher.match_and_find_spans(line, &mut scratch.pattern, &mut scratch.spans)
                } else {
                    matcher.is_match_with_scratch(line, &mut scratch.pattern)
                };
                if matched {
                    let path_str =
                        styled_path.get_or_insert_with(|| cfg.style.path(&escape(&candidate.path)));
                    let first_block_line = before_buf.front().map_or(line_no, |(n, _)| *n);
                    let need_sep = has_context
                        && last_emitted_line
                            .is_some_and(|last| first_block_line > last.saturating_add(1));
                    if need_sep {
                        let sep = group_sep.get_or_insert_with(|| cfg.style.dim("--"));
                        let _ = writeln!(out, "{sep}");
                    }
                    while let Some((ctx_no, ctx_line)) = before_buf.pop_front() {
                        let _ = writeln!(
                            out,
                            "{}-{}-{}",
                            path_str,
                            cfg.style.line_number(&ctx_no.to_string()),
                            escape(&ctx_line)
                        );
                        last_emitted_line = Some(ctx_no);
                    }
                    let rendered = if cfg.style.is_enabled() {
                        highlight_spans(line, &scratch.spans, cfg.style)
                    } else {
                        escape(line)
                    };
                    let _ = writeln!(
                        out,
                        "{}:{}:{}",
                        path_str,
                        cfg.style.line_number(&line_no.to_string()),
                        rendered
                    );
                    last_emitted_line = Some(line_no);
                    after_remaining = after_ctx;
                } else if after_remaining > 0 {
                    let path_str =
                        styled_path.get_or_insert_with(|| cfg.style.path(&escape(&candidate.path)));
                    let _ = writeln!(
                        out,
                        "{}-{}-{}",
                        path_str,
                        cfg.style.line_number(&line_no.to_string()),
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
            Ok(out)
        }
    }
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

#[cfg(test)]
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
#[cfg(test)]
pub(super) fn stream_text_lines(
    store: &dyn ObjectStore,
    target: &ObjectId,
    on_line: impl FnMut(usize, &[u8]) -> ControlFlow<()>,
) -> Result<(), CliError> {
    stream_text_lines_kernel(store, target, on_line).map_err(CliError::from)
}

fn stream_text_lines_kernel(
    store: &dyn ObjectStore,
    target: &ObjectId,
    mut on_line: impl FnMut(usize, &[u8]) -> ControlFlow<()>,
) -> Result<(), KernelError> {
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

#[cfg(test)]
mod search_parallel_tests;
