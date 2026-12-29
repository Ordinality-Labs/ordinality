//! `ord file {annotate, show, list, search}` and top-level alias `ord blame`.
//!
//! Every subcommand opens the repository with [`LockMode::Read`], never
//! persists a working-copy Snapshot, and never records an Operation. When the
//! target revset resolves to `@`, unsaved working-copy edits are scanned into
//! an ephemeral [`ScanOverlayStore`](crate::wc::overlay::ScanOverlayStore).
//!
//! - `ord file annotate` / `ord blame`: walks the revision DAG read-only to
//!   attribute each line of a file to the revision and cryptographic signer or
//!   agent run that introduced it.
//! - `ord file show`: writes verified raw bytes of a file at any revision to
//!   standard output without escaping so binary files and pipes stay intact.
//! - `ord file list`: traverses the revision tree under `TreeBudget` limits
//!   and emits sorted repository-relative paths.
//! - `ord file search`: searches tracked text files at a revision, skipping
//!   binary blobs cleanly.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

mod check_ignore;
mod ignore_load;
mod ignore_revs;
mod search;
mod track;
mod untrack;

use check_ignore::check_ignore;
pub use check_ignore::FileCheckIgnoreArgs;
pub use search::search;
#[cfg(test)]
use search::{highlight_search_line, search_file_streaming, stream_text_lines};
use track::track;
pub use track::FileTrackArgs;
use untrack::untrack;
pub use untrack::FileUntrackArgs;

use pqvcs_cli_engine::commands::diff_core::DEFAULT_RENAME_THRESHOLD;
#[cfg(test)]
use pqvcs_cli_engine::commands::file_blame::{
    blame_dag, blame_dag_runs, split_blame_lines as split_lines,
};
use pqvcs_cli_engine::commands::file_blame::{
    blame_dag_runs_with_options, count_blame_lines, iter_blame_lines, BlameOptions, BlamePath,
    BlameRun, BlameRuns, BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES,
};

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::open_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::file_search::is_binary_content;
use super::integrate::load_change;
use super::log::{
    format_time, hex_prefix, prefix, print, print_paged, warn_unreadable_key, Listing,
    CHANGE_PREFIX, HEX_PREFIX,
};
use super::wc_overlay::resolve_read_only_revision;
use super::RunContext;
use crate::display::{display_width, escape, pad_right_display_width};
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
#[cfg(test)]
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs, TreeCache};
use pqvcs_cli_core::tree_path;

/// Subcommands of `ord file`.
#[derive(Debug, Subcommand)]
pub enum FileCommand {
    /// Attribute each line of a file to its originating revision and signer.
    Annotate(FileAnnotateArgs),
    /// Print the raw contents of a file at a revision without modifying the working copy.
    Show(FileShowArgs),
    /// List tracked files in a revision tree in sorted order.
    List(FileListArgs),
    /// Search tracked text files in a revision tree for a pattern.
    Search(FileSearchArgs),
    /// Stop tracking ignored files in `@` while keeping them on disk.
    Untrack(FileUntrackArgs),
    /// Snapshot untracked or oversized files into `@` without running `ord save`.
    Track(FileTrackArgs),
    /// Check which ignore rule matches a path and whether it is tracked (read-only).
    #[command(name = "check-ignore")]
    CheckIgnore(FileCheckIgnoreArgs),
}

/// Arguments of `ord file annotate` (and its alias `ord blame`).
#[derive(Debug, Args)]
pub struct FileAnnotateArgs {
    /// Revision to inspect (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Restrict output to an inclusive 1-based line range `START,END`.
    #[arg(short = 'L', value_name = "START,END")]
    pub lines: Option<String>,
    /// Ignore all whitespace when comparing lines across revisions.
    #[arg(short = 'w', long = "ignore-all-space")]
    pub ignore_all_space: bool,
    /// Ignore edits introduced by `<REV>` (repeatable; accepts revsets or Git SHAs).
    #[arg(long = "ignore-rev", value_name = "REV")]
    pub ignore_revs: Vec<String>,
    /// Read revisions to ignore from `<FILE>` (pass `""` to disable `blame.ignoreRevsFile`).
    #[arg(long = "ignore-revs-file", value_name = "FILE")]
    pub ignore_revs_file: Option<OsString>,
    /// Do not follow file renames when attributing lines.
    #[arg(long = "no-follow", conflicts_with = "find_renames")]
    pub no_follow: bool,
    /// Detect renamed files (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'M',
        long = "find-renames",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_renames: Option<u8>,
    /// Path to the file to annotate.
    pub path: PathBuf,
}

/// Arguments of `ord file show`.
#[derive(Debug, Args)]
pub struct FileShowArgs {
    /// Revision to read from (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Path to the file to print.
    pub path: PathBuf,
}

/// Arguments of `ord file list`.
#[derive(Debug, Args)]
pub struct FileListArgs {
    /// Revision to list (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Optional path prefixes to filter listed files.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord file search`.
#[derive(Debug, Args)]
#[command(arg(
    clap::Arg::new("change_dir")
        .long("ord-internal-shadow-change-dir")
        .hide(true)
        .action(clap::ArgAction::Append)
        .value_parser(clap::value_parser!(PathBuf))
))]
pub struct FileSearchArgs {
    /// Revision to search (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Interpret `<PATTERN>` as a literal string rather than a regular expression.
    #[arg(short = 'F', long = "fixed-strings")]
    pub fixed_strings: bool,
    /// Perform case-insensitive matching.
    #[arg(short = 'i', long = "ignore-case")]
    pub ignore_case: bool,
    /// Print `N` lines of leading and trailing context around each match.
    #[arg(short = 'C', long = "context", value_name = "N")]
    pub context: Option<usize>,
    /// Print `N` lines of trailing context after each match (overrides `-C`).
    #[arg(short = 'A', long = "after-context", value_name = "N")]
    pub after_context: Option<usize>,
    /// Print `N` lines of leading context before each match (overrides `-C`).
    #[arg(short = 'B', long = "before-context", value_name = "N")]
    pub before_context: Option<usize>,
    /// Print only the paths of files with at least one matching line.
    #[arg(
        short = 'l',
        long = "files-with-matches",
        conflicts_with_all = ["count", "context", "before_context", "after_context"]
    )]
    pub files_with_matches: bool,
    /// Print only the matching line count for each matching file.
    #[arg(
        short = 'c',
        long = "count",
        conflicts_with_all = ["files_with_matches", "context", "before_context", "after_context"]
    )]
    pub count: bool,
    /// Regular expression (or literal string with `-F`) to search for.
    pub pattern: String,
    /// Optional path prefixes to restrict the search.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Dispatches an `ord file` subcommand.
pub fn file(command: &FileCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        FileCommand::Annotate(args) => annotate(args, ctx),
        FileCommand::Show(args) => show(args, ctx),
        FileCommand::List(args) => list(args, ctx),
        FileCommand::Search(args) => search(args, ctx),
        FileCommand::Untrack(args) => untrack(args, ctx),
        FileCommand::Track(args) => track(args, ctx),
        FileCommand::CheckIgnore(args) => check_ignore(args, ctx),
    }
}

/// Attributes each line of a file to its originating revision and signer.
pub fn annotate(args: &FileAnnotateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let range = match &args.lines {
        Some(spec) => Some(parse_line_range(spec)?),
        None => None,
    };
    let repo = ctx.open_repo(LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().name_folding(),
    )?;
    let idx = super::open_index_read_only(&repo)?;
    super::warn_if_git_stale(ctx, &repo, &idx);
    let path_scope = [join_names(&names)];
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.revision.as_deref(), &path_scope)?;
    let mut listing = Listing::open_with_store_and_presentation(
        &repo,
        &resolved.overlay,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let prefs = ctx.layered_preferences(Some(repo.dir()))?;
    let ignore_revs = ignore_revs::resolve_ignore_revs(
        &repo,
        &idx,
        &mut listing,
        &prefs,
        ctx.work_dir(),
        &args.ignore_revs,
        args.ignore_revs_file.as_deref().map(Path::new),
    )?;
    let blame_options = BlameOptions {
        ignore_all_space: args.ignore_all_space,
        ignore_revs,
        find_renames: if args.no_follow {
            None
        } else {
            Some(args.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD))
        },
    };
    let prepared = prepare_annotate(
        &repo,
        &idx,
        &mut listing,
        &names,
        resolved.rev_id,
        resolved.persisted_wc_rev_id.as_ref(),
        range,
        blame_options,
    )?;
    if ctx.is_json() {
        let rev_hex = hex::encode(prepared.rev_id.digest());
        let path_str = bytes_to_json_str(&prepared.target_path);
        return json::print_success_stream(ctx, "file annotate", |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_str("path", &path_str);
                data.field_array("lines", |arr| {
                    let mut lines_iter =
                        iter_blame_lines(&prepared.target_bytes).skip(prepared.start_idx);
                    for run in prepared.attributed.runs() {
                        let Some(meta) = prepared.rev_meta.get(run.rev_idx) else {
                            continue;
                        };
                        let origin_path_str = (meta.origin_path != prepared.target_path)
                            .then(|| bytes_to_json_str(&meta.origin_path));
                        for offset in 0..run.len {
                            let line_no = prepared
                                .start_idx
                                .saturating_add(run.start)
                                .saturating_add(offset)
                                .saturating_add(1);
                            let line_bytes = lines_iter.next().unwrap_or(&[]);
                            let content = bytes_to_json_str(line_bytes);
                            arr.object(|line| {
                                line.field_u64("line_number", u64::try_from(line_no).unwrap_or(0));
                                line.field_str("change_id", &meta.change_id);
                                line.field_str("revision", &meta.revision_hex);
                                line.field_u64("time", meta.time);
                                line.field_str("timestamp", &meta.timestamp);
                                line.field_str("signer", &meta.signer);
                                if let Some(origin) = origin_path_str.as_deref() {
                                    line.field_str("origin_path", origin);
                                }
                                line.field_str("content", &content);
                            });
                        }
                    }
                });
            });
        });
    }

    let mut writer = ctx.paged_writer();
    stream_annotate_human(&prepared, listing.presentation(), &mut writer)?;
    writer.finish()
}

struct PreparedAnnotate {
    rev_id: ObjectId,
    target_path: Vec<u8>,
    target_bytes: Rc<Vec<u8>>,
    start_idx: usize,
    end_exclusive: usize,
    attributed: BlameRuns,
    rev_meta: Vec<RevisionMeta>,
}

#[allow(clippy::too_many_arguments)]
fn prepare_annotate<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    rev_id: ObjectId,
    persisted_wc_rev_id: Option<&ObjectId>,
    range: Option<(usize, usize)>,
    blame_options: BlameOptions,
) -> Result<PreparedAnnotate, CliError> {
    let store = listing.store;
    let mut change_cache: HashMap<ObjectId, Rc<Change>> = HashMap::new();
    let mut tree_cache = TreeCache::new(store);

    let target_change = Rc::new(listing.change(&rev_id)?);
    change_cache.insert(rev_id.clone(), Rc::clone(&target_change));

    let folding = repo.config().name_folding();
    let Some((kind, target_blob_id)) =
        tree_path::lookup_cached(&mut tree_cache, &target_change.tree, names, folding)?
    else {
        return Err(CliError::PathNotFound(join_names(names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(names)));
    }
    if !matches!(kind, EntryKind::File | EntryKind::Executable) {
        return Err(CliError::NotAFile(join_names(names)));
    }

    let target_bytes = Rc::new(pqvcs_cli_engine::commands::diff_core::read_file_compact(
        store,
        &target_blob_id,
    )?);
    if is_binary_content(&target_bytes) {
        return Err(CliError::BinaryFile(join_names(names)));
    }
    let total_lines = count_blame_lines(&target_bytes);

    // Determine inclusive 0-based index slice from optional 1-based `-L START,END`.
    let (start_idx, end_exclusive) = match range {
        None => (0usize, total_lines),
        Some((start_1, end_1)) => {
            let start_0 = start_1.saturating_sub(1);
            if start_0 >= total_lines {
                (total_lines, total_lines)
            } else {
                (start_0, end_1.min(total_lines))
            }
        }
    };

    let attributed = if start_idx >= end_exclusive {
        blame_dag_runs_with_options(
            store,
            &mut change_cache,
            &mut tree_cache,
            &mut BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES),
            &rev_id,
            BlamePath { names, folding },
            0..0,
            blame_options,
        )?
    } else {
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        blob_cache.insert(target_blob_id, Rc::clone(&target_bytes));
        blame_dag_runs_with_options(
            store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &rev_id,
            BlamePath { names, folding },
            start_idx..end_exclusive,
            blame_options,
        )?
    };

    // Build revision metadata once per unique originating (revision, path) pair.
    let target_path = join_names(names);
    let mut rev_meta = Vec::with_capacity(attributed.revs().len());
    for (idx_pos, origin_id) in attributed.revs().iter().enumerate() {
        let change = match change_cache.get(origin_id) {
            Some(cached) => Rc::clone(cached),
            None => {
                let loaded = Rc::new(listing.change(origin_id)?);
                change_cache.insert(origin_id.clone(), Rc::clone(&loaded));
                loaded
            }
        };
        let (time, signer, _tag) = if origin_id == &rev_id
            && let Some(persisted_id) = persisted_wc_rev_id
        {
            if idx.creator(origin_id).is_some() {
                listing.revision_origin(origin_id, &change)
            } else if idx.creator(persisted_id).is_some() {
                listing.revision_origin(persisted_id, &change)
            } else {
                (change.time, "working copy (unsaved)".to_owned(), "")
            }
        } else {
            listing.revision_origin(origin_id, &change)
        };
        let origin_path = attributed
            .origin_path(idx_pos)
            .map_or_else(|| target_path.clone(), <[u8]>::to_vec);
        rev_meta.push(RevisionMeta {
            change_id: change.id.render(),
            revision_hex: hex::encode(origin_id.digest()),
            revision_prefix: hex_prefix(origin_id.digest(), HEX_PREFIX),
            time,
            timestamp: format_time(time),
            signer,
            origin_path,
        });
    }

    Ok(PreparedAnnotate {
        rev_id,
        target_path,
        target_bytes,
        start_idx,
        end_exclusive,
        attributed,
        rev_meta,
    })
}

fn stream_annotate_human(
    prepared: &PreparedAnnotate,
    presentation: crate::term::Presentation,
    writer: &mut crate::term::PagedWriter,
) -> Result<(), CliError> {
    if prepared.start_idx >= prepared.end_exclusive || writer.is_closed() {
        return Ok(());
    }
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let change_unique = shortest_unique_prefixes(
        prepared.rev_meta.iter().map(|m| m.change_id.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        prepared.rev_meta.iter().map(|m| m.revision_hex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let formatted_times: Vec<String> = prepared
        .rev_meta
        .iter()
        .map(|meta| format_timestamp(meta.time, presentation.time, now_ms))
        .collect();
    let change_width = prepared
        .rev_meta
        .iter()
        .map(|m| display_width(prefix(&m.change_id, CHANGE_PREFIX)))
        .max()
        .unwrap_or(CHANGE_PREFIX);
    let rev_width = prepared
        .rev_meta
        .iter()
        .map(|m| display_width(&m.revision_prefix))
        .max()
        .unwrap_or(HEX_PREFIX);
    let max_time_width = formatted_times.iter().map(String::len).max().unwrap_or(0);
    let max_signer_width = prepared
        .rev_meta
        .iter()
        .map(|m| display_width(&m.signer))
        .max()
        .unwrap_or(0);
    let has_rename_origin = prepared
        .rev_meta
        .iter()
        .any(|m| m.origin_path != prepared.target_path);
    let escaped_origins: Vec<String> = if has_rename_origin {
        prepared
            .rev_meta
            .iter()
            .map(|m| {
                if m.origin_path != prepared.target_path {
                    escape(&m.origin_path)
                } else {
                    String::new()
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let max_origin_width = escaped_origins
        .iter()
        .map(|o| display_width(o))
        .max()
        .unwrap_or(0);
    let line_no_width = prepared.end_exclusive.max(1).to_string().len();

    // Precompute styled prefix per unique revision so the per-line loop does minimal work.
    let styled_prefixes: Vec<String> = prepared
        .rev_meta
        .iter()
        .zip(formatted_times.iter())
        .enumerate()
        .map(|(idx, (meta, time_plain))| {
            let change_u = change_unique
                .get(&meta.change_id)
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let rev_u = rev_unique
                .get(&meta.revision_hex)
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let change_styled = style.format_unique_prefix(
                prefix(&meta.change_id, CHANGE_PREFIX),
                change_u,
                Style::change_id_unique,
            );
            let rev_styled =
                style.format_unique_prefix(&meta.revision_prefix, rev_u, Style::revision_id_unique);
            let time_padded = format!("{time_plain:<max_time_width$}");
            let time_styled = style.timestamp(&time_padded);
            let signer_padded = pad_right_display_width(&meta.signer, max_signer_width);
            let signer_styled = style.signer(&signer_padded);
            if has_rename_origin {
                let origin_plain = escaped_origins.get(idx).map_or("", String::as_str);
                let origin_padded = pad_right_display_width(origin_plain, max_origin_width);
                let origin_styled = if origin_plain.is_empty() {
                    origin_padded
                } else {
                    style.path(&origin_padded)
                };
                format!(
                    "{change_styled} {rev_styled} {time_styled} {signer_styled} {origin_styled}"
                )
            } else {
                format!("{change_styled} {rev_styled} {time_styled} {signer_styled}")
            }
        })
        .collect();
    let origin_col_width = if has_rename_origin {
        max_origin_width.saturating_add(1)
    } else {
        0
    };
    let blank_prefix_width = change_width
        .saturating_add(1)
        .saturating_add(rev_width)
        .saturating_add(1)
        .saturating_add(max_time_width)
        .saturating_add(1)
        .saturating_add(max_signer_width)
        .saturating_add(origin_col_width);
    let blank_prefix = " ".repeat(blank_prefix_width);

    let mut line_buf = String::with_capacity(256);
    let mut lines_iter = iter_blame_lines(&prepared.target_bytes).skip(prepared.start_idx);
    for &BlameRun {
        start,
        len,
        rev_idx,
    } in prepared.attributed.runs()
    {
        if writer.is_closed() {
            break;
        }
        let Some(rev_prefix) = styled_prefixes.get(rev_idx) else {
            continue;
        };
        for offset in 0..len {
            if writer.is_closed() {
                break;
            }
            let line_no = prepared
                .start_idx
                .saturating_add(start)
                .saturating_add(offset)
                .saturating_add(1);
            let line_bytes = lines_iter.next().unwrap_or(&[]);
            line_buf.clear();
            let line_no_padded = format!("{line_no:>line_no_width$}");
            let line_no_styled = style.line_number(&line_no_padded);
            let prefix_col = if offset == 0 {
                rev_prefix.as_str()
            } else {
                blank_prefix.as_str()
            };
            let _ = writeln!(
                line_buf,
                "{prefix_col} {line_no_styled}: {}",
                escape(line_bytes),
            );
            writer.write_str(&line_buf)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn annotate_with_listing<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    revision: Option<&str>,
    range: Option<(usize, usize)>,
    as_json: bool,
) -> Result<String, CliError> {
    annotate_with_listing_options(
        repo,
        idx,
        listing,
        names,
        revision,
        range,
        as_json,
        BlameOptions {
            find_renames: Some(DEFAULT_RENAME_THRESHOLD),
            ..BlameOptions::default()
        },
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn annotate_with_listing_options<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    revision: Option<&str>,
    range: Option<(usize, usize)>,
    as_json: bool,
    blame_options: BlameOptions,
) -> Result<String, CliError> {
    let rev_id = revset::resolve(repo, idx, revision.unwrap_or("@"))?;
    let prepared = prepare_annotate(
        repo,
        idx,
        listing,
        names,
        rev_id,
        None,
        range,
        blame_options,
    )?;
    if as_json {
        let rev_hex = hex::encode(prepared.rev_id.digest());
        let path_str = bytes_to_json_str(&prepared.target_path);
        let out = json::success_stream("file annotate", 256, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_str("path", &path_str);
                data.field_array("lines", |arr| {
                    let mut lines_iter =
                        iter_blame_lines(&prepared.target_bytes).skip(prepared.start_idx);
                    for run in prepared.attributed.runs() {
                        let Some(meta) = prepared.rev_meta.get(run.rev_idx) else {
                            continue;
                        };
                        let origin_path_str = (meta.origin_path != prepared.target_path)
                            .then(|| bytes_to_json_str(&meta.origin_path));
                        for offset in 0..run.len {
                            let line_no = prepared
                                .start_idx
                                .saturating_add(run.start)
                                .saturating_add(offset)
                                .saturating_add(1);
                            let line_bytes = lines_iter.next().unwrap_or(&[]);
                            let content = bytes_to_json_str(line_bytes);
                            arr.object(|line| {
                                line.field_u64("line_number", u64::try_from(line_no).unwrap_or(0));
                                line.field_str("change_id", &meta.change_id);
                                line.field_str("revision", &meta.revision_hex);
                                line.field_u64("time", meta.time);
                                line.field_str("timestamp", &meta.timestamp);
                                line.field_str("signer", &meta.signer);
                                if let Some(origin) = origin_path_str.as_deref() {
                                    line.field_str("origin_path", origin);
                                }
                                line.field_str("content", &content);
                            });
                        }
                    }
                });
            });
        });
        return Ok(out);
    }

    let buf = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let ctx = RunContext::without_directory(listing.presentation()).with_output_buffers(
        buf.clone(),
        pqvcs_cli_runtime::run_context::OutputBuffer::new(),
    );
    let mut writer = ctx.paged_writer();
    stream_annotate_human(&prepared, listing.presentation(), &mut writer)?;
    writer.finish()?;
    Ok(String::from_utf8_lossy(&buf.take_bytes()).into_owned())
}

/// Prints the verified raw bytes of a file at a revision to stdout.
pub fn show(args: &FileShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().name_folding(),
    )?;
    let idx = super::open_index_read_only(&repo)?;
    super::warn_if_git_stale(ctx, &repo, &idx);
    let path_scope = [join_names(&names)];
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.revision.as_deref(), &path_scope)?;
    let change = load_change(&resolved.overlay, &resolved.rev_id)?;

    let Some((kind, target_id)) = tree_path::lookup_in_store(
        &resolved.overlay,
        &change.tree,
        &names,
        repo.config().name_folding(),
    )?
    else {
        return Err(CliError::PathNotFound(join_names(&names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(&names)));
    }
    if !matches!(
        kind,
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
    ) {
        return Err(CliError::NotAFile(join_names(&names)));
    }

    let mut reader = open_file(&resolved.overlay, &target_id)?;
    let mut out = ctx.stdout_writer();
    while let Some(chunk) = reader.next_chunk()? {
        match out.write_all(chunk) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(CliError::io(PathBuf::from("stdout"), e)),
        }
    }
    let _ = out.flush();
    Ok(())
}

/// Lists tracked files in a revision tree in deterministic sorted order.
pub fn list(args: &FileListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let folding = repo.config().name_folding();
    let filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths, folding)?;
    let idx = super::open_index_read_only(&repo)?;
    super::warn_if_git_stale(ctx, &repo, &idx);
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.revision.as_deref(), &filters)?;
    let rev_id = resolved.rev_id;
    let change = load_change(&resolved.overlay, &rev_id)?;
    let entries = flatten_revision_tree(&resolved.overlay, &change.tree)?;
    let resolved_filters = resolve_path_filters(&entries, &filters, folding)?;

    let matched_entries: Vec<(&[u8], &Entry)> = entries
        .iter()
        .filter(|(path, _)| matches_any_filter(path, &resolved_filters))
        .map(|(path, entry)| (path.as_slice(), entry))
        .collect();

    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let paths_bytes: usize = matched_entries.iter().fold(0usize, |acc, (p, _)| {
            acc.saturating_add(p.len()).saturating_add(3)
        });
        let capacity = 256usize.saturating_add(paths_bytes);
        let out = json::success_stream("file list", capacity, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_array("files", |arr| {
                    for (path, _) in &matched_entries {
                        let path_str = bytes_to_json_str(path);
                        arr.str(&path_str);
                    }
                });
                data.field_array("conflicted", |arr| {
                    for (path, entry) in &matched_entries {
                        if entry.kind == EntryKind::Conflict {
                            let path_str = bytes_to_json_str(path);
                            arr.str(&path_str);
                        }
                    }
                });
            });
        });
        return print(&out, ctx);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for (path, entry) in matched_entries {
        let escaped = escape(path);
        if entry.kind == EntryKind::Conflict {
            let _ = writeln!(
                out,
                "{} {}",
                style.conflict(&escaped),
                style.conflict("(conflicted)")
            );
        } else {
            let styled_path = match entry.kind {
                EntryKind::Executable => style.added(&escaped),
                EntryKind::Symlink => style.branch_badge(&escaped),
                _ => style.path(&escaped),
            };
            let _ = writeln!(out, "{styled_path}");
        }
    }
    print_paged(&out, ctx)
}

struct RevisionMeta {
    change_id: String,
    revision_hex: String,
    revision_prefix: String,
    time: u64,
    timestamp: String,
    signer: String,
    origin_path: Vec<u8>,
}

fn flatten_revision_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree_bytes = store.get(tree_id)?;
    let tree = Tree::decode(&tree_bytes).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(store, &tree, &mut entries, None, EmptyDirs::Omit)?;
    Ok(entries)
}

fn normalize_path_filters(
    root: &Path,
    cwd: &Path,
    paths: &[PathBuf],
    folding: crate::wc::portable::NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| Ok(join_names(&tree_path::repo_names(root, cwd, p, folding)?)))
        .collect()
}

fn matches_any_filter(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let strict = crate::wc::portable::NameFolding::default();
    filters
        .iter()
        .any(|prefix| tree_path::path_matches_prefix(path, prefix, strict))
}

fn resolve_path_filters(
    entries: &BTreeMap<Vec<u8>, Entry>,
    filters: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved = Vec::with_capacity(filters.len());
    for filter in filters {
        if filter.is_empty() {
            resolved.push(Vec::new());
            continue;
        }
        let Some(matched) =
            tree_path::resolve_path_filter(entries.keys().map(Vec::as_slice), filter, folding)?
        else {
            return Err(CliError::PathNotFound(filter.clone()));
        };
        resolved.push(matched);
    }
    Ok(resolved)
}

fn join_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    out
}

fn parse_line_range(spec: &str) -> Result<(usize, usize), CliError> {
    let (start_str, end_str) = spec.split_once(',').ok_or_else(|| {
        CliError::InvalidPattern(format!("invalid line range '{spec}': expected START,END"))
    })?;
    let start: usize = start_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': start must be a positive integer"
        ))
    })?;
    let end: usize = end_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': end must be a positive integer"
        ))
    })?;
    if start == 0 || end < start {
        return Err(CliError::InvalidPattern(format!(
            "invalid line range '{spec}': require 1 <= START <= END"
        )));
    }
    Ok((start, end))
}

fn bytes_to_json_str(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}

#[cfg(test)]
mod tests;
