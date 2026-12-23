//! `ord file {annotate, show, list, search, check-ignore, untrack}` and
//! top-level alias `ord blame`.
//!
//! Read-only subcommands (`annotate`, `show`, `list`, `search`, `check-ignore`)
//! open the repository with [`LockMode::Read`], take no working-copy Snapshot,
//! and never record an Operation.
//!
//! `ord file untrack` is a writing command (`LockMode::Write`): it verifies
//! that every targeted tracked path matches active ignore rules, removes those
//! entries from the working-copy tree and `WcState` without modifying files on
//! disk, records a signed `op_type::UNTRACK` operation, and syncs colocated
//! Git.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

mod blob_cache;

use blob_cache::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::file_diff::match_lines;
use super::file_search::{is_binary_content, PatternMatcher, BINARY_SNIFF_LEN};
use super::integrate::load_change;
use super::log::{
    format_time, hex_prefix, io_err, prefix, print, print_paged, warn_unreadable_key, Listing,
    CHANGE_PREFIX, HEX_PREFIX,
};
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::tree_path;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::ignore::{self, IgnoreMatch};
use crate::wc::portable::fold_key;
use crate::wc::state::{Entry, WcState};
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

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
    /// Debug ignore rules and report which rule matches each path.
    CheckIgnore(FileCheckIgnoreArgs),
    /// Stop tracking ignored files or directories without removing them from disk.
    Untrack(FileUntrackArgs),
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
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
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
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// Optional path prefixes to filter listed files.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord file search`.
#[derive(Debug, Args)]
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
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// Regular expression (or literal string with `-F`) to search for.
    pub pattern: String,
    /// Optional path prefixes to restrict the search.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord file check-ignore`.
#[derive(Debug, Args)]
pub struct FileCheckIgnoreArgs {
    /// Show the matching ignore file, 1-based line number, and pattern.
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
    /// Include paths that do not match any ignore rule.
    #[arg(short = 'n', long = "non-matching")]
    pub non_matching: bool,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// One or more paths to check against active ignore rules.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord file untrack`.
#[derive(Debug, Args)]
pub struct FileUntrackArgs {
    /// Allow untrack during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// One or more tracked, ignored paths (files or directories) to stop tracking.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Dispatches an `ord file` subcommand.
pub fn file(command: &FileCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        FileCommand::Annotate(args) => annotate(args, ctx),
        FileCommand::Show(args) => show(args, ctx),
        FileCommand::List(args) => list(args, ctx),
        FileCommand::Search(args) => search(args, ctx),
        FileCommand::CheckIgnore(args) => check_ignore(args, ctx),
        FileCommand::Untrack(args) => untrack(args, ctx),
    }
}

/// Attributes each line of a file to its originating revision and signer.
pub fn annotate(args: &FileAnnotateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let range = match &args.lines {
        Some(spec) => Some(parse_line_range(spec)?),
        None => None,
    };
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mut listing =
        Listing::open_with_presentation(&repo, &idx, warn_unreadable_key, ctx.presentation())?;
    let out = annotate_with_listing(
        &repo,
        &idx,
        &mut listing,
        &names,
        args.revision.as_deref(),
        range,
        args.json,
    )?;
    if args.json {
        print(&out)
    } else {
        print_paged(&out, ctx)
    }
}

pub(crate) fn annotate_with_listing<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    revision: Option<&str>,
    range: Option<(usize, usize)>,
    as_json: bool,
) -> Result<String, CliError> {
    let rev_id = resolve_revision(repo, idx, revision)?;
    let target_change = listing.change(&rev_id)?;

    let Some((kind, target_blob_id)) = tree_path::lookup(repo, &target_change.tree, names)? else {
        return Err(CliError::PathNotFound(join_names(names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(names)));
    }
    if !matches!(kind, EntryKind::File | EntryKind::Executable) {
        return Err(KernelError::InvalidParams("path is not a regular file").into());
    }

    let target_bytes = read_file(repo.store(), &target_blob_id)?;
    if is_binary_content(&target_bytes) {
        return Err(CliError::BinaryFile(join_names(names)));
    }
    let target_lines = split_lines(&target_bytes);
    let total_lines = target_lines.len();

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
        Vec::new()
    } else {
        blame_dag(repo, listing, &rev_id, names, start_idx..end_exclusive)?
    };

    // Cache revision metadata (Change_ID, time, signer) per originating revision.
    let mut rev_meta: HashMap<ObjectId, RevisionMeta> = HashMap::new();
    let mut rows = Vec::with_capacity(end_exclusive.saturating_sub(start_idx));
    for idx_0 in start_idx..end_exclusive {
        let attr_idx = idx_0.saturating_sub(start_idx);
        let origin_id = attributed
            .get(attr_idx)
            .and_then(|opt| opt.as_ref())
            .unwrap_or(&rev_id);
        if !rev_meta.contains_key(origin_id) {
            let change = listing.change(origin_id)?;
            let (time, signer, _tag) = listing.revision_origin(origin_id, &change);
            rev_meta.insert(
                origin_id.clone(),
                RevisionMeta {
                    change_id: change.id.render(),
                    revision_hex: hex::encode(origin_id.digest()),
                    revision_prefix: hex_prefix(origin_id.digest(), HEX_PREFIX),
                    time,
                    timestamp: format_time(time),
                    signer,
                },
            );
        }
        let line_bytes = target_lines.get(idx_0).copied().unwrap_or(&[]);
        rows.push((idx_0.saturating_add(1), origin_id, line_bytes));
    }

    let path_bytes = join_names(names);
    if as_json {
        let rev_hex = hex::encode(rev_id.digest());
        let path_str = bytes_to_json_str(&path_bytes);
        let content_bytes: usize = rows
            .iter()
            .fold(0usize, |acc, (_, _, line)| acc.saturating_add(line.len()));
        let capacity = 256usize
            .saturating_add(path_str.len())
            .saturating_add(rows.len().saturating_mul(280))
            .saturating_add(content_bytes);
        let out = json::success_stream("file annotate", capacity, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_str("path", &path_str);
                data.field_array("lines", |arr| {
                    for &(line_no, origin_id, line_bytes) in &rows {
                        let Some(meta) = rev_meta.get(origin_id) else {
                            continue;
                        };
                        let content = bytes_to_json_str(line_bytes);
                        arr.object(|line| {
                            line.field_u64("line_number", u64::try_from(line_no).unwrap_or(0));
                            line.field_str("change_id", &meta.change_id);
                            line.field_str("revision", &meta.revision_hex);
                            line.field_u64("time", meta.time);
                            line.field_str("timestamp", &meta.timestamp);
                            line.field_str("signer", &meta.signer);
                            line.field_str("content", &content);
                        });
                    }
                });
            });
        });
        return Ok(out);
    }

    let presentation = listing.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let change_unique = shortest_unique_prefixes(
        rev_meta.values().map(|m| m.change_id.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rev_meta.values().map(|m| m.revision_hex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let formatted_times: HashMap<&ObjectId, String> = rev_meta
        .iter()
        .map(|(id, meta)| (id, format_timestamp(meta.time, presentation.time, now_ms)))
        .collect();
    let max_time_width = rows
        .iter()
        .filter_map(|(_, origin_id, _)| formatted_times.get(origin_id).map(String::len))
        .max()
        .unwrap_or(0);
    let max_signer_width = rows
        .iter()
        .filter_map(|(_, origin_id, _)| rev_meta.get(origin_id).map(|m| m.signer.len()))
        .max()
        .unwrap_or(0);
    let line_no_width = rows.last().map_or(1, |(n, _, _)| n.to_string().len());

    let mut out = String::new();
    for (line_no, origin_id, line_bytes) in &rows {
        let Some(meta) = rev_meta.get(origin_id) else {
            continue;
        };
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
        let time_plain = formatted_times
            .get(origin_id)
            .map_or(meta.timestamp.as_str(), String::as_str);
        let time_padded = format!("{time_plain:<max_time_width$}");
        let time_styled = style.timestamp(&time_padded);
        let signer_padded = format!("{:<max_signer_width$}", meta.signer);
        let signer_styled = style.signer(&signer_padded);
        let line_no_padded = format!("{line_no:>line_no_width$}");
        let line_no_styled = style.line_number(&line_no_padded);
        let _ = writeln!(
            out,
            "{change_styled} {rev_styled} {time_styled} {signer_styled} {line_no_styled}: {}",
            escape(line_bytes),
        );
    }
    Ok(out)
}

/// Prints the verified raw bytes of a file at a revision to stdout.
pub fn show(args: &FileShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;

    let Some((kind, target_id)) = tree_path::lookup(&repo, &change.tree, &names)? else {
        return Err(CliError::PathNotFound(join_names(&names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(&names)));
    }
    if !matches!(
        kind,
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
    ) {
        return Err(KernelError::InvalidParams("path is not a file").into());
    }

    let mut reader = open_file(repo.store(), &target_id)?;
    let mut out = io::stdout().lock();
    while let Some(chunk) = reader.next_chunk()? {
        match out.write_all(chunk) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(io_err(PathBuf::from("stdout"), e)),
        }
    }
    Ok(())
}

/// Lists tracked files in a revision tree in deterministic sorted order.
pub fn list(args: &FileListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let filters = normalize_path_filters(
        repo.root(),
        ctx.work_dir(),
        &args.paths,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;
    let entries = flatten_revision_tree(&repo, &change.tree)?;
    validate_path_filters(&entries, &filters)?;

    let matched_entries: Vec<(&[u8], &Entry)> = entries
        .iter()
        .filter(|(path, _)| matches_any_filter(path, &filters))
        .map(|(path, entry)| (path.as_slice(), entry))
        .collect();

    if args.json {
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
        return print(&out);
    }

    let mut out = String::new();
    for (path, entry) in matched_entries {
        if entry.kind == EntryKind::Conflict {
            let _ = writeln!(out, "{} (conflicted)", escape(path));
        } else {
            let _ = writeln!(out, "{}", escape(path));
        }
    }
    print(&out)
}

/// Searches tracked text files in a revision tree for a pattern.
pub fn search(args: &FileSearchArgs, ctx: &RunContext) -> Result<(), CliError> {
    let matcher = PatternMatcher::compile(&args.pattern, args.fixed_strings, args.ignore_case)?;
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let filters = normalize_path_filters(
        repo.root(),
        ctx.work_dir(),
        &args.paths,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;
    let entries = flatten_revision_tree(&repo, &change.tree)?;
    validate_path_filters(&entries, &filters)?;

    if args.json {
        let rev_hex = hex::encode(rev_id.digest());
        let capacity = 4096usize.saturating_add(args.pattern.len());
        let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
        let out = json::try_success_stream("file search", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("revision", &rev_hex);
                data.field_str("pattern", &args.pattern);
                data.field_array("matches", |arr| -> Result<(), CliError> {
                    for (path, entry) in &entries {
                        if !matches_any_filter(path, &filters) {
                            continue;
                        }
                        if entry.kind == EntryKind::Conflict {
                            skipped_conflicted.push(path.as_slice());
                            continue;
                        }
                        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                            continue;
                        }
                        let path_str = bytes_to_json_str(path);
                        search_file_streaming(
                            repo.store(),
                            &entry.target,
                            &matcher,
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
            eprintln!(
                "ord: warning: skipping conflicted path {}; run 'ord resolve --list' or 'ord resolve --extract' to inspect conflict sides",
                escape(path)
            );
        }
        return print(&out);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
    for (path, entry) in &entries {
        if !matches_any_filter(path, &filters) {
            continue;
        }
        if entry.kind == EntryKind::Conflict {
            skipped_conflicted.push(path.as_slice());
            continue;
        }
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let styled_path = style.path(&escape(path));
        search_file_streaming(repo.store(), &entry.target, &matcher, |line_no, line| {
            let _ = writeln!(
                out,
                "{}:{}:{}",
                styled_path,
                style.line_number(&line_no.to_string()),
                escape(line)
            );
        })?;
    }

    for path in &skipped_conflicted {
        eprintln!(
            "ord: warning: skipping conflicted path {}; run 'ord resolve --list' or 'ord resolve --extract' to inspect conflict sides",
            escape(path)
        );
    }
    print_paged(&out, ctx)
}

/// Debugs ignore rules for one or more repository paths without mutating state.
pub fn check_ignore(args: &FileCheckIgnoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let repo_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let rules = ignore::load_for_paths(repo.root(), repo.dir(), &repo_paths)?;

    let mut results: Vec<(&[u8], Option<IgnoreMatch>, bool)> = Vec::with_capacity(repo_paths.len());
    let mut any_ignored = false;
    for (raw_arg, repo_path) in args.paths.iter().zip(&repo_paths) {
        let is_dir = has_trailing_separator(raw_arg) || path_is_real_dir(repo.root(), repo_path);
        let matched = rules.check_ignore(repo_path, is_dir);
        let ignored = matched.as_ref().is_some_and(IgnoreMatch::is_ignored);
        if ignored {
            any_ignored = true;
        }
        results.push((repo_path.as_slice(), matched, ignored));
    }

    if args.json {
        let json_results = results
            .iter()
            .map(|(path, matched, ignored)| {
                Json::Object(vec![
                    ("path", Json::text(bytes_to_json_str(path))),
                    ("ignored", Json::Bool(*ignored)),
                    (
                        "source",
                        Json::opt_text(
                            matched
                                .as_ref()
                                .map(|m| bytes_to_json_str(&m.source.display_path()).into_owned()),
                        ),
                    ),
                    (
                        "line",
                        match matched.as_ref() {
                            Some(m) => Json::Number(u64::try_from(m.line).unwrap_or(0)),
                            None => Json::Null,
                        },
                    ),
                    (
                        "pattern",
                        Json::opt_text(matched.as_ref().map(|m| bytes_to_json_str(&m.pattern))),
                    ),
                    (
                        "negated",
                        match matched.as_ref() {
                            Some(m) => Json::Bool(m.negated),
                            None => Json::Null,
                        },
                    ),
                    (
                        "matched_ancestor",
                        Json::opt_text(
                            matched
                                .as_ref()
                                .and_then(|m| m.matched_ancestor.as_deref())
                                .map(bytes_to_json_str),
                        ),
                    ),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("any_ignored", Json::Bool(any_ignored)),
            ("results", Json::Array(json_results)),
        ]);
        return print(&json::success("file check-ignore", data));
    }

    let mut out = String::new();
    for (path, matched, ignored) in &results {
        if args.verbose {
            if let Some(m) = matched {
                let _ = writeln!(
                    out,
                    "{}:{}:{}\t{}",
                    escape(&m.source.display_path()),
                    m.line,
                    escape(&m.pattern),
                    escape(path),
                );
            } else if args.non_matching {
                let _ = writeln!(out, "::\t{}", escape(path));
            }
        } else if *ignored || args.non_matching {
            let _ = writeln!(out, "{}", escape(path));
        }
    }
    print(&out)?;
    if any_ignored {
        Ok(())
    } else {
        Err(CliError::SilentExit(1))
    }
}

/// Stops tracking ignored files or directories without removing them from disk.
pub fn untrack(args: &FileUntrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let raw_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "untrack needs the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let current = load_change(repo.store(), &view.working_copy)?;
    let current_flat = flatten_revision_tree(&repo, &current.tree)?;

    let case_insensitive = repo.config().case_insensitive;
    let mut resolved_prefixes = Vec::with_capacity(raw_paths.len());
    let mut matched_files: BTreeSet<Vec<u8>> = BTreeSet::new();
    for path in &raw_paths {
        let resolved = resolve_tracked_path(&current_flat, path, case_insensitive)?;
        if resolved.is_empty() {
            if current_flat.is_empty() {
                return Err(CliError::PathNotFound(b".".to_vec()));
            }
            for key in current_flat.keys() {
                matched_files.insert(key.clone());
            }
        } else {
            if current_flat.contains_key(&resolved) {
                matched_files.insert(resolved.clone());
            }
            let (lo, hi) = subtree_bounds(&resolved);
            for (key, _) in current_flat.range(lo..hi) {
                matched_files.insert(key.clone());
            }
        }
        resolved_prefixes.push(resolved);
    }

    let matched_list: Vec<Vec<u8>> = matched_files.into_iter().collect();
    let rules = ignore::load_for_paths(repo.root(), repo.dir(), &matched_list)?;
    for path in &matched_list {
        let is_dir = current_flat
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule);
        if !rules.is_ignored(path, is_dir) {
            return Err(CliError::NotIgnored(path.clone()));
        }
    }

    let mut target = current_flat;
    for path in &matched_list {
        target.remove(path);
    }
    let target_tree = build_tree(repo.store(), &target)?;
    let untracked_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: target_tree,
        description: current.description.clone(),
        time: SystemClock.now(),
    };
    let untracked = repo.store().put(&untracked_change.encode()?)?;
    let next_view = View::new_with_tags(
        untracked.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
    )?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::UNTRACK,
        &next_view,
        std::slice::from_ref(&untracked),
        None,
    )?;

    let post_record = (|| -> Result<(), CliError> {
        let mut wc_state = WcState::load(&repo)?;
        for path in &matched_list {
            wc_state.records.remove(path);
        }
        for prefix in &resolved_prefixes {
            if prefix.is_empty() {
                wc_state.records.clear();
                break;
            }
            wc_state.records.remove(prefix);
            let (lo, hi) = subtree_bounds(prefix);
            let stale: Vec<Vec<u8>> = wc_state
                .records
                .range(lo..hi)
                .map(|(p, _)| p.clone())
                .collect();
            for p in stale {
                wc_state.records.remove(&p);
            }
        }
        wc_state.save(&repo)?;
        bridge.set_wc_state(wc_state);
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        if args.json {
            let files = matched_list
                .iter()
                .map(|p| Json::text(bytes_to_json_str(p)))
                .collect();
            let data = Json::Object(vec![
                ("op_id", Json::text(hex::encode(op.digest()))),
                ("revision", Json::text(hex::encode(untracked.digest()))),
                ("untracked", Json::Array(files)),
            ]);
            print(&json::success("file untrack", data))
        } else {
            let mut out = String::new();
            for path in &matched_list {
                let _ = writeln!(out, "untracked {}", escape(path));
            }
            print(&out)
        }
    })();
    post_record.map_err(|source| CliError::RecordedThenFailed {
        op: super::save::id_prefix(&op),
        source: Box::new(source),
    })
}

struct RevisionMeta {
    change_id: String,
    revision_hex: String,
    revision_prefix: String,
    time: u64,
    timestamp: String,
    signer: String,
}

struct BlameNode {
    parents: Vec<ObjectId>,
    blob_id: ObjectId,
}

/// Walks the revision DAG in reverse topological order (children before parents)
/// to attribute every line in `target_range` of `names` at `target_rev` to the
/// revision that introduced it.
fn blame_dag<S: ObjectStore>(
    repo: &Repo,
    listing: &Listing<'_, S>,
    target_rev: &ObjectId,
    names: &[Vec<u8>],
    target_range: Range<usize>,
) -> Result<Vec<Option<ObjectId>>, CliError> {
    let blame_len = target_range.end.saturating_sub(target_range.start);
    if blame_len == 0 {
        return Ok(Vec::new());
    }

    // Phase 1: discover reachable ancestor subgraph where `names` exists as a regular file.
    let mut nodes: HashMap<ObjectId, BlameNode> = HashMap::new();
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::new();
    let mut discover_queue: VecDeque<ObjectId> = VecDeque::new();
    let mut seen: HashSet<ObjectId> = HashSet::new();

    if seen.insert(target_rev.clone()) {
        discover_queue.push_back(target_rev.clone());
    }

    while let Some(rev_id) = discover_queue.pop_front() {
        let change = listing.change(&rev_id)?;
        let Some((kind, blob_id)) = tree_path::lookup(repo, &change.tree, names)? else {
            continue;
        };
        if !matches!(kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let valid_parents = resolve_file_parents(repo, listing, &rev_id, &change.parents, names)?;
        for parent_id in &valid_parents {
            let deg = in_degree.entry(parent_id.clone()).or_insert(0);
            *deg = deg.saturating_add(1);
            if seen.insert(parent_id.clone()) {
                discover_queue.push_back(parent_id.clone());
            }
        }
        in_degree.entry(rev_id.clone()).or_insert(0);
        nodes.insert(
            rev_id,
            BlameNode {
                parents: valid_parents,
                blob_id,
            },
        );
    }

    // Phase 2: Kahn's topological traversal propagating unattributed lines to parents.
    let mut active: HashMap<ObjectId, BTreeMap<usize, Vec<usize>>> = HashMap::new();
    let mut initial_lines: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for line_idx in target_range.clone() {
        initial_lines.insert(line_idx, vec![line_idx.saturating_sub(target_range.start)]);
    }
    active.insert(target_rev.clone(), initial_lines);

    let mut blame: Vec<Option<ObjectId>> = vec![None; blame_len];
    let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

    let mut ready: VecDeque<ObjectId> = VecDeque::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            ready.push_back(id.clone());
        }
    }

    while let Some(rev_id) = ready.pop_front() {
        if active.is_empty() {
            break;
        }
        let Some(node) = nodes.get(&rev_id) else {
            continue;
        };
        for parent_id in &node.parents {
            if let Some(deg) = in_degree.get_mut(parent_id) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    ready.push_back(parent_id.clone());
                }
            }
        }

        let Some(mut pending) = active.remove(&rev_id) else {
            continue;
        };
        if pending.is_empty() {
            continue;
        }

        // Fast path: if any parent has the exact same blob ObjectId, this revision
        // did not touch the file relative to that parent; forward all lines directly.
        if let Some(same_parent) = node.parents.iter().find(|parent_id| {
            nodes
                .get(*parent_id)
                .is_some_and(|p_node| p_node.blob_id == node.blob_id)
        }) {
            let entry = active.entry(same_parent.clone()).or_default();
            for (line_idx, targets) in pending {
                entry.entry(line_idx).or_default().extend(targets);
            }
            continue;
        }

        // Diff against each parent in order; lines matching a parent pass to it.
        if !node.parents.is_empty() {
            let child_bytes = blob_cache.get_or_load(repo.store(), &node.blob_id)?;
            if !is_binary_content(&child_bytes) {
                let child_lines = split_lines(&child_bytes);
                for parent_id in &node.parents {
                    if pending.is_empty() {
                        break;
                    }
                    let Some(p_node) = nodes.get(parent_id) else {
                        continue;
                    };
                    let parent_bytes = blob_cache.get_or_load(repo.store(), &p_node.blob_id)?;
                    if is_binary_content(&parent_bytes) {
                        continue;
                    }
                    let parent_lines = split_lines(&parent_bytes);
                    let matched = match_lines(&parent_lines, &child_lines);

                    for (parent_line_idx, child_line_idx) in matched {
                        if let Some(targets) = pending.remove(&child_line_idx) {
                            active
                                .entry(parent_id.clone())
                                .or_default()
                                .entry(parent_line_idx)
                                .or_default()
                                .extend(targets);
                        }
                    }
                }
            }
        }

        // Any lines still pending after checking all parents were introduced by `rev_id`.
        for targets in pending.into_values() {
            for target_idx in targets {
                if let Some(slot) = blame.get_mut(target_idx) {
                    *slot = Some(rev_id.clone());
                }
            }
        }
    }

    // Defensive fallback for damaged repositories with cycles: attribute any
    // remaining unblamed line to `target_rev`.
    for slot in &mut blame {
        if slot.is_none() {
            *slot = Some(target_rev.clone());
        }
    }

    Ok(blame)
}

/// Resolves the nearest ancestor revisions where `names` is a regular or
/// executable file, bridging transparently through `EntryKind::Conflict`
/// ancestors while deduplicating parent edges.
fn resolve_file_parents<S: ObjectStore>(
    repo: &Repo,
    listing: &Listing<'_, S>,
    child_rev: &ObjectId,
    direct_parents: &[ObjectId],
    names: &[Vec<u8>],
) -> Result<Vec<ObjectId>, CliError> {
    let mut valid_parents = Vec::new();
    let mut added_parents: HashSet<ObjectId> = HashSet::new();
    let mut visited_conflicts: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.iter().cloned().collect();

    while let Some(cand_id) = queue.pop_front() {
        if &cand_id == child_rev {
            continue;
        }
        let cand_change = listing.change(&cand_id)?;
        let Some((p_kind, _)) = tree_path::lookup(repo, &cand_change.tree, names)? else {
            continue;
        };
        match p_kind {
            EntryKind::File | EntryKind::Executable => {
                if added_parents.insert(cand_id.clone()) {
                    valid_parents.push(cand_id);
                }
            }
            EntryKind::Conflict => {
                if visited_conflicts.insert(cand_id) {
                    for gp in &cand_change.parents {
                        queue.push_back(gp.clone());
                    }
                }
            }
            EntryKind::Directory | EntryKind::Symlink | EntryKind::Submodule => {}
        }
    }

    Ok(valid_parents)
}

fn resolve_revision(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    revision: Option<&str>,
) -> Result<ObjectId, CliError> {
    revset::resolve(repo, idx, revision.unwrap_or("@"))
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    let bytes = repo.store().get(id)?;
    Ok(View::decode(&bytes).map_err(KernelError::from)?)
}

fn has_trailing_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    matches!(bytes.last(), Some(b'/')) || (cfg!(windows) && matches!(bytes.last(), Some(b'\\')))
}

fn path_is_real_dir(repo_root: &Path, repo_path: &[u8]) -> bool {
    if repo_path.is_empty() {
        return true;
    }
    let mut cur = repo_root.to_path_buf();
    for comp in repo_path.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        let Some(os_comp) = bytes_to_os_str(comp) else {
            return false;
        };
        cur.push(os_comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn bytes_to_os_str(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os_str(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

fn subtree_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut lo = path.to_vec();
    lo.push(b'/');
    let mut hi = path.to_vec();
    hi.push(b'/'.saturating_add(1));
    (lo, hi)
}

fn has_exact_tracked_path(map: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
    if map.contains_key(path) {
        return true;
    }
    let (lo, hi) = subtree_bounds(path);
    map.range(lo..hi).next().is_some()
}

fn resolve_tracked_path(
    current: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if has_exact_tracked_path(current, path) {
        return Ok(path.to_vec());
    }
    if !case_insensitive {
        return Err(CliError::PathNotFound(path.to_vec()));
    }
    let wanted: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(fold_key).collect();
    let mut matches = BTreeSet::new();
    for key in current.keys() {
        if let Some(prefix) = folded_prefix(key, &wanted) {
            matches.insert(prefix.to_vec());
        }
    }
    match matches.len() {
        0 => Err(CliError::PathNotFound(path.to_vec())),
        1 => Ok(matches.into_iter().next().unwrap_or_else(|| path.to_vec())),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn folded_prefix<'a>(key: &'a [u8], wanted: &[Vec<u8>]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = key.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = key.get(start..end)?;
        if fold_key(comp) != *want {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return key.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}

fn flatten_revision_tree(
    repo: &Repo,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree_bytes = repo.store().get(tree_id)?;
    let tree = Tree::decode(&tree_bytes).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;
    Ok(entries)
}

fn normalize_path_filters(
    root: &Path,
    cwd: &Path,
    paths: &[PathBuf],
    case_insensitive: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| {
            Ok(join_names(&tree_path::repo_names(
                root,
                cwd,
                p,
                case_insensitive,
            )?))
        })
        .collect()
}

fn matches_filter(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path == prefix
        || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/'))
}

fn matches_any_filter(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|prefix| matches_filter(path, prefix))
}

fn validate_path_filters(
    entries: &BTreeMap<Vec<u8>, Entry>,
    filters: &[Vec<u8>],
) -> Result<(), CliError> {
    for filter in filters {
        if !filter.is_empty() && !entries.keys().any(|path| matches_filter(path, filter)) {
            return Err(CliError::PathNotFound(filter.clone()));
        }
    }
    Ok(())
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

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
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

/// Streams a tracked file chunk-by-chunk, skipping binary files after
/// inspecting at most [`BINARY_SNIFF_LEN`] leading bytes, and matching text
/// lines across chunk boundaries with identical line-splitting semantics to
/// [`split_lines`].
fn search_file_streaming(
    store: &dyn ObjectStore,
    target: &ObjectId,
    matcher: &PatternMatcher,
    mut on_match: impl FnMut(usize, &[u8]),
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
        feed_search_chunk(first, matcher, &mut line_buf, &mut line_no, &mut on_match);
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
        feed_search_chunk(&prefix, matcher, &mut line_buf, &mut line_no, &mut on_match);
    }

    while let Some(chunk) = reader.next_chunk()? {
        feed_search_chunk(chunk, matcher, &mut line_buf, &mut line_no, &mut on_match);
    }

    if !line_buf.is_empty() {
        let line = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
        line_no = line_no.saturating_add(1);
        if matcher.is_match(line) {
            on_match(line_no, line);
        }
    }
    Ok(())
}

fn feed_search_chunk(
    chunk: &[u8],
    matcher: &PatternMatcher,
    line_buf: &mut Vec<u8>,
    line_no: &mut usize,
    on_match: &mut impl FnMut(usize, &[u8]),
) {
    let mut rest = chunk;
    while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
        let (head, after_nl) = match rest.split_at_checked(pos) {
            Some((h, tail)) => (h, tail.get(1..).unwrap_or_default()),
            None => break,
        };
        *line_no = line_no.saturating_add(1);
        if line_buf.is_empty() {
            let line = head.strip_suffix(b"\r").unwrap_or(head);
            if matcher.is_match(line) {
                on_match(*line_no, line);
            }
        } else {
            line_buf.extend_from_slice(head);
            let line = line_buf.strip_suffix(b"\r").unwrap_or(line_buf);
            if matcher.is_match(line) {
                on_match(*line_no, line);
            }
            line_buf.clear();
        }
        rest = after_nl;
    }
    if !rest.is_empty() {
        line_buf.extend_from_slice(rest);
    }
}

fn bytes_to_json_str(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}

#[cfg(test)]
mod tests;
