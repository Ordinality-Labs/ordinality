//! `ord file {annotate, show, list, search}` and top-level alias `ord blame`.
//!
//! Every subcommand opens the repository with [`LockMode::Read`], takes no
//! working-copy Snapshot, and never records an Operation.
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
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::file_diff::match_lines;
use super::file_search::{is_binary_content, PatternMatcher, BINARY_SNIFF_LEN};
use super::integrate::load_change;
use super::log::{
    format_time, hex_prefix, io_err, open_index, prefix, print, warn_unreadable_key, Listing,
    CHANGE_PREFIX, HEX_PREFIX,
};
use super::tree_path;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};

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

/// Dispatches an `ord file` subcommand.
pub fn file(command: &FileCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        FileCommand::Annotate(args) => annotate(args, ctx),
        FileCommand::Show(args) => show(args, ctx),
        FileCommand::List(args) => list(args, ctx),
        FileCommand::Search(args) => search(args, ctx),
    }
}

/// Attributes each line of a file to its originating revision and signer.
pub fn annotate(args: &FileAnnotateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let range = match &args.lines {
        Some(spec) => Some(parse_line_range(spec)?),
        None => None,
    };
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let names = tree_path::repo_names(repo.root(), ctx.work_dir(), &args.path)?;
    let idx = open_index(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;
    let out = annotate_with_listing(
        &repo,
        &idx,
        &mut listing,
        &names,
        args.revision.as_deref(),
        range,
        args.json,
    )?;
    print(&out)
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

    let attributed = if total_lines == 0 {
        Vec::new()
    } else {
        blame_dag(repo, listing, &rev_id, names, total_lines)?
    };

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

    // Cache revision metadata (Change_ID, time, signer) per originating revision.
    let mut rev_meta: HashMap<ObjectId, RevisionMeta> = HashMap::new();
    let mut rows = Vec::with_capacity(end_exclusive.saturating_sub(start_idx));
    for idx_0 in start_idx..end_exclusive {
        let origin_id = attributed
            .get(idx_0)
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
        let _ = writeln!(
            out,
            "{} {} {} {:<signer_w$} {:>line_w$}: {}",
            prefix(&meta.change_id, CHANGE_PREFIX),
            meta.revision_prefix,
            meta.timestamp,
            meta.signer,
            line_no,
            escape(line_bytes),
            signer_w = max_signer_width,
            line_w = line_no_width,
        );
    }
    Ok(out)
}

/// Prints the verified raw bytes of a file at a revision to stdout.
pub fn show(args: &FileShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let names = tree_path::repo_names(repo.root(), ctx.work_dir(), &args.path)?;
    let idx = open_index(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(&repo, &rev_id)?;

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
    let filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths)?;
    let idx = open_index(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(&repo, &rev_id)?;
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
    let filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths)?;
    let idx = open_index(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(&repo, &rev_id)?;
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
        let escaped_path = escape(path);
        search_file_streaming(repo.store(), &entry.target, &matcher, |line_no, line| {
            let _ = writeln!(out, "{}:{}:{}", escaped_path, line_no, escape(line));
        })?;
    }

    for path in &skipped_conflicted {
        eprintln!(
            "ord: warning: skipping conflicted path {}; run 'ord resolve --list' or 'ord resolve --extract' to inspect conflict sides",
            escape(path)
        );
    }
    print(&out)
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
/// to attribute every line `0..line_count` of `names` at `target_rev` to the
/// revision that introduced it.
fn blame_dag<S: ObjectStore>(
    repo: &Repo,
    listing: &Listing<'_, S>,
    target_rev: &ObjectId,
    names: &[Vec<u8>],
    line_count: usize,
) -> Result<Vec<Option<ObjectId>>, CliError> {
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
    for i in 0..line_count {
        initial_lines.insert(i, vec![i]);
    }
    active.insert(target_rev.clone(), initial_lines);

    let mut blame: Vec<Option<ObjectId>> = vec![None; line_count];
    let mut blob_cache: HashMap<ObjectId, Vec<u8>> = HashMap::new();

    let mut ready: VecDeque<ObjectId> = VecDeque::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            ready.push_back(id.clone());
        }
    }

    while let Some(rev_id) = ready.pop_front() {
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
            if !blob_cache.contains_key(&node.blob_id) {
                let bytes = read_file(repo.store(), &node.blob_id)?;
                blob_cache.insert(node.blob_id.clone(), bytes);
            }
            for parent_id in &node.parents {
                if pending.is_empty() {
                    break;
                }
                let Some(p_node) = nodes.get(parent_id) else {
                    continue;
                };
                if !blob_cache.contains_key(&p_node.blob_id) {
                    let bytes = read_file(repo.store(), &p_node.blob_id)?;
                    blob_cache.insert(p_node.blob_id.clone(), bytes);
                }
                let Some(child_bytes) = blob_cache.get(&node.blob_id) else {
                    continue;
                };
                if is_binary_content(child_bytes) {
                    break;
                }
                let Some(parent_bytes) = blob_cache.get(&p_node.blob_id) else {
                    continue;
                };
                if is_binary_content(parent_bytes) {
                    continue;
                }
                let parent_lines = split_lines(parent_bytes);
                let child_lines = split_lines(child_bytes);
                let matched = match_lines(&parent_lines, &child_lines);

                let parent_entry = active.entry(parent_id.clone()).or_default();
                for (parent_line_idx, child_line_idx) in matched {
                    if let Some(targets) = pending.remove(&child_line_idx) {
                        parent_entry
                            .entry(parent_line_idx)
                            .or_default()
                            .extend(targets);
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
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| Ok(join_names(&tree_path::repo_names(root, cwd, p)?)))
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
mod tests {
    use super::*;

    #[test]
    fn split_lines_handles_empty_lf_crlf_and_no_trailing_newline() {
        assert!(split_lines(b"").is_empty());
        assert_eq!(split_lines(b"\n"), vec![&b""[..]]);
        assert_eq!(split_lines(b"a\nb\n"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(split_lines(b"a\r\nb\r\n"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(split_lines(b"a\nb"), vec![&b"a"[..], &b"b"[..]]);
    }

    #[test]
    fn parse_line_range_validates_bounds() {
        assert_eq!(parse_line_range("1,5").unwrap(), (1, 5));
        assert_eq!(parse_line_range("3,3").unwrap(), (3, 3));
        assert!(parse_line_range("0,5").is_err());
        assert!(parse_line_range("5,3").is_err());
        assert!(parse_line_range("1").is_err());
        assert!(parse_line_range("a,b").is_err());
    }

    #[test]
    fn path_filter_matches_exact_file_and_directory_prefix() {
        let filters = vec![b"src".to_vec()];
        assert!(matches_any_filter(b"src", &filters));
        assert!(matches_any_filter(b"src/lib.rs", &filters));
        assert!(!matches_any_filter(b"src2/lib.rs", &filters));
        assert!(matches_any_filter(b"anything", &[]));
        assert!(matches_any_filter(b"anything", &[Vec::new()]));
    }

    #[test]
    fn search_file_streaming_skips_chunked_binary_and_matches_across_chunks() {
        use pqvcs_kernel::chunk::{store_file, ChunkerParams};
        use pqvcs_kernel::hash::HashAlgorithm;
        use pqvcs_kernel::store::MemoryStore;
        use std::cell::Cell;

        struct CountingStore {
            inner: MemoryStore,
            gets: Cell<usize>,
        }

        impl ObjectStore for CountingStore {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }
            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.gets.set(self.gets.get() + 1);
                self.inner.get(id)
            }
            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let store = CountingStore {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: Cell::new(0),
        };
        let params = ChunkerParams::default();

        // 2 MiB binary file with a NUL byte in the leading 8,192 bytes.
        let mut bin = vec![b'a'; 2 << 20];
        bin[100] = 0;
        let bin_id = store_file(&store, HashAlgorithm::Sha384, &bin, &params).unwrap();
        let matcher = PatternMatcher::compile("a", true, false).unwrap();
        let mut matches = Vec::new();
        search_file_streaming(&store, &bin_id, &matcher, |line_no, line| {
            matches.push((line_no, line.to_vec()));
        })
        .unwrap();
        assert!(matches.is_empty());
        assert_eq!(
            store.gets.get(),
            2,
            "binary search should fetch only manifest + first chunk"
        );

        // >1 MiB text file with CRLF lines spanning chunk boundaries.
        let mut text = Vec::new();
        for i in 0..100_000usize {
            let line = format!("line-{i:06}-payload\r\n");
            text.extend_from_slice(line.as_bytes());
        }
        assert!(text.len() > (1 << 20));
        let text_id = store_file(&store, HashAlgorithm::Sha384, &text, &params).unwrap();
        let needle = PatternMatcher::compile("line-050000", true, false).unwrap();
        let mut text_matches = Vec::new();
        search_file_streaming(&store, &text_id, &needle, |line_no, line| {
            text_matches.push((line_no, line.to_vec()));
        })
        .unwrap();
        assert_eq!(text_matches.len(), 1);
        assert_eq!(text_matches[0].0, 50_001);
        assert_eq!(text_matches[0].1, b"line-050000-payload");
    }
}
