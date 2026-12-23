//! `ord file check-ignore` and `ord file untrack` subcommands.
//!
//! `check-ignore` is strictly read-only (`LockMode::Read`), takes no snapshot,
//! and spawns no external Git processes. `untrack` is a writing command
//! (`LockMode::Write`) that verifies every targeted tracked path matches active
//! ignore rules before removing those entries from the working-copy tree and
//! `WcState` without modifying files on disk.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::{bytes_to_json_str, flatten_revision_tree, load_view};
use crate::commands::integrate::load_change;
use crate::commands::log::print;
use crate::commands::save::{id_prefix, paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::refuse_git_in_progress;
use crate::commands::{finish_with_context, open_index_write, prepare, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::wc::ignore::{self, IgnoreMatch};
use crate::wc::portable::fold_key;
use crate::wc::state::{Entry, WcState};
use crate::wc::tree::build_tree;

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
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let raw_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let (report, mut bridge) = prepare(&repo, &mut idx, &signer, &key_store, &[])?;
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
        finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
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
        op: id_prefix(&op),
        source: Box::new(source),
    })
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
