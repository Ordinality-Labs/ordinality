//! `ord file track <PATH>... [--dry-run]`: explicitly snapshot untracked or
//! oversized paths into `@` via `ScanInput::include` without running `ord save`.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use crate::wc::scan::scan_revision_with_store;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::tree_path;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::wc::state::FlatEntries;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::integrate::load_change;
use super::super::save::{id_prefix, print_snapshot_warnings};
use super::super::RunContext;
use super::ignore_load::load_ignore_rules_for_paths;
use super::{bytes_to_json_str, flatten_revision_tree_scoped, join_names};
use crate::json;

/// Arguments of `ord file track`.
#[derive(Debug)]
pub struct FileTrackArgs {
    /// Preview which paths would be tracked into `@` without modifying the repository.
    pub dry_run: bool,
    /// Paths to snapshot into `@` (bypasses `max_new_file_size`).
    pub paths: Vec<PathBuf>,
}

/// Snapshots matching untracked/oversized paths into `@` via `ScanInput::include`.
pub fn track(args: &FileTrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return track_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    pqvcs_cli_engine::commands::refuse_working_copy_mutation_in_progress(&repo)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let folding = repo.config().name_folding();
    let include = normalize_include_paths(&repo, ctx, &args.paths, folding)?;

    let before_entries = current_tracked_entries(&repo, repo.store(), &idx, &include, folding)?;
    validate_track_targets(&repo, &before_entries, &include, folding)?;

    let (report, mut bridge) = pqvcs_cli_engine::commands::prepare_allowing_rebase(
        &repo, &mut idx, &signer, &signer, &include,
    )?;
    print_snapshot_warnings(ctx, &report);

    let after_entries = current_tracked_entries(&repo, repo.store(), &idx, &include, folding)?;
    let tracked = collect_newly_tracked(&before_entries, &after_entries, &include, folding);

    super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| match &report.op {
            Some(op) => CliError::RecordedThenFailed {
                op: id_prefix(op),
                source: Box::new(source),
            },
            None => source,
        },
    )?;

    emit_track_output(ctx, false, report.op.as_ref(), &tracked).map_err(|source| match &report.op {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(source),
        },
        None => source,
    })
}

fn track_dry_run(args: &FileTrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    pqvcs_cli_engine::commands::refuse_working_copy_mutation_in_progress(&repo)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let folding = repo.config().name_folding();
    let include = normalize_include_paths(&repo, ctx, &args.paths, folding)?;
    track_dry_run_with_store(&repo, repo.store(), &idx, &include, folding, ctx)
}

pub(super) fn track_dry_run_with_store(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    include: &[Vec<u8>],
    folding: NameFolding,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let before_entries = current_tracked_entries(repo, store, idx, include, folding)?;
    validate_track_targets(repo, &before_entries, include, folding)?;

    let overlay = ScanOverlayStore::new(store, repo.config().hash);
    let scan = scan_revision_with_store(repo, idx, include, &overlay)?;
    let after_entries = match &scan.changed {
        Some((view, _)) => {
            let wc = repo.workspace_working_copy(view)?;
            let change = load_change(&overlay, wc)?;
            flatten_revision_tree_scoped(&overlay, &change.tree, include, folding)?
        }
        None => before_entries.clone(),
    };
    let tracked = collect_newly_tracked(&before_entries, &after_entries, include, folding);
    emit_track_output(ctx, true, None, &tracked)
}

fn normalize_include_paths(
    repo: &Repo,
    ctx: &RunContext,
    paths: &[PathBuf],
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| {
            Ok(join_names(&tree_path::repo_names(
                repo.root(),
                ctx.work_dir(),
                p,
                folding,
            )?))
        })
        .collect()
}

pub(super) fn current_tracked_entries(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    include: &[Vec<u8>],
    folding: NameFolding,
) -> Result<FlatEntries, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "file track needs the init operation first",
        ))?;
    let view = load_view(store, &view_id)?;
    let wc = repo.workspace_working_copy(&view)?;
    let change = load_change(store, wc)?;
    flatten_revision_tree_scoped(store, &change.tree, include, folding)
}

fn validate_track_targets(
    repo: &Repo,
    tracked: &FlatEntries,
    include: &[Vec<u8>],
    folding: NameFolding,
) -> Result<(), CliError> {
    let rules = load_ignore_rules_for_paths(repo, include)?;
    for rel in include {
        if rel.is_empty() {
            continue;
        }
        let already_tracked = tracked
            .keys()
            .any(|p| tree_path::path_matches_prefix(p, rel, folding));
        let disk_path = resolve_disk_path(repo.root(), rel, folding);
        let meta = disk_path
            .as_ref()
            .and_then(|p| fs::symlink_metadata(p).ok());
        if meta.is_none() && !already_tracked {
            return Err(CliError::PathNotFound(rel.clone()));
        }
        if !already_tracked
            && let Some(m) = meta
            && rules.is_ignored(rel, m.is_dir())
        {
            return Err(CliError::InvalidUsage(format!(
                "path '{}' is ignored by ignore rules; remove or negate the ignore rule before tracking",
                escape(rel)
            )));
        }
    }
    Ok(())
}

fn resolve_disk_path(root: &std::path::Path, rel: &[u8], folding: NameFolding) -> Option<PathBuf> {
    let rel_str = std::str::from_utf8(rel).ok()?;
    let direct = root.join(rel_str);
    if fs::symlink_metadata(&direct).is_ok() {
        return Some(direct);
    }
    if !folding.any() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for comp in rel_str.split('/') {
        let exact = cur.join(comp);
        if fs::symlink_metadata(&exact).is_ok() {
            cur = exact;
            continue;
        }
        let want_key = folding.key(comp.as_bytes());
        let mut found = None;
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(s) = name.to_str()
                    && folding.key(s.as_bytes()) == want_key
                {
                    found = Some(entry.path());
                    break;
                }
            }
        }
        cur = found?;
    }
    Some(cur)
}

fn collect_newly_tracked(
    before: &FlatEntries,
    after: &FlatEntries,
    include: &[Vec<u8>],
    folding: NameFolding,
) -> Vec<Vec<u8>> {
    after
        .keys()
        .filter(|path| {
            !before.contains_key(*path)
                && include
                    .iter()
                    .any(|prefix| tree_path::path_matches_prefix(path, prefix, folding))
        })
        .map(<[u8]>::to_vec)
        .collect()
}

fn emit_track_output(
    ctx: &RunContext,
    dry_run: bool,
    op: Option<&ObjectId>,
    paths: &[Vec<u8>],
) -> Result<(), CliError> {
    if ctx.is_json() {
        return json::print_success_stream(ctx, "file track", |w| {
            w.object(|data| {
                data.field_bool("dry_run", dry_run);
                if let Some(op_id) = op {
                    data.field_str("op_id", &op_id.render());
                } else {
                    data.field_null("op_id");
                }
                data.field_array("paths", |arr| {
                    for p in paths {
                        arr.str(&bytes_to_json_str(p));
                    }
                });
            });
        });
    }

    let mut out = String::new();
    if paths.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if dry_run {
                "no new paths would be tracked"
            } else {
                "no new paths tracked"
            }
        );
    } else if dry_run {
        for p in paths {
            let _ = writeln!(out, "would track {}", escape(p));
        }
    } else {
        for p in paths {
            let _ = writeln!(out, "tracked {}", escape(p));
        }
        if let Some(op_id) = op {
            let _ = writeln!(out, "operation {}", id_prefix(op_id));
        }
    }
    ctx.print_human(&out)
}

impl clap::Args for FileTrackArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview which paths would be tracked into `@` without modifying the repository"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .required(true)
                .num_args(1..)
                .value_name("PATH")
                .help("Paths to snapshot into `@` (bypasses `max_new_file_size`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileTrackArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
