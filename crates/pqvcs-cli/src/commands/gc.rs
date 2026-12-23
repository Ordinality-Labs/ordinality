//! `ord gc`: pack reachable loose objects into compressed packfiles and clean
//! up unreachable objects and crash artifacts.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, Tree, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::{check_object, FileManifest, ObjectKind};
use pqvcs_kernel::record::LocalOperationRecord;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::wc::state::WcState;

/// Default retention window (in days) for `<log>.discarded-<unix-ms>-<offset>` sidecars.
pub const DEFAULT_KEEP_DISCARDED_DAYS: u64 = 7;

/// Maximum number of active packfiles before `ord gc` consolidates all reachable
/// objects into a single packfile.
pub const DEFAULT_PACK_CONSOLIDATION_THRESHOLD: usize = 4;

const MS_PER_DAY: u64 = 86_400_000;

/// Arguments of `ord gc`.
#[derive(Debug, Args)]
pub struct GcArgs {
    /// Scan reachability and crash artifacts under a read lock without modifying storage.
    #[arg(long)]
    pub dry_run: bool,
    /// Retain `.discarded-<unix-ms>-<offset>` log recovery sidecars newer than this many days
    /// (pass `0` to remove all discarded sidecars).
    #[arg(
        long = "keep-discarded-days",
        value_name = "DAYS",
        default_value_t = DEFAULT_KEEP_DISCARDED_DAYS
    )]
    pub keep_discarded_days: u64,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Summary of what `ord gc` did (or would do under `--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcSummary {
    /// Whether this was a read-only `--dry-run`.
    pub dry_run: bool,
    /// Total distinct reachable objects verified during the oplog walk.
    pub reachable_objects: u64,
    /// Reachable loose objects packed (or to be packed).
    pub packed_objects: u64,
    /// Uncompressed bytes of objects packed (or to be packed).
    pub packed_uncompressed_bytes: u64,
    /// Compressed `.pack` + `.idx` bytes written (0 on `--dry-run` or when nothing was packed).
    pub pack_bytes_written: u64,
    /// Superseded packfile pairs removed (or to be removed) during pack consolidation.
    pub packs_removed: u64,
    /// Bytes of superseded `.pack` + `.idx` files removed (or to be removed) during consolidation.
    pub pack_bytes_removed: u64,
    /// Redundant loose copies removed (or to be removed) after packing.
    pub loose_removed: u64,
    /// Bytes of redundant loose copies removed (or to be removed).
    pub loose_bytes_removed: u64,
    /// Unreachable loose objects pruned (or to be pruned).
    pub unreachable_removed: u64,
    /// Bytes of unreachable loose objects pruned (or to be pruned).
    pub unreachable_bytes_removed: u64,
    /// Orphaned `.tmp-*` / unpublished `.pack` files removed (or to be removed).
    pub temp_files_removed: u64,
    /// Bytes of temp files removed (or to be removed).
    pub temp_bytes_removed: u64,
    /// Aged `.discarded-*` sidecar files removed (or to be removed).
    pub discarded_sidecars_removed: u64,
    /// Bytes of discarded sidecar files removed (or to be removed).
    pub discarded_sidecar_bytes_removed: u64,
    /// Total metadata bytes in `.ord` before GC.
    pub metadata_bytes_before: u64,
    /// Total metadata bytes in `.ord` after GC (same as before on `--dry-run`).
    pub metadata_bytes_after: u64,
    /// Total metadata file count in `.ord` before GC.
    pub metadata_files_before: u64,
    /// Total metadata file count in `.ord` after GC (same as before on `--dry-run`).
    pub metadata_files_after: u64,
}

/// Runs `ord gc` on the repository around `ctx.repo_dir()`.
pub fn gc(args: &GcArgs, ctx: &RunContext) -> Result<(), CliError> {
    let lock_mode = if args.dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = Repo::open(ctx.repo_dir(), lock_mode)?;
    let summary = gc_repo(&repo, args, SystemClock.now())?;
    if args.json {
        print!("{}", json::success("gc", summary_json(&summary)));
    } else {
        print!("{}", render(&summary));
    }
    Ok(())
}

/// Runs garbage collection and packfile compaction on an already-opened `repo`.
pub fn gc_repo(repo: &Repo, args: &GcArgs, now_ms: u64) -> Result<GcSummary, CliError> {
    let oplog_path = repo.dir().join("oplog");
    let ops: Vec<LocalOperationRecord> = if args.dry_run {
        let (_log, _report, operations) = OpLogFile::open_read_only_with_operations(&oplog_path)
            .map_err(|e| match e {
                KernelError::Io(source) => CliError::Io {
                    path: oplog_path.clone(),
                    source,
                },
                other => other.into(),
            })?;
        operations
    } else {
        let (_log, _report, operations) = OpLogFile::open_with_operations(&oplog_path)?;
        operations
    };

    let (metadata_bytes_before, metadata_files_before) = dir_usage(repo.dir())?;
    let (reachable, reachable_bytes) = collect_reachable(repo, &ops)?;

    let store = repo.store();
    let existing_packs = store.list_packs()?;
    let loose = store.list_loose_objects()?;

    let mut to_pack: Vec<ObjectId> = Vec::new();
    let mut to_pack_bytes: u64 = 0;
    let mut redundant_loose: Vec<ObjectId> = Vec::new();
    let mut redundant_loose_bytes: u64 = 0;
    let mut unreachable_loose: Vec<ObjectId> = Vec::new();
    let mut unreachable_loose_bytes: u64 = 0;

    let pack_snapshot = store.pack_index_snapshot()?;
    for (id, len) in loose {
        if reachable.contains(&id) {
            if pack_snapshot.contains(&id)? {
                redundant_loose.push(id);
                redundant_loose_bytes = redundant_loose_bytes.saturating_add(len);
            } else {
                to_pack.push(id);
                to_pack_bytes = to_pack_bytes.saturating_add(len);
            }
        } else {
            unreachable_loose.push(id);
            unreachable_loose_bytes = unreachable_loose_bytes.saturating_add(len);
        }
    }

    let mut temp_files = store.list_temp_files()?;
    temp_files.extend(list_repo_dir_temp_files(repo.dir())?);
    let temp_bytes_planned: u64 = temp_files
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));

    let discarded_sidecars =
        list_aged_discarded_sidecars(repo.dir(), now_ms, args.keep_discarded_days)?;
    let discarded_bytes_planned: u64 = discarded_sidecars
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));

    let projected_packs = existing_packs
        .len()
        .saturating_add(usize::from(!to_pack.is_empty()));
    let consolidate_packs =
        projected_packs > DEFAULT_PACK_CONSOLIDATION_THRESHOLD && !reachable.is_empty();

    if args.dry_run {
        let (
            planned_packed_objects,
            planned_packed_bytes,
            planned_packs_removed,
            planned_pack_bytes,
        ) = if consolidate_packs {
            let pack_bytes = existing_packs
                .iter()
                .fold(0u64, |acc, p| acc.saturating_add(p.bytes));
            (
                to_u64(reachable.len()),
                reachable_bytes,
                to_u64(existing_packs.len()),
                pack_bytes,
            )
        } else {
            (to_u64(to_pack.len()), to_pack_bytes, 0, 0)
        };
        return Ok(GcSummary {
            dry_run: true,
            reachable_objects: to_u64(reachable.len()),
            packed_objects: planned_packed_objects,
            packed_uncompressed_bytes: planned_packed_bytes,
            pack_bytes_written: 0,
            packs_removed: planned_packs_removed,
            pack_bytes_removed: planned_pack_bytes,
            loose_removed: to_u64(to_pack.len().saturating_add(redundant_loose.len())),
            loose_bytes_removed: to_pack_bytes.saturating_add(redundant_loose_bytes),
            unreachable_removed: to_u64(unreachable_loose.len()),
            unreachable_bytes_removed: unreachable_loose_bytes,
            temp_files_removed: to_u64(temp_files.len()),
            temp_bytes_removed: temp_bytes_planned,
            discarded_sidecars_removed: to_u64(discarded_sidecars.len()),
            discarded_sidecar_bytes_removed: discarded_bytes_planned,
            metadata_bytes_before,
            metadata_bytes_after: metadata_bytes_before,
            metadata_files_before,
            metadata_files_after: metadata_files_before,
        });
    }

    // Phase 1: Pack reachable objects atomically (fsynced .pack + .idx)
    // BEFORE removing any superseded packfile or loose object file.
    let mut packed_objects: u64 = 0;
    let mut packed_uncompressed_bytes: u64 = 0;
    let mut pack_bytes_written: u64 = 0;
    let mut packs_removed: u64 = 0;
    let mut pack_bytes_removed: u64 = 0;
    let mut loose_removed: u64 = 0;
    let mut loose_bytes_removed: u64 = 0;

    if consolidate_packs {
        let reachable_ids: Vec<ObjectId> = reachable.iter().cloned().collect();
        let pack_summary = store.pack_objects(&reachable_ids)?;
        packed_objects = pack_summary.object_count;
        packed_uncompressed_bytes = pack_summary.uncompressed_bytes;
        pack_bytes_written = pack_summary
            .pack_bytes
            .saturating_add(pack_summary.idx_bytes);

        let superseded: Vec<_> = existing_packs
            .into_iter()
            .filter(|p| {
                p.idx_path != pack_summary.idx_path && p.pack_path != pack_summary.pack_path
            })
            .collect();
        if !superseded.is_empty() {
            let pack_stats = store.remove_packs(&superseded)?;
            packs_removed = to_u64(superseded.len());
            pack_bytes_removed = pack_stats.bytes_removed;
        }

        if !to_pack.is_empty() {
            let stats = store.remove_loose_objects(&to_pack)?;
            loose_removed = loose_removed.saturating_add(stats.files_removed);
            loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
        }
    } else if !to_pack.is_empty() {
        let pack_summary = store.pack_objects(&to_pack)?;
        packed_objects = pack_summary.object_count;
        packed_uncompressed_bytes = pack_summary.uncompressed_bytes;
        pack_bytes_written = pack_summary
            .pack_bytes
            .saturating_add(pack_summary.idx_bytes);

        let stats = store.remove_loose_objects(&to_pack)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
        loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
    }

    if !redundant_loose.is_empty() {
        let stats = store.remove_loose_objects(&redundant_loose)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
        loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
    }

    let unreachable_stats = if unreachable_loose.is_empty() {
        Default::default()
    } else {
        store.remove_loose_objects(&unreachable_loose)?
    };

    let temp_paths: Vec<PathBuf> = temp_files.into_iter().map(|(p, _)| p).collect();
    let temp_stats = if temp_paths.is_empty() {
        Default::default()
    } else {
        store.remove_files(&temp_paths)?
    };

    let discarded_paths: Vec<PathBuf> = discarded_sidecars.into_iter().map(|(p, _)| p).collect();
    let discarded_stats = if discarded_paths.is_empty() {
        Default::default()
    } else {
        store.remove_files(&discarded_paths)?
    };

    let (metadata_bytes_after, metadata_files_after) = dir_usage(repo.dir())?;

    Ok(GcSummary {
        dry_run: false,
        reachable_objects: to_u64(reachable.len()),
        packed_objects,
        packed_uncompressed_bytes,
        pack_bytes_written,
        packs_removed,
        pack_bytes_removed,
        loose_removed,
        loose_bytes_removed,
        unreachable_removed: unreachable_stats.files_removed,
        unreachable_bytes_removed: unreachable_stats.bytes_removed,
        temp_files_removed: temp_stats.files_removed,
        temp_bytes_removed: temp_stats.bytes_removed,
        discarded_sidecars_removed: discarded_stats.files_removed,
        discarded_sidecar_bytes_removed: discarded_stats.bytes_removed,
        metadata_bytes_before,
        metadata_bytes_after,
        metadata_files_before,
        metadata_files_after,
    })
}

/// Walks the full `oplog` reachability graph (matching `ord verify`) plus any
/// objects referenced by `.ord/wc-state`, returning reachable IDs and their
/// total uncompressed size in bytes.
fn collect_reachable(
    repo: &Repo,
    ops: &[LocalOperationRecord],
) -> Result<(HashSet<ObjectId>, u64), CliError> {
    let store = repo.store();
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut stack: Vec<ObjectId> = Vec::new();

    for op in ops {
        for output in &op.outputs {
            stack.push(output.clone());
        }
    }

    let wc_state = WcState::load(repo)?;
    for rec in wc_state.records.values() {
        if let Some(entry) = rec.state.entry() {
            stack.push(entry.target);
        }
        if let Some(disk) = rec.state.disk_content() {
            stack.push(disk.clone());
        }
    }

    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let bytes = store.get(&id)?;
        total_bytes = total_bytes.saturating_add(to_u64(bytes.len()));
        let kind = match check_object(&bytes) {
            Ok(kind) => Some(kind),
            Err(DecodeError::UnknownRecord { .. }) => None,
            Err(e) => return Err(KernelError::from(e).into()),
        };
        match kind {
            Some(ObjectKind::View) => {
                let view = View::decode(&bytes).map_err(KernelError::from)?;
                stack.push(view.working_copy.clone());
                for (_, branch_target) in view.branches() {
                    stack.push(branch_target.clone());
                }
            }
            Some(ObjectKind::Change) => {
                let change = Change::decode(&bytes).map_err(KernelError::from)?;
                stack.extend(change.parents);
                stack.extend(change.predecessors);
                stack.push(change.tree);
            }
            Some(ObjectKind::Tree) => {
                let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
                for entry in tree.entries() {
                    stack.push(entry.target.clone());
                }
            }
            Some(ObjectKind::Conflict) => {
                let conflict = Conflict::decode(&bytes).map_err(KernelError::from)?;
                for side in [conflict.base, conflict.current, conflict.other] {
                    if let Some(target) = side.target {
                        stack.push(target);
                    }
                }
            }
            Some(ObjectKind::FileManifest) => {
                let manifest = FileManifest::decode(&bytes).map_err(KernelError::from)?;
                for (chunk_id, _) in manifest.chunks {
                    stack.push(chunk_id);
                }
            }
            Some(ObjectKind::GitSync) => {
                let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
                stack.extend(sync.commits);
                stack.extend(sync.revisions);
            }
            Some(ObjectKind::GitCommit) => {
                let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
                stack.push(commit.revision);
            }
            Some(
                ObjectKind::Blob
                | ObjectKind::Chunk
                | ObjectKind::GitLink
                | ObjectKind::AgentChangeWarrant,
            )
            | None => {}
        }
    }

    Ok((seen, total_bytes))
}

/// Lists orphaned `wc-state.tmp-*` and `config.tmp-*` staging files directly inside `.ord/`.
fn list_repo_dir_temp_files(repo_dir: &Path) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let mut out = Vec::new();
    let entries = fs::read_dir(repo_dir).map_err(|source| CliError::Io {
        path: repo_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: repo_dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if (name_str.starts_with("wc-state.tmp-") || name_str.starts_with("config.tmp-"))
            && entry
                .file_type()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .is_file()
        {
            let len = entry
                .metadata()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .len();
            out.push((entry.path(), len));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Parses the `<unix-ms>` timestamp from `<log>.discarded-<unix-ms>-<offset>`.
fn parse_discarded_sidecar_ms(file_name: &str) -> Option<u64> {
    let (_, rest) = file_name.split_once(".discarded-")?;
    let (ms_str, offset_str) = rest.split_once('-')?;
    if ms_str.is_empty() || offset_str.is_empty() {
        return None;
    }
    let ms: u64 = ms_str.parse().ok()?;
    let _offset: u64 = offset_str.parse().ok()?;
    Some(ms)
}

/// Lists `<log>.discarded-<unix-ms>-<offset>` sidecars in `repo_dir` eligible
/// for deletion given `now_ms` and `keep_discarded_days`.
fn list_aged_discarded_sidecars(
    repo_dir: &Path,
    now_ms: u64,
    keep_discarded_days: u64,
) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let retention_ms = keep_discarded_days.saturating_mul(MS_PER_DAY);
    let mut out = Vec::new();
    let entries = fs::read_dir(repo_dir).map_err(|source| CliError::Io {
        path: repo_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: repo_dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(sidecar_ms) = parse_discarded_sidecar_ms(name_str) else {
            continue;
        };
        let eligible =
            keep_discarded_days == 0 || now_ms.saturating_sub(sidecar_ms) >= retention_ms;
        if eligible
            && entry
                .file_type()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .is_file()
        {
            let len = entry
                .metadata()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .len();
            out.push((entry.path(), len));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Recursively counts regular files and total bytes under `root`.
fn dir_usage(root: &Path) -> Result<(u64, u64), CliError> {
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::Io { path: dir, source }),
        };
        for entry in entries {
            let entry = entry.map_err(|source| CliError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let len = entry
                    .metadata()
                    .map_err(|source| CliError::Io {
                        path: path.clone(),
                        source,
                    })?
                    .len();
                total_bytes = total_bytes.saturating_add(len);
                total_files = total_files.saturating_add(1);
            }
        }
    }
    Ok((total_bytes, total_files))
}

/// Human-readable output for `ord gc`.
pub fn render(summary: &GcSummary) -> String {
    if summary.dry_run {
        let total_removable_files = summary
            .loose_removed
            .saturating_add(summary.unreachable_removed)
            .saturating_add(summary.temp_files_removed)
            .saturating_add(summary.discarded_sidecars_removed);
        let total_removable_bytes = summary
            .loose_bytes_removed
            .saturating_add(summary.unreachable_bytes_removed)
            .saturating_add(summary.temp_bytes_removed)
            .saturating_add(summary.discarded_sidecar_bytes_removed);
        format!(
            "dry-run: {} reachable objects; would pack {} loose objects ({} bytes), remove {} unreachable loose objects, {} temp files, and {} discarded sidecars ({} files / {} bytes before compression)\n",
            summary.reachable_objects,
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.discarded_sidecars_removed,
            total_removable_files,
            total_removable_bytes,
        )
    } else {
        let bytes_reclaimed = summary
            .metadata_bytes_before
            .saturating_sub(summary.metadata_bytes_after);
        let files_reclaimed = summary
            .metadata_files_before
            .saturating_sub(summary.metadata_files_after);
        format!(
            "gc: packed {} objects ({} bytes -> {} bytes), removed {} loose, {} unreachable, {} temp, {} discarded sidecars; reclaimed {} bytes and {} files ({} -> {} bytes, {} -> {} files)\n",
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.pack_bytes_written,
            summary.loose_removed,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.discarded_sidecars_removed,
            bytes_reclaimed,
            files_reclaimed,
            summary.metadata_bytes_before,
            summary.metadata_bytes_after,
            summary.metadata_files_before,
            summary.metadata_files_after,
        )
    }
}

/// Stable JSON representation of a `GcSummary`.
pub fn summary_json(summary: &GcSummary) -> Json {
    Json::Object(vec![
        ("dry_run", Json::Bool(summary.dry_run)),
        ("reachable_objects", Json::Number(summary.reachable_objects)),
        ("packed_objects", Json::Number(summary.packed_objects)),
        (
            "packed_uncompressed_bytes",
            Json::Number(summary.packed_uncompressed_bytes),
        ),
        (
            "pack_bytes_written",
            Json::Number(summary.pack_bytes_written),
        ),
        ("packs_removed", Json::Number(summary.packs_removed)),
        (
            "pack_bytes_removed",
            Json::Number(summary.pack_bytes_removed),
        ),
        ("loose_removed", Json::Number(summary.loose_removed)),
        (
            "loose_bytes_removed",
            Json::Number(summary.loose_bytes_removed),
        ),
        (
            "unreachable_removed",
            Json::Number(summary.unreachable_removed),
        ),
        (
            "unreachable_bytes_removed",
            Json::Number(summary.unreachable_bytes_removed),
        ),
        (
            "temp_files_removed",
            Json::Number(summary.temp_files_removed),
        ),
        (
            "temp_bytes_removed",
            Json::Number(summary.temp_bytes_removed),
        ),
        (
            "discarded_sidecars_removed",
            Json::Number(summary.discarded_sidecars_removed),
        ),
        (
            "discarded_sidecar_bytes_removed",
            Json::Number(summary.discarded_sidecar_bytes_removed),
        ),
        (
            "metadata_bytes_before",
            Json::Number(summary.metadata_bytes_before),
        ),
        (
            "metadata_bytes_after",
            Json::Number(summary.metadata_bytes_after),
        ),
        (
            "metadata_files_before",
            Json::Number(summary.metadata_files_before),
        ),
        (
            "metadata_files_after",
            Json::Number(summary.metadata_files_after),
        ),
    ])
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_discarded_sidecar_timestamps() {
        assert_eq!(
            parse_discarded_sidecar_ms("oplog.discarded-1700000000000-4096"),
            Some(1_700_000_000_000)
        );
        assert_eq!(parse_discarded_sidecar_ms("oplog"), None);
        assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-abc-0"), None);
        assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-123-"), None);
    }
}
