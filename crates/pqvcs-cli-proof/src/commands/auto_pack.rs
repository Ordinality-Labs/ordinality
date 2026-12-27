//! Automatic threshold-based loose-object packing at the end of `ord save`.
//!
//! Unlike explicit `ord gc`, post-save auto-packing only packs loose objects
//! into a compressed `.pack`/`.idx` pair and removes their superseded loose
//! copies. It never prunes unreachable objects, removes `.tmp-*` files, or
//! cleans up `.discarded-*` sidecars.
//!
//! Foreground `ord save` updates the advisory `.ord/loose-hint` file, releases
//! `LockMode::Write`, and spawns a detached internal worker when thresholds
//! are crossed so interactive saves never stall on packfile compression.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use pqvcs_cli_core::loose_hint::{
    reset_loose_hint, subtract_loose_removed, try_acquire_auto_pack_lock, LooseObjectHint,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{FsStore, PackSummary};

use crate::error::CliError;
use crate::repo::{parse_size, Config, LockMode, Repo};

/// Environment variable that disables automatic post-save packing when set to
/// `"0"` or `"false"` (case-insensitive), or forces synchronous in-process
/// packing when set to `"sync"` (case-insensitive).
pub(crate) const AUTO_PACK_ENV: &str = "ORD_AUTO_PACK";
/// Environment variable forcing synchronous in-process auto-packing when set
/// to `"1"` or `"true"` (case-insensitive), or forcing detached background
/// spawning when set to `"0"` or `"false"` (case-insensitive).
pub(crate) const AUTO_PACK_SYNC_ENV: &str = "ORD_AUTO_PACK_SYNC";
/// Environment variable overriding `auto_pack_loose_objects` (`0` disables the
/// count threshold).
pub(crate) const AUTO_PACK_LOOSE_OBJECTS_ENV: &str = "ORD_AUTO_PACK_LOOSE_OBJECTS";
/// Environment variable overriding `auto_pack_loose_bytes` (`0` disables the
/// byte threshold).
pub(crate) const AUTO_PACK_LOOSE_BYTES_ENV: &str = "ORD_AUTO_PACK_LOOSE_BYTES";
/// Internal hidden CLI verb used to invoke the detached background auto-pack
/// worker process.
pub const INTERNAL_AUTO_PACK_WORKER_ARG: &str = "__auto-pack-worker";

/// Summary of an automatic post-save compaction run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoPackSummary {
    /// Summary of the newly published packfile, if any unpacked loose objects were packed.
    pub pack: Option<PackSummary>,
    /// Number of superseded loose object files removed.
    pub loose_removed: u64,
}

/// Effective `(loose_objects_threshold, loose_bytes_threshold)` resolved from
/// repository config and environment overrides. A `0` threshold disables that
/// trigger; `(0, 0)` disables auto-packing completely.
pub(crate) fn effective_thresholds(config: &Config) -> (u64, u64) {
    if let Ok(raw) = crate::env::var(AUTO_PACK_ENV) {
        let trimmed = raw.trim();
        if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
            return (0, 0);
        }
    }
    let count = crate::env::var(AUTO_PACK_LOOSE_OBJECTS_ENV)
        .ok()
        .and_then(|v| parse_size(v.trim()))
        .unwrap_or(config.auto_pack_loose_objects);
    let bytes = crate::env::var(AUTO_PACK_LOOSE_BYTES_ENV)
        .ok()
        .and_then(|v| parse_size(v.trim()))
        .unwrap_or(config.auto_pack_loose_bytes);
    (count, bytes)
}

fn current_exe_is_ord_binary() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_os_string()))
        .and_then(|s| s.into_string().ok())
        .is_some_and(|stem| stem == "ord" || stem == "ord-fault")
}

fn should_run_synchronously() -> bool {
    if let Ok(raw) = crate::env::var(AUTO_PACK_SYNC_ENV) {
        let trimmed = raw.trim();
        if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
            return true;
        }
        if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    if let Ok(raw) = crate::env::var(AUTO_PACK_ENV)
        && raw.trim().eq_ignore_ascii_case("sync")
    {
        return true;
    }
    // In-process CLI test invocations or direct library calls from a Rust test
    // binary cannot re-exec the test harness as a detached `ord` worker, so
    // run in-process after releasing the lock.
    pqvcs_cli_core::stderr::is_bound() || !current_exe_is_ord_binary()
}

fn thresholds_crossed(
    count_threshold: u64,
    bytes_threshold: u64,
    objects: u64,
    bytes: u64,
) -> bool {
    let count_hit = count_threshold > 0 && objects >= count_threshold;
    let bytes_hit = bytes_threshold > 0 && bytes >= bytes_threshold;
    count_hit || bytes_hit
}

/// Triggers post-save auto-packing after `LockMode::Write` has been released.
///
/// Uses the advisory `hint` to skip directory scans and worker spawning when
/// below configured thresholds. When thresholds are reached, either runs
/// synchronously (under `ORD_AUTO_PACK_SYNC=1`, `ORD_AUTO_PACK=sync`, or
/// in-process test execution) or spawns a detached background worker with
/// closed stdio handles.
pub(crate) fn trigger_post_save_auto_pack(
    repo_dir: &Path,
    config: &Config,
    hint: LooseObjectHint,
    preserve_loose: Option<&ObjectId>,
) -> Result<(), CliError> {
    let (count_threshold, bytes_threshold) = effective_thresholds(config);
    if count_threshold == 0 && bytes_threshold == 0 {
        return Ok(());
    }
    if !thresholds_crossed(count_threshold, bytes_threshold, hint.objects, hint.bytes) {
        return Ok(());
    }

    if should_run_synchronously() {
        let _ = run_auto_pack_worker(repo_dir, preserve_loose)?;
        return Ok(());
    }

    // Fast non-blocking probe so concurrent saves do not pay fork/exec cost
    // when a background worker is already packing.
    let Some(probe_lock) = try_acquire_auto_pack_lock(repo_dir)? else {
        return Ok(());
    };
    drop(probe_lock);

    spawn_detached_worker(repo_dir, preserve_loose)
}

fn spawn_detached_worker(
    repo_dir: &Path,
    preserve_loose: Option<&ObjectId>,
) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| CliError::io(repo_dir, e))?;
    let mut cmd = Command::new(&exe);
    cmd.arg(INTERNAL_AUTO_PACK_WORKER_ARG)
        .arg("--repo-dir")
        .arg(repo_dir);
    if let Some(id) = preserve_loose {
        cmd.arg("--preserve-loose").arg(id.render());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    let _child = cmd.spawn().map_err(|e| CliError::io(&exe, e))?;
    Ok(())
}

/// Executes the background auto-pack worker for `repo_dir` (the shared `.ord`
/// directory).
///
/// Serialized by a dedicated non-blocking `.ord/auto-pack.lock`. Scans and
/// compresses loose objects into a durably published `.pack`/`.idx` pair
/// without holding `.ord/lock`, then acquires `LockMode::Write` non-blockingly
/// solely to unlink superseded loose copies while honoring `preserve_loose`.
pub fn run_auto_pack_worker(
    repo_dir: &Path,
    preserve_loose: Option<&ObjectId>,
) -> Result<Option<AutoPackSummary>, CliError> {
    let Some(_auto_pack_lock) = try_acquire_auto_pack_lock(repo_dir)? else {
        return Ok(None);
    };

    let repo_root = repo_dir.parent().ok_or(CliError::NoRepository)?;
    let (config, canonical_repo_dir) = {
        let (ro_repo, _) = Repo::open_read_only_nonblocking(repo_root)?;
        (ro_repo.config().clone(), ro_repo.dir().to_path_buf())
    };
    // `ro_repo` is dropped above so no shared `.ord/lock` is held during
    // loose-object scanning or parallel packfile compression.

    let (count_threshold, bytes_threshold) = effective_thresholds(&config);
    if count_threshold == 0 && bytes_threshold == 0 {
        return Ok(None);
    }

    let store = FsStore::new(&canonical_repo_dir, config.hash);
    let alg = store.alg();
    let loose = store.list_loose_objects()?;

    let mut matching: Vec<(ObjectId, u64)> = Vec::with_capacity(loose.len());
    let mut total_bytes: u64 = 0;
    for (id, len) in loose {
        if id.alg() == alg {
            total_bytes = total_bytes.saturating_add(len);
            matching.push((id, len));
        }
    }

    let total_count = u64::try_from(matching.len()).unwrap_or(u64::MAX);
    if !thresholds_crossed(count_threshold, bytes_threshold, total_count, total_bytes) {
        // Self-correct an overly high advisory hint so subsequent saves stay fast.
        reset_loose_hint(&canonical_repo_dir, total_count, total_bytes);
        return Ok(None);
    }

    let pack_snapshot = store.pack_index_snapshot()?;
    let mut to_pack: Vec<ObjectId> = Vec::new();
    let mut redundant: Vec<ObjectId> = Vec::new();
    for (id, _) in matching {
        if pack_snapshot.contains(&id)? {
            if preserve_loose != Some(&id) {
                redundant.push(id);
            }
        } else {
            to_pack.push(id);
        }
    }

    // Publish .pack + .idx durably BEFORE acquiring LockMode::Write or
    // removing any loose copy.
    let (pack, removable) = if to_pack.is_empty() {
        (None, Vec::new())
    } else {
        let summary = store.pack_objects(&to_pack)?;
        let removable: Vec<ObjectId> = match preserve_loose {
            Some(keep) => to_pack.into_iter().filter(|id| id != keep).collect(),
            None => to_pack,
        };
        (Some(summary), removable)
    };

    let mut loose_removed: u64 = 0;
    if !removable.is_empty() || !redundant.is_empty() {
        match Repo::open_with_options(
            repo_root,
            LockMode::Write,
            Some(Duration::ZERO),
            Some("auto-pack"),
        ) {
            Ok(write_repo) => {
                let mut bytes_removed: u64 = 0;
                if !removable.is_empty() {
                    let stats = write_repo.store().remove_loose_objects(&removable)?;
                    loose_removed = loose_removed.saturating_add(stats.files_removed);
                    bytes_removed = bytes_removed.saturating_add(stats.bytes_removed);
                }
                if !redundant.is_empty() {
                    let stats = write_repo.store().remove_loose_objects(&redundant)?;
                    loose_removed = loose_removed.saturating_add(stats.files_removed);
                    bytes_removed = bytes_removed.saturating_add(stats.bytes_removed);
                }
                subtract_loose_removed(&canonical_repo_dir, loose_removed, bytes_removed);
                drop(write_repo);
            }
            // A foreground command holds LockMode::Write; skip loose removal
            // and leave superseded copies for the next pack or `ord gc`.
            Err(CliError::Locked { .. }) => {}
            Err(err) => return Err(err),
        }
    }

    if pack.is_none() && loose_removed == 0 {
        return Ok(None);
    }

    Ok(Some(AutoPackSummary {
        pack,
        loose_removed,
    }))
}

/// Parses and executes the hidden internal `__auto-pack-worker` invocation.
///
/// Returns `None` when `args` does not start with
/// [`INTERNAL_AUTO_PACK_WORKER_ARG`]; otherwise returns `Some(exit_code)`.
pub fn try_run_internal_worker_args(args: &[OsString]) -> Option<u8> {
    let first = args.first()?;
    if first.as_os_str() != OsStr::new(INTERNAL_AUTO_PACK_WORKER_ARG) {
        return None;
    }

    let mut repo_dir: Option<PathBuf> = None;
    let mut preserve_loose: Option<ObjectId> = None;
    let mut idx: usize = 1;
    while let Some(arg) = args.get(idx) {
        let Some(flag) = arg.to_str() else {
            return Some(2);
        };
        match flag {
            "--repo-dir" => {
                let Some(val) = args.get(idx.saturating_add(1)) else {
                    return Some(2);
                };
                repo_dir = Some(PathBuf::from(val));
                idx = idx.saturating_add(2);
            }
            "--preserve-loose" => {
                let Some(val) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                    return Some(2);
                };
                let Ok(id) = ObjectId::parse(val) else {
                    return Some(2);
                };
                preserve_loose = Some(id);
                idx = idx.saturating_add(2);
            }
            _ => return Some(2),
        }
    }

    let Some(repo_dir) = repo_dir else {
        return Some(2);
    };

    match run_auto_pack_worker(&repo_dir, preserve_loose.as_ref()) {
        Ok(_) => Some(0),
        Err(_) => Some(1),
    }
}
