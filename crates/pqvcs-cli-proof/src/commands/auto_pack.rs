//! Automatic threshold-based loose-object packing after `ord save`.
//!
//! Foreground `ord save` releases `.ord/lock` first, then probes only the
//! active `store.alg()` loose-object tree using O(1) shard sampling. When the
//! probe exceeds configured thresholds, a detached background worker is
//! spawned (or executed synchronously when `ORD_AUTO_PACK_SYNC=1` /
//! `ORD_AUTO_PACK=sync` or in-process test mode is active).
//!
//! Unlike explicit `ord gc`, auto-packing only packs loose objects into a
//! compressed `.pack`/`.idx` pair, removes their superseded loose copies, and
//! opportunistically consolidates excess packfiles without ever pruning
//! unreachable objects, `.tmp-*` files, or `.discarded-*` sidecars.

use std::cell::Cell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{FsStore, PackSummary};

use crate::error::CliError;
use crate::repo::{parse_size, Config, Repo};

/// Internal hidden CLI token for the detached background auto-pack worker.
const AUTO_PACK_WORKER_ARG: &str = "__auto-pack-worker";

/// Environment variable that disables automatic post-save packing when set to
/// `"0"` or `"false"` (case-insensitive), or forces synchronous execution when
/// set to `"sync"`.
pub(crate) const AUTO_PACK_ENV: &str = "ORD_AUTO_PACK";
/// Environment variable forcing synchronous auto-pack when set to `"1"` or
/// `"true"` (case-insensitive), or detached mode when set to `"0"` or `"false"`.
pub(crate) const AUTO_PACK_SYNC_ENV: &str = "ORD_AUTO_PACK_SYNC";
/// Environment variable overriding `auto_pack_loose_objects` (`0` disables the
/// count threshold).
pub(crate) const AUTO_PACK_LOOSE_OBJECTS_ENV: &str = "ORD_AUTO_PACK_LOOSE_OBJECTS";
/// Environment variable overriding `auto_pack_loose_bytes` (`0` disables the
/// byte threshold).
pub(crate) const AUTO_PACK_LOOSE_BYTES_ENV: &str = "ORD_AUTO_PACK_LOOSE_BYTES";

/// Maximum number of published packfiles for the active hash algorithm before
/// the background worker triggers opportunistic pack consolidation when
/// `.ord/lock` is immediately available.
const AUTO_PACK_CONSOLIDATION_CAP: usize = 8;

thread_local! {
    static IN_PROCESS_SYNC_DEFAULT: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with auto-pack defaulting to synchronous mode on the current
/// thread. Used by in-process CLI test runners where `current_exe()` is the
/// test harness binary rather than `ord`.
#[doc(hidden)]
pub fn with_in_process_sync_default<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            IN_PROCESS_SYNC_DEFAULT.with(|slot| slot.set(self.0));
        }
    }
    let prev = IN_PROCESS_SYNC_DEFAULT.with(|slot| {
        let old = slot.get();
        slot.set(true);
        old
    });
    let _reset = Reset(prev);
    f()
}

/// Summary of an automatic post-save compaction run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AutoPackSummary {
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

fn is_sync_mode() -> bool {
    if let Ok(raw) = crate::env::var(AUTO_PACK_ENV)
        && raw.trim().eq_ignore_ascii_case("sync")
    {
        return true;
    }
    if let Ok(raw) = crate::env::var(AUTO_PACK_SYNC_ENV) {
        let trimmed = raw.trim();
        if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
            return true;
        }
        if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    IN_PROCESS_SYNC_DEFAULT.with(Cell::get)
}

/// Probes the active hash algorithm loose-object tree after `.ord/lock` has
/// been released and dispatches background (or synchronous) auto-pack when the
/// configured thresholds are exceeded.
pub(crate) fn maybe_dispatch_auto_pack(
    repo_root: &Path,
    repo_dir: &Path,
    config: &Config,
    preserve_loose: Option<&ObjectId>,
) -> Result<(), CliError> {
    let (count_threshold, bytes_threshold) = effective_thresholds(config);
    if count_threshold == 0 && bytes_threshold == 0 {
        return Ok(());
    }

    let sync_mode = is_sync_mode();
    let store = FsStore::new(repo_dir, config.hash);
    let mut should_pack =
        store.probe_loose_objects_exceed_threshold(count_threshold, bytes_threshold)?;
    if !should_pack && sync_mode {
        // In deterministic synchronous mode (tests), avoid Poisson boundary
        // misses right near the threshold by confirming with an active-alg
        // early-exit scan.
        should_pack =
            store.loose_objects_exceed_threshold_exact(count_threshold, bytes_threshold)?;
    }
    if !should_pack {
        return Ok(());
    }

    if sync_mode {
        let _ = run_auto_pack_worker(repo_root, repo_dir, Some(config), preserve_loose)?;
        return Ok(());
    }

    // Probe the dedicated maintenance lock before spawning so concurrent saves
    // coalesce without paying fork/exec overhead when a worker is already active.
    let Some(probe_lock) = Repo::try_acquire_maintenance_lock(repo_dir)? else {
        return Ok(());
    };
    drop(probe_lock);

    spawn_detached_worker(repo_root, repo_dir, preserve_loose)
}

fn spawn_detached_worker(
    repo_root: &Path,
    repo_dir: &Path,
    preserve_loose: Option<&ObjectId>,
) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| CliError::io(Path::new("ord"), e))?;
    let mut cmd = Command::new(&exe);
    cmd.arg(AUTO_PACK_WORKER_ARG)
        .arg("--repo-root")
        .arg(repo_root)
        .arg("--repo-dir")
        .arg(repo_dir);
    if let Some(id) = preserve_loose {
        cmd.arg("--preserve-loose").arg(id.render());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(std::env::temp_dir());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    crate::env::apply_to_command(&mut cmd);
    let _child = cmd.spawn().map_err(|e| CliError::io(&exe, e))?;
    Ok(())
}

/// Entrypoint hook for `ord __auto-pack-worker ...` invoked as a detached
/// background process. Returns `None` if `args` is not an internal worker
/// invocation; otherwise executes best-effort compaction and returns `Some(0)`.
#[doc(hidden)]
pub fn try_run_worker_from_args(args: &[OsString]) -> Option<u8> {
    if args.get(1).and_then(|s| s.to_str()) != Some(AUTO_PACK_WORKER_ARG) {
        return None;
    }
    let mut repo_root: Option<PathBuf> = None;
    let mut repo_dir: Option<PathBuf> = None;
    let mut preserve_loose: Option<ObjectId> = None;

    let mut i: usize = 2;
    while let Some(flag) = args.get(i).and_then(|s| s.to_str()) {
        match flag {
            "--repo-root" => {
                repo_root = args.get(i.saturating_add(1)).map(PathBuf::from);
                i = i.saturating_add(2);
            }
            "--repo-dir" => {
                repo_dir = args.get(i.saturating_add(1)).map(PathBuf::from);
                i = i.saturating_add(2);
            }
            "--preserve-loose" => {
                if let Some(raw) = args.get(i.saturating_add(1)).and_then(|s| s.to_str()) {
                    preserve_loose = ObjectId::parse(raw).ok();
                }
                i = i.saturating_add(2);
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }

    if let (Some(root), Some(dir)) = (repo_root, repo_dir) {
        let _ = run_auto_pack_worker(&root, &dir, None, preserve_loose.as_ref());
    }
    Some(0)
}

/// Runs one maintenance-locked auto-pack pass on `(repo_root, repo_dir)`:
/// packs loose objects for `store.alg()`, removes superseded loose copies
/// (preserving `preserve_loose`), and opportunistically consolidates excess
/// packfiles when `.ord/lock` is immediately available.
pub(crate) fn run_auto_pack_worker(
    repo_root: &Path,
    repo_dir: &Path,
    config_override: Option<&Config>,
    preserve_loose: Option<&ObjectId>,
) -> Result<Option<AutoPackSummary>, CliError> {
    let Some(_maint_lock) = Repo::try_acquire_maintenance_lock(repo_dir)? else {
        return Ok(None);
    };

    let owned_config;
    let config = match config_override {
        Some(cfg) => cfg,
        None => {
            owned_config = Repo::read_config(repo_dir)?;
            &owned_config
        }
    };

    let (count_threshold, bytes_threshold) = effective_thresholds(config);
    if count_threshold == 0 && bytes_threshold == 0 {
        return Ok(None);
    }

    let store = FsStore::new(repo_dir, config.hash);
    let alg = store.alg();
    let matching = store.list_active_loose_objects()?;

    let mut total_bytes: u64 = 0;
    for (_, len) in &matching {
        total_bytes = total_bytes.saturating_add(*len);
    }

    let total_count = u64::try_from(matching.len()).unwrap_or(u64::MAX);
    let count_hit = count_threshold > 0 && total_count >= count_threshold;
    let bytes_hit = bytes_threshold > 0 && total_bytes >= bytes_threshold;
    if !count_hit && !bytes_hit {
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

    let mut loose_removed: u64 = 0;
    let pack = if to_pack.is_empty() {
        None
    } else {
        // Publish .pack + .idx durably BEFORE removing any loose copy.
        let summary = store.pack_objects(&to_pack)?;
        let removable: Vec<ObjectId> = match preserve_loose {
            Some(keep) => to_pack.into_iter().filter(|id| id != keep).collect(),
            None => to_pack,
        };
        if !removable.is_empty() {
            let stats = store.remove_loose_objects(&removable)?;
            loose_removed = loose_removed.saturating_add(stats.files_removed);
        }
        Some(summary)
    };

    if !redundant.is_empty() {
        let stats = store.remove_loose_objects(&redundant)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
    }

    // Opportunistic pack consolidation when published pack count exceeds the
    // bounded cap and a non-blocking write lock is immediately available.
    let pack_count = store
        .list_packs()?
        .into_iter()
        .filter(|info| info.alg == alg)
        .count();
    if pack_count > AUTO_PACK_CONSOLIDATION_CAP {
        let _ = maybe_consolidate_packs(repo_root, repo_dir, alg);
    }

    if pack.is_none() && loose_removed == 0 {
        return Ok(None);
    }

    Ok(Some(AutoPackSummary {
        pack,
        loose_removed,
    }))
}

fn maybe_consolidate_packs(
    repo_root: &Path,
    repo_dir: &Path,
    alg: HashAlgorithm,
) -> Result<(), CliError> {
    let Some(write_repo) =
        Repo::try_open_write_nonblocking(repo_root, repo_dir, Some("auto-pack-consolidate"))?
    else {
        return Ok(());
    };
    let write_store = write_repo.store();
    let snapshot = write_store.pack_index_snapshot()?;
    let all_packed_ids = snapshot.object_ids(alg)?;
    if !all_packed_ids.is_empty() {
        let _ = write_store.consolidate_packs(Vec::new(), &all_packed_ids)?;
    }
    Ok(())
}
