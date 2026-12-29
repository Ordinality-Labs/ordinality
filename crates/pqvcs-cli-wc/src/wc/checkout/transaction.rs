//! Coalesced checkout transaction coordinator.
//!
//! Coordinates object-store staging, `.ord/checkout-pending` (with precomputed
//! `dirty = planned`), operation-log batching via
//! [`record_batch_coalesced_with_op_ids`], working-copy materialization,
//! `.ord/wc-state` updates, `.ord/head` transitions, and marker removal into
//! at most 3 sequential `syncfs(2)` barriers on Linux (same mount), with clean
//! fallback to [`SyncPool`] `sync_all` and deduplicated `flush_dir` barriers
//! when `syncfs(2)` returns `ENOSYS`/`EPERM`, across mount boundaries, or on
//! non-Linux platforms.

use std::collections::{BTreeSet, HashMap};
use std::fs;
#[cfg(target_os = "linux")]
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::head::{self, HeadTransition, StagedHead};
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{
    record_batch_coalesced_with_op_ids, CheckpointPolicy, OpIndex, PendingOp,
};
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_kernel::hash::ObjectId;
#[cfg(target_os = "linux")]
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStoreBatch;

use super::dir_cache;
use super::fault::{self, Point};
use super::plan::{plan_and_diff_trees, Plan};
use super::staging::PreparedWrite;
#[cfg(target_os = "linux")]
use super::sync::{PendingSync, SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES};
use super::{
    abs_path, ancestors, depth, dirs_of, is_real_dir, random_hex, run_with_coalesced, split_last,
    write_marker, CheckoutReport, Marker, MarkerDirty, Mode,
};
#[cfg(target_os = "linux")]
use super::{format_marker, marker_path, Staged};
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{CachedBlobs, CachedTrees, TreeCache};

mod finalize;
mod hooks;
#[cfg(all(test, target_os = "linux"))]
mod hooks_tests;
pub(super) use self::finalize::{
    finalize_coalesced, note_resume_dirty_dirs, write_entries_with_prestaged,
};
use self::hooks::NoopCheckoutTxHooks;
pub use self::hooks::{CheckoutTxHooks, ExtraPendingOp};

/// Parameters for executing a coalesced checkout transaction.
#[derive(Debug)]
pub struct CheckoutTx<'a, 'b> {
    /// Source tree before the operation.
    pub from: &'a ObjectId,
    /// Target tree after the operation.
    pub to: &'a ObjectId,
    /// Operations to record atomically in the oplog (e.g. `[SNAPSHOT, SWITCH]`).
    pub ops: &'a [PendingOp<'a>],
    /// Optional staged object batch containing new `Change` and `View` objects
    /// (plus any snapshot objects). When `None`, an empty batch is used.
    pub batch: Option<FsStoreBatch<'b>>,
    /// Optional preloaded [`WcState`] from `BridgeContext`.
    pub wc_state: Option<WcState>,
    /// Optional pre-warmed [`CachedTrees`] from `BridgeContext`.
    pub cached_trees: Option<CachedTrees>,
    /// Optional `.ord/head` transition to coalesce into the final barrier.
    pub head_transition: Option<HeadTransition>,
    /// When `true`, skips working-copy checkout (e.g. `from == to` with no
    /// materialization needed) while still coalescing object staging, oplog
    /// append, and any `.ord/head` transition.
    pub skip_checkout: bool,
}

/// Result of executing a [`CheckoutTx`].
#[derive(Debug)]
pub struct CheckoutTxResult {
    /// All recorded operation IDs, in order.
    pub op_ids: Vec<ObjectId>,
    /// Primary (last) recorded operation ID.
    pub op: ObjectId,
    /// Checkout report (`Default` when `skip_checkout` was `true`).
    pub report: CheckoutReport,
    /// Updated [`WcState`] to thread back into `BridgeContext`.
    pub wc_state: Option<WcState>,
    /// Updated [`CachedTrees`] to thread back into `BridgeContext`.
    pub cached_trees: Option<CachedTrees>,
}

/// Precomputed checkout planning output handed off from
/// [`compute_upfront_plan`] into [`run_with_coalesced`] so tree planning runs
/// once per checkout transaction.
pub(super) struct PrecomputedPlan {
    pub(super) plan: Plan,
    pub(super) prior_unmat: BTreeSet<Vec<u8>>,
    pub(super) from_empty: bool,
    pub(super) removals: Vec<Vec<u8>>,
    pub(super) writes: Vec<(Vec<u8>, Entry)>,
}

/// Internal state threaded from [`execute_transaction`] into `checkout::run`.
pub(super) struct CoalescedRun<'h> {
    /// Pre-staged, already-synced working-copy writes keyed by path.
    pub(super) pre_staged: PreStagedWrites,
    /// Optional staged `.ord/head` transition to rename inside Step 5.
    pub(super) staged_head: Option<StagedHead>,
    /// Whether `staged_head` still requires `sync_file()` before rename.
    pub(super) head_needs_file_sync: bool,
    /// Device ID (`st_dev`) shared by `.ord`, the workspace metadata dir, and
    /// the working-copy root when `syncfs(2)` remained enabled through Barrier 2.
    #[cfg(target_os = "linux")]
    pub(super) coalesce_final_syncfs_dev: Option<u64>,
    /// Optional precomputed checkout plan from [`compute_upfront_plan`] so
    /// [`run_with_coalesced`] skips repeating `plan_and_diff_trees`.
    pub(super) precomputed_plan: Option<PrecomputedPlan>,
    /// Optional transaction-scoped decoded blobs from [`compute_upfront_plan`]
    /// to reattach to `ctx.cache` for Step 4 staging.
    pub(super) cached_blobs: Option<CachedBlobs>,
    /// Lifecycle hooks invoked before Barrier 3 `syncfs(2)`.
    #[cfg(target_os = "linux")]
    pub(super) hooks: &'h mut dyn CheckoutTxHooks,
    #[cfg(not(target_os = "linux"))]
    pub(super) _hooks: std::marker::PhantomData<&'h mut dyn CheckoutTxHooks>,
}

/// RAII guard for pre-staged working-copy temporary files so any error or
/// injected fault before checkout consumes them deletes the temp files.
#[derive(Default)]
pub(super) struct PreStagedWrites {
    entries: HashMap<Vec<u8>, PreparedWrite>,
}

impl PreStagedWrites {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn remove(&mut self, path: &[u8]) -> Option<PreparedWrite> {
        self.entries.remove(path)
    }

    #[cfg(target_os = "linux")]
    fn insert(&mut self, path: Vec<u8>, prepared: PreparedWrite) {
        self.entries.insert(path, prepared);
    }

    #[cfg(target_os = "linux")]
    fn sync_all_fallback(&self, pool: &super::sync::SyncPool) -> Result<(), CliError> {
        let temps: Vec<(usize, PathBuf, PathBuf)> = self
            .entries
            .values()
            .enumerate()
            .filter_map(|(idx, prepared)| match prepared {
                PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp { temp, .. },
                    ..
                } => Some((idx, abs.clone(), temp.clone())),
                _ => None,
            })
            .collect();
        if !temps.is_empty() {
            pool.sync_temp_paths(temps)?;
        }
        Ok(())
    }
}

impl Drop for PreStagedWrites {
    fn drop(&mut self) {
        for (_, mut prepared) in self.entries.drain() {
            prepared.cleanup();
        }
    }
}

/// RAII guard for a staged `.ord/checkout-pending` temporary file.
#[cfg(target_os = "linux")]
struct StagedMarker {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
}

#[cfg(target_os = "linux")]
impl StagedMarker {
    fn stage(repo: &Repo, marker: &Marker) -> Result<Self, CliError> {
        let text = format_marker(marker);
        let dir = repo.workspace_dir();
        let target = marker_path(repo);
        let (temp, mut f) = pqvcs_cli_core::temp_name::create_prefixed_temp_file(
            dir,
            pqvcs_cli_core::temp_name::CHECKOUT_PENDING_TEMP_PREFIX,
        )
        .map_err(|(path, e)| CliError::io(path, e))?;
        if let Err(e) = f.write_all(text.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), e));
        }
        drop(f);
        Ok(Self {
            temp,
            target,
            published: false,
        })
    }

    fn publish_nosync(&mut self) -> Result<(), CliError> {
        if let Err(e) = pqvcs_kernel::atomic_rename::rename_with_retry(&self.temp, &self.target) {
            let _ = fs::remove_file(&self.temp);
            self.published = true;
            return Err(CliError::io(self.target.as_path(), e));
        }
        self.published = true;
        Ok(())
    }

    fn sync_and_publish(mut self, repo: &Repo) -> Result<(), CliError> {
        let file = File::open(&self.temp).map_err(|e| CliError::io(self.temp.as_path(), e))?;
        let sync_res = file.sync_all();
        drop(file);
        if let Err(e) = sync_res {
            let _ = fs::remove_file(&self.temp);
            self.published = true;
            return Err(CliError::io(self.temp.as_path(), e));
        }
        self.publish_nosync()?;
        flush_dir(repo.workspace_dir())
    }

    fn sync_published_fallback(self, repo: &Repo) -> Result<(), CliError> {
        let file = File::open(&self.target).map_err(|e| CliError::io(self.target.as_path(), e))?;
        file.sync_all()
            .map_err(|e| CliError::io(self.target.as_path(), e))?;
        drop(file);
        flush_dir(repo.workspace_dir())
    }
}

#[cfg(target_os = "linux")]
impl Drop for StagedMarker {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// Formats an op ID prefix matching `pqvcs_cli_engine::commands::save_helpers::id_prefix`.
fn format_op_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// Checks whether `.ord`, the workspace metadata dir, and the working-copy root
/// share a Linux `st_dev` and `repo.root()` is a real directory.
#[cfg(target_os = "linux")]
fn repo_and_wc_same_dev(repo: &Repo) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let dir_dev = fs::symlink_metadata(repo.dir()).ok()?.dev();
    let ws_dev = fs::symlink_metadata(repo.workspace_dir()).ok()?.dev();
    let root_dev = fs::symlink_metadata(repo.root())
        .ok()
        .filter(is_real_dir)?
        .dev();
    (dir_dev == ws_dev && dir_dev == root_dev).then_some(dir_dev)
}

#[cfg(target_os = "linux")]
fn probe_real_dir(root: &Path, rel: &[u8]) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(abs_path(root, rel)?)
        .ok()
        .filter(is_real_dir)
        .map(|m| m.dev())
}

#[cfg(not(target_os = "linux"))]
fn probe_real_dir(root: &std::path::Path, rel: &[u8]) -> Option<()> {
    fs::symlink_metadata(abs_path(root, rel)?)
        .ok()
        .filter(is_real_dir)
        .map(|_| ())
}

/// Precomputed checkout diff used to populate `dirty = planned` in the initial
/// `.ord/checkout-pending` marker, identify writes eligible for pre-staging,
/// and reuse the computed [`Plan`] in [`run_with_coalesced`].
struct UpfrontPlan {
    planned_dirs: BTreeSet<Vec<u8>>,
    precomputed: PrecomputedPlan,
    /// Verified real-directory write ancestors mapped to their `st_dev`.
    #[cfg(target_os = "linux")]
    verified_dir_devs: HashMap<Vec<u8>, u64>,
}

/// Computes [`PrecomputedPlan`] (prior unmaterialized paths, `plan_and_diff_trees`,
/// `from_empty`, and sorted `removals`/`writes`) in one pass so both
/// [`compute_upfront_plan`] and non-transactional [`run_with_coalesced`] share
/// identical planning logic.
pub(super) fn build_precomputed_plan(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    from: &ObjectId,
    to: &ObjectId,
    old: &WcState,
) -> Result<PrecomputedPlan, CliError> {
    let prior_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.to_vec())
        .collect();
    let to_root = cache.load(to)?;
    let from_root = cache.load(from)?;
    let from_empty = from_root.entries().is_empty();
    let mut plan = Plan::default();
    dir_cache::note_plan_run();
    plan_and_diff_trees(
        cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        repo.config().name_folding(),
        &prior_unmat,
        false,
        false,
        false,
        &mut plan,
    )?;

    let was_materialized = |p: &[u8]| -> bool {
        !std::iter::once(p).chain(ancestors(p)).any(|a| {
            matches!(
                old.records.get(a).map(|r| &r.state),
                Some(PathState::Unmaterialized { .. })
            )
        })
    };

    let mut removals: Vec<Vec<u8>> = Vec::new();
    for p in std::mem::take(&mut plan.removal_candidates) {
        if was_materialized(&p) && !plan.wanted.contains_key(&p) {
            removals.push(p);
        }
    }
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (p, e) in &plan.wanted {
        let changed = plan.diff.get(p).is_some_and(|d| d.old.as_ref() != Some(e));
        if changed || !was_materialized(p) {
            writes.push((p.clone(), e.clone()));
        }
    }
    removals.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
    writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    Ok(PrecomputedPlan {
        plan,
        prior_unmat,
        from_empty,
        removals,
        writes,
    })
}

/// Computes `planned_dirty_dirs`, reusable [`PrecomputedPlan`], and warm object
/// caches ahead of Barrier 1 using the caller's `store` (which may be an
/// `FsStoreBatch` holding staged target trees).
fn compute_upfront_plan(
    repo: &Repo,
    store: &dyn ObjectStore,
    from: &ObjectId,
    to: &ObjectId,
    old: &WcState,
    cached_trees: Option<CachedTrees>,
) -> Result<(UpfrontPlan, CachedTrees, CachedBlobs), CliError> {
    let (blob_budget, max_blob_bytes) = dir_cache::configured_blob_cache_budget();
    let mut cache = super::plan::warm_tree_cache(
        store,
        repo,
        cached_trees,
        None,
        from,
        blob_budget,
        max_blob_bytes,
    );
    let precomputed = build_precomputed_plan(repo, &mut cache, from, to, old)?;

    let mut planned_dirs = BTreeSet::new();
    for path in &precomputed.removals {
        planned_dirs.insert(split_last(path).0.to_vec());
    }
    let mut checked = HashMap::new();
    for dir in dirs_of(precomputed.removals.iter()) {
        let info = probe_real_dir(repo.root(), &dir);
        if info.is_some() {
            planned_dirs.insert(split_last(&dir).0.to_vec());
        }
        checked.insert(dir, info);
    }
    #[cfg(target_os = "linux")]
    let mut verified_dir_devs: HashMap<Vec<u8>, u64> = HashMap::new();
    for (path, _) in &precomputed.writes {
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            continue;
        }
        planned_dirs.insert(split_last(path).0.to_vec());
        let mut ancestor_missing = false;
        for anc in ancestors(path) {
            if ancestor_missing {
                planned_dirs.insert(split_last(anc).0.to_vec());
                continue;
            }
            let info = if let Some(&cached) = checked.get(anc) {
                cached
            } else {
                let probed = probe_real_dir(repo.root(), anc);
                checked.insert(anc.to_vec(), probed);
                probed
            };
            #[cfg(target_os = "linux")]
            if let Some(dev) = info {
                if !verified_dir_devs.contains_key(anc) {
                    verified_dir_devs.insert(anc.to_vec(), dev);
                }
            } else {
                ancestor_missing = true;
                planned_dirs.insert(split_last(anc).0.to_vec());
            }
            #[cfg(not(target_os = "linux"))]
            if info.is_none() {
                ancestor_missing = true;
                planned_dirs.insert(split_last(anc).0.to_vec());
            }
        }
    }

    let (exported_trees, exported_blobs) = cache.into_cached_trees_and_blobs();
    Ok((
        UpfrontPlan {
            planned_dirs,
            precomputed,
            #[cfg(target_os = "linux")]
            verified_dir_devs,
        },
        exported_trees,
        exported_blobs,
    ))
}

/// Pre-stages eligible regular-file writes into temp files on Linux before
/// Barrier 2 (`record_batch_coalesced_with_op_ids`'s `syncfs(2)`), without
/// mutating any existing working-copy file or directory.
#[cfg(target_os = "linux")]
fn pre_stage_writes_linux(
    repo: &Repo,
    upfront: &UpfrontPlan,
    cached_blobs: Option<&CachedBlobs>,
    nonce: &str,
    repo_dev: u64,
    out: &mut PreStagedWrites,
) -> Result<(), CliError> {
    let writes = &upfront.precomputed.writes;
    if writes.is_empty() || writes.len() > SYNCFS_WAVE_MAX_FILES {
        return Ok(());
    }

    let removals: HashSet<&[u8]> = upfront
        .precomputed
        .removals
        .iter()
        .map(Vec::as_slice)
        .collect();
    let folding = repo.config().name_folding();
    let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut total_bytes: usize = 0;
    let mut seq: u64 = 1;
    let store = repo.store();

    for (path, entry) in writes {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            break;
        }
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            break;
        }
        // Skip if any ancestor is being removed or written in this checkout.
        let ancestor_conflict = ancestors(path).any(|anc| {
            removals.contains(anc)
                || seen_paths.contains(anc)
                || (folding.any() && seen_paths.contains(&folding.key(anc)))
        });
        if ancestor_conflict {
            break;
        }
        let (parent_rel, _) = split_last(path);
        if !parent_rel.is_empty()
            && upfront.verified_dir_devs.get(parent_rel).copied() != Some(repo_dev)
        {
            break;
        }
        let Some(abs) = abs_path(repo.root(), path) else {
            break;
        };

        // Check cached planning blobs before reading from the object store.
        let cached = cached_blobs.and_then(|blobs| blobs.get(&entry.target));
        let owned_bytes;
        let (bytes, was_hit): (&[u8], bool) = if let Some(ref b) = cached {
            (b, true)
        } else {
            owned_bytes = pqvcs_kernel::chunk::read_file(store, &entry.target)?;
            (&owned_bytes, false)
        };
        if total_bytes.saturating_add(bytes.len()) > SYNCFS_WAVE_MAX_BYTES {
            break;
        }
        if was_hit {
            dir_cache::note_blob_handoff_hit();
        } else {
            dir_cache::note_blob_handoff_miss();
        }

        let temp = create_prestaged_temp(
            &abs,
            bytes,
            entry.kind == EntryKind::Executable,
            nonce,
            &mut seq,
        )?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        seen_paths.insert(if folding.any() {
            folding.key(path)
        } else {
            path.clone()
        });
        out.insert(
            path.clone(),
            PreparedWrite::Staged {
                abs,
                staged: Staged::Temp {
                    temp,
                    dir_link: false,
                    state: PathState::Normal(entry.clone()),
                },
                pending_sync: PendingSync::None,
            },
        );
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn create_prestaged_temp(
    abs: &Path,
    bytes: &[u8],
    exec: bool,
    nonce: &str,
    seq: &mut u64,
) -> Result<PathBuf, CliError> {
    let mut attempts: usize = 0;
    loop {
        let candidate = super::temp_path_with(abs, nonce, *seq);
        *seq = seq.saturating_add(1);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                let res = file.write_all(bytes).and_then(|()| {
                    if exec {
                        super::set_exec(&file, true)
                    } else {
                        Ok(())
                    }
                });
                drop(file);
                if let Err(err) = res {
                    let _ = fs::remove_file(&candidate);
                    return Err(CliError::io(candidate.as_path(), err));
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts = attempts.saturating_add(1);
            }
            Err(err) => return Err(CliError::io(candidate.as_path(), err)),
        }
    }
}

/// Executes a coalesced checkout transaction:
/// 1. Stages objects + initial `.ord/checkout-pending` (`dirty = planned`) -> Barrier 1
/// 2. Records `tx.ops` via `record_batch_coalesced_with_op_ids` (pre-staging `.ord/head.tmp`
///    and eligible WC file temps on Linux) -> Barrier 2
/// 3. Runs checkout Step 3–5 + `.ord/head` commit + marker removal -> Barrier 3
///
/// Errors occurring after the oplog batch is durably recorded are wrapped in
/// [`CliError::RecordedThenFailed`].
pub fn execute_transaction(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    tx: CheckoutTx<'_, '_>,
) -> Result<CheckoutTxResult, CliError> {
    let mut noop = NoopCheckoutTxHooks;
    execute_transaction_with_hooks(repo, idx, signer, tx, &mut noop)
}

/// Executes a coalesced checkout transaction with optional [`CheckoutTxHooks`]
/// for coalescing external durability work (such as colocated Git export) into
/// Barrier 1, Barrier 2, and Barrier 3.
pub fn execute_transaction_with_hooks(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    tx: CheckoutTx<'_, '_>,
    hooks: &mut dyn CheckoutTxHooks,
) -> Result<CheckoutTxResult, CliError> {
    let resolved_signer = signer.resolve()?;
    let batch = tx.batch.unwrap_or_else(|| repo.store().batch());

    if tx.skip_checkout {
        return execute_without_checkout(
            repo,
            idx,
            resolved_signer,
            tx.ops,
            batch,
            tx.wc_state,
            tx.cached_trees,
            tx.head_transition,
            hooks,
        );
    }

    // Load WcState once and compute planned dirty directories upfront so
    // `.ord/checkout-pending` is written once with `dirty = planned`.
    let wc_state = match tx.wc_state {
        Some(state) => state,
        None => WcState::load(repo)?,
    };
    let (upfront, marker_dirty, cached_trees, cached_blobs) =
        match compute_upfront_plan(repo, &batch, tx.from, tx.to, &wc_state, tx.cached_trees) {
            Ok((plan, trees, blobs)) => {
                let dirty = MarkerDirty::Planned(plan.planned_dirs.clone());
                (Some(plan), dirty, Some(trees), Some(blobs))
            }
            Err(_) => (None, MarkerDirty::Pending, None, None),
        };
    let nonce = random_hex()?;
    let marker = Marker {
        from: tx.from.clone(),
        to: tx.to.clone(),
        #[cfg(target_os = "linux")]
        nonce: Some(nonce.clone()),
        #[cfg(not(target_os = "linux"))]
        nonce: Some(nonce),
        dirty: marker_dirty,
    };

    // Barrier 1: make staged objects and `.ord/checkout-pending` (plus any
    // hooked Barrier 1 artifacts) durable.
    let has_barrier1_hook = hooks.has_barrier1_work();
    #[cfg(target_os = "linux")]
    let repo_dev = repo_and_wc_same_dev(repo);
    #[cfg(target_os = "linux")]
    let mut syncfs_enabled = repo_dev.is_some();

    #[cfg(target_os = "linux")]
    {
        // Below `LINUX_SYNCFS_THRESHOLD` the batch flushes with targeted
        // `sync_data`/`sync_dir` and `finish_with_same_mount_publish` does not
        // run its publish closure, so Barrier 1 publishes the Git export and
        // `.ord/checkout-pending` through the fully synced fallback path
        // instead (`syncfs(2)` is still available to Barriers 2 and 3).
        let below_threshold = has_barrier1_hook && batch.below_syncfs_threshold();
        if syncfs_enabled && !below_threshold {
            let mut staged_marker = StagedMarker::stage(repo, &marker)?;
            if has_barrier1_hook {
                let used_syncfs =
                    batch.finish_with_same_mount_publish::<CliError, _>(true, || {
                        hooks.publish_barrier1_nosync(repo)?;
                        staged_marker.publish_nosync()
                    })?;
                if !used_syncfs {
                    syncfs_enabled = false;
                    staged_marker.sync_published_fallback(repo)?;
                }
                hooks.after_barrier1_linux(repo, used_syncfs)?;
            } else {
                let used_syncfs = batch
                    .finish_phase1_with_same_mount_publish::<CliError, _>(true, || {
                        staged_marker.publish_nosync()
                    })?;
                if !used_syncfs {
                    syncfs_enabled = false;
                    staged_marker.sync_and_publish(repo)?;
                }
            }
        } else {
            batch.finish()?;
            write_marker(repo, &marker)?;
            if has_barrier1_hook {
                hooks.flush_barrier1_fallback(repo)?;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        batch.finish()?;
        write_marker(repo, &marker)?;
        if has_barrier1_hook {
            hooks.flush_barrier1_fallback(repo)?;
        }
    }

    fault::hit(Point::MarkerWritten)?;

    // Barrier 2: append oplog batch + pre-stage `.ord/head.tmp` and eligible
    // working-copy temp files before the coalesced oplog `syncfs(2)` barrier.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut pre_staged = PreStagedWrites::default();
    let mut staged_head: Option<StagedHead> = None;
    let head_transition = tx.head_transition;
    #[cfg(target_os = "linux")]
    let force_syncfs = syncfs_enabled;
    #[cfg(not(target_os = "linux"))]
    let force_syncfs = false;

    let mut pre_sync = |op_ids: &[ObjectId]| -> Result<(), CliError> {
        if let Some(ref transition) = head_transition
            && let Some(op_id) = op_ids.last()
        {
            staged_head = Some(head::stage_transition(
                repo,
                op_id,
                transition.before.clone(),
                &transition.next,
            )?);
        }
        hooks.before_oplog_sync(repo)?;
        #[cfg(target_os = "linux")]
        if syncfs_enabled
            && let Some(dev) = repo_dev
            && let Some(ref upfront) = upfront
            && pre_stage_writes_linux(
                repo,
                upfront,
                cached_blobs.as_ref(),
                &nonce,
                dev,
                &mut pre_staged,
            )
            .is_err()
        {
            // Pre-staging is a best-effort latency optimization; defer any
            // blob/filesystem error to checkout after the oplog is recorded
            // so callers see `CliError::RecordedThenFailed` as expected.
            pre_staged = PreStagedWrites::default();
        }
        Ok(())
    };

    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let (op_ids, syncfs_used) = record_batch_coalesced_with_op_ids(
        repo,
        idx,
        resolved_signer,
        tx.ops,
        Some(&mut pre_sync),
        force_syncfs,
        CheckpointPolicy::Write,
    )?;
    let op = op_ids.last().cloned().ok_or(KernelError::InvalidParams(
        "checkout transaction recorded no op",
    ))?;

    // If Linux `syncfs(2)` returned ENOSYS/EPERM during Barrier 2, sync any
    // pre-staged WC temp files via SyncPool and mark `.ord/head.tmp` as
    // needing `sync_file()` before rename.
    #[cfg(target_os = "linux")]
    if !syncfs_used {
        syncfs_enabled = false;
        if !pre_staged.is_empty() {
            let pool = super::sync::SyncPool::shared();
            pre_staged
                .sync_all_fallback(&pool)
                .map_err(|source| CliError::RecordedThenFailed {
                    op: format_op_prefix(&op),
                    source: Box::new(source),
                })?;
        }
    }

    #[cfg(target_os = "linux")]
    let coalesce_final_syncfs_dev = (syncfs_enabled && syncfs_used)
        .then_some(repo_dev)
        .flatten();
    let coalesced = CoalescedRun {
        pre_staged,
        staged_head,
        #[cfg(target_os = "linux")]
        head_needs_file_sync: coalesce_final_syncfs_dev.is_none(),
        #[cfg(not(target_os = "linux"))]
        head_needs_file_sync: true,
        #[cfg(target_os = "linux")]
        coalesce_final_syncfs_dev,
        precomputed_plan: upfront.map(|plan| plan.precomputed),
        cached_blobs,
        #[cfg(target_os = "linux")]
        hooks,
        #[cfg(not(target_os = "linux"))]
        _hooks: std::marker::PhantomData,
    };

    let (report, next_state, cached_trees) = (|| -> Result<_, CliError> {
        fault::hit(Point::Started)?;
        run_with_coalesced(
            repo,
            idx,
            resolved_signer,
            tx.from,
            tx.to,
            Mode::Normal,
            Some(marker),
            Some(wc_state),
            cached_trees,
            Some(coalesced),
        )
    })()
    .map_err(|source| CliError::RecordedThenFailed {
        op: format_op_prefix(&op),
        source: Box::new(source),
    })?;

    Ok(CheckoutTxResult {
        op_ids,
        op,
        report,
        wc_state: Some(next_state),
        cached_trees: Some(cached_trees),
    })
}

/// Fast path when `skip_checkout == true` (no working-copy mutation needed),
/// still coalescing staged objects, oplog append, and `.ord/head` transition.
#[allow(clippy::too_many_arguments)]
fn execute_without_checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &pqvcs_cli_core::keys::Signer,
    ops: &[PendingOp<'_>],
    batch: FsStoreBatch<'_>,
    wc_state: Option<WcState>,
    cached_trees: Option<CachedTrees>,
    head_transition: Option<HeadTransition>,
    hooks: &mut dyn CheckoutTxHooks,
) -> Result<CheckoutTxResult, CliError> {
    let has_barrier1_hook = hooks.has_barrier1_work();
    #[cfg(target_os = "linux")]
    let same_dev = repo_and_wc_same_dev(repo).is_some();
    #[cfg(target_os = "linux")]
    let mut syncfs_enabled = same_dev;

    #[cfg(target_os = "linux")]
    {
        let below_threshold = has_barrier1_hook && batch.below_syncfs_threshold();
        if syncfs_enabled && !below_threshold {
            if has_barrier1_hook {
                let used = batch.finish_with_same_mount_publish::<CliError, _>(true, || {
                    hooks.publish_barrier1_nosync(repo)
                })?;
                if !used {
                    syncfs_enabled = false;
                }
                hooks.after_barrier1_linux(repo, used)?;
            } else {
                let used =
                    batch.finish_phase1_with_same_mount_publish::<CliError, _>(false, || Ok(()))?;
                if !used {
                    syncfs_enabled = false;
                }
            }
        } else {
            batch.finish()?;
            if has_barrier1_hook {
                hooks.flush_barrier1_fallback(repo)?;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        batch.finish()?;
        if has_barrier1_hook {
            hooks.flush_barrier1_fallback(repo)?;
        }
    }

    let extra_op = hooks.before_oplog_commit_without_checkout(repo, idx)?;
    let primary_op_index = ops.len().saturating_sub(1);
    let mut all_ops = Vec::with_capacity(ops.len().saturating_add(usize::from(extra_op.is_some())));
    for op in ops {
        all_ops.push(PendingOp {
            op_type: op.op_type,
            view: op.view,
            created: op.created,
            second_input: op.second_input,
        });
    }
    if let Some(ref extra) = extra_op {
        all_ops.push(PendingOp {
            op_type: extra.op_type,
            view: &extra.view,
            created: &extra.created,
            second_input: extra.second_input.as_ref(),
        });
    }

    let mut staged_head: Option<StagedHead> = None;
    #[cfg(target_os = "linux")]
    let force_syncfs = syncfs_enabled || extra_op.is_some();
    #[cfg(not(target_os = "linux"))]
    let force_syncfs = false;

    let mut pre_sync = |op_ids: &[ObjectId]| -> Result<(), CliError> {
        if let Some(ref transition) = head_transition
            && let Some(op_id) = op_ids.get(primary_op_index)
        {
            staged_head = Some(head::stage_transition(
                repo,
                op_id,
                transition.before.clone(),
                &transition.next,
            )?);
        }
        hooks.before_oplog_sync(repo)?;
        Ok(())
    };

    let (op_ids, syncfs_used) = record_batch_coalesced_with_op_ids(
        repo,
        idx,
        signer,
        &all_ops,
        Some(&mut pre_sync),
        force_syncfs,
        CheckpointPolicy::Write,
    )?;
    let op = op_ids
        .get(primary_op_index)
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "checkout transaction recorded no op",
        ))?;

    if let Some(head) = staged_head {
        (|| -> Result<(), CliError> {
            if !syncfs_used {
                head.sync_file()?;
            }
            head.commit_nosync()?;
            flush_dir(repo.workspace_dir())
        })()
        .map_err(|source| CliError::RecordedThenFailed {
            op: format_op_prefix(&op),
            source: Box::new(source),
        })?;
    }

    Ok(CheckoutTxResult {
        op_ids,
        op,
        report: CheckoutReport::default(),
        wc_state,
        cached_trees,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
