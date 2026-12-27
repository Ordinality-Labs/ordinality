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
use std::io;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::{collections::HashSet, fs::File, io::Write, path::Path};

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
use pqvcs_kernel::store::{FsStoreBatch, ObjectStore};
use pqvcs_kernel::KernelError;

use super::fault::{self, Point};
use super::plan::{plan_and_diff_trees, Plan};
use super::staging::PreparedWrite;
#[cfg(target_os = "linux")]
use super::sync::{syncfs_dir, PendingSync, SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES};
use super::{
    abs_path, ancestors, depth, dirs_of, is_real_dir, marker_path, random_hex, remove_marker,
    run_with_coalesced, split_last, write_marker, Action, CheckoutReport, Ctx, Marker, MarkerDirty,
    Mode,
};
#[cfg(target_os = "linux")]
use super::{format_marker, Staged};
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::TreeCache;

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
}

/// Internal state threaded from [`execute_transaction`] into `checkout::run`.
pub(super) struct CoalescedRun {
    /// Pre-staged, already-synced working-copy writes keyed by path.
    pub(super) pre_staged: PreStagedWrites,
    /// Optional staged `.ord/head` transition to rename inside Step 5.
    pub(super) staged_head: Option<StagedHead>,
    /// Whether `staged_head` still requires `sync_file()` before rename.
    pub(super) head_needs_file_sync: bool,
    /// Whether `.ord` and the working copy share a Linux filesystem and
    /// `syncfs(2)` remained enabled through Barrier 2.
    #[cfg(target_os = "linux")]
    pub(super) coalesce_final_syncfs: bool,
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
/// reside on the same Linux filesystem device (`st_dev`).
#[cfg(target_os = "linux")]
fn repo_and_wc_same_dev(repo: &Repo) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let dir_dev = fs::symlink_metadata(repo.dir()).ok()?.dev();
    let ws_dev = fs::symlink_metadata(repo.workspace_dir()).ok()?.dev();
    let root_dev = fs::symlink_metadata(repo.root()).ok()?.dev();
    (dir_dev == ws_dev && dir_dev == root_dev).then_some(dir_dev)
}

#[cfg(target_os = "linux")]
fn all_dirs_on_dev(dirs: &[PathBuf], expected_dev: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    dirs.iter().all(|dir| {
        fs::symlink_metadata(dir)
            .map(|m| m.dev() == expected_dev)
            .unwrap_or(false)
    })
}

/// Precomputed checkout diff used to populate `dirty = planned` in the initial
/// `.ord/checkout-pending` marker and identify writes eligible for pre-staging.
struct UpfrontPlan {
    planned_dirs: BTreeSet<Vec<u8>>,
    #[cfg(target_os = "linux")]
    removals: HashSet<Vec<u8>>,
    #[cfg(target_os = "linux")]
    writes: Vec<(Vec<u8>, Entry)>,
}

/// Computes `planned_dirty_dirs` (and candidate writes on Linux) ahead of
/// Barrier 1 using the caller's `store` (which may be an `FsStoreBatch` holding
/// staged target trees).
fn compute_upfront_plan(
    repo: &Repo,
    store: &dyn ObjectStore,
    from: &ObjectId,
    to: &ObjectId,
    old: &WcState,
) -> Result<UpfrontPlan, CliError> {
    if from == to {
        return Ok(UpfrontPlan {
            planned_dirs: BTreeSet::new(),
            #[cfg(target_os = "linux")]
            removals: HashSet::new(),
            #[cfg(target_os = "linux")]
            writes: Vec::new(),
        });
    }

    let prior_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.to_vec())
        .collect();

    let mut cache = TreeCache::new(store);
    let to_root = cache.load(to)?;
    let from_root = cache.load(from)?;
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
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
        !matches!(
            old.records.get(p).map(|r| &r.state),
            Some(PathState::Unmaterialized { .. })
        )
    };

    let mut removals: Vec<Vec<u8>> = Vec::new();
    for p in plan.removal_candidates {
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
    writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    let mut planned_dirs = BTreeSet::new();
    for path in &removals {
        planned_dirs.insert(split_last(path).0.to_vec());
    }
    for dir in dirs_of(removals.iter()) {
        if let Some(abs) = abs_path(repo.root(), &dir)
            && fs::symlink_metadata(&abs).is_ok_and(|m| is_real_dir(&m))
        {
            planned_dirs.insert(split_last(&dir).0.to_vec());
        }
    }
    let mut checked: HashMap<&[u8], bool> = HashMap::new();
    for (path, _) in &writes {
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
            let is_dir = if let Some(&cached) = checked.get(anc) {
                cached
            } else {
                let exists = abs_path(repo.root(), anc)
                    .and_then(|abs| fs::symlink_metadata(&abs).ok())
                    .is_some_and(|m| is_real_dir(&m));
                checked.insert(anc, exists);
                exists
            };
            if !is_dir {
                ancestor_missing = true;
                planned_dirs.insert(split_last(anc).0.to_vec());
            }
        }
    }

    Ok(UpfrontPlan {
        planned_dirs,
        #[cfg(target_os = "linux")]
        removals: removals.into_iter().collect(),
        #[cfg(target_os = "linux")]
        writes,
    })
}

/// Pre-stages eligible regular-file writes into temp files on Linux before
/// Barrier 2 (`record_batch_coalesced_with_op_ids`'s `syncfs(2)`), without
/// mutating any existing working-copy file or directory.
#[cfg(target_os = "linux")]
fn pre_stage_writes_linux(
    repo: &Repo,
    upfront: &UpfrontPlan,
    nonce: &str,
    repo_dev: u64,
    out: &mut PreStagedWrites,
) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;

    if upfront.writes.is_empty() || upfront.writes.len() > SYNCFS_WAVE_MAX_FILES {
        return Ok(());
    }

    let folding = repo.config().name_folding();
    let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut total_bytes: usize = 0;
    let mut seq: u64 = 1;
    let store = repo.store();

    for (path, entry) in &upfront.writes {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            break;
        }
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            break;
        }
        // Skip if any ancestor is being removed or written in this checkout.
        let ancestor_conflict = ancestors(path).any(|anc| {
            upfront.removals.contains(anc)
                || seen_paths.contains(anc)
                || (folding.any() && seen_paths.contains(&folding.key(anc)))
        });
        if ancestor_conflict {
            break;
        }
        let Some(abs) = abs_path(repo.root(), path) else {
            break;
        };
        let parent = abs.parent().unwrap_or_else(|| repo.root());
        if !fs::symlink_metadata(parent).is_ok_and(|m| is_real_dir(&m) && m.dev() == repo_dev) {
            break;
        }

        // Read target blob and check wave byte budget before creating temp file.
        let bytes = pqvcs_kernel::chunk::read_file(store, &entry.target)?;
        if total_bytes.saturating_add(bytes.len()) > SYNCFS_WAVE_MAX_BYTES {
            break;
        }

        let temp = create_prestaged_temp(
            &abs,
            &bytes,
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
                let res = file
                    .write_all(bytes)
                    .and_then(|()| super::set_exec(&file, exec));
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
            tx.head_transition,
        );
    }

    // Load WcState once and compute planned dirty directories upfront so
    // `.ord/checkout-pending` is written once with `dirty = planned`.
    let wc_state = match tx.wc_state {
        Some(state) => state,
        None => WcState::load(repo)?,
    };
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let (upfront, marker_dirty) =
        match compute_upfront_plan(repo, &batch, tx.from, tx.to, &wc_state) {
            Ok(plan) => {
                let dirty = MarkerDirty::Planned(plan.planned_dirs.clone());
                (Some(plan), dirty)
            }
            Err(_) => (None, MarkerDirty::Pending),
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

    // Barrier 1: make staged objects and `.ord/checkout-pending` durable.
    #[cfg(target_os = "linux")]
    let repo_dev = repo_and_wc_same_dev(repo);
    #[cfg(target_os = "linux")]
    let mut syncfs_enabled = repo_dev.is_some();

    #[cfg(target_os = "linux")]
    {
        if syncfs_enabled {
            let mut staged_marker = StagedMarker::stage(repo, &marker)?;
            let used_syncfs = batch
                .finish_phase1_with_same_mount_publish::<CliError, _>(true, || {
                    staged_marker.publish_nosync()
                })?;
            if !used_syncfs {
                syncfs_enabled = false;
                staged_marker.sync_and_publish(repo)?;
            }
        } else {
            batch.finish()?;
            write_marker(repo, &marker)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        batch.finish()?;
        write_marker(repo, &marker)?;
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
        #[cfg(target_os = "linux")]
        if syncfs_enabled
            && let Some(dev) = repo_dev
            && let Some(ref upfront) = upfront
            && pre_stage_writes_linux(repo, upfront, &nonce, dev, &mut pre_staged).is_err()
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
    let coalesce_final_syncfs = syncfs_enabled && syncfs_used;
    #[cfg(not(target_os = "linux"))]
    let coalesce_final_syncfs = false;

    let coalesced = CoalescedRun {
        pre_staged,
        staged_head,
        head_needs_file_sync: !coalesce_final_syncfs,
        #[cfg(target_os = "linux")]
        coalesce_final_syncfs,
    };

    let (report, next_state) = (|| -> Result<_, CliError> {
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
    })
}

/// Fast path when `skip_checkout == true` (no working-copy mutation needed),
/// still coalescing staged objects, oplog append, and `.ord/head` transition.
fn execute_without_checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &pqvcs_cli_core::keys::Signer,
    ops: &[PendingOp<'_>],
    batch: FsStoreBatch<'_>,
    wc_state: Option<WcState>,
    head_transition: Option<HeadTransition>,
) -> Result<CheckoutTxResult, CliError> {
    #[cfg(target_os = "linux")]
    let same_dev = repo_and_wc_same_dev(repo).is_some();
    #[cfg(target_os = "linux")]
    let mut syncfs_enabled = same_dev;

    #[cfg(target_os = "linux")]
    {
        if syncfs_enabled {
            let used =
                batch.finish_phase1_with_same_mount_publish::<CliError, _>(false, || Ok(()))?;
            if !used {
                syncfs_enabled = false;
            }
        } else {
            batch.finish()?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        batch.finish()?;
    }

    let mut staged_head: Option<StagedHead> = None;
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
        Ok(())
    };

    let (op_ids, syncfs_used) = record_batch_coalesced_with_op_ids(
        repo,
        idx,
        signer,
        ops,
        Some(&mut pre_sync),
        force_syncfs,
        CheckpointPolicy::Write,
    )?;
    let op = op_ids.last().cloned().ok_or(KernelError::InvalidParams(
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
    })
}

/// Commits pre-staged writes without extra sync barriers, falling back to `ctx.write_entries`.
pub(super) fn write_entries_with_prestaged(
    ctx: &mut Ctx<'_>,
    writes: &[(Vec<u8>, Entry)],
    actions: &HashMap<Vec<u8>, Action>,
    pre_staged: &mut PreStagedWrites,
) -> Result<(), CliError> {
    if pre_staged.is_empty() {
        return ctx.write_entries(writes, actions);
    }

    let mut remaining_start = 0usize;
    for (idx, (path, entry)) in writes.iter().enumerate() {
        let Some(mut prepared) = pre_staged.remove(path) else {
            break;
        };
        match actions.get(path) {
            Some(Action::Proceed) => {
                #[cfg(windows)]
                ctx.commit_prepared_write(path, entry, prepared, None)?;
                #[cfg(not(windows))]
                ctx.commit_prepared_write(path, entry, prepared)?;
                ctx.path_done()?;
            }
            Some(Action::Left) => {
                prepared.cleanup();
                ctx.leave(path);
                ctx.path_done()?;
            }
            _ => {
                prepared.cleanup();
                ctx.path_done()?;
            }
        }
        remaining_start = idx.saturating_add(1);
    }

    if let Some(rest) = writes.get(remaining_start..)
        && !rest.is_empty()
    {
        // Drop any unconsumed pre-staged temp files before `ctx.write_entries`
        // stages with the same checkout nonce so temp names cannot collide.
        *pre_staged = PreStagedWrites::default();
        ctx.write_entries(rest, actions)?;
    }
    Ok(())
}

/// Removes `.ord/checkout-pending` without calling `flush_dir` (caller flushes
/// via coalesced `syncfs(2)` or a deduplicated `flush_dir`).
fn remove_marker_nosync(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Step 5 coalesced finalization: persists `.ord/wc-state`, commits `.ord/head`,
/// removes `.ord/checkout-pending`, and flushes surviving dirty directories in
/// one final `syncfs(2)` barrier on Linux same-mount (or `SyncPool` +
/// deduplicated `flush_dir` on cross-mount / fallback / non-Linux).
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_coalesced(
    ctx: Ctx<'_>,
    repo: &Repo,
    from: &ObjectId,
    to: &ObjectId,
    from_empty: bool,
    (to_saw_submodule, to_saw_empty_dir): (bool, bool),
    coalesced: CoalescedRun,
) -> Result<(CheckoutReport, WcState), CliError> {
    let synced = !to_saw_submodule
        && (ctx.old.base_tree.as_ref() == Some(from) || (from_empty && ctx.old.records.is_empty()));

    // Collect surviving dirty working-copy directories before consuming `ctx`.
    let surviving = collect_surviving_dirty_dirs(&ctx)?;
    #[cfg(target_os = "linux")]
    let syncfs_enabled = ctx.syncfs_enabled;
    let current_view = ctx.idx.current_view().cloned();
    let sync_pool = super::sync::SyncPool::shared();
    let (report, mut next, delta) =
        ctx.into_report_and_state(synced.then_some(to), to_saw_empty_dir);

    #[cfg(target_os = "linux")]
    let can_coalesce_syncfs = coalesced.coalesce_final_syncfs
        && syncfs_enabled
        && repo_and_wc_same_dev(repo).is_some_and(|dev| all_dirs_on_dev(&surviving, dev));

    #[cfg(target_os = "linux")]
    if can_coalesce_syncfs {
        if delta.is_some() || !next.has_on_disk_base() {
            next.save_with_delta(repo, delta.as_ref())?;
        }
        if let Some(head) = coalesced.staged_head {
            head.commit_nosync()?;
        }
        remove_marker_nosync(repo)?;

        #[cfg(test)]
        for dir in &surviving {
            pqvcs_cli_core::repo::dir_flush_log::record(dir);
        }

        let ws_dir =
            File::open(repo.workspace_dir()).map_err(|e| CliError::io(repo.workspace_dir(), e))?;
        match syncfs_dir(&ws_dir) {
            Ok(()) => {
                repo.sync_wc_rev_from_view_id(current_view.as_ref());
                return Ok((report, next));
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(code)
                        if code == rustix::io::Errno::NOSYS.raw_os_error()
                            || code == rustix::io::Errno::PERM.raw_os_error()
                ) =>
            {
                // Fall back to deduplicated directory flushes via SyncPool.
                let mut dirs = surviving;
                push_unique_dir(&mut dirs, repo.workspace_dir());
                push_unique_dir(&mut dirs, repo.dir());
                sync_pool.flush_dirs(dirs)?;
                repo.sync_wc_rev_from_view_id(current_view.as_ref());
                return Ok((report, next));
            }
            Err(err) => return Err(CliError::io(repo.workspace_dir(), err)),
        }
    }

    // Cross-mount, Linux `syncfs` fallback, or non-Linux path:
    // 1. Flush surviving dirty working-copy directories BEFORE removing the
    //    checkout marker so WC mutations are durable prior to marker removal.
    flush_surviving_dirs_fallback(&surviving, &sync_pool)?;

    // 2. Persist `.ord/wc-state` (rebuildable cache, no fsync).
    if delta.is_some() || !next.has_on_disk_base() {
        next.save_with_delta(repo, delta.as_ref())?;
    }

    // 3. Commit `.ord/head` (syncing its temp file first if needed) and remove
    //    `.ord/checkout-pending`, then share one deduplicated `flush_dir`.
    if let Some(head) = coalesced.staged_head {
        if coalesced.head_needs_file_sync {
            head.sync_file()?;
        }
        head.commit_nosync()?;
        remove_marker_nosync(repo)?;
        flush_dir(repo.workspace_dir())?;
        if repo.dir() != repo.workspace_dir() {
            flush_dir(repo.dir())?;
        }
    } else {
        remove_marker(repo)?;
    }
    repo.sync_wc_rev_from_view_id(current_view.as_ref());
    Ok((report, next))
}

fn collect_surviving_dirty_dirs(ctx: &Ctx<'_>) -> Result<Vec<PathBuf>, CliError> {
    let mut surviving = Vec::with_capacity(ctx.dirty_dirs.len());
    for dir in &ctx.dirty_dirs {
        match fs::symlink_metadata(dir) {
            Ok(metadata) if is_real_dir(&metadata) => surviving.push(dir.clone()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => return Err(CliError::io(dir, e)),
        }
    }
    Ok(surviving)
}

#[cfg(target_os = "linux")]
fn push_unique_dir(dirs: &mut Vec<PathBuf>, candidate: &Path) {
    if !dirs.iter().any(|d| d == candidate) {
        dirs.push(candidate.to_path_buf());
    }
}

pub(super) fn note_resume_dirty_dirs(
    ctx: &mut Ctx<'_>,
    removals: &[Vec<u8>],
    empty_dirs: &[Vec<u8>],
    writes: &[(Vec<u8>, Entry)],
) -> Result<(), CliError> {
    match ctx.marker.take().map(|m| m.dirty) {
        Some(MarkerDirty::Planned(dirs)) => {
            for dir in &dirs {
                ctx.note_surviving_dir(dir)?;
            }
        }
        Some(MarkerDirty::Legacy) => {
            for path in removals
                .iter()
                .chain(empty_dirs.iter())
                .chain(writes.iter().map(|(p, _)| p))
            {
                ctx.note_surviving_ancestors(path)?;
            }
        }
        Some(MarkerDirty::Pending) | None => {}
    }
    Ok(())
}

fn flush_surviving_dirs_fallback(
    surviving: &[PathBuf],
    sync_pool: &super::sync::SyncPool,
) -> Result<(), CliError> {
    if surviving.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    for dir in surviving {
        pqvcs_cli_core::repo::dir_flush_log::record(dir);
    }
    #[cfg(unix)]
    {
        if let [only] = surviving {
            return pqvcs_cli_core::repo::flush_dir_raw(only);
        }
        sync_pool.flush_dirs(surviving.to_vec())
    }
    #[cfg(not(unix))]
    {
        let _ = sync_pool;
        Ok(())
    }
}
