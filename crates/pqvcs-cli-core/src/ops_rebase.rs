//! View-delta rebasing for concurrent multi-workspace operation log appends.

use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::LocalOperationRecord;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::{validate_git_sync_shape, GitSyncApply, IndexData, OpIndex, PendingOp};
use crate::repo::Repo;

pub(crate) fn apply_streamed_op(
    alg: HashAlgorithm,
    index: &mut IndexData,
    position: usize,
    payload: &[u8],
    op: LocalOperationRecord,
) -> Result<(), CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    if op.outputs.is_empty() {
        return Err(corrupt().into());
    }
    let id = ObjectId::of_encoded(alg, payload);
    let git_sync = validate_git_sync_shape(&op).map_err(|e| match e {
        KernelError::Decode(_)
        | KernelError::NotFound(_)
        | KernelError::Integrity(_)
        | KernelError::InvalidParams(_) => corrupt(),
        other => other,
    })?;
    let sync_apply = match git_sync {
        Some(sync_id) => GitSyncApply::Deferred(sync_id),
        None => GitSyncApply::None,
    };
    index.apply(id, op, sync_apply);
    Ok(())
}

pub(crate) fn sync_workspace_wc_rev<S: ObjectStore + ?Sized>(
    repo: &Repo,
    store: &S,
    current_view: Option<&ObjectId>,
) {
    if let Some(last_view_id) = current_view
        && let Ok(bytes) = store.get(last_view_id)
        && let Ok(view) = View::decode(&bytes)
        && let Ok(ws_rev) = repo.workspace_working_copy(&view)
    {
        let _ = repo.write_wc_rev(ws_rev);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_workspace_wc_rev_nosync<S: ObjectStore + ?Sized>(
    repo: &Repo,
    store: &S,
    current_view: Option<&ObjectId>,
) {
    if let Some(last_view_id) = current_view
        && let Ok(bytes) = store.get(last_view_id)
        && let Ok(view) = View::decode(&bytes)
        && let Ok(ws_rev) = repo.workspace_working_copy(&view)
    {
        let _ = repo.write_wc_rev_nosync(ws_rev);
    }
}

pub(crate) fn rebase_if_refreshed<S: ObjectStore + ?Sized>(
    refreshed: bool,
    store: &S,
    stale_base_view_id: Option<&ObjectId>,
    latest_view_id: Option<&ObjectId>,
    ops: &[PendingOp<'_>],
    is_same_view: impl Fn(u64) -> Result<bool, CliError>,
) -> Result<Option<Vec<View>>, CliError> {
    refreshed
        .then(|| rebase_pending_views(store, stale_base_view_id, latest_view_id, ops, is_same_view))
        .transpose()
        .map(Option::flatten)
}

impl OpIndex {
    /// Refreshes this index from `.ord/oplog` if another workspace appended
    /// operations since it was opened. Caller must hold `repo.lock_oplog(LockMode::Write)`.
    pub(crate) fn refresh_under_lock(&mut self, repo: &Repo) -> Result<bool, CliError> {
        let current_len = self.eager_mut()?.log.file_len()?;
        if current_len == self.log_file_len {
            return Ok(false);
        }
        let alg = repo.config().hash;
        let (prev_frame_count, prev_end, expected_last) = {
            let full = self.eager_mut()?;
            (
                full.log.frames().len(),
                full.log.end_offset(),
                full.index.ops.last().map(|op| op.op_id.clone()),
            )
        };
        let mut staged: Vec<(ObjectId, LocalOperationRecord, GitSyncApply)> = Vec::new();
        let refresh_res = self.eager_mut()?.log.refresh_tail_and_stream(
            |payload| {
                expected_last
                    .as_ref()
                    .is_some_and(|expected| ObjectId::of_encoded(alg, payload) == *expected)
            },
            |position, payload, op| {
                let corrupt = || KernelError::Corrupt {
                    index: u64::try_from(position).unwrap_or(u64::MAX),
                };
                if op.outputs.is_empty() {
                    return Err(CliError::from(corrupt()));
                }
                let id = ObjectId::of_encoded(alg, payload);
                let sync_apply = match validate_git_sync_shape(&op).map_err(|e| match e {
                    KernelError::Decode(_)
                    | KernelError::NotFound(_)
                    | KernelError::Integrity(_)
                    | KernelError::InvalidParams(_) => corrupt(),
                    other => other,
                })? {
                    Some(sync_id) => GitSyncApply::Deferred(sync_id),
                    None => GitSyncApply::None,
                };
                staged.push((id, op, sync_apply));
                Ok(())
            },
        )?;
        if let Some((_report, replay_err)) = refresh_res {
            if let Some(err) = replay_err {
                return Err(err);
            }
            {
                let full = self.eager_mut()?;
                for (id, op, sync_apply) in staged {
                    full.index.apply(id, op, sync_apply);
                }
            }
            self.hydrated.take();
            let prev_chain = self.chain_state.take();
            let full = self.eager_mut()?;
            let new_len = full.log.end_offset();
            let new_chain = match prev_chain {
                Some(state) if state.oplog_offset == prev_end => {
                    if let Some(tail_frames) = full.log.frames().get(prev_frame_count..)
                        && !tail_frames.is_empty()
                    {
                        let settled_prefix_offset = state.settled_prefix_offset;
                        let settled_prefix_digest = state.settled_prefix_digest;
                        full.log
                            .file
                            .as_ref()
                            .and_then(|file| {
                                crate::ops_checkpoint::advance_chain_from_file(
                                    file,
                                    alg,
                                    state.digest,
                                    tail_frames,
                                )
                            })
                            .map(|digest| crate::ops_checkpoint::ChainDigestState {
                                oplog_offset: new_len,
                                digest,
                                settled_prefix_offset,
                                settled_prefix_digest,
                                needs_settle: false,
                            })
                    } else if new_len == prev_end {
                        Some(crate::ops_checkpoint::ChainDigestState {
                            needs_settle: false,
                            ..state
                        })
                    } else {
                        crate::ops_checkpoint::compute_chain_state(alg, &full.log)
                    }
                }
                _ => crate::ops_checkpoint::compute_chain_state(alg, &full.log),
            };
            crate::ops_checkpoint::write_checkpoint(
                repo,
                &full.log,
                &full.index,
                new_chain.as_ref(),
            );
            self.log_file_len = new_len;
            self.chain_state = new_chain;
            return Ok(true);
        }

        // File shrank or prefix boundary changed: fall back to full byte-0 replay.
        let path = repo.dir().join("oplog");
        let mut index = IndexData::default();
        let (log, _report, chain_digest, replay_err) =
            OpLogFile::open_and_stream_verified_with_chain(
                &path,
                alg,
                |_, _| Ok(()),
                |position, payload, op| apply_streamed_op(alg, &mut index, position, payload, op),
            )?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let new_len = log.end_offset();
        let new_chain = crate::ops_checkpoint::chain_state_from_digest(alg, &log, chain_digest);
        crate::ops_checkpoint::write_checkpoint(repo, &log, &index, new_chain.as_ref());
        let full = self.eager_mut()?;
        full.log = log;
        full.index = index;
        self.hydrated.take();
        self.log_file_len = new_len;
        self.chain_state = new_chain;
        Ok(true)
    }
}

/// Rebases each pending operation's `View` delta from `stale_base_view_id` onto
/// `latest_view_id` when another workspace appended to the shared oplog while
/// this workspace was scanning.
pub(crate) fn rebase_pending_views<S: ObjectStore + ?Sized>(
    store: &S,
    stale_base_view_id: Option<&ObjectId>,
    latest_view_id: Option<&ObjectId>,
    ops: &[PendingOp<'_>],
    is_same_view: impl Fn(u64) -> Result<bool, CliError>,
) -> Result<Option<Vec<View>>, CliError> {
    let old_base = stale_base_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let latest_base = latest_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let (Some(mut prev_old), Some(mut cur_latest)) = (old_base, latest_base) else {
        return Ok(None);
    };
    let mut merged = Vec::with_capacity(ops.len());
    for spec in ops {
        let next_latest = if is_same_view(spec.op_type)? {
            cur_latest.clone()
        } else {
            rebase_view_delta(&prev_old, spec.view, &cur_latest)?
        };
        prev_old = spec.view.clone();
        cur_latest = next_latest.clone();
        merged.push(next_latest);
    }
    Ok(Some(merged))
}

/// Applies the delta between `old_base` and `proposed` onto `latest` so
/// concurrent workspace operations compose without losing updates from other
/// workspaces.
pub(crate) fn rebase_view_delta(
    old_base: &View,
    proposed: &View,
    latest: &View,
) -> Result<View, CliError> {
    let working_copy = if proposed.working_copy != old_base.working_copy {
        proposed.working_copy.clone()
    } else {
        latest.working_copy.clone()
    };

    let branches = merge_named_entries(latest.branches(), old_base.branches(), proposed.branches());
    let tags = merge_named_entries(latest.tags(), old_base.tags(), proposed.tags());
    let mut tag_objects = merge_named_entries(
        latest.tag_objects(),
        old_base.tag_objects(),
        proposed.tag_objects(),
    );
    tag_objects.retain(|(name, _)| {
        let in_tags = tags.iter().any(|(tag_name, _)| tag_name == name);
        if !in_tags {
            return false;
        }
        let proposed_changed_target = proposed.tag(name) != old_base.tag(name);
        let proposed_changed_object = proposed.tag_object(name) != old_base.tag_object(name);
        !(proposed_changed_target && !proposed_changed_object)
    });
    let workspaces = merge_named_entries(
        latest.workspaces(),
        old_base.workspaces(),
        proposed.workspaces(),
    );

    Ok(View::new_with_tag_objects(
        working_copy,
        branches,
        tags,
        workspaces,
        tag_objects,
    )?)
}

fn merge_named_entries(
    latest: &[(Vec<u8>, ObjectId)],
    old_base: &[(Vec<u8>, ObjectId)],
    proposed: &[(Vec<u8>, ObjectId)],
) -> Vec<(Vec<u8>, ObjectId)> {
    let mut merged: BTreeMap<Vec<u8>, ObjectId> = latest.iter().cloned().collect();
    let old_map: BTreeMap<&[u8], &ObjectId> =
        old_base.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    let prop_map: BTreeMap<&[u8], &ObjectId> =
        proposed.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    for (k, v) in &prop_map {
        if old_map.get(k) != Some(v) {
            merged.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_map.keys() {
        if !prop_map.contains_key(k) {
            merged.remove(*k);
        }
    }
    merged.into_iter().collect()
}

/// Debug-only test hook tracking and injecting `syncfs(2)` errors in
/// [`append_and_sync_oplog_batch`].
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub mod syncfs_hook {
    use std::cell::RefCell;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_errno: Option<i32>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    /// Resets the hook state for the current thread.
    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    /// Injects `errno` on the next `syncfs(2)` call on this thread.
    pub fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_errno = Some(errno);
        });
    }

    /// Returns and resets the number of `syncfs(2)` calls observed on this thread.
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_errno = None;
            calls
        })
    }

    pub(super) fn before_call() -> Result<(), rustix::io::Errno> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = state.calls.saturating_add(1);
            if let Some(code) = state.fail_errno.take() {
                return Err(rustix::io::Errno::from_raw_os_error(code));
            }
            Ok(())
        })
    }
}

#[cfg(target_os = "linux")]
fn syncfs_oplog_file(file: &std::fs::File) -> Result<(), rustix::io::Errno> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(file)
}

/// Pre-sync callback invoked after appending oplog frames and before the
/// coalesced durability barrier, receiving the signed operation IDs.
pub type PreSyncHook<'a> = &'a mut dyn FnMut(&[ObjectId]) -> Result<(), CliError>;

/// Appends encoded operation records to `log`, optionally staging `.ord/wc-rev`
/// and a caller `pre_sync` hook (receiving the signed `op_ids`) before
/// coalescing into one Linux `syncfs(2)` durability barrier.
///
/// Returns `Ok(true)` when a Linux `syncfs(2)` barrier ran and succeeded, or
/// `Ok(false)` when `syncfs(2)` was skipped, unsupported (`ENOSYS`/`EPERM`),
/// or on non-Linux platforms.
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_and_sync_oplog_batch(
    repo: &Repo,
    log: &mut pqvcs_kernel::log::OpLogFile,
    store: &dyn ObjectStore,
    stored_records: &[pqvcs_kernel::record::StoredRecord],
    op_ids: &[ObjectId],
    final_view_id: Option<&ObjectId>,
    any_view_change: bool,
    pre_sync: Option<PreSyncHook<'_>>,
    force_syncfs: bool,
) -> Result<bool, CliError> {
    #[cfg(target_os = "linux")]
    {
        if repo.defer_staging_sync {
            let mut pre_sync = pre_sync;
            let mut pre_sync_err: Option<CliError> = None;
            let append_res = log.append_batch_with_sync(stored_records, |_file| {
                if any_view_change {
                    sync_workspace_wc_rev_nosync(repo, store, final_view_id);
                }
                if let Some(hook) = pre_sync.as_deref_mut()
                    && let Err(err) = hook(op_ids)
                {
                    pre_sync_err = Some(err);
                    return Err(std::io::Error::other("pre-sync hook failed"));
                }
                Ok(())
            });
            if let Some(err) = pre_sync_err {
                return Err(err);
            }
            append_res?;
            return Ok(false);
        }
        let mut pre_sync = pre_sync;
        if force_syncfs {
            let mut pre_sync_err: Option<CliError> = None;
            let mut syncfs_unsupported = false;
            let append_res = log.append_batch_with_sync(stored_records, |file| {
                if any_view_change {
                    sync_workspace_wc_rev_nosync(repo, store, final_view_id);
                }
                if let Some(hook) = pre_sync.as_deref_mut()
                    && let Err(err) = hook(op_ids)
                {
                    pre_sync_err = Some(err);
                    return Err(std::io::Error::other("pre-sync hook failed"));
                }
                match syncfs_oplog_file(file) {
                    Ok(()) => Ok(()),
                    Err(errno)
                        if errno == rustix::io::Errno::NOSYS
                            || errno == rustix::io::Errno::PERM =>
                    {
                        syncfs_unsupported = true;
                        file.sync_data()
                    }
                    Err(errno) => Err(std::io::Error::from(errno)),
                }
            });
            if let Some(err) = pre_sync_err {
                return Err(err);
            }
            append_res?;
            if syncfs_unsupported && any_view_change {
                sync_workspace_wc_rev(repo, store, final_view_id);
            }
            Ok(!syncfs_unsupported)
        } else if any_view_change || pre_sync.is_some() {
            let ws_rev = if any_view_change {
                final_view_id
                    .and_then(|id| store.get(id).ok())
                    .and_then(|bytes| View::decode(&bytes).ok())
                    .and_then(|view| repo.workspace_working_copy(&view).ok().cloned())
            } else {
                None
            };
            let mut pre_sync_err: Option<CliError> = None;
            let append_res = log.append_batch_with_sync(stored_records, |file| {
                std::thread::scope(|scope| {
                    let oplog_handle = scope.spawn(|| file.sync_data());
                    let wc_rev_handle = ws_rev
                        .as_ref()
                        .map(|rev| scope.spawn(move || repo.write_wc_rev(rev)));
                    if let Some(hook) = pre_sync.as_deref_mut()
                        && let Err(err) = hook(op_ids)
                    {
                        pre_sync_err = Some(err);
                    }
                    if let Some(handle) = wc_rev_handle {
                        let _ = handle.join();
                    }
                    let oplog_res = match oplog_handle.join() {
                        Ok(res) => res,
                        Err(_) => Err(std::io::Error::other("oplog sync worker panicked")),
                    };
                    oplog_res?;
                    if pre_sync_err.is_some() {
                        return Err(std::io::Error::other("pre-sync hook failed"));
                    }
                    Ok(())
                })
            });
            if let Some(err) = pre_sync_err {
                return Err(err);
            }
            append_res?;
            Ok(false)
        } else {
            log.append_batch(stored_records)?;
            Ok(false)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = force_syncfs;
        log.append_batch(stored_records)?;
        if any_view_change {
            sync_workspace_wc_rev(repo, store, final_view_id);
        }
        if let Some(hook) = pre_sync {
            hook(op_ids)?;
        }
        Ok(false)
    }
}

/// Like [`crate::ops::record_batch`], optionally staging sibling metadata
/// before a coalesced Linux `syncfs(2)` barrier.
pub fn record_batch_coalesced(
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &crate::keys::Signer,
    ops: &[crate::ops::PendingOp<'_>],
    mut pre_sync: Option<&mut dyn FnMut() -> Result<(), CliError>>,
    force_syncfs: bool,
    checkpoint: crate::ops_checkpoint::CheckpointPolicy,
) -> Result<Vec<ObjectId>, CliError> {
    let has_hook = pre_sync.is_some();
    let mut wrapped = |_: &[ObjectId]| -> Result<(), CliError> {
        if let Some(hook) = pre_sync.as_deref_mut() {
            hook()?;
        }
        Ok(())
    };
    let hook: Option<PreSyncHook<'_>> = has_hook.then_some(&mut wrapped);
    let (ids, _) = crate::ops::record_batch_coalesced_with_op_ids(
        repo,
        idx,
        signer,
        ops,
        hook,
        force_syncfs,
        checkpoint,
    )?;
    Ok(ids)
}

#[cfg(test)]
mod batch_tests {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    use crate::ops::test_support::{fixture, init, revision, view};
    use crate::ops::{record_batch, PendingOp};
    use crate::CliError;

    #[test]
    fn record_batch_chains_snapshot_and_save_in_single_append() {
        let mut f = fixture();
        let init_rev = init(&mut f);
        let init_op_id = f.idx.ops()[0].op_id.clone();

        let snap_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"");
        let snap_view = view(&snap_rev, None);
        let described_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&init_rev),
            b"saved msg",
        );
        let next_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&described_rev),
            b"",
        );
        let save_view = view(&next_rev, Some(&described_rev));

        let batch = f.repo.store().batch();
        let snap_view_id = batch.put(&snap_view.encode().unwrap()).unwrap();
        batch.put(&save_view.encode().unwrap()).unwrap();
        batch.finish().unwrap();

        let save_created = [described_rev, next_rev];
        let ids = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &snap_view,
                    created: std::slice::from_ref(&snap_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &save_view,
                    created: &save_created,
                    second_input: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(f.idx.ops().len(), 3);
        assert_eq!(f.idx.ops()[1].op_type, op_type::SNAPSHOT);
        assert_eq!(f.idx.ops()[2].op_type, op_type::SAVE);
        assert_eq!(f.idx.ops()[2].input_view.as_ref(), Some(&snap_view_id));

        let snap_record = f.idx.operation(1).unwrap();
        let save_record = f.idx.operation(2).unwrap();
        assert_eq!(snap_record.previous, init_op_id.digest());
        assert_eq!(save_record.previous, ids[0].digest());

        let before_len = f.idx.ops().len();
        let bad_rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
        let bad_view = view(&bad_rev, None);
        let err = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &bad_view,
                    created: std::slice::from_ref(&bad_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &bad_view,
                    created: &[],
                    second_input: None,
                },
            ],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::Kernel(KernelError::InvalidParams(_))
        ));
        assert_eq!(f.idx.ops().len(), before_len);
    }
}
