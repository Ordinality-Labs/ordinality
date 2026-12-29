use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
use pqvcs_cli_core::ops::{OpIndex, PendingOp};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{execute_transaction_with_hooks, CheckoutTx, CheckoutTxHooks, ExtraPendingOp};
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::state::WcState;
use crate::wc::test_support::{current_tree, file, read, setup, snap_changed as snap, write};

#[derive(Default)]
struct RecordingHooks {
    barrier1_published: usize,
    barrier1_fallback_flushed: usize,
    after_barrier1_used_syncfs: Option<bool>,
    before_oplog_sync_calls: usize,
    before_final_syncfs_calls: usize,
    extra_op: Option<(View, ObjectId)>,
}

impl CheckoutTxHooks for RecordingHooks {
    fn has_barrier1_work(&self) -> bool {
        true
    }

    fn publish_barrier1_nosync(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.barrier1_published += 1;
        Ok(())
    }

    fn after_barrier1_linux(&mut self, _repo: &Repo, used_syncfs: bool) -> Result<(), CliError> {
        self.after_barrier1_used_syncfs = Some(used_syncfs);
        Ok(())
    }

    fn before_oplog_commit_without_checkout(
        &mut self,
        _repo: &Repo,
        _idx: &mut OpIndex,
    ) -> Result<Option<ExtraPendingOp>, CliError> {
        Ok(self.extra_op.take().map(|(view, sync_id)| ExtraPendingOp {
            op_type: op_type::GIT_EXPORT,
            view,
            created: vec![sync_id],
            second_input: None,
        }))
    }

    fn flush_barrier1_fallback(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.barrier1_fallback_flushed += 1;
        Ok(())
    }

    fn before_oplog_sync(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.before_oplog_sync_calls += 1;
        Ok(())
    }

    fn before_final_syncfs(
        &mut self,
        _repo: &Repo,
        _idx: &mut OpIndex,
        _wc_state: &WcState,
    ) -> Result<(), CliError> {
        self.before_final_syncfs_calls += 1;
        Ok(())
    }
}

/// Stages enough padding objects that the batch reaches
/// [`pqvcs_kernel_store::fs::LINUX_SYNCFS_THRESHOLD`], which is what selects
/// the coalesced `syncfs(2)` Barrier 1 path instead of targeted
/// `sync_data`/`sync_dir` flushing.
fn pad_to_syncfs_threshold(batch: &pqvcs_kernel_store::FsStoreBatch<'_>, tree: &ObjectId) {
    for i in 0..pqvcs_kernel_store::fs::LINUX_SYNCFS_THRESHOLD {
        let padding = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("hooks-test padding {i}").into_bytes(),
            time: SystemClock.now(),
        };
        batch.put(&padding.encode().unwrap()).unwrap();
    }
}

#[test]
fn coalesced_transaction_hooks_coalesce_barriers_and_preserve_primary_op_id() {
    // 1. Equal-tree (`skip_checkout: true`) path: 2 syncfs barriers total,
    //    ExtraPendingOp appended, and CheckoutTxResult.op stays on SWITCH.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let tree = current_tree(&f);
        let view_id = f.idx.current_view().unwrap().clone();
        let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
        let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
        let new_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev_wc],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let batch = f.repo.store().batch();
        let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
        let next_view = view
            .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
            .unwrap();
        batch.put(&next_view.encode().unwrap()).unwrap();
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let sync_id = batch.put(&sync.encode().unwrap()).unwrap();
        // Reaching [`LINUX_SYNCFS_THRESHOLD`] is what selects the coalesced
        // `syncfs(2)` Barrier 1 path; below it the batch flushes with targeted
        // `sync_data`/`sync_dir` and Barrier 1 uses the fully synced fallback.
        pad_to_syncfs_threshold(&batch, &tree);

        let mut hooks = RecordingHooks {
            extra_op: Some((next_view.clone(), sync_id)),
            ..RecordingHooks::default()
        };

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_cli_core::oplog_syncfs_hook::reset();
        wc_syncfs_hook::reset();

        let res = execute_transaction_with_hooks(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &tree,
                to: &tree,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: head::read(&f.repo).unwrap(),
                    next: LocalHead::Attached(b"b2".to_vec()),
                }),
                skip_checkout: true,
            },
            &mut hooks,
        )
        .unwrap();

        let kernel_syncfs = pqvcs_kernel_store::fs::syncfs_hook::take_count();
        let oplog_syncfs = pqvcs_cli_core::oplog_syncfs_hook::take_count();
        let wc_syncfs = wc_syncfs_hook::take_count();
        assert_eq!(kernel_syncfs, 1, "expected 1 Barrier 1 syncfs");
        assert_eq!(oplog_syncfs, 1, "expected 1 Barrier 2 syncfs");
        assert_eq!(wc_syncfs, 0, "expected 0 checkout syncfs on skip_checkout");
        assert_eq!(hooks.barrier1_published, 1);
        assert_eq!(hooks.barrier1_fallback_flushed, 0);
        assert_eq!(hooks.after_barrier1_used_syncfs, Some(true));
        assert_eq!(hooks.before_oplog_sync_calls, 1);
        assert_eq!(hooks.before_final_syncfs_calls, 0);
        assert_eq!(res.op_ids.len(), 2);
        assert_eq!(
            res.op, res.op_ids[0],
            "primary op must be SWITCH, not appended GIT_EXPORT"
        );
        assert_eq!(
            head::read(&f.repo).unwrap(),
            Some(LocalHead::Attached(b"b2".to_vec()))
        );
    }

    // 2. File-changing (`skip_checkout: false`) path: 3 syncfs barriers total,
    //    and before_final_syncfs runs once before Barrier 3.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "a.txt", Some(file(&f, b"v2")));
        let to = tree_of(&f, &map);

        let view_id = f.idx.current_view().unwrap().clone();
        let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
        let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
        let new_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev_wc],
            predecessors: Vec::new(),
            tree: to.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let batch = f.repo.store().batch();
        let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
        let next_view = view
            .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
            .unwrap();
        batch.put(&next_view.encode().unwrap()).unwrap();
        pad_to_syncfs_threshold(&batch, &to);

        let mut hooks = RecordingHooks::default();

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_cli_core::oplog_syncfs_hook::reset();
        wc_syncfs_hook::reset();

        execute_transaction_with_hooks(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: head::read(&f.repo).unwrap(),
                    next: LocalHead::Attached(b"main".to_vec()),
                }),
                skip_checkout: false,
            },
            &mut hooks,
        )
        .unwrap();

        let kernel_syncfs = pqvcs_kernel_store::fs::syncfs_hook::take_count();
        let oplog_syncfs = pqvcs_cli_core::oplog_syncfs_hook::take_count();
        let wc_syncfs = wc_syncfs_hook::take_count();
        assert_eq!(kernel_syncfs, 1, "expected 1 Barrier 1 syncfs");
        assert_eq!(oplog_syncfs, 1, "expected 1 Barrier 2 syncfs");
        assert_eq!(wc_syncfs, 1, "expected 1 Barrier 3 syncfs");
        assert_eq!(hooks.barrier1_published, 1);
        assert_eq!(hooks.barrier1_fallback_flushed, 0);
        assert_eq!(hooks.after_barrier1_used_syncfs, Some(true));
        assert_eq!(hooks.before_oplog_sync_calls, 1);
        assert_eq!(hooks.before_final_syncfs_calls, 1);
        assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
    }

    // 3. File-changing path with a batch below `LINUX_SYNCFS_THRESHOLD`: the
    //    batch flushes with targeted `sync_data`/`sync_dir`, so Barrier 1 must
    //    publish the hooked Git export through `flush_barrier1_fallback`
    //    (fully synced) instead of the `syncfs(2)` coalescing hooks, and the
    //    transaction must still complete with the same Barrier 2/3 barriers.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "a.txt", Some(file(&f, b"v2")));
        let to = tree_of(&f, &map);

        let view_id = f.idx.current_view().unwrap().clone();
        let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
        let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
        let new_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev_wc],
            predecessors: Vec::new(),
            tree: to.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let batch = f.repo.store().batch();
        let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
        let next_view = view
            .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
            .unwrap();
        batch.put(&next_view.encode().unwrap()).unwrap();

        let mut hooks = RecordingHooks::default();

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_cli_core::oplog_syncfs_hook::reset();
        wc_syncfs_hook::reset();

        execute_transaction_with_hooks(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: head::read(&f.repo).unwrap(),
                    next: LocalHead::Attached(b"main".to_vec()),
                }),
                skip_checkout: false,
            },
            &mut hooks,
        )
        .unwrap();

        let kernel_syncfs = pqvcs_kernel_store::fs::syncfs_hook::take_count();
        let oplog_syncfs = pqvcs_cli_core::oplog_syncfs_hook::take_count();
        let wc_syncfs = wc_syncfs_hook::take_count();
        assert_eq!(
            kernel_syncfs, 0,
            "a batch below the syncfs threshold must not emit a Barrier 1 syncfs"
        );
        assert_eq!(oplog_syncfs, 1, "expected 1 Barrier 2 syncfs");
        assert_eq!(wc_syncfs, 1, "expected 1 Barrier 3 syncfs");
        assert_eq!(
            hooks.barrier1_published, 0,
            "publish_barrier1_nosync must not run when the batch skips syncfs"
        );
        assert_eq!(
            hooks.barrier1_fallback_flushed, 1,
            "Barrier 1 must publish and flush hooked artifacts through the fallback"
        );
        assert_eq!(hooks.after_barrier1_used_syncfs, None);
        assert_eq!(hooks.before_oplog_sync_calls, 1);
        assert_eq!(hooks.before_final_syncfs_calls, 1);
        assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
        assert!(
            !f.repo.workspace_dir().join("checkout-pending").exists(),
            "checkout marker must be removed after a successful transaction"
        );
    }
}
