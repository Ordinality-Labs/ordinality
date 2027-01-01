use std::cell::RefCell;
use std::fs;
use std::rc::Rc;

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
use crate::wc::checkout::marker_path;
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::state::WcState;
use crate::wc::test_support::{current_tree, file, read, setup, snap_changed as snap, write};

#[derive(Default)]
struct RecordingHooks {
    barrier1_staged: usize,
    barrier1_objects_published: usize,
    barrier1_marker_published: usize,
    barrier1_marker_discarded: usize,
    after_barrier1_used_syncfs: Option<bool>,
    before_oplog_sync_calls: usize,
    before_final_syncfs_calls: usize,
    on_final_syncfs_fallback_calls: usize,
    events: Rc<RefCell<Vec<&'static str>>>,
    expect_checkout_marker_before_git_marker: bool,
    extra_op: Option<(View, ObjectId)>,
}

impl CheckoutTxHooks for RecordingHooks {
    fn has_barrier1_work(&self) -> bool {
        true
    }

    fn stage_barrier1_marker_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.barrier1_staged += 1;
        self.events.borrow_mut().push("stage_marker");
        Ok(())
    }

    fn publish_barrier1_objects_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.barrier1_objects_published += 1;
        self.events.borrow_mut().push("publish_objects");
        Ok(())
    }

    fn publish_barrier1_marker_linux(&mut self, repo: &Repo) -> Result<(), CliError> {
        if self.expect_checkout_marker_before_git_marker {
            assert!(
                marker_path(repo).is_file(),
                ".ord/checkout-pending must be published before .ord/git/export-pending"
            );
        }
        self.barrier1_marker_published += 1;
        self.events.borrow_mut().push("publish_marker");
        Ok(())
    }

    fn discard_barrier1_marker_linux(&mut self) {
        self.barrier1_marker_discarded += 1;
        self.events.borrow_mut().push("discard_marker");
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

    fn on_final_syncfs_fallback(&mut self, _repo: &Repo) -> Result<(), CliError> {
        self.on_final_syncfs_fallback_calls += 1;
        Ok(())
    }
}

#[test]
fn coalesced_transaction_hooks_coalesce_barriers_and_preserve_primary_op_id() {
    // 1. Equal-tree (`skip_checkout: true`) path: two-phase Barrier 1 (2 syncfs)
    //    + Barrier 2 (1 syncfs), ExtraPendingOp appended, and CheckoutTxResult.op stays on SWITCH.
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

        let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let events_syncfs = Rc::clone(&events);
        let mut hooks = RecordingHooks {
            events: Rc::clone(&events),
            extra_op: Some((next_view.clone(), sync_id)),
            ..RecordingHooks::default()
        };

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
            0 => events_syncfs.borrow_mut().push("phase1_syncfs"),
            1 => events_syncfs.borrow_mut().push("phase2_syncfs"),
            other => panic!("unexpected Barrier 1 syncfs call {other}"),
        });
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
        assert_eq!(kernel_syncfs, 2, "expected 2 Barrier 1 two-phase syncfs");
        assert_eq!(oplog_syncfs, 1, "expected 1 Barrier 2 syncfs");
        assert_eq!(wc_syncfs, 0, "expected 0 checkout syncfs on skip_checkout");
        assert_eq!(
            *events.borrow(),
            vec![
                "stage_marker",
                "phase1_syncfs",
                "publish_objects",
                "phase2_syncfs",
                "publish_marker",
            ]
        );
        assert_eq!(hooks.barrier1_staged, 1);
        assert_eq!(hooks.barrier1_objects_published, 1);
        assert_eq!(hooks.barrier1_marker_published, 1);
        assert_eq!(hooks.barrier1_marker_discarded, 0);
        assert_eq!(hooks.after_barrier1_used_syncfs, Some(true));
        assert_eq!(hooks.before_oplog_sync_calls, 1);
        assert_eq!(hooks.before_final_syncfs_calls, 0);
        assert_eq!(hooks.on_final_syncfs_fallback_calls, 0);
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

    // 2. File-changing (`skip_checkout: false`) path: two-phase Barrier 1 (2 syncfs)
    //    + Barrier 2 (1 syncfs) + Barrier 3 (1 syncfs), and before_final_syncfs runs once.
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

        let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let events_syncfs = Rc::clone(&events);
        let checkout_marker = marker_path(&f.repo);
        let mut hooks = RecordingHooks {
            events: Rc::clone(&events),
            expect_checkout_marker_before_git_marker: true,
            ..RecordingHooks::default()
        };

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
            0 => {
                assert!(
                    !checkout_marker.exists(),
                    ".ord/checkout-pending must not exist before Phase 1 syncfs"
                );
                events_syncfs.borrow_mut().push("phase1_syncfs");
            }
            1 => {
                assert!(
                    !checkout_marker.exists(),
                    ".ord/checkout-pending must not exist before Phase 2 syncfs"
                );
                events_syncfs.borrow_mut().push("phase2_syncfs");
            }
            other => panic!("unexpected Barrier 1 syncfs call {other}"),
        });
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
        assert_eq!(kernel_syncfs, 2, "expected 2 Barrier 1 two-phase syncfs");
        assert_eq!(oplog_syncfs, 1, "expected 1 Barrier 2 syncfs");
        assert_eq!(wc_syncfs, 1, "expected 1 Barrier 3 syncfs");
        assert_eq!(
            *events.borrow(),
            vec![
                "stage_marker",
                "phase1_syncfs",
                "publish_objects",
                "phase2_syncfs",
                "publish_marker",
            ]
        );
        assert_eq!(hooks.barrier1_staged, 1);
        assert_eq!(hooks.barrier1_objects_published, 1);
        assert_eq!(hooks.barrier1_marker_published, 1);
        assert_eq!(hooks.barrier1_marker_discarded, 0);
        assert_eq!(hooks.after_barrier1_used_syncfs, Some(true));
        assert_eq!(hooks.before_oplog_sync_calls, 1);
        assert_eq!(hooks.before_final_syncfs_calls, 1);
        assert_eq!(hooks.on_final_syncfs_fallback_calls, 0);
        assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
    }
}

#[test]
fn checkout_marker_rename_error_in_phase2_discards_hook_marker() {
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

    let checkout_marker = marker_path(&f.repo);
    let checkout_marker_cb = checkout_marker.clone();
    pqvcs_kernel_store::fs::syncfs_hook::reset();
    pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| {
        if call_idx == 1 {
            // Create a directory at `.ord/checkout-pending` right before Phase 2
            // marker rename so renaming the regular temp file fails with EISDIR.
            fs::create_dir(&checkout_marker_cb).unwrap();
        }
    });

    let mut hooks = RecordingHooks::default();
    let err = execute_transaction_with_hooks(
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
            head_transition: None,
            skip_checkout: false,
        },
        &mut hooks,
    )
    .unwrap_err();
    let _ = pqvcs_kernel_store::fs::syncfs_hook::take_count();
    let _ = fs::remove_dir(&checkout_marker);

    assert!(matches!(err, CliError::Io { .. }));
    assert_eq!(hooks.barrier1_staged, 1);
    assert_eq!(hooks.barrier1_objects_published, 1);
    assert_eq!(hooks.barrier1_marker_published, 0);
    assert_eq!(hooks.barrier1_marker_discarded, 1);
    assert_eq!(hooks.after_barrier1_used_syncfs, None);
}

#[test]
fn hooks_handle_enosys_and_eperm_at_barrier1_phases_and_barrier3() {
    let errnos = [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ];

    for errno in errnos {
        // Barrier 1 Phase 1, Barrier 1 Phase 2, and Barrier 3 ENOSYS/EPERM.
        for failure_point in ["b1_phase1", "b1_phase2", "b3"] {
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

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            pqvcs_cli_core::oplog_syncfs_hook::reset();
            wc_syncfs_hook::reset();
            match failure_point {
                "b1_phase1" => pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(0, errno),
                "b1_phase2" => pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(1, errno),
                "b3" => wc_syncfs_hook::fail_on_call_errno(0, errno),
                _ => unreachable!(),
            }

            let mut hooks = RecordingHooks::default();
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

            let _ = pqvcs_kernel_store::fs::syncfs_hook::take_count();
            let _ = pqvcs_cli_core::oplog_syncfs_hook::take_count();
            let _ = wc_syncfs_hook::take_count();

            match failure_point {
                "b1_phase1" => {
                    assert_eq!(hooks.barrier1_objects_published, 0);
                    assert_eq!(hooks.barrier1_marker_published, 0);
                    assert_eq!(hooks.after_barrier1_used_syncfs, Some(false));
                    assert_eq!(hooks.on_final_syncfs_fallback_calls, 0);
                }
                "b1_phase2" => {
                    assert_eq!(hooks.barrier1_objects_published, 1);
                    assert_eq!(hooks.barrier1_marker_published, 0);
                    assert_eq!(hooks.after_barrier1_used_syncfs, Some(false));
                    assert_eq!(hooks.on_final_syncfs_fallback_calls, 0);
                }
                "b3" => {
                    assert_eq!(hooks.barrier1_objects_published, 1);
                    assert_eq!(hooks.barrier1_marker_published, 1);
                    assert_eq!(hooks.after_barrier1_used_syncfs, Some(true));
                    assert_eq!(hooks.before_final_syncfs_calls, 1);
                    assert_eq!(hooks.on_final_syncfs_fallback_calls, 1);
                }
                _ => unreachable!(),
            }
            assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
            assert!(!marker_path(&f.repo).exists());
        }
    }
}
