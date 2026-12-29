use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{create_prestaged_temp, execute_transaction, CheckoutTx};
use crate::wc::checkout::marker_path;
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::test_support::{current_tree, file, read, root, setup, snap_changed as snap, write};

#[test]
fn create_prestaged_temp_sets_expected_permissions_for_regular_and_executable_files() {
    let f = setup();
    let abs = root(&f).join("target.sh");
    let mut seq = 1u64;

    let regular =
        create_prestaged_temp(&abs, b"plain-data\n", false, "testnonce", &mut seq).unwrap();
    assert_eq!(fs::read(&regular).unwrap(), b"plain-data\n");
    let regular_mode = fs::metadata(&regular).unwrap().permissions().mode();
    assert_eq!(
        regular_mode & 0o111,
        0,
        "non-executable prestaged temp must not have execute bits set: {regular_mode:#o}"
    );

    let executable =
        create_prestaged_temp(&abs, b"#!/bin/sh\n", true, "testnonce", &mut seq).unwrap();
    assert_eq!(fs::read(&executable).unwrap(), b"#!/bin/sh\n");
    let exec_mode = fs::metadata(&executable).unwrap().permissions().mode();
    assert_ne!(
        exec_mode & 0o100,
        0,
        "executable prestaged temp must have owner execute bit set: {exec_mode:#o}"
    );
    assert_eq!(
        exec_mode & 0o111,
        (exec_mode & 0o444) >> 2,
        "executable prestaged temp must mirror read bits onto execute bits: {exec_mode:#o}"
    );
}

fn prepare_file_change_tx(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    batch: &pqvcs_kernel_store::FsStoreBatch<'_>,
    rel_path: &str,
    new_bytes: &[u8],
) -> (
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::history::View,
) {
    let from = current_tree(f);
    let mut map = current_flat(f);
    map = with(map, rel_path, Some(file(f, new_bytes)));
    let to = tree_of(f, &map);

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
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();
    (from, to, rev_id, next_view)
}

#[test]
fn finalize_coalesced_runs_syncfs_before_head_commit_and_marker_removal() {
    // 1. Success path: at the moment Barrier 3 syncfs_dir runs, `.ord/head`
    //    must still hold the prior head and `.ord/checkout-pending` must still
    //    exist; afterward `.ord/head` is committed, the marker is removed, and
    //    `.ord` metadata directory is flushed.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"target-branch".to_vec());
        assert_ne!(old_head, Some(next_head.clone()));

        let head_path = f.repo.workspace_dir().join("head");
        let old_head_bytes = fs::read(&head_path).ok();
        let marker = marker_path(&f.repo);
        let observed = Rc::new(RefCell::new(Vec::<(Option<Vec<u8>>, bool)>::new()));
        let observed_hook = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        pqvcs_cli_core::repo::dir_flush_log::take();
        wc_syncfs_hook::set_on_call(move |_| {
            let head_now = fs::read(&head_path).ok();
            let marker_present = marker.exists();
            observed_hook.borrow_mut().push((head_now, marker_present));
        });

        execute_transaction(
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
                    before: old_head.clone(),
                    next: next_head.clone(),
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        assert_eq!(wc_syncfs_hook::take_count(), 1);
        let snapshots = observed.borrow();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            snapshots[0].0, old_head_bytes,
            ".ord/head must not be committed before syncfs_dir"
        );
        assert!(
            snapshots[0].1,
            ".ord/checkout-pending must still exist when syncfs_dir runs"
        );
        assert_eq!(head::read(&f.repo).unwrap(), Some(next_head));
        assert!(!marker_path(&f.repo).exists());
        assert_eq!(read(&f, "sub/a.txt").unwrap(), b"v2");

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir should be recorded");
        let ws_pos = flushed
            .iter()
            .rposition(|p| p == f.repo.workspace_dir())
            .expect("workspace metadata dir should be flushed after head/marker commit");
        assert!(
            sub_pos < ws_pos,
            "surviving dir must be flushed before workspace metadata dir: {flushed:?}"
        );
    }

    // 2. Hard failure on Barrier 3 syncfs_dir: `.ord/head` must NOT be
    //    committed and `.ord/checkout-pending` must remain on disk for recovery.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"target-branch".to_vec());

        wc_syncfs_hook::reset();
        wc_syncfs_hook::fail_on_call(0);

        let err = execute_transaction(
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
                    before: old_head.clone(),
                    next: next_head,
                }),
                skip_checkout: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                pqvcs_cli_core::error::CliError::RecordedThenFailed { .. }
            ),
            "expected RecordedThenFailed on Barrier 3 syncfs failure, got {err:?}"
        );
        assert_eq!(wc_syncfs_hook::take_count(), 1);
        assert_eq!(
            head::read(&f.repo).unwrap(),
            old_head,
            ".ord/head must remain unchanged when syncfs_dir fails"
        );
        assert!(
            marker_path(&f.repo).exists(),
            ".ord/checkout-pending must remain on disk when syncfs_dir fails"
        );
    }
}

#[test]
fn finalize_coalesced_enosys_and_eperm_fallback_flushes_dirs_before_head_and_marker() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"fallback-branch".to_vec());

        let head_path = f.repo.workspace_dir().join("head");
        let old_head_bytes = fs::read(&head_path).ok();
        let marker = marker_path(&f.repo);
        let observed = Rc::new(RefCell::new(Vec::<(Option<Vec<u8>>, bool)>::new()));
        let observed_hook = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        wc_syncfs_hook::fail_on_call_errno(0, errno);
        wc_syncfs_hook::set_on_call(move |_| {
            let head_now = fs::read(&head_path).ok();
            let marker_present = marker.exists();
            observed_hook.borrow_mut().push((head_now, marker_present));
        });
        pqvcs_cli_core::repo::dir_flush_log::take();

        execute_transaction(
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
                    before: old_head.clone(),
                    next: next_head.clone(),
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        assert_eq!(wc_syncfs_hook::take_count(), 1);
        let snapshots = observed.borrow();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            snapshots[0].0, old_head_bytes,
            "errno {errno}: .ord/head must not commit before fallback dir flush"
        );
        assert!(
            snapshots[0].1,
            "errno {errno}: .ord/checkout-pending must exist before fallback dir flush"
        );

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir must be flushed via fallback");
        let ws_pos = flushed
            .iter()
            .rposition(|p| p == f.repo.workspace_dir())
            .expect("workspace metadata dir must be flushed after head/marker commit");
        assert!(
            sub_pos < ws_pos,
            "errno {errno}: surviving dirty dir must flush before workspace metadata dir: {flushed:?}"
        );
        assert_eq!(head::read(&f.repo).unwrap(), Some(next_head));
        assert!(!marker_path(&f.repo).exists());
        assert_eq!(read(&f, "sub/a.txt").unwrap(), b"v2");
    }
}
