use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::{execute_transaction, CheckoutTx};
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::state::{self, staged_sync_hook, WcState};
use crate::wc::test_support::{current_tree, file, root, setup, snap_changed as snap, write};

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

fn has_wc_state_temp_files(ws_dir: &Path) -> bool {
    fs::read_dir(ws_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("wc-state.tmp-") || name.starts_with("wc-state.journal.tmp-")
        })
}

#[test]
fn finalize_coalesced_stages_wc_state_before_syncfs_and_cleans_up_on_failure() {
    // 1. Success path: temp file is staged before Barrier 3 syncfs_dir, target
    //    is not renamed until after syncfs_dir, sync_file() is NOT called on
    //    the Linux coalesced path, and a single flush_dir(workspace_dir) runs
    //    after commit.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let base_path = state::path(&f.repo);
        let prior_base = fs::read(&base_path).unwrap();

        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"staged-wc-branch".to_vec());

        let ws_dir = f.repo.workspace_dir().to_path_buf();
        let base_path_cb = base_path.clone();
        let observed = Rc::new(RefCell::new(Vec::<(bool, Vec<u8>)>::new()));
        let observed_cb = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        staged_sync_hook::reset();
        pqvcs_cli_core::repo::dir_flush_log::take();
        wc_syncfs_hook::set_on_call(move |_| {
            let temp_present = has_wc_state_temp_files(&ws_dir);
            let base_now = fs::read(&base_path_cb).unwrap();
            observed_cb.borrow_mut().push((temp_present, base_now));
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
                    before: old_head,
                    next: next_head,
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        assert_eq!(wc_syncfs_hook::take_count(), 1);
        assert!(
            staged_sync_hook::take_calls().is_empty(),
            "Linux coalesced syncfs path must not call StagedWcState::sync_file()"
        );
        let snaps = observed.borrow();
        assert_eq!(snaps.len(), 1);
        assert!(
            snaps[0].0,
            "wc-state temp file must be staged before Barrier 3 syncfs_dir"
        );
        assert_eq!(
            snaps[0].1, prior_base,
            ".ord/wc-state must not be renamed before Barrier 3 syncfs_dir"
        );
        assert!(
            !has_wc_state_temp_files(f.repo.workspace_dir()),
            "no wc-state temp files may remain after commit"
        );
        assert_ne!(fs::read(&base_path).unwrap(), prior_base);
        let loaded = WcState::load(&f.repo).unwrap();
        assert!(loaded.records.contains_key(b"sub/a.txt".as_slice()));

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir should be recorded");
        let ws_flushes_after_sub = flushed[sub_pos..]
            .iter()
            .filter(|p| p.as_path() == f.repo.workspace_dir())
            .count();
        assert_eq!(
            ws_flushes_after_sub, 1,
            "wc-state, head, and marker removal must share one flush_dir(workspace_dir): {flushed:?}"
        );
    }

    // 2. Hard failure on Barrier 3 syncfs_dir: staged temp file is cleaned up
    //    on Drop and `.ord/wc-state` remains unchanged.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let base_path = state::path(&f.repo);
        let prior_base = fs::read(&base_path).unwrap();

        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"failed-syncfs-branch".to_vec());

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
                    before: old_head,
                    next: next_head,
                }),
                skip_checkout: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            pqvcs_cli_core::error::CliError::RecordedThenFailed { .. }
        ));
        assert!(
            !has_wc_state_temp_files(f.repo.workspace_dir()),
            "staged wc-state temp file must be cleaned up on Drop when Barrier 3 fails"
        );
        assert_eq!(
            fs::read(&base_path).unwrap(),
            prior_base,
            ".ord/wc-state must remain unchanged when Barrier 3 fails"
        );
    }
}

#[test]
fn finalize_coalesced_fallback_syncs_wc_state_before_commit_and_flush_dir() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let base_path = state::path(&f.repo);
        let prior_base = fs::read(&base_path).unwrap();

        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"fallback-wc-branch".to_vec());

        let base_path_cb = base_path.clone();
        let ws_dir_cb = f.repo.workspace_dir().to_path_buf();
        let sub_dir_cb = root(&f).join("sub");
        let observed = Rc::new(RefCell::new(Vec::<(Vec<u8>, bool)>::new()));
        let observed_cb = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        wc_syncfs_hook::fail_on_call_errno(0, errno);
        staged_sync_hook::reset();
        staged_sync_hook::set_on_call(move |_| {
            let base_now = fs::read(&base_path_cb).unwrap();
            let flushed_so_far = pqvcs_cli_core::repo::dir_flush_log::take();
            let ws_already_flushed_after_sub = flushed_so_far
                .iter()
                .position(|p| p == &sub_dir_cb)
                .is_some_and(|pos| {
                    flushed_so_far[pos..]
                        .iter()
                        .any(|p| p.as_path() == ws_dir_cb.as_path())
                });
            for dir in &flushed_so_far {
                pqvcs_cli_core::repo::dir_flush_log::record(dir);
            }
            observed_cb
                .borrow_mut()
                .push((base_now, ws_already_flushed_after_sub));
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
                    before: old_head,
                    next: next_head,
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        let sync_calls = staged_sync_hook::take_calls();
        staged_sync_hook::reset();
        assert_eq!(
            sync_calls,
            vec![base_path.clone()],
            "errno {errno}: fallback must call sync_file() on staged wc-state"
        );
        let snaps = observed.borrow();
        assert_eq!(snaps.len(), 1);
        assert_eq!(
            snaps[0].0, prior_base,
            "errno {errno}: sync_file() must run before commit_nosync()"
        );
        assert!(
            !snaps[0].1,
            "errno {errno}: sync_file() must run before flush_dir(workspace_dir)"
        );

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir must be flushed via fallback");
        let ws_flushes_after_sub = flushed[sub_pos..]
            .iter()
            .filter(|p| p.as_path() == f.repo.workspace_dir())
            .count();
        assert_eq!(
            ws_flushes_after_sub, 1,
            "errno {errno}: fallback must share one flush_dir(workspace_dir): {flushed:?}"
        );
        assert_ne!(fs::read(&base_path).unwrap(), prior_base);
        assert!(!has_wc_state_temp_files(f.repo.workspace_dir()));
    }
}
