#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::net::UnixListener;

use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::checkout::{checkout_with_state, execute_transaction, load_flat, CheckoutTx};
use crate::wc::scan::scan_revision;
use crate::wc::state::{Entry, WcState};
use crate::wc::test_support::{
    current_tree, file, record_restore, root, setup, snap_changed as snap, write,
};

fn bind_socket(f: &Fixture, rel: &str) -> UnixListener {
    let path = root(f).join(rel);
    if path.exists() {
        fs::remove_file(&path).unwrap();
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    UnixListener::bind(&path).unwrap()
}

fn scanned_tree_entries(f: &Fixture, rev_id: &ObjectId) -> (ObjectId, BTreeMap<Vec<u8>, Entry>) {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev_id).unwrap()).unwrap();
    let flat = load_flat(store, &change.tree).unwrap().1;
    (change.tree, flat)
}

#[test]
fn normal_checkout_with_left_added_entry_clears_base_tree_and_scan_detects_deletion() {
    let mut f = setup();
    write(&f, "keep.txt", b"keep");
    assert!(snap(&mut f));

    let added_entry = file(&f, b"added-in-to");
    let target_map = with(current_flat(&f), "added.txt", Some(added_entry));
    let to = tree_of(&f, &target_map);

    let sock = bind_socket(&f, "added.txt");
    let from = record_restore(&mut f, &to);
    let (report, next, _) =
        checkout_with_state(&f.repo, &mut f.idx, &f.device, &from, &to, None, None).unwrap();

    assert_eq!(report.left, vec![b"added.txt".to_vec()], "{report:?}");
    assert_eq!(next.base_tree, None, "left added path must clear base_tree");
    assert!(
        !next.can_derive_flat_entries(&to),
        "can_derive_flat_entries must be false before subsequent scan"
    );
    let on_disk = WcState::load(&f.repo).unwrap();
    assert_eq!(on_disk.base_tree, None);
    assert!(!on_disk.can_derive_flat_entries(&to));

    drop(sock);
    fs::remove_file(root(&f).join("added.txt")).unwrap();

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let (_, new_rev) = scan
        .changed
        .expect("scan must detect deletion of left added path against `to`");
    let (new_tree, flat) = scanned_tree_entries(&f, &new_rev);
    assert!(
        !flat.contains_key(b"added.txt".as_slice()),
        "added.txt must be deleted in scanned tree: {flat:?}"
    );
    assert_eq!(
        read_file(f.repo.store(), &flat[b"keep.txt".as_slice()].target).unwrap(),
        b"keep"
    );
    assert_eq!(scan.state.base_tree.as_ref(), Some(&new_tree));
}

#[test]
fn normal_checkout_with_left_modified_entry_clears_base_tree_and_scan_detects_drift() {
    let mut f = setup();
    write(&f, "keep.txt", b"keep");
    write(&f, "mod.txt", b"v1");
    assert!(snap(&mut f));

    let target_map = with(current_flat(&f), "mod.txt", Some(file(&f, b"v2")));
    let to = tree_of(&f, &target_map);

    let sock = bind_socket(&f, "mod.txt");
    let from = record_restore(&mut f, &to);
    let (report, next, _) =
        checkout_with_state(&f.repo, &mut f.idx, &f.device, &from, &to, None, None).unwrap();

    assert_eq!(report.left, vec![b"mod.txt".to_vec()], "{report:?}");
    assert_eq!(
        next.base_tree, None,
        "left modified path must clear base_tree"
    );
    assert!(
        !next.can_derive_flat_entries(&to),
        "can_derive_flat_entries must be false before subsequent scan"
    );

    // Replace the special file with the stale `from`-tree bytes (`v1`).
    // Without clearing `base_tree`, `OldTree::State` would match the stale
    // `Normal(v1)` record and hide the drift from `to` (`v2`).
    drop(sock);
    fs::remove_file(root(&f).join("mod.txt")).unwrap();
    write(&f, "mod.txt", b"v1");

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let (_, new_rev) = scan
        .changed
        .expect("scan must detect drift on left modified path against `to`");
    let (new_tree, flat) = scanned_tree_entries(&f, &new_rev);
    assert_eq!(
        read_file(f.repo.store(), &flat[b"mod.txt".as_slice()].target).unwrap(),
        b"v1"
    );
    assert_eq!(scan.state.base_tree.as_ref(), Some(&new_tree));
}

#[test]
fn normal_checkout_with_left_deleted_entry_clears_base_tree_and_scan_detects_leftover() {
    let mut f = setup();
    write(&f, "keep.txt", b"keep");
    write(&f, "del.txt", b"v1");
    assert!(snap(&mut f));

    let target_map = with(current_flat(&f), "del.txt", None);
    let to = tree_of(&f, &target_map);

    let sock = bind_socket(&f, "del.txt");
    let from = record_restore(&mut f, &to);
    let (report, next, _) =
        checkout_with_state(&f.repo, &mut f.idx, &f.device, &from, &to, None, None).unwrap();

    assert_eq!(report.left, vec![b"del.txt".to_vec()], "{report:?}");
    assert_eq!(
        next.base_tree, None,
        "left deleted path must clear base_tree"
    );
    assert!(
        !next.can_derive_flat_entries(&to),
        "can_derive_flat_entries must be false before subsequent scan"
    );

    // Replace the special file with the stale `from`-tree bytes (`v1`).
    // Without clearing `base_tree`, `OldTree::State` would retain `Normal(v1)`
    // and hide the leftover file that `to` deleted.
    drop(sock);
    fs::remove_file(root(&f).join("del.txt")).unwrap();
    write(&f, "del.txt", b"v1");

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let (_, new_rev) = scan
        .changed
        .expect("scan must detect leftover deleted path against `to`");
    let (new_tree, flat) = scanned_tree_entries(&f, &new_rev);
    assert_eq!(
        read_file(f.repo.store(), &flat[b"del.txt".as_slice()].target).unwrap(),
        b"v1"
    );
    assert_eq!(scan.state.base_tree.as_ref(), Some(&new_tree));
}

#[test]
fn coalesced_checkout_with_left_path_clears_base_tree() {
    let mut f = setup();
    write(&f, "keep.txt", b"keep");
    write(&f, "mod.txt", b"v1");
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let target_map = with(current_flat(&f), "mod.txt", Some(file(&f, b"v2")));
    let to = tree_of(&f, &target_map);

    let view_id = f.idx.current_view().unwrap().clone();
    let old_view = View::decode(&f.repo.store().get(&view_id).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![old_view.working_copy.clone()],
        tree: to.clone(),
        description: vec![],
        time: 0,
    };
    let new_wc = f.repo.store().put(&change.encode().unwrap()).unwrap();
    let new_view = View::new(new_wc.clone(), vec![]).unwrap();

    let sock = bind_socket(&f, "mod.txt");
    let tx_res = execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &new_view,
                created: std::slice::from_ref(&new_wc),
                second_input: None,
            }],
            batch: None,
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    drop(sock);

    assert_eq!(tx_res.report.left, vec![b"mod.txt".to_vec()]);
    let next = tx_res.wc_state.expect("tx should return updated WcState");
    assert_eq!(next.base_tree, None);
    assert!(!next.can_derive_flat_entries(&to));
}

#[test]
fn clean_normal_checkout_still_binds_base_tree() {
    let mut f = setup();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));

    let target_map = with(
        with(current_flat(&f), "a.txt", Some(file(&f, b"v2"))),
        "b.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &target_map);
    let from = record_restore(&mut f, &to);
    let (report, next, _) =
        checkout_with_state(&f.repo, &mut f.idx, &f.device, &from, &to, None, None).unwrap();

    assert!(report.left.is_empty(), "{report:?}");
    assert_eq!(next.base_tree.as_ref(), Some(&to));
    assert!(next.can_derive_flat_entries(&to));
}
