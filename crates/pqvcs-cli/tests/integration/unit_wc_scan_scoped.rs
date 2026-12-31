//! Public-API regression tests for scoped working-copy scans: preserving
//! `old_rev.time` and detecting `CliError::StaleWorkspace`.

use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::record;
use pqvcs_cli::wc::overlay::ScanOverlayStore;
use pqvcs_cli::wc::scan::{
    scan_revision_with_store_scoped, scan_revision_with_store_scoped_from_view,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::lib_fixture::{setup, snap_report as snap, write, Fixture};

fn current_change(f: &Fixture) -> (ObjectId, Change) {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    (view.working_copy, change)
}

#[test]
fn scoped_scan_preserves_old_rev_time_and_detects_stale_workspace() {
    let mut f = setup();
    write(&f, "a.txt", b"v1\n");
    write(&f, "sub/b.txt", b"b1\n");
    let _ = snap(&mut f);

    // Record a working-copy change with a distinctive historical timestamp so
    // `PreserveExisting` is distinguishable from `SystemClock.now()`.
    let fixed_time: u64 = 1_600_000_042;
    let (old_id, old_change) = current_change(&f);
    let stamped_change = Change {
        time: fixed_time,
        predecessors: vec![old_id],
        ..old_change
    };
    let stamped_id = f
        .repo
        .store()
        .put(&stamped_change.encode().unwrap())
        .unwrap();
    let stamped_view = View::new(stamped_id.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &stamped_view,
        std::slice::from_ref(&stamped_id),
        None,
    )
    .unwrap();
    f.repo.write_wc_rev(&stamped_id).unwrap();

    // Edit working copy without snapshotting so read-only overlay scans produce
    // an ephemeral Change.
    write(&f, "a.txt", b"v2\n");
    write(&f, "sub/b.txt", b"b2\n");

    let view_id = f.idx.current_view().unwrap().clone();
    let view = View::decode(&f.repo.store().get(&view_id).unwrap()).unwrap();

    // 1. Empty path_scope via `scan_revision_with_store_scoped` preserves `old_rev.time`.
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan_unscoped =
        scan_revision_with_store_scoped(&f.repo, &f.idx, &[], &[], &overlay).unwrap();
    let (_, rev_unscoped) = scan_unscoped.changed.expect("dirty working copy");
    let change_unscoped = Change::decode(&overlay.get(&rev_unscoped).unwrap()).unwrap();
    assert_eq!(change_unscoped.time, fixed_time);

    // 2. Empty path_scope via `scan_revision_with_store_scoped_from_view` preserves `old_rev.time`.
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan_from_view_unscoped = scan_revision_with_store_scoped_from_view(
        &f.repo,
        &f.idx,
        &view_id,
        &view,
        &[],
        &[],
        &overlay,
    )
    .unwrap();
    let (_, rev_from_view_unscoped) = scan_from_view_unscoped.changed.expect("dirty working copy");
    let change_from_view_unscoped =
        Change::decode(&overlay.get(&rev_from_view_unscoped).unwrap()).unwrap();
    assert_eq!(change_from_view_unscoped.time, fixed_time);

    // 3. Non-empty path_scope via `scan_revision_with_store_scoped_from_view` preserves `old_rev.time`.
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan_from_view_scoped = scan_revision_with_store_scoped_from_view(
        &f.repo,
        &f.idx,
        &view_id,
        &view,
        &[],
        &[b"sub/b.txt".to_vec()],
        &overlay,
    )
    .unwrap();
    let (_, rev_from_view_scoped) = scan_from_view_scoped.changed.expect("dirty scoped file");
    let change_from_view_scoped =
        Change::decode(&overlay.get(&rev_from_view_scoped).unwrap()).unwrap();
    assert_eq!(change_from_view_scoped.time, fixed_time);

    // 4. Stale `.ord/wc-rev` must fail with `CliError::StaleWorkspace` across
    //    both unscoped and scoped paths and both entry points.
    let stale_rev = ObjectId::of_encoded(f.repo.config().hash, b"stale-wc-rev");
    f.repo.write_wc_rev(&stale_rev).unwrap();

    for scope in [&[][..], &[b"sub/b.txt".to_vec()][..]] {
        let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
        let Err(err) = scan_revision_with_store_scoped(&f.repo, &f.idx, &[], scope, &overlay)
        else {
            panic!("stale workspace must fail for scan_revision_with_store_scoped");
        };
        assert!(
            matches!(err, CliError::StaleWorkspace { .. }),
            "expected StaleWorkspace for scope={scope:?}, got {err:?}"
        );

        let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
        let Err(err) = scan_revision_with_store_scoped_from_view(
            &f.repo,
            &f.idx,
            &view_id,
            &view,
            &[],
            scope,
            &overlay,
        ) else {
            panic!("stale workspace must fail for scan_revision_with_store_scoped_from_view");
        };
        assert!(
            matches!(err, CliError::StaleWorkspace { .. }),
            "expected StaleWorkspace for from_view scope={scope:?}, got {err:?}"
        );
    }
}
