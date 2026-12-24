#![cfg(test)]

use std::cell::RefCell;

use pqvcs_kernel::store::ObjectStore;

use super::*;
use crate::ops::test_support::{fixture, init};

#[test]
fn snapshot_tree_handoff_reuses_view_change_and_trees_and_matches_uncached() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = fixture();
    init(&mut f);
    let key_store = pqvcs_keystore::KeyStore::file(
        std::env::temp_dir().join(format!("ord-status-handoff-keys-{}", std::process::id())),
    );
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    // Create nested files and an empty directory marker in the repository.
    std::fs::create_dir_all(f.repo.root().join("src/nested")).unwrap();
    std::fs::write(f.repo.root().join("src/nested/a.rs"), b"fn a() {}\n").unwrap();
    std::fs::write(f.repo.root().join("src/b.rs"), b"fn b() {}\n").unwrap();
    let _ = crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();

    // Clean run via prepare_for_status populates SnapshotTreeState in BridgeContext.
    let (report, mut cached_bridge) =
        crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let snapshot = cached_bridge
        .snapshot_tree()
        .expect("prepare_for_status must populate BridgeContext.snapshot_tree");
    let view_id = f.idx.current_view().unwrap().clone();
    assert_eq!(snapshot.view_id, view_id);
    let wc_rev = snapshot.view.working_copy.clone();
    let wc_tree = snapshot.working_copy.tree.clone();
    let expected_parent = snapshot.working_copy.parents.first().cloned();

    let counting = CountingStore {
        inner: f.repo.store(),
        gets: RefCell::new(Vec::new()),
    };
    let cached_status = collect_status_with_store(
        &f.repo,
        &counting,
        &f.idx,
        &report,
        &mut cached_bridge,
        Vec::new(),
    )
    .unwrap();

    let gets = counting.gets.borrow();
    assert!(
        !gets.contains(&view_id),
        "collect_status must not re-open View when cached in BridgeContext"
    );
    assert!(
        !gets.contains(&wc_rev),
        "collect_status must not re-open working-copy Change when cached in BridgeContext"
    );
    assert!(
        !gets.contains(&wc_tree),
        "collect_status must not re-open working-copy root Tree when cached in BridgeContext"
    );
    let expected_gets: Vec<ObjectId> = expected_parent.into_iter().collect();
    assert_eq!(
        *gets, expected_gets,
        "clean collect_status with cached SnapshotTreeState should only open parent Change (if any)"
    );

    // Compare byte-for-byte against uncached fallback (empty BridgeContext).
    let mut cold_bridge = BridgeContext::default();
    let cold_status =
        collect_status(&f.repo, &f.idx, &report, &mut cold_bridge, Vec::new()).unwrap();
    assert_eq!(
        status_render::render_status_text(&cached_status, Style::plain()),
        status_render::render_status_text(&cold_status, Style::plain()),
    );
    assert_eq!(
        status_json::render_status_json(&cached_status),
        status_json::render_status_json(&cold_status),
    );

    // Verify stale SnapshotTreeState (mismatched view_id) falls back cleanly.
    let (_, mut stale_bridge) =
        crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let mut stale_snapshot = stale_bridge.take_snapshot_tree().unwrap();
    stale_snapshot.view_id = ObjectId::of_encoded(f.repo.config().hash, b"stale-view");
    stale_bridge.set_snapshot_tree(stale_snapshot);
    let fallback_status =
        collect_status(&f.repo, &f.idx, &report, &mut stale_bridge, Vec::new()).unwrap();
    assert_eq!(
        status_render::render_status_text(&fallback_status, Style::plain()),
        status_render::render_status_text(&cold_status, Style::plain()),
    );
}

#[test]
fn status_skips_duplicate_portability_in_scan_and_reports_once_in_collect_status() {
    let mut f = fixture();
    init(&mut f);
    // Add a newly unportable reserved name; prepare_for_status must skip
    // Step 6's Warning::Portability because collect_status reports it once.
    let key_store = pqvcs_keystore::KeyStore::file(std::env::temp_dir().join(format!(
        "ord-status-portability-keys-{}",
        std::process::id()
    )));
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
    std::fs::write(f.repo.root().join("NUL"), b"reserved\n").unwrap();
    let (report, mut cached_bridge) =
        crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !matches!(w, Warning::Portability { .. })),
        "prepare_for_status must skip duplicate Warning::Portability during scan"
    );

    let cached_status =
        collect_status(&f.repo, &f.idx, &report, &mut cached_bridge, Vec::new()).unwrap();
    assert_eq!(cached_status.portability.len(), 1);
    assert_eq!(cached_status.portability[0].path, b"NUL");
    assert_eq!(cached_status.portability[0].reason, "reserved name");

    // Verify byte-identical text and JSON output vs uncached BridgeContext.
    let mut cold_bridge = BridgeContext::default();
    let cold_status =
        collect_status(&f.repo, &f.idx, &report, &mut cold_bridge, Vec::new()).unwrap();
    assert_eq!(
        status_render::render_status_text(&cached_status, Style::plain()),
        status_render::render_status_text(&cold_status, Style::plain()),
    );
    assert_eq!(
        status_json::render_status_json(&cached_status),
        status_json::render_status_json(&cold_status),
    );
}
