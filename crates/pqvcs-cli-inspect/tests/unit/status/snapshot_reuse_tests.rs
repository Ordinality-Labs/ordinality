#![allow(unused_imports)]
use pqvcs_cli_engine::commands::{
    open_index_read_only, prepare, prepare_for_status, BridgeContext, RunContext,
};
use pqvcs_cli_inspect::commands::status::{
    collect_status, collect_status_with_store, collect_status_with_store_and_view, snapshot,
    status_json, status_render,
};
use std::cell::RefCell;

use clap::Args;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::portable::portability_warnings;
use pqvcs_cli_engine::wc::conflict;
use pqvcs_cli_engine::wc::overlay::ScanOverlayStore;
use pqvcs_cli_engine::wc::scan::{self, Warning};
use pqvcs_cli_engine::wc::state::{Entry, PathState, WcState};
use pqvcs_cli_engine::wc::tree::{TreeCache, TreeDiffEntry};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, FoundGitConfig, GitConfig};
use pqvcs_cli_git::git::refs::{self, GitState};
use pqvcs_cli_git::git::{index, submodule, MAX_EXPORT_MARKER_BYTES};
use pqvcs_cli_git::{git::lfs, BridgeContextGitExt};
use pqvcs_cli_runtime::term::{Style, CHANGE_PREFIX, HEX_PREFIX, MIN_UNIQUE_PREFIX};
use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io::Write;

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
    let verified =
        pqvcs_cli_core::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    // Create nested files and an empty directory marker in the repository.
    std::fs::create_dir_all(f.repo.root().join("src/nested")).unwrap();
    std::fs::write(f.repo.root().join("src/nested/a.rs"), b"fn a() {}\n").unwrap();
    std::fs::write(f.repo.root().join("src/b.rs"), b"fn b() {}\n").unwrap();
    let _ = pqvcs_cli_engine::commands::prepare(&f.repo, &mut f.idx, &f.device, &verified, &[])
        .unwrap();

    // Clean run via prepare_for_status populates SnapshotTreeState in BridgeContext.
    let (report, mut cached_bridge) =
        pqvcs_cli_engine::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified)
            .unwrap();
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
        pqvcs_cli_engine::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified)
            .unwrap();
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
    // Add a newly unportable path (>260 UTF-16 code units, with each component
    // <= 150 ASCII chars so it can be created on disk on Linux, macOS, and
    // Windows); prepare_for_status must skip Step 6's Warning::Portability
    // because collect_status reports it once.
    let key_store = pqvcs_keystore::KeyStore::file(std::env::temp_dir().join(format!(
        "ord-status-portability-keys-{}",
        std::process::id()
    )));
    let verified =
        pqvcs_cli_core::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
    let base_units = f
        .repo
        .root()
        .join("x")
        .to_str()
        .unwrap()
        .encode_utf16()
        .count()
        .saturating_sub(1);
    let mut remaining = 261usize.saturating_sub(base_units).max(1);
    let mut parts = Vec::new();
    while remaining > 150 {
        parts.push("d".repeat(80));
        remaining = remaining.saturating_sub(81);
    }
    parts.push("a".repeat(remaining.max(1)));
    let rel_path = parts.join("/");
    let mut disk_path = f.repo.root().to_path_buf();
    for part in &parts {
        disk_path.push(part);
    }
    if let Some(parent) = disk_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&disk_path, b"long\n").unwrap();
    let (report, mut cached_bridge) =
        pqvcs_cli_engine::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified)
            .unwrap();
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
    assert_eq!(cached_status.portability[0].path, rel_path.as_bytes());
    assert_eq!(cached_status.portability[0].reason, "path too long");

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

#[test]
fn status_read_only_reuses_snapshot_tree_and_wc_state_on_clean_and_dirty_repos() {
    struct TreeCountingStore<'a> {
        inner: &'a dyn ObjectStore,
        tree_gets: RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for TreeCountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            let bytes = self.inner.get(id)?;
            if pqvcs_kernel::history::Tree::decode(&bytes).is_ok() {
                self.tree_gets.borrow_mut().push(id.clone());
            }
            Ok(bytes)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = fixture();
    init(&mut f);
    let key_store = pqvcs_keystore::KeyStore::file(
        std::env::temp_dir().join(format!("ord-status-ro-reuse-keys-{}", std::process::id())),
    );
    let verified =
        pqvcs_cli_core::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    for d in 0..4u8 {
        std::fs::create_dir_all(f.repo.root().join(format!("dir{d}/sub"))).unwrap();
        std::fs::write(
            f.repo.root().join(format!("dir{d}/sub/f.txt")),
            format!("content-{d}\n"),
        )
        .unwrap();
    }
    let _ = prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();

    // 1. Clean read-only status: zero Tree decodes across scan + collect_status.
    let clean_counting = TreeCountingStore {
        inner: f.repo.store(),
        tree_gets: RefCell::new(Vec::new()),
    };
    let clean_overlay = ScanOverlayStore::new(&clean_counting, f.repo.config().hash);
    let mut clean_scan =
        scan::scan_revision_with_store_for_status(&f.repo, &f.idx, &clean_overlay).unwrap();
    let clean_snapshot_tree = clean_scan.take_snapshot_tree();
    assert!(
        clean_snapshot_tree.is_some(),
        "scan_revision_with_store_for_status must retain SnapshotTreeState"
    );
    let mut ro_bridge = snapshot::read_only_bridge(clean_scan.state.clone(), clean_snapshot_tree);
    let ro_clean = collect_status_with_store_and_view(
        &f.repo,
        &clean_overlay,
        &f.idx,
        clean_scan.changed.map(|(view, _)| view),
        None,
        &clean_scan.report,
        &mut ro_bridge,
        Vec::new(),
    )
    .unwrap();
    assert!(
        clean_counting.tree_gets.borrow().is_empty(),
        "clean read-only status must decode zero Tree objects, got {}",
        clean_counting.tree_gets.borrow().len()
    );

    let mut cold_bridge = BridgeContext::default();
    let cold_clean = collect_status(
        &f.repo,
        &f.idx,
        &clean_scan.report,
        &mut cold_bridge,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        status_render::render_status_text(&ro_clean, Style::plain()),
        status_render::render_status_text(&cold_clean, Style::plain()),
    );
    assert_eq!(
        status_json::render_status_json(&ro_clean),
        status_json::render_status_json(&cold_clean),
    );

    // 2. WcState-only fallback (no SnapshotTreeState) also decodes zero Trees on clean repo.
    let wc_only_counting = TreeCountingStore {
        inner: f.repo.store(),
        tree_gets: RefCell::new(Vec::new()),
    };
    let mut wc_only_bridge = BridgeContext::default();
    wc_only_bridge.set_wc_state(clean_scan.state);
    let wc_only_clean = collect_status_with_store(
        &f.repo,
        &wc_only_counting,
        &f.idx,
        &clean_scan.report,
        &mut wc_only_bridge,
        Vec::new(),
    )
    .unwrap();
    assert!(
        wc_only_counting.tree_gets.borrow().is_empty(),
        "clean status with synchronized WcState must decode zero Tree objects"
    );
    assert_eq!(
        status_render::render_status_text(&wc_only_clean, Style::plain()),
        status_render::render_status_text(&cold_clean, Style::plain()),
    );

    // 3. Dirty read-only status: view_override matches snapshot_tree without a second flatten.
    std::fs::write(f.repo.root().join("dir1/sub/f.txt"), b"modified-ro\n").unwrap();
    let dirty_counting = TreeCountingStore {
        inner: f.repo.store(),
        tree_gets: RefCell::new(Vec::new()),
    };
    let dirty_overlay = ScanOverlayStore::new(&dirty_counting, f.repo.config().hash);
    let mut dirty_scan =
        scan::scan_revision_with_store_for_status(&f.repo, &f.idx, &dirty_overlay).unwrap();
    assert!(dirty_scan.changed.is_some());
    let scan_tree_gets = dirty_counting.tree_gets.borrow().len();
    assert_eq!(
        scan_tree_gets, 3,
        "depth-2 dirty read-only scan should read only 3 ancestor trees"
    );
    let dirty_snapshot_tree = dirty_scan.take_snapshot_tree();
    let dirty_view = dirty_scan.changed.map(|(view, _)| view);
    let mut dirty_bridge = snapshot::read_only_bridge(dirty_scan.state, dirty_snapshot_tree);
    let ro_dirty = collect_status_with_store_and_view(
        &f.repo,
        &dirty_overlay,
        &f.idx,
        dirty_view.clone(),
        None,
        &dirty_scan.report,
        &mut dirty_bridge,
        Vec::new(),
    )
    .unwrap();
    let total_tree_gets = dirty_counting.tree_gets.borrow().len();
    assert!(
        total_tree_gets < 9,
        "dirty read-only status must avoid full second flatten (got {total_tree_gets} tree reads)"
    );

    let mut cold_dirty_bridge = BridgeContext::default();
    let cold_dirty = collect_status_with_store_and_view(
        &f.repo,
        &dirty_overlay,
        &f.idx,
        dirty_view,
        None,
        &dirty_scan.report,
        &mut cold_dirty_bridge,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        status_render::render_status_text(&ro_dirty, Style::plain()),
        status_render::render_status_text(&cold_dirty, Style::plain()),
    );
    assert_eq!(
        status_json::render_status_json(&ro_dirty),
        status_json::render_status_json(&cold_dirty),
    );
}
