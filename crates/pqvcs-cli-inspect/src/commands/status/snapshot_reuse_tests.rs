#![cfg(test)]

use std::cell::RefCell;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use super::{
    collect_status, collect_status_with_store, collect_status_with_store_and_view, scan, snapshot,
    status_json, status_read_only_with_repo, status_render, BridgeContext, Entry, KernelError,
    ObjectId, OpIndex, Repo, RunContext, ScanOverlayStore, StatusReport, Style, Warning, WcState,
};
use crate::ops::test_support::{fixture, init};

#[test]
fn snapshot_tree_handoff_reuses_view_change_and_trees_and_matches_uncached() {
    use pqvcs_kernel_test_support::CountingStore;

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

    // Non-colocated prepare retains CachedTrees only: no FlatEntries clone, no attr_summaries.
    pqvcs_cli_core::wc::state::FlatEntries::reset_from_wc_records_count();
    let (_, prepare_bridge) =
        crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();
    assert_eq!(
        pqvcs_cli_core::wc::state::FlatEntries::from_wc_records_count(),
        0,
        "non-colocated prepare must not clone FlatEntries"
    );
    let prepare_snap = prepare_bridge
        .snapshot_tree()
        .expect("prepare must retain SnapshotTreeState for CachedTrees reuse");
    assert!(prepare_snap.entries.is_none());
    assert!(prepare_snap.attr_summaries.is_empty());

    // Clean run via prepare_for_status populates SnapshotTreeState in BridgeContext
    // with directory-free entries and empty attr_summaries.
    let (report, mut cached_bridge) =
        crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let snapshot = cached_bridge
        .snapshot_tree()
        .expect("prepare_for_status must populate BridgeContext.snapshot_tree");
    assert!(snapshot.entries.is_some());
    assert!(snapshot.entries_directory_free);
    assert!(snapshot.attr_summaries.is_empty());
    let view_id = f.idx.current_view().unwrap().clone();
    assert_eq!(snapshot.view_id, view_id);
    let wc_rev = snapshot.view.default_working_copy().clone();
    let wc_tree = snapshot.working_copy.tree.clone();
    let expected_parent = snapshot.working_copy.parents.first().cloned();

    let counting = CountingStore::new(f.repo.store());
    let cached_status = collect_status_with_store(
        &f.repo,
        &counting,
        &f.idx,
        &report,
        &mut cached_bridge,
        Vec::new(),
    )
    .unwrap();

    let gets = counting.get_ids();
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
        gets, expected_gets,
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
        render_status_json(&cached_status),
        render_status_json(&cold_status),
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
    // Add a newly unportable path (>260 UTF-16 code units, with each component
    // <= 150 ASCII chars so it can be created on disk on Linux, macOS, and
    // Windows); prepare_for_status must skip Step 6's Warning::Portability
    // because collect_status reports it once.
    let key_store = pqvcs_keystore::KeyStore::file(std::env::temp_dir().join(format!(
        "ord-status-portability-keys-{}",
        std::process::id()
    )));
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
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
        render_status_json(&cached_status),
        render_status_json(&cold_status),
    );
}

fn render_status_json(status: &StatusReport) -> String {
    let mut buf = Vec::new();
    status_json::write_status_json(&mut buf, status).unwrap();
    String::from_utf8(buf).unwrap()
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
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    for d in 0..4u8 {
        std::fs::create_dir_all(f.repo.root().join(format!("dir{d}/sub"))).unwrap();
        std::fs::write(
            f.repo.root().join(format!("dir{d}/sub/f.txt")),
            format!("content-{d}\n"),
        )
        .unwrap();
    }
    let _ = crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();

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
        render_status_json(&ro_clean),
        render_status_json(&cold_clean),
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
        render_status_json(&ro_dirty),
        render_status_json(&cold_dirty),
    );
}

#[test]
fn clean_status_defers_flat_entries_and_matches_legacy_fallback() {
    use pqvcs_cli_core::wc::state::{PathState, WcRecord};

    let mut f = fixture();
    init(&mut f);
    let key_store = pqvcs_keystore::KeyStore::file(
        std::env::temp_dir().join(format!("ord-status-lazy-keys-{}", std::process::id())),
    );
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    std::fs::create_dir_all(f.repo.root().join("src")).unwrap();
    std::fs::write(f.repo.root().join("src/lib.rs"), b"pub fn ok() {}\n").unwrap();
    let _ = crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();

    // Verify resolve_status_snapshot does not eagerly materialize FlatEntries
    // when SnapshotTreeState is absent (cached clean path).
    let state = WcState::load(&f.repo).unwrap();
    assert!(
        state.has_extended_summary(),
        "scan must populate FLAG_EXTENDED_SUMMARY on wc-state"
    );
    assert!(!state.has_conflicts());
    assert!(!state.has_submodules());
    assert!(!state.has_unmaterialized());
    assert!(!state.has_pending());
    assert!(!state.may_have_portability_warnings(f.repo.root()));

    let mut bridge = BridgeContext::default();
    bridge.set_wc_state(state.clone());
    let resolved =
        snapshot::resolve_status_snapshot(&f.repo, f.repo.store(), &f.idx, None, None, &mut bridge)
            .unwrap();
    assert!(
        !resolved.current_entries.is_materialized(),
        "resolve_status_snapshot must defer FlatEntries materialization"
    );

    // Clean status with extended summary flags matches legacy fallback (without
    // FLAG_EXTENDED_SUMMARY) byte-for-byte.
    let report = scan::SnapshotReport::default();
    let mut fast_bridge = BridgeContext::default();
    fast_bridge.set_wc_state(state.clone());
    let fast_status =
        collect_status(&f.repo, &f.idx, &report, &mut fast_bridge, Vec::new()).unwrap();

    let mut legacy_state = state.clone();
    let base = legacy_state.base_tree.clone();
    legacy_state.set_base_tree(base, 0);
    assert!(!legacy_state.has_extended_summary());
    let mut legacy_bridge = BridgeContext::default();
    legacy_bridge.set_wc_state(legacy_state);
    let legacy_status =
        collect_status(&f.repo, &f.idx, &report, &mut legacy_bridge, Vec::new()).unwrap();

    assert_eq!(
        status_render::render_status_text(&fast_status, Style::plain()),
        status_render::render_status_text(&legacy_status, Style::plain()),
    );
    assert_eq!(
        render_status_json(&fast_status),
        render_status_json(&legacy_status),
    );

    // Legacy wc-state without FLAG_EXTENDED_SUMMARY still detects unmaterialized
    // and pending records via fallback scans.
    let mut legacy_flagged = state;
    let base = legacy_flagged.base_tree.clone();
    let sample_entry = legacy_flagged
        .records
        .iter()
        .next()
        .and_then(|(_, r)| r.state.entry_ref())
        .map(|(kind, target)| Entry {
            kind,
            target: target.clone(),
        })
        .unwrap();
    legacy_flagged.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: sample_entry.clone(),
                reason: b"not UTF-8".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    legacy_flagged.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: sample_entry.target,
                reason: b"in use".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    legacy_flagged.set_base_tree(base, 0);
    let mut fallback_bridge = BridgeContext::default();
    fallback_bridge.set_wc_state(legacy_flagged);
    let fallback_status =
        collect_status(&f.repo, &f.idx, &report, &mut fallback_bridge, Vec::new()).unwrap();
    assert_eq!(fallback_status.unmaterialized.len(), 1);
    assert_eq!(fallback_status.pending.len(), 1);
}

#[test]
fn colocated_status_no_snapshot_hits_ref_state_cache_and_falls_back_on_mutations() {
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::import::import;
    use pqvcs_cli_git::git::import::ref_state_cache::{
        ref_state_cache_hit_count, ref_state_cache_miss_count, reset_ref_state_cache_counts,
    };
    use pqvcs_cli_git::git::refs;

    fn run_git(root: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let mut f = fixture();
    let root = f.repo.root().to_path_buf();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root);

    run_git(&root, &["init", "-q", "-b", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    std::fs::write(root.join("file.txt"), b"initial\n").unwrap();
    run_git(&root, &["add", "file.txt"]);
    run_git(&root, &["commit", "-qm", "initial"]);
    for i in 0..20 {
        run_git(&root, &["branch", &format!("b-{i:02}")]);
    }

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let cache_before = std::fs::read(&cache_path).unwrap();

    let run_ro_status = |repo: &Repo, idx: &OpIndex| -> StatusReport {
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let mut scan = scan::scan_revision_with_store_for_status(repo, idx, &overlay).unwrap();
        let snapshot_tree = scan.take_snapshot_tree();
        let mut bridge = snapshot::read_only_bridge(scan.state, snapshot_tree);
        collect_status_with_store_and_view(
            repo,
            &overlay,
            idx,
            scan.changed.map(|(view, _)| view),
            None,
            &scan.report,
            &mut bridge,
            Vec::new(),
        )
        .unwrap()
    };

    // 1. Clean read-only status hits ref-state-cache with 0 loose-ref reads and does not mutate cache.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    refs::reset_read_state_count();
    let report = run_ro_status(&f.repo, &f.idx);
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(refs::read_state_count(), 0);
    assert_eq!(std::fs::read(&cache_path).unwrap(), cache_before);
    let rendered = status_render::render_status_text(&report, Style::plain());
    assert!(rendered.contains("main"), "expected HEAD main: {rendered}");

    // 2. Modifying a loose ref invalidates cache and falls back without mutating ref-state-cache.
    std::fs::write(root.join("file.txt"), b"second\n").unwrap();
    run_git(&root, &["add", "file.txt"]);
    run_git(&root, &["commit", "-qm", "second"]);
    reset_ref_state_cache_counts();
    refs::reset_read_state_count();
    let _ = run_ro_status(&f.repo, &f.idx);
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::read_state_count(), 1);
    assert_eq!(std::fs::read(&cache_path).unwrap(), cache_before);

    // Resync and settle.
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // 3. Deleting a loose ref invalidates cache and falls back.
    run_git(&root, &["branch", "-D", "b-00"]);
    reset_ref_state_cache_counts();
    refs::reset_read_state_count();
    let _ = run_ro_status(&f.repo, &f.idx);
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::read_state_count(), 1);

    import(&f.repo, &mut f.idx, &f.device).unwrap();
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // 4. Packing refs invalidates cache and falls back.
    run_git(&root, &["pack-refs", "--all"]);
    reset_ref_state_cache_counts();
    refs::reset_read_state_count();
    let _ = run_ro_status(&f.repo, &f.idx);
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::read_state_count(), 1);

    import(&f.repo, &mut f.idx, &f.device).unwrap();
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // 5. Moving HEAD invalidates cache, falls back, and observes new branch.
    run_git(&root, &["checkout", "-q", "b-01"]);
    reset_ref_state_cache_counts();
    refs::reset_read_state_count();
    let moved_report = run_ro_status(&f.repo, &f.idx);
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::read_state_count(), 1);
    let moved_rendered = status_render::render_status_text(&moved_report, Style::plain());
    assert!(
        moved_rendered.contains("b-01"),
        "expected moved HEAD b-01: {moved_rendered}"
    );
}

#[test]
fn status_read_only_with_repo_reuses_bridge_context_on_stale_config_cache() {
    use std::process::Command;

    use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::config as git_config;
    use pqvcs_cli_git::git::import::import;

    fn run_git(root: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pqvcs_cli_git::register_bridge_provider();

    let mut f = fixture();
    let root = f.repo.root().to_path_buf();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root);

    run_git(&root, &["init", "-q", "-b", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    std::fs::write(root.join("file.txt"), b"initial\n").unwrap();
    run_git(&root, &["add", "file.txt"]);
    run_git(&root, &["commit", "-qm", "initial"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let config_cache_path = f.repo.dir().join("git").join("config-cache");
    assert!(
        config_cache_path.exists(),
        "import should warm .ord/git/config-cache"
    );
    let cache_before = std::fs::read(&config_cache_path).unwrap();
    let ctx = RunContext::without_directory(crate::term::Presentation::plain());

    let run_status = |repo: &Repo| -> (String, String) {
        let mut rendered = None;
        status_read_only_with_repo(repo, &ctx, None, |report| {
            rendered = Some((
                status_render::render_status_text(report, Style::plain()),
                render_status_json(report),
            ));
            Ok(())
        })
        .unwrap();
        rendered.expect("status_read_only_with_repo must emit a report")
    };

    // 1. Warm config-cache: zero uncached Git config reads and cache unchanged.
    git_config::reset_read_uncached_count();
    let (warm_text, warm_json) = run_status(&f.repo);
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "warm config-cache should perform 0 uncached Git config reads"
    );
    assert_eq!(std::fs::read(&config_cache_path).unwrap(), cache_before);
    assert!(
        warm_text.contains("main"),
        "expected HEAD main: {warm_text}"
    );

    // 2. Make .ord/git/config-cache stale by mutating .git/config.
    //    Read-only status must probe Git config only once (shared via BridgeContext)
    //    and best-effort refresh config-cache when writable.
    run_git(&root, &["config", "user.name", "Stale Cache Test User"]);
    git_config::reset_read_uncached_count();
    let (stale_text, stale_json) = run_status(&f.repo);
    assert_eq!(
        git_config::read_uncached_count(),
        1,
        "stale config-cache should probe Git config at most once across scan and observe_git"
    );
    let cache_after = std::fs::read(&config_cache_path).unwrap();
    assert_ne!(
        cache_after, cache_before,
        "read-only status should best-effort refresh stale .ord/git/config-cache when writable"
    );
    assert_eq!(stale_text, warm_text);
    assert_eq!(stale_json, warm_json);

    // 3. Subsequent read-only status hits the refreshed config-cache with 0 probes.
    git_config::reset_read_uncached_count();
    let (refreshed_text, refreshed_json) = run_status(&f.repo);
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "refreshed config-cache should perform 0 uncached Git config reads"
    );
    assert_eq!(std::fs::read(&config_cache_path).unwrap(), cache_after);
    assert_eq!(refreshed_text, warm_text);
    assert_eq!(refreshed_json, warm_json);
}
