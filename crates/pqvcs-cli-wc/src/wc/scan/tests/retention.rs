use super::{
    scan_revision_with_store_and_rules_inner, Fixture, GitWcRules, RevisionScan, ScanTimestamp,
    Warning,
};
use crate::wc::portable::Problem;
use crate::wc::state::FlatEntries;
use crate::wc::test_support::{root, setup, snap_report as snap, write};
use crate::wc::tree::{SnapshotRetention, TreeAttrSummary};

fn scan_with_retention(
    f: &Fixture,
    check_portability: bool,
    retention: SnapshotRetention,
) -> RevisionScan {
    scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        f.repo.store(),
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        check_portability,
        retention,
        None,
    )
    .unwrap()
}

#[test]
fn retention_modes_skip_unrequested_clones_and_summaries() {
    let mut f = setup();
    write(&f, ".gitattributes", b"*.txt text\n");
    write(&f, "a/b.txt", b"beta");
    write(&f, "dir/Readme.md", b"readme");
    snap(&mut f);

    // 1. NONE on clean scan: zero FlatEntries clones, snapshot_tree is None.
    FlatEntries::reset_from_wc_records_count();
    let none_clean = scan_with_retention(&f, true, SnapshotRetention::NONE);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    assert!(none_clean.snapshot_tree.is_none());

    // 2. CACHED_TREES on clean scan: retains SnapshotTreeState with cached_trees only.
    FlatEntries::reset_from_wc_records_count();
    let cached_clean = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    let snap_cached = cached_clean
        .snapshot_tree
        .as_ref()
        .expect("CACHED_TREES must retain SnapshotTreeState");
    assert!(snap_cached.entries.is_none());
    assert!(snap_cached.entries_directory_free);
    assert!(snap_cached.attr_summaries.is_empty());

    // 3. FOR_STATUS on clean scan: retains entries with entries_directory_free = true,
    // skips attr_summaries.
    FlatEntries::reset_from_wc_records_count();
    let status_clean = scan_with_retention(&f, false, SnapshotRetention::FOR_STATUS);
    assert_eq!(FlatEntries::from_wc_records_count(), 1);
    let snap_status = status_clean
        .snapshot_tree
        .as_ref()
        .expect("FOR_STATUS must retain SnapshotTreeState");
    assert!(snap_status.entries_directory_free);
    assert!(snap_status.attr_summaries.is_empty());
    let status_entries = snap_status
        .entries
        .as_ref()
        .expect("FOR_STATUS must retain entries");
    assert_eq!(status_entries.len(), 3);
    let expected_old_summary = TreeAttrSummary::from_flat_entries(status_entries).unwrap();

    // 4. FOR_COLOCATED_EXPORT on clean scan: streams attr_summaries with zero FlatEntries clones.
    FlatEntries::reset_from_wc_records_count();
    let colocated_clean = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    let snap_colocated = colocated_clean
        .snapshot_tree
        .as_ref()
        .expect("FOR_COLOCATED_EXPORT must retain SnapshotTreeState");
    assert!(snap_colocated.entries.is_none());
    assert_eq!(snap_colocated.attr_summaries.len(), 1);
    assert_eq!(snap_colocated.attr_summaries[0].1, expected_old_summary);

    // 5. Single-file edit: CACHED_TREES and FOR_COLOCATED_EXPORT do zero FlatEntries clones.
    write(&f, "a/b.txt", b"beta-v2");
    FlatEntries::reset_from_wc_records_count();
    let cached_edit = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    assert!(cached_edit.changed.is_some());
    assert!(cached_edit
        .snapshot_tree
        .as_ref()
        .unwrap()
        .entries
        .is_none());
    assert!(cached_edit
        .snapshot_tree
        .as_ref()
        .unwrap()
        .attr_summaries
        .is_empty());

    FlatEntries::reset_from_wc_records_count();
    let colocated_edit = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    let snap_colocated_edit = colocated_edit.snapshot_tree.as_ref().unwrap();
    assert!(snap_colocated_edit.entries.is_none());
    assert_eq!(snap_colocated_edit.attr_summaries.len(), 2);

    // 6. Single-file addition with check_portability = true: runs incremental
    // portability checks and streams TreeAttrSummary without cloning FlatEntries.
    write(&f, "dir/extra.txt", b"extra");
    FlatEntries::reset_from_wc_records_count();
    let cached_add = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    assert_eq!(
        FlatEntries::from_wc_records_count(),
        0,
        "adding a file with check_portability = true must not clone FlatEntries"
    );
    assert!(cached_add.changed.is_some());

    // Verify FOR_STATUS produces identical portability warnings on the same addition.
    let status_add = scan_with_retention(&f, true, SnapshotRetention::FOR_STATUS);
    assert_eq!(cached_add.report.warnings, status_add.report.warnings);

    // Verify FOR_COLOCATED_EXPORT produces byte-identical TreeAttrSummary for the new tree.
    FlatEntries::reset_from_wc_records_count();
    let colocated_add = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    let status_add_entries = status_add
        .snapshot_tree
        .as_ref()
        .unwrap()
        .entries
        .as_ref()
        .unwrap();
    let expected_new_summary = TreeAttrSummary::from_flat_entries(status_add_entries).unwrap();
    let snap_colocated_add = colocated_add.snapshot_tree.as_ref().unwrap();
    assert_eq!(snap_colocated_add.attr_summaries.len(), 2);
    assert_eq!(snap_colocated_add.attr_summaries[0].1, expected_old_summary);
    assert_eq!(snap_colocated_add.attr_summaries[1].1, expected_new_summary);

    // 7. On case-sensitive filesystems, adding a case-clashing sibling detects
    // CaseClash without cloning FlatEntries (case-insensitive APFS/NTFS volumes
    // cannot hold both `dir/Readme.md` and `dir/readme.md` on disk simultaneously;
    // `portability_warnings_for_added_from_records` covers CaseClash in-memory on
    // all platforms).
    if !root(&f).join("dir/readme.md").exists() {
        write(&f, "dir/readme.md", b"clash");
        FlatEntries::reset_from_wc_records_count();
        let cached_clash = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
        assert_eq!(
            FlatEntries::from_wc_records_count(),
            0,
            "detecting CaseClash on addition must not clone FlatEntries"
        );
        assert!(
            cached_clash.report.warnings.iter().any(|w| matches!(
                w,
                Warning::Portability {
                    path,
                    problem: Problem::CaseClash,
                } if path == b"dir/readme.md"
            )),
            "expected CaseClash warning, got {:?}",
            cached_clash.report.warnings
        );
        let status_clash = scan_with_retention(&f, true, SnapshotRetention::FOR_STATUS);
        assert_eq!(cached_clash.report.warnings, status_clash.report.warnings);
    }
}

#[test]
#[ignore = "manual 10k-file scaling microbenchmark: run with --release -- --ignored --nocapture"]
fn scan_retention_10k_microbench() {
    use std::time::Instant;

    let mut f = setup();
    let dirs = 100usize;
    let files_per_dir = 100usize;
    for d in 0..dirs {
        let dir = root(&f).join(format!("pkg_{d:03}/src/nested"));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..files_per_dir {
            std::fs::write(dir.join(format!("mod_{i:03}.rs")), b"pub fn f() {}\n").unwrap();
        }
    }
    write(&f, ".gitattributes", b"*.rs text\n");
    snap(&mut f);

    let iters = 5usize;
    fn measure<F: FnMut()>(label: &str, iters: usize, mut run: F) -> f64 {
        let start = Instant::now();
        for _ in 0..iters {
            run();
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0 / (iters as f64);
        println!("{label}: {ms:.2} ms/scan");
        ms
    }

    // Baseline-equivalent (eager FlatEntries clone + TreeAttrSummary) vs CACHED_TREES / FOR_COLOCATED_EXPORT.
    let eager_clean = measure("clean (eager entries+summaries)", iters, || {
        let _ = scan_with_retention(
            &f,
            true,
            SnapshotRetention {
                cached_trees: true,
                entries: true,
                attr_summaries: true,
            },
        );
    });
    let cached_clean = measure("clean (CACHED_TREES)", iters, || {
        let _ = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    });
    let colocated_clean = measure("clean (FOR_COLOCATED_EXPORT)", iters, || {
        let _ = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
    });

    // Single-file edit
    write(
        &f,
        "pkg_050/src/nested/mod_042.rs",
        b"pub fn f() { /* edited */ }\n",
    );
    let eager_edit = measure("single-edit (eager entries+summaries)", iters, || {
        let _ = scan_with_retention(
            &f,
            true,
            SnapshotRetention {
                cached_trees: true,
                entries: true,
                attr_summaries: true,
            },
        );
    });
    let cached_edit = measure("single-edit (CACHED_TREES)", iters, || {
        let _ = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    });
    let colocated_edit = measure("single-edit (FOR_COLOCATED_EXPORT)", iters, || {
        let _ = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
    });

    // Single-file addition with check_portability = true
    write(&f, "pkg_050/src/nested/brand_new.rs", b"pub fn g() {}\n");
    let eager_add = measure("single-add (eager entries+summaries)", iters, || {
        let _ = scan_with_retention(
            &f,
            true,
            SnapshotRetention {
                cached_trees: true,
                entries: true,
                attr_summaries: true,
            },
        );
    });
    let cached_add = measure("single-add (CACHED_TREES + portability)", iters, || {
        let _ = scan_with_retention(&f, true, SnapshotRetention::CACHED_TREES);
    });
    let colocated_add = measure(
        "single-add (FOR_COLOCATED_EXPORT + portability)",
        iters,
        || {
            let _ = scan_with_retention(&f, true, SnapshotRetention::FOR_COLOCATED_EXPORT);
        },
    );

    println!(
        "speedups vs eager: clean={:.2}x (colocated={:.2}x), edit={:.2}x (colocated={:.2}x), add={:.2}x (colocated={:.2}x)",
        eager_clean / cached_clean,
        eager_clean / colocated_clean,
        eager_edit / cached_edit,
        eager_edit / colocated_edit,
        eager_add / cached_add,
        eager_add / colocated_add,
    );
}
