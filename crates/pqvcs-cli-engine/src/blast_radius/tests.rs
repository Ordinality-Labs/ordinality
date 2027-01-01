//! Unit tests for shared blast-radius measurement, headroom calculation, and
//! read-only live diff telemetry.

use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::{
    format_remaining_ttl, measure_live_blast_radius, measure_tree_diff_blast_radius,
    BlastRadiusHeadroom, BlastRadiusMeasurement,
};
use crate::ops::test_support::{fixture, init};
use crate::prefs::BlastRadiusBudget;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store_for_status;

#[test]
fn headroom_and_exceeds_handle_bounded_unbounded_and_breached_caps() {
    let usage = BlastRadiusMeasurement {
        files: 3,
        lines: 50,
        bytes: 1_200,
    };

    // Unbounded budget: all headroom None, never exceeded.
    let unbounded = BlastRadiusBudget::default();
    assert!(!usage.exceeds(unbounded));
    assert_eq!(
        usage.headroom(unbounded),
        BlastRadiusHeadroom {
            files: None,
            lines: None,
            bytes: None,
        }
    );

    // Within caps (including exact boundary on files).
    let within = BlastRadiusBudget {
        max_files: Some(3),
        max_lines: Some(100),
        max_bytes: None,
    };
    assert!(!usage.exceeds(within));
    assert_eq!(
        usage.headroom(within),
        BlastRadiusHeadroom {
            files: Some(0),
            lines: Some(50),
            bytes: None,
        }
    );

    // Breached cap saturates headroom at 0 and sets exceeded = true.
    let breached = BlastRadiusBudget {
        max_files: Some(2),
        max_lines: Some(100),
        max_bytes: Some(500),
    };
    assert!(usage.exceeds(breached));
    assert_eq!(
        usage.headroom(breached),
        BlastRadiusHeadroom {
            files: Some(0),
            lines: Some(50),
            bytes: Some(0),
        }
    );
}

#[test]
fn format_remaining_ttl_handles_zero_subsecond_and_seconds() {
    assert_eq!(format_remaining_ttl(0), "0s");
    assert_eq!(format_remaining_ttl(500), "500ms");
    assert_eq!(format_remaining_ttl(50_000), "50s");
    assert_eq!(format_remaining_ttl(120_000), "2m");
    assert_eq!(format_remaining_ttl(3_600_000), "1h");
}

#[test]
fn live_blast_radius_matches_overlay_tree_diff_and_leaves_store_untouched() {
    let mut f = fixture();
    init(&mut f);

    // Clean working copy reports zero usage.
    assert_eq!(
        measure_live_blast_radius(&f.repo, &f.idx).unwrap(),
        BlastRadiusMeasurement::default()
    );

    // Modify one text file and one binary file.
    fs::write(f.repo.root().join("notes.txt"), "alpha\nbeta\ngamma\n").unwrap();
    fs::write(f.repo.root().join("blob.bin"), vec![0u8; 128]).unwrap();

    let ops_before = f.idx.ops().len();
    let live = measure_live_blast_radius(&f.repo, &f.idx).unwrap();
    assert_eq!(f.idx.ops().len(), ops_before);
    assert_eq!(live.files, 2);
    assert_eq!(live.lines, 3);
    assert!(live.bytes >= 128, "expected binary + patch bytes: {live:?}");

    // Direct tree-diff over ScanOverlayStore produces identical counts.
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan = scan_revision_with_store_for_status(&f.repo, &f.idx, &overlay).unwrap();
    let (new_view, _) = scan.changed.expect("expected dirty scan");
    let before_view = View::decode(&overlay.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let before_change = Change::decode(
        &overlay
            .get(f.repo.workspace_working_copy(&before_view).unwrap())
            .unwrap(),
    )
    .unwrap();
    let after_change = Change::decode(
        &overlay
            .get(f.repo.workspace_working_copy(&new_view).unwrap())
            .unwrap(),
    )
    .unwrap();
    let direct =
        measure_tree_diff_blast_radius(&overlay, &before_change.tree, &after_change.tree).unwrap();
    assert_eq!(live, direct);
}
