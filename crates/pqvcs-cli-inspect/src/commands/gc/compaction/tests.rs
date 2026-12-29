use std::path::PathBuf;

use pqvcs_kernel::hash::HashAlgorithm;

use super::{exceeds_waste_threshold, geometric_split_prefix, PackFileInfo};

fn fake_pack(name: &str, object_count: u64, pack_bytes: u64, format_version: u8) -> PackFileInfo {
    PackFileInfo {
        pack_path: PathBuf::from(format!("/tmp/packs/{name}.pack")),
        idx_path: PathBuf::from(format!("/tmp/packs/{name}.idx")),
        format_version,
        alg: HashAlgorithm::Sha384,
        object_count,
        pack_bytes,
        idx_bytes: 128,
    }
}

#[test]
fn geometric_split_keeps_large_base_pack_intact_for_small_loose_batch() {
    let packs = vec![fake_pack("base", 3000, 17_000_000, 3)];
    assert_eq!(geometric_split_prefix(&packs, 8), 0);
    assert_eq!(geometric_split_prefix(&packs, 0), 0);
}

#[test]
fn geometric_split_merges_small_tiers_without_touching_large_base_pack() {
    // [8, 3000] + 8 loose -> merge pack 0 (8) + 8 = 16; 16*2 <= 3000
    let packs = vec![
        fake_pack("p0", 8, 8_000, 3),
        fake_pack("base", 3000, 17_000_000, 3),
    ];
    assert_eq!(geometric_split_prefix(&packs, 8), 1);

    // [16, 3000] + 8 loose -> 8*2 == 16 (not > 16), 24*2 <= 3000 -> incremental
    let packs = vec![
        fake_pack("p0", 16, 16_000, 3),
        fake_pack("base", 3000, 17_000_000, 3),
    ];
    assert_eq!(geometric_split_prefix(&packs, 8), 0);

    // [8, 16, 3000] + 8 loose -> merges p0 and p1 into 32; base untouched
    let packs = vec![
        fake_pack("p0", 8, 8_000, 3),
        fake_pack("p1", 16, 16_000, 3),
        fake_pack("base", 3000, 17_000_000, 3),
    ];
    assert_eq!(geometric_split_prefix(&packs, 8), 2);
}

#[test]
fn geometric_split_is_idempotent_when_no_loose_objects_and_ratio_holds() {
    let packs = vec![
        fake_pack("p0", 8, 8_000, 3),
        fake_pack("p1", 16, 16_000, 3),
        fake_pack("base", 3000, 17_000_000, 3),
    ];
    assert_eq!(geometric_split_prefix(&packs, 0), 0);
}

#[test]
fn geometric_split_consolidates_multiple_equal_auto_packs() {
    let packs = vec![
        fake_pack("p0", 8, 8_000, 3),
        fake_pack("p1", 8, 8_000, 3),
        fake_pack("p2", 8, 8_000, 3),
        fake_pack("p3", 8, 8_000, 3),
        fake_pack("p4", 8, 8_000, 3),
        fake_pack("p5", 8, 8_000, 3),
        fake_pack("base", 23, 23_000, 3),
    ];
    assert_eq!(geometric_split_prefix(&packs, 0), 7);
}

#[test]
fn geometric_split_bounds_pack_count_logarithmically_over_repeated_edits() {
    let mut counts: Vec<u64> = vec![3000];
    let mut base_rewritten = false;

    for _ in 0..100 {
        counts.sort_unstable();
        let packs: Vec<PackFileInfo> = counts
            .iter()
            .enumerate()
            .map(|(i, &c)| fake_pack(&format!("p{i}"), c, c * 1000, 3))
            .collect();
        let split = geometric_split_prefix(&packs, 8);
        if split == counts.len() {
            base_rewritten = true;
        }
        let merged: u64 = counts.drain(..split).sum::<u64>() + 8;
        counts.push(merged);
        assert!(
            counts.len() <= 12,
            "pack count must stay logarithmic and well below 32, got {}",
            counts.len()
        );
    }

    assert!(
        !base_rewritten,
        "100 small edits (800 objects total) should never rewrite a 3000-object base pack"
    );
}

#[test]
fn waste_threshold_handles_zero_and_boundary_cases() {
    assert!(!exceeds_waste_threshold(0, 100));
    assert!(!exceeds_waste_threshold(0, 0));
    assert!(!exceeds_waste_threshold(19, 100));
    assert!(exceeds_waste_threshold(20, 100));
    assert!(exceeds_waste_threshold(1, 5));
    assert!(!exceeds_waste_threshold(1, 6));
}
