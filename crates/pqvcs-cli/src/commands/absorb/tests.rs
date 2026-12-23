use std::collections::HashSet;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::hunk::{
    apply_target_hunks, attribute_hunk, extract_hunks, partition_non_overlapping, Attribution,
    RawHunk, TargetPatchHunk,
};
use super::SkipReason;
use crate::wc::merge::split_lines;

fn oid(n: u32) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
}

#[test]
fn extract_hunks_finds_modifications_insertions_and_deletions() {
    let old = split_lines(b"a\nb\nc\nd\n");
    let new = split_lines(b"a\nb_mod\nc\ninserted\nd\n");
    let hunks = extract_hunks(&old, &new);
    assert_eq!(
        hunks,
        vec![
            RawHunk {
                old_range: 1..2,
                new_range: 1..2,
            },
            RawHunk {
                old_range: 3..3,
                new_range: 3..4,
            },
        ]
    );
}

#[test]
fn attribute_pure_insertion_requires_matching_adjacent_lines_from_one_eligible_ancestor() {
    let r1 = oid(1);
    let r2 = oid(2);
    let eligible: HashSet<ObjectId> = [r1.clone(), r2.clone()].into_iter().collect();
    let old = split_lines(b"a\nb\nc\n");
    let blame = vec![
        Some((r1.clone(), 0)),
        Some((r1.clone(), 1)),
        Some((r2.clone(), 2)),
    ];

    // Between two adjacent r1 lines -> matched at line 1 in r1.
    let between_same = RawHunk {
        old_range: 1..1,
        new_range: 1..2,
    };
    assert_eq!(
        attribute_hunk(&between_same, &old, &blame, &eligible),
        Attribution::Matched {
            target_rev: r1.clone(),
            target_range: 1..1,
        }
    );

    // Between r1 and r2 -> ambiguous insertion.
    let between_diff = RawHunk {
        old_range: 2..2,
        new_range: 2..3,
    };
    assert_eq!(
        attribute_hunk(&between_diff, &old, &blame, &eligible),
        Attribution::Skipped(SkipReason::AmbiguousInsertion)
    );

    // At file start or end -> ambiguous insertion.
    let at_start = RawHunk {
        old_range: 0..0,
        new_range: 0..1,
    };
    let at_end = RawHunk {
        old_range: 3..3,
        new_range: 3..4,
    };
    assert_eq!(
        attribute_hunk(&at_start, &old, &blame, &eligible),
        Attribution::Skipped(SkipReason::AmbiguousInsertion)
    );
    assert_eq!(
        attribute_hunk(&at_end, &old, &blame, &eligible),
        Attribution::Skipped(SkipReason::AmbiguousInsertion)
    );
}

#[test]
fn attribute_hunk_detects_non_contiguous_target_lines() {
    let r1 = oid(1);
    let eligible: HashSet<ObjectId> = [r1.clone()].into_iter().collect();
    let old = split_lines(b"a\nc\n");
    // Line 1 ("b") was deleted in an intermediate commit, so "a" is line 0
    // and "c" is line 2 in r1.
    let blame = vec![Some((r1.clone(), 0)), Some((r1, 2))];

    let spanning_deleted = RawHunk {
        old_range: 0..2,
        new_range: 0..1,
    };
    assert_eq!(
        attribute_hunk(&spanning_deleted, &old, &blame, &eligible),
        Attribution::Skipped(SkipReason::PatchDoesNotApply)
    );

    let insert_across_deleted = RawHunk {
        old_range: 1..1,
        new_range: 1..2,
    };
    assert_eq!(
        attribute_hunk(&insert_across_deleted, &old, &blame, &eligible),
        Attribution::Skipped(SkipReason::PatchDoesNotApply)
    );
}

#[test]
fn apply_target_hunks_replaces_and_inserts_cleanly() {
    let target = split_lines(b"one\ntwo\nthree\nfour\n");
    let hunks = vec![
        TargetPatchHunk {
            old_range: 1..2,
            new_range: 1..2,
            target_range: 1..2,
            replacement: vec![b"TWO\n".to_vec()],
        },
        TargetPatchHunk {
            old_range: 3..3,
            new_range: 3..4,
            target_range: 3..3,
            replacement: vec![b"inserted\n".to_vec()],
        },
    ];
    let patched = apply_target_hunks(&target, &hunks);
    assert_eq!(patched, b"one\nTWO\nthree\ninserted\nfour\n");
}

#[test]
fn partition_non_overlapping_rejects_overlapping_hunks() {
    let mut hunks = vec![
        TargetPatchHunk {
            old_range: 0..2,
            new_range: 0..1,
            target_range: 0..2,
            replacement: vec![b"x\n".to_vec()],
        },
        TargetPatchHunk {
            old_range: 1..3,
            new_range: 1..2,
            target_range: 1..3,
            replacement: vec![b"y\n".to_vec()],
        },
        TargetPatchHunk {
            old_range: 5..6,
            new_range: 5..6,
            target_range: 5..6,
            replacement: vec![b"z\n".to_vec()],
        },
    ];
    let (applicable, conflicting) = partition_non_overlapping(&mut hunks);
    assert_eq!(applicable.len(), 1);
    assert_eq!(applicable[0].target_range, 5..6);
    assert_eq!(conflicting.len(), 2);
}
