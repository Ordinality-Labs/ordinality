use std::collections::{BTreeMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::{compute_plan, NameFolding, PlanOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

fn put_change_with_files(
    store: &dyn ObjectStore,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
    files: &[(&str, &[u8])],
) -> ObjectId {
    let mut flat = BTreeMap::new();
    for &(path, content) in files {
        let blob = Blob {
            content: content.to_vec(),
        };
        let target = store.put(&blob.encode().unwrap()).unwrap();
        flat.insert(
            path.as_bytes().to_vec(),
            Entry {
                kind: EntryKind::File,
                target,
            },
        );
    }
    let tree = build_tree(store, &flat).unwrap();
    let mut raw_id = [0u8; 16];
    for (i, b) in desc.as_bytes().iter().take(16).enumerate() {
        raw_id[i] = *b;
    }
    let change = Change {
        id: ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree,
        description: desc.as_bytes().to_vec(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn segs(path: &str) -> Vec<Vec<u8>> {
    path.split('/').map(|s| s.as_bytes().to_vec()).collect()
}

#[test]
fn path_filter_prunes_unrelated_linear_and_directory_revisions() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let r0 = put_change_with_files(
        &store,
        vec![],
        "r0",
        1,
        &[("crates/a/lib.rs", b"v0"), ("crates/b/lib.rs", b"b0")],
    );
    let r1 = put_change_with_files(
        &store,
        vec![r0.clone()],
        "r1-b-only",
        2,
        &[("crates/a/lib.rs", b"v0"), ("crates/b/lib.rs", b"b1")],
    );
    let r2 = put_change_with_files(
        &store,
        vec![r1.clone()],
        "r2-a-good",
        3,
        &[("crates/a/lib.rs", b"v1"), ("crates/b/lib.rs", b"b1")],
    );
    let r3 = put_change_with_files(
        &store,
        vec![r2.clone()],
        "r3-b-only",
        4,
        &[("crates/a/lib.rs", b"v1"), ("crates/b/lib.rs", b"b2")],
    );
    let r4 = put_change_with_files(
        &store,
        vec![r3.clone()],
        "r4-a-culprit",
        5,
        &[("crates/a/lib.rs", b"BAD"), ("crates/b/lib.rs", b"b2")],
    );
    let r5 = put_change_with_files(
        &store,
        vec![r4.clone()],
        "r5-b-only",
        6,
        &[("crates/a/lib.rs", b"BAD"), ("crates/b/lib.rs", b"b3")],
    );

    // Filter by directory `crates/a`: only r2 and r4 are relevant (r1, r3, r5 pruned).
    let paths = vec![segs("crates/a")];
    let mut bad = r5.clone();
    let mut good = HashSet::from([r0.clone()]);
    let skipped = HashSet::new();
    let mut tested = Vec::new();

    let culprit = loop {
        let plan = compute_plan(
            &store,
            &bad,
            &good,
            &skipped,
            &paths,
            NameFolding::default(),
        )
        .unwrap();
        match plan.outcome {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                assert!(
                    cand == r2 || cand == r4,
                    "unrelated revision should never be tested"
                );
                tested.push(cand.clone());
                if cand == r4 {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous"),
        }
    };

    assert_eq!(culprit, r4);
    assert!(tested.len() <= 2);

    // Zero path-matching revisions in range returns a clear error.
    let err = compute_plan(
        &store,
        &r1,
        &HashSet::from([r0.clone()]),
        &skipped,
        &paths,
        NameFolding::default(),
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("no revisions in this range modify"));

    // Skipping all path-matching candidates returns Ambiguous with only relevant commits.
    let amb = compute_plan(
        &store,
        &r5,
        &HashSet::from([r0]),
        &HashSet::from([r2.clone(), r4.clone()]),
        &paths,
        NameFolding::default(),
    )
    .unwrap();
    match amb.outcome {
        PlanOutcome::Ambiguous(rems) => {
            assert_eq!(rems.len(), 2);
            assert!(rems.contains(&r2));
            assert!(rems.contains(&r4));
            assert!(!rems.contains(&r1));
            assert!(!rems.contains(&r3));
            assert!(!rems.contains(&r5));
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
}

#[test]
fn path_filter_prunes_clean_merges_and_keeps_conflict_resolving_merges() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = put_change_with_files(
        &store,
        vec![],
        "base",
        1,
        &[("target.txt", b"v0"), ("other.txt", b"o0")],
    );
    let a1 = put_change_with_files(
        &store,
        vec![base.clone()],
        "a1",
        2,
        &[("target.txt", b"v1"), ("other.txt", b"o0")],
    );
    let b1 = put_change_with_files(
        &store,
        vec![base.clone()],
        "b1",
        3,
        &[("target.txt", b"v0"), ("other.txt", b"o1")],
    );
    // Clean merge: target.txt matches parent a1 -> pruned.
    let clean_merge = put_change_with_files(
        &store,
        vec![a1.clone(), b1.clone()],
        "clean-merge",
        4,
        &[("target.txt", b"v1"), ("other.txt", b"o1")],
    );
    let paths = vec![segs("target.txt")];
    let plan = compute_plan(
        &store,
        &clean_merge,
        &HashSet::from([base.clone()]),
        &HashSet::new(),
        &paths,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(plan.total_candidates, 1);
    assert_eq!(plan.testable_candidates, 1);
    assert_eq!(plan.outcome, PlanOutcome::NextCandidate(a1.clone()));

    // Conflict-resolving merge: target.txt differs from both parents -> stays relevant.
    let conflict_merge = put_change_with_files(
        &store,
        vec![a1.clone(), b1],
        "conflict-merge",
        5,
        &[("target.txt", b"resolved"), ("other.txt", b"o1")],
    );
    let after_merge = put_change_with_files(
        &store,
        vec![conflict_merge.clone()],
        "after-merge",
        6,
        &[("target.txt", b"resolved"), ("other.txt", b"o2")],
    );
    let plan2 = compute_plan(
        &store,
        &after_merge,
        &HashSet::from([base]),
        &HashSet::new(),
        &paths,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(plan2.total_candidates, 2);
    assert_eq!(plan2.testable_candidates, 2);
    assert!(matches!(
        plan2.outcome,
        PlanOutcome::NextCandidate(ref c) if *c == a1 || *c == conflict_merge
    ));
}
