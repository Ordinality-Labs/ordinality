use std::collections::HashMap;

use pqvcs_cli_engine::commands::file_blame::BlobCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::super::spec::LineRangeSelector;
use super::super::{LineRangeSpec, LineRangeState};
use super::{put_blob, put_tree};
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

fn put_change(
    store: &dyn ObjectStore,
    parents: &[&ObjectId],
    tree: &ObjectId,
    desc: &str,
    time: u64,
    id_seq: u32,
) -> ObjectId {
    let change = Change {
        id: ChangeId(u128::from(id_seq).to_le_bytes()),
        parents: parents.iter().map(|p| (*p).clone()).collect(),
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn line_spec(start: usize, end: usize, path: &str) -> LineRangeSpec {
    LineRangeSpec {
        raw: format!("{start},{end}:{path}"),
        segments: path.split('/').map(|s| s.as_bytes().to_vec()).collect(),
        path_display: path.to_owned(),
        selector: LineRangeSelector::Lines { start, end },
    }
}

#[test]
fn untouched_commits_keep_blob_loads_constant() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let large_file: String = (1..=1_000usize)
        .map(|i| format!("line {i:05}: payload content for line range tracing\n"))
        .collect();
    let tracked_blob = put_blob(&store, large_file.as_bytes());
    let base_other = put_blob(&store, b"other-0\n");
    let root_tree = put_tree(
        &store,
        &[
            (b"large.txt", EntryKind::File, &tracked_blob),
            (b"other.txt", EntryKind::File, &base_other),
        ],
    );
    let r0 = put_change(&store, &[], &root_tree, "c0 create large", 1_000, 1);

    let mut untouched_revs = Vec::with_capacity(200);
    let mut prev = r0.clone();
    for idx in 1..=200u32 {
        let other_blob = put_blob(&store, format!("other-{idx}\n").as_bytes());
        let tree = put_tree(
            &store,
            &[
                (b"large.txt", EntryKind::File, &tracked_blob),
                (b"other.txt", EntryKind::File, &other_blob),
            ],
        );
        let rev = put_change(
            &store,
            &[&prev],
            &tree,
            &format!("c{idx} unrelated"),
            1_000u64.saturating_add(u64::from(idx)),
            idx.saturating_add(1),
        );
        untouched_revs.push(rev.clone());
        prev = rev;
    }

    // 1. Default bounded BlobCache: tracked blob is loaded once across the entire walk.
    let specs = [line_spec(500, 505, "large.txt")];
    let mut state = LineRangeState::new(&specs, 50, NameFolding::default());
    let mut changes = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);
    for rev in untouched_revs.iter().rev() {
        assert!(!state
            .evaluate_revision(&store, rev, &mut changes, &mut tree_cache)
            .unwrap());
    }
    assert!(state
        .evaluate_revision(&store, &r0, &mut changes, &mut tree_cache)
        .unwrap());
    assert_eq!(store.get_count_for(&tracked_blob), 1);

    // 2. Zero-budget cache proves untouched commits never call `read_blob`:
    //    1 load in `ensure_initialized`, 0 loads across 200 untouched commits, 1 load at root.
    let before = store.get_count_for(&tracked_blob);
    let mut uncached = LineRangeState::new(&specs, 50, NameFolding::default());
    uncached.blob_cache = BlobCache::new(0);
    for rev in untouched_revs.iter().rev() {
        assert!(!uncached
            .evaluate_revision(&store, rev, &mut changes, &mut tree_cache)
            .unwrap());
    }
    assert_eq!(
        store.get_count_for(&tracked_blob).saturating_sub(before),
        1,
        "200 untouched commits must not reload the unchanged tracked blob"
    );
    assert!(uncached
        .evaluate_revision(&store, &r0, &mut changes, &mut tree_cache)
        .unwrap());
    assert_eq!(store.get_count_for(&tracked_blob).saturating_sub(before), 2);
}

#[test]
fn exact_rename_short_circuits_without_reloading_blob() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let b1 = put_blob(&store, b"l1\nl2\nl3\nl4\nl5\n");
    let b2 = put_blob(&store, b"l1\nl2\nl3-edited\nl4\nl5\n");
    let other = put_blob(&store, b"unrelated\n");

    let t1 = put_tree(&store, &[(b"old.rs", EntryKind::File, &b1)]);
    let r1 = put_change(&store, &[], &t1, "c1 create old.rs", 1_000, 1);

    let t2 = put_tree(&store, &[(b"old.rs", EntryKind::File, &b2)]);
    let r2 = put_change(&store, &[&r1], &t2, "c2 edit old.rs", 2_000, 2);

    // Exact 100% rename old.rs -> new.rs with identical blob b2.
    let t3 = put_tree(&store, &[(b"new.rs", EntryKind::File, &b2)]);
    let r3 = put_change(&store, &[&r2], &t3, "c3 exact rename", 3_000, 3);

    let t4 = put_tree(
        &store,
        &[
            (b"new.rs", EntryKind::File, &b2),
            (b"other.txt", EntryKind::File, &other),
        ],
    );
    let r4 = put_change(&store, &[&r3], &t4, "c4 unrelated", 4_000, 4);

    let specs = [line_spec(2, 4, "new.rs")];
    let mut state = LineRangeState::new(&specs, 50, NameFolding::default());
    state.blob_cache = BlobCache::new(0);
    let mut changes = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);

    assert!(!state
        .evaluate_revision(&store, &r4, &mut changes, &mut tree_cache)
        .unwrap());
    assert!(!state
        .evaluate_revision(&store, &r3, &mut changes, &mut tree_cache)
        .unwrap());
    assert_eq!(
        store.get_count_for(&b2),
        1,
        "exact 100% rename must not reload identical blob"
    );
    assert!(state
        .evaluate_revision(&store, &r2, &mut changes, &mut tree_cache)
        .unwrap());
    assert!(state
        .evaluate_revision(&store, &r1, &mut changes, &mut tree_cache)
        .unwrap());
    let r2_info = state.info(&r2).expect("r2 matched");
    assert_eq!(
        r2_info.files.first().map(|f| f.path.as_slice()),
        Some(&b"old.rs"[..])
    );
}

#[test]
fn merge_commit_with_unchanged_parent_short_circuits_unchanged_side() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let b0 = put_blob(&store, b"a\nb\nc\nd\n");
    let ba = put_blob(&store, b"a\nb-branchA\nc\nd\n");
    let side = put_blob(&store, b"side\n");

    let t0 = put_tree(&store, &[(b"m.txt", EntryKind::File, &b0)]);
    let r0 = put_change(&store, &[], &t0, "c0 base", 1_000, 1);

    let ta = put_tree(&store, &[(b"m.txt", EntryKind::File, &ba)]);
    let ra = put_change(&store, &[&r0], &ta, "cA edit line 2", 2_000, 2);

    let tb = put_tree(
        &store,
        &[
            (b"m.txt", EntryKind::File, &b0),
            (b"side.txt", EntryKind::File, &side),
        ],
    );
    let rb = put_change(&store, &[&r0], &tb, "cB unrelated", 2_500, 3);

    // Merge keeps m.txt identical to ra (`ba`), differing from rb (`b0`).
    let tm = put_tree(
        &store,
        &[
            (b"m.txt", EntryKind::File, &ba),
            (b"side.txt", EntryKind::File, &side),
        ],
    );
    let rm = put_change(&store, &[&ra, &rb], &tm, "cM clean merge", 3_000, 4);

    let specs = [line_spec(2, 2, "m.txt")];
    let mut state = LineRangeState::new(&specs, 50, NameFolding::default());
    state.blob_cache = BlobCache::new(0);
    let mut changes = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);

    // 1 load in ensure_initialized, 0 for unchanged parent `ra`, 1 for changed parent `rb`.
    assert!(!state
        .evaluate_revision(&store, &rm, &mut changes, &mut tree_cache)
        .unwrap());
    assert_eq!(
        store.get_count_for(&ba),
        2,
        "unchanged parent side of merge must skip read_blob"
    );
    assert!(state
        .evaluate_revision(&store, &ra, &mut changes, &mut tree_cache)
        .unwrap());
    assert!(!state
        .evaluate_revision(&store, &rb, &mut changes, &mut tree_cache)
        .unwrap());
    assert!(state
        .evaluate_revision(&store, &r0, &mut changes, &mut tree_cache)
        .unwrap());
}

#[test]
fn history_exceeding_blob_cache_budget_bounds_memory_and_traces_accurately() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let make_content = |tracked: &str, other: &str| -> Vec<u8> {
        (1..=20usize)
            .map(|line| match line {
                10 => format!("line 10: tracked={tracked} padding-xxxxxxxxxxxxxxxxxxxxxxxx\n"),
                20 => format!("line 20: other={other} padding-yyyyyyyyyyyyyyyyyyyyyyyy\n"),
                _ => {
                    format!("line {line:02}: stable payload padding-zzzzzzzzzzzzzzzzzzzzzzzzzz\n")
                }
            })
            .collect::<String>()
            .into_bytes()
    };

    let cases = [
        ("v0", "u0", "c0 create"),
        ("v0", "u1", "c1 unrelated"),
        ("v2", "u1", "c2 edit tracked"),
        ("v2", "u3", "c3 unrelated"),
        ("v2", "u4", "c4 unrelated"),
        ("v5", "u4", "c5 edit tracked"),
    ];
    let mut revs = Vec::with_capacity(cases.len());
    let mut prev: Option<ObjectId> = None;
    for (idx, (t_tag, u_tag, desc)) in cases.iter().enumerate() {
        let blob = put_blob(&store, &make_content(t_tag, u_tag));
        let tree = put_tree(&store, &[(b"tracked.txt", EntryKind::File, &blob)]);
        let parents: Vec<&ObjectId> = prev.iter().collect();
        let rev = put_change(
            &store,
            &parents,
            &tree,
            desc,
            1_000u64.saturating_add(idx as u64),
            u32::try_from(idx.saturating_add(1)).unwrap(),
        );
        revs.push(rev.clone());
        prev = Some(rev);
    }

    let specs = [line_spec(10, 10, "tracked.txt")];
    // Test both small LRU eviction budget (1500 B) and oversized Weak-handle budget (128 B).
    for budget in [1_500usize, 128usize] {
        let mut state = LineRangeState::new(&specs, 50, NameFolding::default());
        state.blob_cache = BlobCache::new(budget);
        let mut changes = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let matched: Vec<usize> = revs
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, rev)| {
                state
                    .evaluate_revision(&store, rev, &mut changes, &mut tree_cache)
                    .unwrap()
            })
            .map(|(idx, _)| idx)
            .collect();
        assert_eq!(matched, vec![5, 2, 0]);
    }
}
