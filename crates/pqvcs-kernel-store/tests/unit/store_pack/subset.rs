//! Unit tests for `FsStore::consolidate_pack_subset` and
//! `PackIndexSnapshot::reachable_objects_exclusive_to_packs`.

use std::collections::HashSet;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::{list_orphaned_packs, publish_hook};
use pqvcs_kernel_store::FsStore;

use crate::test_dir::TestDir;

fn put_blobs(store: &FsStore, tag: &str, count: usize) -> Vec<(ObjectId, Vec<u8>)> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let bytes = Blob {
            content: format!("{tag}-payload-{i:04}-{}", "x".repeat(64)).into_bytes(),
        }
        .encode()
        .unwrap();
        let id = store.put(&bytes).unwrap();
        out.push((id, bytes));
    }
    out
}

#[test]
fn consolidate_pack_subset_merges_only_selected_packs_and_preserves_retained_pack() {
    let dir = TestDir::new("pack-subset-consolidate");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let base_objs = put_blobs(&store, "base", 16);
    let base_ids: Vec<ObjectId> = base_objs.iter().map(|(id, _)| id.clone()).collect();
    let base_summary = store.pack_objects(&base_ids).unwrap();
    store.remove_loose_objects(&base_ids).unwrap();

    let small1_objs = put_blobs(&store, "small1", 3);
    let small1_ids: Vec<ObjectId> = small1_objs.iter().map(|(id, _)| id.clone()).collect();
    let small1_summary = store.pack_objects(&small1_ids).unwrap();
    store.remove_loose_objects(&small1_ids).unwrap();

    let small2_objs = put_blobs(&store, "small2", 3);
    let small2_ids: Vec<ObjectId> = small2_objs.iter().map(|(id, _)| id.clone()).collect();
    let small2_summary = store.pack_objects(&small2_ids).unwrap();
    store.remove_loose_objects(&small2_ids).unwrap();

    let loose_objs = put_blobs(&store, "loose", 2);
    let loose_ids: Vec<ObjectId> = loose_objs.iter().map(|(id, _)| id.clone()).collect();

    // Warm the pack cache handle for the retained base pack.
    assert_eq!(store.get(&base_objs[0].0).unwrap(), base_objs[0].1);
    #[cfg(unix)]
    let base_ino_before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&base_summary.pack_path).unwrap().ino()
    };

    let all_packs = store.list_packs().unwrap();
    assert_eq!(all_packs.len(), 3);
    let superseded: Vec<_> = all_packs
        .iter()
        .filter(|p| {
            p.pack_path == small1_summary.pack_path || p.pack_path == small2_summary.pack_path
        })
        .cloned()
        .collect();
    assert_eq!(superseded.len(), 2);
    let expected_reclaimed: u64 = superseded.iter().map(|p| p.total_bytes()).sum();

    let mut subset_ids = Vec::new();
    subset_ids.extend(small1_ids.iter().cloned());
    subset_ids.extend(small2_ids.iter().cloned());
    subset_ids.extend(loose_ids.iter().cloned());

    let consolidated = store
        .consolidate_pack_subset(Vec::new(), &subset_ids, &superseded)
        .unwrap();
    store.remove_loose_objects(&loose_ids).unwrap();

    assert_eq!(consolidated.pack.object_count, subset_ids.len() as u64);
    assert_eq!(consolidated.packs_removed, 2);
    assert_eq!(consolidated.pack_bytes_removed, expected_reclaimed);

    let packs_after = store.list_packs().unwrap();
    assert_eq!(packs_after.len(), 2);
    assert!(
        packs_after
            .iter()
            .any(|p| p.pack_path == base_summary.pack_path),
        "retained base pack must still exist"
    );
    assert!(
        !packs_after
            .iter()
            .any(|p| p.pack_path == small1_summary.pack_path
                || p.pack_path == small2_summary.pack_path),
        "superseded packs must be removed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let base_ino_after = std::fs::metadata(&base_summary.pack_path).unwrap().ino();
        assert_eq!(
            base_ino_after, base_ino_before,
            "retained base pack inode must remain unchanged"
        );
    }

    for (id, bytes) in base_objs
        .iter()
        .chain(small1_objs.iter())
        .chain(small2_objs.iter())
        .chain(loose_objs.iter())
    {
        assert_eq!(store.get(id).unwrap(), *bytes);
    }
}

#[test]
fn crash_before_idx_during_consolidate_pack_subset_preserves_all_packs() {
    let dir = TestDir::new("pack-subset-crash");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let base_objs = put_blobs(&store, "base", 10);
    let base_ids: Vec<ObjectId> = base_objs.iter().map(|(id, _)| id.clone()).collect();
    let base_summary = store.pack_objects(&base_ids).unwrap();
    store.remove_loose_objects(&base_ids).unwrap();

    let small_objs = put_blobs(&store, "small", 4);
    let small_ids: Vec<ObjectId> = small_objs.iter().map(|(id, _)| id.clone()).collect();
    let small_summary = store.pack_objects(&small_ids).unwrap();
    store.remove_loose_objects(&small_ids).unwrap();

    let loose_objs = put_blobs(&store, "loose", 2);
    let loose_ids: Vec<ObjectId> = loose_objs.iter().map(|(id, _)| id.clone()).collect();

    let packs_before = store.list_packs().unwrap();
    let superseded: Vec<_> = packs_before
        .iter()
        .filter(|p| p.pack_path == small_summary.pack_path)
        .cloned()
        .collect();

    let mut subset_ids = small_ids.clone();
    subset_ids.extend(loose_ids.iter().cloned());

    publish_hook::fail_before_idx();
    assert!(store
        .consolidate_pack_subset(Vec::new(), &subset_ids, &superseded)
        .is_err());

    let packs_after = store.list_packs().unwrap();
    assert_eq!(packs_after, packs_before);
    assert!(base_summary.pack_path.exists());
    assert!(small_summary.pack_path.exists());
    for (id, bytes) in base_objs
        .iter()
        .chain(small_objs.iter())
        .chain(loose_objs.iter())
    {
        assert_eq!(store.get(id).unwrap(), *bytes);
    }
    assert_eq!(list_orphaned_packs(&store.packs_dir()).unwrap().len(), 1);
}

#[test]
fn reachable_objects_exclusive_to_packs_skips_unreachable_and_retained_duplicates() {
    let dir = TestDir::new("pack-exclusive-objects");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let retained_objs = put_blobs(&store, "retained", 2);
    let unique_superseded = put_blobs(&store, "unique-superseded", 1);
    let unreachable_superseded = put_blobs(&store, "unreachable-superseded", 1);

    // Retained pack holds A and B.
    let retained_ids: Vec<ObjectId> = retained_objs.iter().map(|(id, _)| id.clone()).collect();
    let retained_summary = store.pack_objects(&retained_ids).unwrap();

    // Superseded pack holds B (duplicate of retained), C (unique reachable), and D (unreachable).
    let superseded_ids = vec![
        retained_objs[1].0.clone(),
        unique_superseded[0].0.clone(),
        unreachable_superseded[0].0.clone(),
    ];
    let superseded_summary = store.pack_objects(&superseded_ids).unwrap();

    let snapshot = store.pack_index_snapshot().unwrap();
    let superseded_paths: HashSet<&Path> = [superseded_summary.pack_path.as_path()].into();
    let retained_paths: HashSet<&Path> = [retained_summary.pack_path.as_path()].into();
    let reachable: HashSet<ObjectId> = [
        retained_objs[0].0.clone(),
        retained_objs[1].0.clone(),
        unique_superseded[0].0.clone(),
    ]
    .into();

    let exclusive = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &retained_paths, &reachable)
        .unwrap();
    assert_eq!(exclusive, vec![unique_superseded[0].0.clone()]);
}

#[test]
fn reachable_objects_exclusive_to_packs_multiple_superseded_and_retained_packs() {
    let dir = TestDir::new("pack-exclusive-multi");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let retained1_objs = put_blobs(&store, "retained-1", 3);
    let retained2_objs = put_blobs(&store, "retained-2", 3);
    let retained3_objs = put_blobs(&store, "retained-3", 2);
    let shared_superseded = put_blobs(&store, "shared-superseded", 2);
    let unique_superseded1 = put_blobs(&store, "unique-superseded-1", 2);
    let unique_superseded2 = put_blobs(&store, "unique-superseded-2", 2);
    let unreachable_objs = put_blobs(&store, "unreachable", 2);

    let retained1 = store
        .pack_objects(
            &retained1_objs
                .iter()
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let retained2 = store
        .pack_objects(
            &retained2_objs
                .iter()
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let retained3 = store
        .pack_objects(
            &retained3_objs
                .iter()
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>(),
        )
        .unwrap();

    // Superseded pack 1 contains:
    // - overlaps with retained1[0] and retained3[1]
    // - shared_superseded[0], shared_superseded[1] (also in superseded pack 2)
    // - unique_superseded1[0], unique_superseded1[1]
    // - unreachable_objs[0]
    let superseded1 = store
        .pack_objects(&[
            retained1_objs[0].0.clone(),
            retained3_objs[1].0.clone(),
            shared_superseded[0].0.clone(),
            shared_superseded[1].0.clone(),
            unique_superseded1[0].0.clone(),
            unique_superseded1[1].0.clone(),
            unreachable_objs[0].0.clone(),
        ])
        .unwrap();

    // Superseded pack 2 contains:
    // - overlap with retained2[2]
    // - duplicates of shared_superseded[0], shared_superseded[1]
    // - unique_superseded2[0], unique_superseded2[1]
    // - unreachable_objs[1]
    let superseded2 = store
        .pack_objects(&[
            retained2_objs[2].0.clone(),
            shared_superseded[0].0.clone(),
            shared_superseded[1].0.clone(),
            unique_superseded2[0].0.clone(),
            unique_superseded2[1].0.clone(),
            unreachable_objs[1].0.clone(),
        ])
        .unwrap();

    let snapshot = store.pack_index_snapshot().unwrap();
    let superseded_paths: HashSet<&Path> = [
        superseded1.pack_path.as_path(),
        superseded2.pack_path.as_path(),
    ]
    .into();
    let retained_paths: HashSet<&Path> = [
        retained1.pack_path.as_path(),
        retained2.pack_path.as_path(),
        retained3.pack_path.as_path(),
    ]
    .into();

    let mut reachable: HashSet<ObjectId> = HashSet::new();
    for (id, _) in retained1_objs
        .iter()
        .chain(retained2_objs.iter())
        .chain(retained3_objs.iter())
        .chain(shared_superseded.iter())
        .chain(unique_superseded1.iter())
        .chain(unique_superseded2.iter())
    {
        reachable.insert(id.clone());
    }

    let exclusive = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &retained_paths, &reachable)
        .unwrap();

    // Exact deduplicated set must contain only the 6 exclusive reachable objects.
    let expected_set: HashSet<ObjectId> = shared_superseded
        .iter()
        .chain(unique_superseded1.iter())
        .chain(unique_superseded2.iter())
        .map(|(id, _)| id.clone())
        .collect();
    assert_eq!(exclusive.len(), expected_set.len());
    let actual_set: HashSet<ObjectId> = exclusive.iter().cloned().collect();
    assert_eq!(actual_set, expected_set);

    // Calling again on the same snapshot must produce the exact same deterministic order.
    let exclusive_repeat = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &retained_paths, &reachable)
        .unwrap();
    assert_eq!(exclusive, exclusive_repeat);
}

#[test]
fn reachable_objects_exclusive_to_packs_edge_cases() {
    let dir = TestDir::new("pack-exclusive-edges");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let shared = put_blobs(&store, "shared", 2);
    let only_s1 = put_blobs(&store, "only-s1", 2);
    let only_s2 = put_blobs(&store, "only-s2", 1);

    let superseded1 = store
        .pack_objects(&[
            shared[0].0.clone(),
            shared[1].0.clone(),
            only_s1[0].0.clone(),
            only_s1[1].0.clone(),
        ])
        .unwrap();
    let superseded2 = store
        .pack_objects(&[
            shared[0].0.clone(),
            shared[1].0.clone(),
            only_s2[0].0.clone(),
        ])
        .unwrap();

    let snapshot = store.pack_index_snapshot().unwrap();
    let superseded_paths: HashSet<&Path> = [
        superseded1.pack_path.as_path(),
        superseded2.pack_path.as_path(),
    ]
    .into();
    let empty_paths: HashSet<&Path> = HashSet::new();
    let reachable: HashSet<ObjectId> = shared
        .iter()
        .chain(only_s1.iter())
        .chain(only_s2.iter())
        .map(|(id, _)| id.clone())
        .collect();

    // Empty superseded paths returns empty.
    let none_superseded = snapshot
        .reachable_objects_exclusive_to_packs(&empty_paths, &superseded_paths, &reachable)
        .unwrap();
    assert!(none_superseded.is_empty());

    // Empty reachable set returns empty.
    let empty_reachable: HashSet<ObjectId> = HashSet::new();
    let none_reachable = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &empty_paths, &empty_reachable)
        .unwrap();
    assert!(none_reachable.is_empty());

    // Empty retained paths returns all unique reachable objects across superseded packs,
    // deduplicated with no false omissions.
    let all_exclusive = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &empty_paths, &reachable)
        .unwrap();
    assert_eq!(all_exclusive.len(), reachable.len());
    assert_eq!(all_exclusive.into_iter().collect::<HashSet<_>>(), reachable);
}

#[test]
fn reachable_objects_exclusive_to_packs_many_retained_packs() {
    let dir = TestDir::new("pack-exclusive-many-retained");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let mut retained_paths_owned = Vec::new();
    let mut retained_overlap_ids = Vec::new();
    let mut reachable = HashSet::new();

    for pack_idx in 0..16 {
        let objs = put_blobs(&store, &format!("ret-{pack_idx}"), 4);
        let ids: Vec<ObjectId> = objs.iter().map(|(id, _)| id.clone()).collect();
        let summary = store.pack_objects(&ids).unwrap();
        retained_paths_owned.push(summary.pack_path);
        retained_overlap_ids.push(ids[0].clone());
        reachable.extend(ids);
    }

    let exclusive_objs = put_blobs(&store, "exclusive", 8);
    let exclusive_ids: Vec<ObjectId> = exclusive_objs.iter().map(|(id, _)| id.clone()).collect();
    reachable.extend(exclusive_ids.iter().cloned());

    let mut sup1_ids = retained_overlap_ids[..8].to_vec();
    sup1_ids.extend(exclusive_ids[..5].iter().cloned());
    let sup1 = store.pack_objects(&sup1_ids).unwrap();

    let mut sup2_ids = retained_overlap_ids[8..].to_vec();
    sup2_ids.extend(exclusive_ids[3..].iter().cloned());
    let sup2 = store.pack_objects(&sup2_ids).unwrap();

    let snapshot = store.pack_index_snapshot().unwrap();
    let superseded_paths: HashSet<&Path> =
        [sup1.pack_path.as_path(), sup2.pack_path.as_path()].into();
    let retained_paths: HashSet<&Path> = retained_paths_owned.iter().map(|p| p.as_path()).collect();

    let exclusive = snapshot
        .reachable_objects_exclusive_to_packs(&superseded_paths, &retained_paths, &reachable)
        .unwrap();

    let expected_set: HashSet<ObjectId> = exclusive_ids.into_iter().collect();
    assert_eq!(exclusive.len(), expected_set.len());
    assert_eq!(exclusive.into_iter().collect::<HashSet<_>>(), expected_set);
}
