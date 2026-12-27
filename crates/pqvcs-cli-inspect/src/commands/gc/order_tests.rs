use std::collections::HashMap;
use std::sync::Arc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::{Blob, InspectedObject};

use super::{sort_ids_for_pack, PackOrderMeta, WalkContext};

fn blob_id(tag: &[u8]) -> ObjectId {
    let encoded = Blob {
        content: tag.to_vec(),
    }
    .encode()
    .unwrap();
    ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded)
}

#[test]
fn sort_ids_for_pack_groups_cross_directory_same_basename_and_size_adjacent() {
    let mut meta = HashMap::new();
    let copy_a = blob_id(b"copy-a");
    let copy_b = blob_id(b"copy-b");
    let other_a = blob_id(b"other-a");
    let other_b = blob_id(b"other-b");

    let dummy_blob = InspectedObject::Blob { len: 0 };
    meta.insert(
        copy_a.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            4096,
            &WalkContext::with_path(Arc::from(b"crates/alpha/src/lib.rs".as_slice()), (1, 1)),
        ),
    );
    meta.insert(
        other_a.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            4096,
            &WalkContext::with_path(Arc::from(b"crates/alpha/src/zzz.rs".as_slice()), (1, 1)),
        ),
    );
    meta.insert(
        copy_b.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            4200,
            &WalkContext::with_path(Arc::from(b"crates/zeta/src/lib.rs".as_slice()), (1, 1)),
        ),
    );
    meta.insert(
        other_b.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            4096,
            &WalkContext::with_path(Arc::from(b"crates/beta/src/aaa.rs".as_slice()), (1, 1)),
        ),
    );

    let mut ids = vec![
        other_a.clone(),
        copy_b.clone(),
        other_b.clone(),
        copy_a.clone(),
    ];
    sort_ids_for_pack(&mut ids, &meta);

    let pos_a = ids.iter().position(|id| id == &copy_a).unwrap();
    let pos_b = ids.iter().position(|id| id == &copy_b).unwrap();
    assert_eq!(
        pos_a.abs_diff(pos_b),
        1,
        "cross-directory copies with same basename and size bucket must be adjacent: {ids:?}"
    );
}

#[test]
fn sort_ids_for_pack_orders_same_file_revisions_newest_first() {
    let mut meta = HashMap::new();
    let older = blob_id(b"rev-1");
    let newer = blob_id(b"rev-2");
    let dummy_blob = InspectedObject::Blob { len: 0 };
    let path: Arc<[u8]> = Arc::from(b"src/main.rs".as_slice());
    meta.insert(
        older.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            2048,
            &WalkContext::with_path(Arc::clone(&path), (1, 10)),
        ),
    );
    meta.insert(
        newer.clone(),
        PackOrderMeta::from_inspected(
            Some(&dummy_blob),
            2048,
            &WalkContext::with_path(path, (2, 10)),
        ),
    );

    let mut ids = vec![older.clone(), newer.clone()];
    sort_ids_for_pack(&mut ids, &meta);
    assert_eq!(ids, vec![newer, older]);
}
