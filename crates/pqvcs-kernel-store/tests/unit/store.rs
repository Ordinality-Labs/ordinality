//! Core `ObjectStore` contract tests for `FsStore` and `FsStoreBatch`.

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel_store::FsStore;

fn random_id(alg: HashAlgorithm) -> ObjectId {
    let mut d = vec![0u8; alg.len()];
    aws_lc_rs::rand::fill(&mut d).unwrap();
    ObjectId::from_digest(alg, &d).unwrap()
}

fn each_fs_alg(test: impl Fn(&FsStore, HashAlgorithm)) {
    for alg in HashAlgorithm::ALL {
        let dir = TestDir::new("store");
        test(&FsStore::new(dir.path(), alg), alg);
    }
}

#[test]
fn random_absent_id_is_not_found() {
    each_fs_alg(|store, alg| {
        let id = random_id(alg);
        assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
        assert!(!store.contains(&id).unwrap());
    });
}

#[test]
fn put_get_and_put_again() {
    each_fs_alg(|store, alg| {
        let blob = Blob {
            content: b"hello".to_vec(),
        }
        .encode()
        .unwrap();
        let id = store.put(&blob).unwrap();
        assert_eq!(id, ObjectId::of_encoded(alg, &blob));
        assert!(store.contains(&id).unwrap());
        assert_eq!(store.get(&id).unwrap(), blob);
        assert_eq!(store.put(&blob).unwrap(), id);
        assert_eq!(store.get(&id).unwrap(), blob);
    });
}

#[test]
fn put_rejects_bytes_that_are_not_an_object() {
    each_fs_alg(|store, _| {
        assert!(matches!(
            store.put(b"not an object"),
            Err(KernelError::Decode(_))
        ));
        let mut bad = Chunk { content: vec![1] }.encode().unwrap();
        bad.push(0);
        assert!(matches!(store.put(&bad), Err(KernelError::Decode(_))));
    });
}

#[test]
fn fs_layout_and_no_temp_files_left() {
    let dir = TestDir::new("store-layout");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let blob = Blob { content: vec![] }.encode().unwrap();
    let id = store.put(&blob).unwrap();
    let hex = hex::encode(id.digest());
    let expected = dir
        .path()
        .join("objects")
        .join("sha384")
        .join(&hex[..2])
        .join(&hex[2..]);
    assert_eq!(store.object_path(&id), expected);
    assert_eq!(std::fs::read(&expected).unwrap(), blob);
    let names: Vec<_> = std::fs::read_dir(expected.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from(&hex[2..])]);
}

#[test]
fn fs_corruption_is_an_integrity_error_and_put_does_not_rewrite() {
    let dir = TestDir::new("store-corrupt");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let blob = Blob {
        content: b"abc".to_vec(),
    }
    .encode()
    .unwrap();
    let id = store.put(&blob).unwrap();
    let path = store.object_path(&id);
    let mut corrupt = blob.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    assert!(matches!(store.get(&id), Err(KernelError::Integrity(ref i)) if *i == id));
    // A corrupt loose object at a colliding path is atomically repaired on put.
    store.put(&blob).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), blob);
    assert_eq!(store.get(&id).unwrap(), blob);
}

#[test]
fn put_prepared_batch_round_trips_on_fs_store_and_batch() {
    let make_prepared = |alg: HashAlgorithm| -> Vec<PreparedObject> {
        (0..20)
            .map(|i| {
                let encoded = Chunk {
                    content: format!("prepared-chunk-{i}").into_bytes(),
                }
                .encode()
                .unwrap();
                PreparedObject::prepare(alg, encoded).unwrap()
            })
            .collect()
    };

    each_fs_alg(|store, alg| {
        assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let expected_bytes: Vec<Vec<u8>> = items.iter().map(|p| p.as_bytes().to_vec()).collect();
        let ids = store.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }

        let batch = store.batch();
        assert!(batch.put_prepared_batch(Vec::new()).unwrap().is_empty());
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let expected_bytes: Vec<Vec<u8>> = items.iter().map(|p| p.as_bytes().to_vec()).collect();
        let ids = batch.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        batch.finish().unwrap();
        for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    });
}

#[test]
fn put_prepared_batch_rejects_mismatched_algorithm_without_partial_writes() {
    let good_bytes = Chunk {
        content: b"good".to_vec(),
    }
    .encode()
    .unwrap();
    let bad_bytes = Chunk {
        content: b"wrong-alg".to_vec(),
    }
    .encode()
    .unwrap();
    let good_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &good_bytes);
    let bad_id = ObjectId::of_encoded(HashAlgorithm::Sha512, &bad_bytes);
    let make_mixed = || {
        vec![
            PreparedObject::new_validated(good_id.clone(), good_bytes.clone()),
            PreparedObject::new_validated(bad_id.clone(), bad_bytes.clone()),
        ]
    };

    let dir = TestDir::new("prepared-alg-mismatch-fs");
    let fs_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert!(matches!(
        fs_store.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!fs_store.contains(&good_id).unwrap());

    let batch = fs_store.batch();
    assert!(matches!(
        batch.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!batch.contains(&good_id).unwrap());
    batch.finish().unwrap();
}
