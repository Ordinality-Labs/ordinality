use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{FsStore, MemoryStore, ObjectStore};

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{Blob, Chunk};

fn random_id(alg: HashAlgorithm) -> ObjectId {
    let mut d = vec![0u8; alg.len()];
    aws_lc_rs::rand::fill(&mut d).unwrap();
    ObjectId::from_digest(alg, &d).unwrap()
}

fn each_backend(test: impl Fn(&dyn ObjectStore, HashAlgorithm)) {
    for alg in HashAlgorithm::ALL {
        test(&MemoryStore::new(alg), alg);
        let dir = TestDir::new("store");
        test(&FsStore::new(dir.path(), alg), alg);
    }
}

#[test]
fn random_absent_id_is_not_found() {
    each_backend(|store, alg| {
        let id = random_id(alg);
        assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
        assert!(!store.contains(&id).unwrap());
    });
}

#[test]
fn put_get_and_put_again() {
    each_backend(|store, alg| {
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
    each_backend(|store, _| {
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
    // The store never overwrites an existing object file.
    store.put(&blob).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
}

#[test]
fn batch_put_and_get_round_trip_and_preserve_order() {
    each_backend(|store, alg| {
        assert!(store.put_batch(&[]).unwrap().is_empty());
        assert!(store.get_batch(&[]).unwrap().is_empty());

        let encoded: Vec<Vec<u8>> = (0..12)
            .map(|i| {
                Blob {
                    content: format!("batch-item-{i}").into_bytes(),
                }
                .encode()
                .unwrap()
            })
            .collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();

        // Single-item fast path.
        let single_ids = store.put_batch(&refs[..1]).unwrap();
        assert_eq!(single_ids.len(), 1);
        assert_eq!(single_ids[0], ObjectId::of_encoded(alg, refs[0]));
        assert_eq!(
            store.get_batch(&[&single_ids[0]]).unwrap(),
            vec![encoded[0].clone()]
        );

        // Multi-item batch with duplicate entry.
        let mut with_dup = refs.clone();
        with_dup.push(refs[3]);
        let ids = store.put_batch(&with_dup).unwrap();
        assert_eq!(ids.len(), encoded.len() + 1);
        for (id, bytes) in ids.iter().zip(with_dup.iter()) {
            assert_eq!(*id, ObjectId::of_encoded(alg, bytes));
        }
        assert_eq!(ids[3], ids[encoded.len()]);

        let id_refs: Vec<&ObjectId> = ids.iter().collect();
        let fetched = store.get_batch(&id_refs).unwrap();
        assert_eq!(fetched.len(), with_dup.len());
        for (got, expected) in fetched.iter().zip(with_dup.iter()) {
            assert_eq!(got.as_slice(), *expected);
        }
    });
}

#[test]
fn batch_put_rejects_invalid_object_deterministically() {
    each_backend(|store, _| {
        let valid = Blob {
            content: b"ok".to_vec(),
        }
        .encode()
        .unwrap();
        let mut trailing = Chunk { content: vec![1] }.encode().unwrap();
        trailing.push(0);
        let inputs: [&[u8]; 4] = [&valid, b"not an object", &trailing, &valid];
        assert!(matches!(
            store.put_batch(&inputs),
            Err(KernelError::Decode(
                pqvcs_kernel::error::DecodeError::UnknownRecord { .. }
            ))
        ));
    });
}

#[test]
fn batch_get_returns_first_missing_id_deterministically() {
    each_backend(|store, alg| {
        let present = Blob {
            content: b"present".to_vec(),
        }
        .encode()
        .unwrap();
        let present_id = store.put(&present).unwrap();
        let missing_first = random_id(alg);
        let missing_second = random_id(alg);
        let err = store
            .get_batch(&[&present_id, &missing_first, &present_id, &missing_second])
            .unwrap_err();
        assert!(
            matches!(err, KernelError::NotFound(ref id) if *id == missing_first),
            "expected first missing id {missing_first}, got {err:?}"
        );
    });
}
