use std::collections::HashSet;
use std::fs;
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::fs::FsStore;
use pqvcs_kernel_store::LooseObjectStats;

use super::encoded_blob;
use crate::test_dir::TestDir;

#[test]
fn remove_loose_objects_large_batch_removes_all_and_prunes_empty_shards() {
    let dir = TestDir::new("remove-loose-large-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let count: usize = 160;
    let payloads: Vec<Vec<u8>> = (0..count)
        .map(|i| encoded_blob(format!("parallel-loose-remove-payload-{i:04}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let ids = store.put_batch(&refs).unwrap();

    let listed = store.list_loose_objects().unwrap();
    assert_eq!(listed.len(), count);
    let expected_bytes: u64 = listed.iter().map(|(_, len)| *len).sum();
    let shard_dirs: HashSet<PathBuf> = ids
        .iter()
        .filter_map(|id| store.object_path(id).parent().map(Path::to_path_buf))
        .collect();
    assert!(
        shard_dirs.len() > 8,
        "expected objects spread across many shards, got {}",
        shard_dirs.len()
    );

    store.write_loose_counter(LooseObjectStats {
        count: u64::try_from(count).unwrap(),
        bytes: expected_bytes,
    });

    let stats = store.remove_loose_objects(&ids).unwrap();
    assert_eq!(stats.files_removed, u64::try_from(count).unwrap());
    assert_eq!(stats.bytes_removed, expected_bytes);
    assert!(store.list_loose_objects().unwrap().is_empty());
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats { count: 0, bytes: 0 })
    );

    for shard in &shard_dirs {
        assert!(
            !shard.exists(),
            "empty shard directory should be pruned: {}",
            shard.display()
        );
    }
}

#[test]
fn remove_loose_objects_large_batch_tolerates_missing_and_duplicate_ids() {
    let dir = TestDir::new("remove-loose-missing-dups");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let existing_count: usize = 96;
    let payloads: Vec<Vec<u8>> = (0..existing_count)
        .map(|i| encoded_blob(format!("dup-missing-existing-{i:04}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let existing_ids = store.put_batch(&refs).unwrap();
    let expected_bytes: u64 = store
        .list_loose_objects()
        .unwrap()
        .iter()
        .map(|(_, len)| *len)
        .sum();

    let missing_ids: Vec<ObjectId> = (0..48)
        .map(|i| {
            let blob = encoded_blob(format!("never-written-missing-{i:04}").as_bytes());
            ObjectId::of_encoded(HashAlgorithm::Sha384, &blob)
        })
        .collect();

    // Mix existing IDs twice with missing IDs so workers see duplicates and NotFound.
    let mut batch = Vec::with_capacity(existing_ids.len() * 2 + missing_ids.len());
    batch.extend(existing_ids.iter().cloned());
    batch.extend(missing_ids.iter().cloned());
    batch.extend(existing_ids.iter().cloned());

    let stats = store.remove_loose_objects(&batch).unwrap();
    assert_eq!(stats.files_removed, u64::try_from(existing_count).unwrap());
    assert_eq!(stats.bytes_removed, expected_bytes);
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Calling remove_loose_objects again on the same large batch is a benign no-op.
    let second = store.remove_loose_objects(&batch).unwrap();
    assert_eq!(second.files_removed, 0);
    assert_eq!(second.bytes_removed, 0);
}

#[test]
fn remove_loose_objects_large_batch_refuses_directories_and_symlinks() {
    let dir = TestDir::new("remove-loose-refuse-nonregular");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let regular_count: usize = 80;
    let payloads: Vec<Vec<u8>> = (0..regular_count)
        .map(|i| encoded_blob(format!("nonregular-sibling-{i:04}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let mut ids = store.put_batch(&refs).unwrap();
    let expected_bytes: u64 = store
        .list_loose_objects()
        .unwrap()
        .iter()
        .map(|(_, len)| *len)
        .sum();

    // Place a directory where a loose object file would live.
    let dir_blob = encoded_blob(b"directory-placeholder-loose-object");
    let dir_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &dir_blob);
    let dir_obj_path = store.object_path(&dir_id);
    fs::create_dir_all(&dir_obj_path).unwrap();
    ids.push(dir_id);

    // On Unix, also place a symlink where a loose object file would live.
    #[cfg(unix)]
    let (symlink_path, symlink_target) = {
        let target = dir.path().join("external-symlink-target");
        fs::write(&target, b"must-survive").unwrap();
        let sym_blob = encoded_blob(b"symlink-placeholder-loose-object");
        let sym_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &sym_blob);
        let sym_path = store.object_path(&sym_id);
        fs::create_dir_all(sym_path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &sym_path).unwrap();
        ids.push(sym_id);
        (sym_path, target)
    };

    let stats = store.remove_loose_objects(&ids).unwrap();
    assert_eq!(stats.files_removed, u64::try_from(regular_count).unwrap());
    assert_eq!(stats.bytes_removed, expected_bytes);
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Directory placeholder must remain intact.
    assert!(
        fs::symlink_metadata(&dir_obj_path)
            .unwrap()
            .file_type()
            .is_dir(),
        "directory in place of loose object must not be removed"
    );

    // Symlink and its target must remain intact on Unix.
    #[cfg(unix)]
    {
        assert!(
            fs::symlink_metadata(&symlink_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink in place of loose object must not be removed"
        );
        assert_eq!(fs::read(&symlink_target).unwrap(), b"must-survive");
    }
}

#[cfg(unix)]
#[test]
fn remove_loose_objects_large_batch_propagates_non_not_found_io_error() {
    let dir = TestDir::new("remove-loose-io-error");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let regular_count: usize = 64;
    let payloads: Vec<Vec<u8>> = (0..regular_count)
        .map(|i| encoded_blob(format!("io-error-sibling-{i:04}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let mut ids = store.put_batch(&refs).unwrap();

    // Find an ObjectId whose shard directory does not yet exist, and place a
    // regular file at the shard path so `symlink_metadata` returns ENOTDIR.
    let err_id = (0u32..)
        .map(|n| {
            let blob = encoded_blob(format!("enotdir-probe-{n}").as_bytes());
            ObjectId::of_encoded(HashAlgorithm::Sha384, &blob)
        })
        .find(|id| !store.object_path(id).parent().unwrap().exists())
        .unwrap();
    let bad_shard = store.object_path(&err_id).parent().unwrap().to_path_buf();
    fs::create_dir_all(bad_shard.parent().unwrap()).unwrap();
    fs::write(&bad_shard, b"not-a-directory").unwrap();
    ids.push(err_id);

    let err = store
        .remove_loose_objects(&ids)
        .expect_err("non-NotFound I/O error must propagate from worker");
    assert!(
        matches!(err, KernelError::Io(ref io_err) if io_err.kind() != io::ErrorKind::NotFound),
        "expected non-NotFound KernelError::Io, got {err:?}"
    );
}
