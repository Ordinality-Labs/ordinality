use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

use super::tests::{encoded_blob, encoded_chunk, TempStoreDir};
use super::{ReadOnlyOverlayStore, ScanOverlayStore, StagedObject};

fn assert_send_sync_store<T: ObjectStore + Send + Sync>() {}

#[test]
fn read_only_overlay_store_is_send_and_sync() {
    assert_send_sync_store::<ReadOnlyOverlayStore<FsStore>>();
    assert_send_sync_store::<ReadOnlyOverlayStore<&FsStore>>();
}

#[test]
fn read_only_overlay_serves_in_memory_spilled_and_backing_concurrently() {
    let dir = TempStoreDir::new("read-only-concurrent");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

    // Seed backing FsStore with committed objects.
    let mut backing_objects = Vec::new();
    for i in 0..8u8 {
        let bytes = encoded_blob(&[b'b'.wrapping_add(i); 128]);
        let id = fs_store.put(&bytes).unwrap();
        backing_objects.push((id, bytes));
    }

    // Stage in-memory and spilled objects in ScanOverlayStore (budget fits first ~2 objects).
    let overlay = ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 512);
    let mut in_memory_objects = Vec::new();
    let mut spilled_objects = Vec::new();
    for i in 0..10u8 {
        let bytes = encoded_chunk(&[b's'.wrapping_add(i); 220]);
        let id = overlay.put(&bytes).unwrap();
        match overlay.state.borrow().written.get(&id) {
            Some(StagedObject::InMemory(_)) => in_memory_objects.push((id, bytes)),
            Some(StagedObject::Spilled { .. }) => spilled_objects.push((id, bytes)),
            None => panic!("expected staged object in overlay"),
        }
    }
    assert!(
        !in_memory_objects.is_empty(),
        "expected at least one in-memory staged object"
    );
    assert!(
        !spilled_objects.is_empty(),
        "expected at least one spilled staged object"
    );

    let spill_path = overlay
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .unwrap()
        .path()
        .to_path_buf();
    assert!(spill_path.exists());

    // Zero-copy freeze into ReadOnlyOverlayStore.
    let ro = Arc::new(overlay.into_read_only(fs_store.clone()));

    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"never-stored"));

    // Verify write methods are rejected cleanly.
    let write_bytes = encoded_blob(b"rejected-write");
    assert!(matches!(
        ro.put(&write_bytes),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(matches!(
        ro.put_batch(&[write_bytes.as_slice()]),
        Err(KernelError::InvalidParams(_))
    ));
    let prepared = PreparedObject::prepare(HashAlgorithm::Sha384, write_bytes).unwrap();
    assert!(matches!(
        ro.put_prepared_batch(vec![prepared]),
        Err(KernelError::InvalidParams(_))
    ));

    // Concurrent multi-threaded reads across all three tiers + batch + prefix + missing.
    let all_present: Arc<Vec<(ObjectId, Vec<u8>)>> = Arc::new(
        backing_objects
            .into_iter()
            .chain(in_memory_objects)
            .chain(spilled_objects)
            .collect(),
    );
    let thread_count = 4usize;
    let barrier = Arc::new(Barrier::new(thread_count));
    let mut handles = Vec::with_capacity(thread_count);

    for tid in 0..thread_count {
        let ro = Arc::clone(&ro);
        let all_present = Arc::clone(&all_present);
        let missing_id = missing_id.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for round in 0..4usize {
                for idx in 0..all_present.len() {
                    let pos = (idx + tid + round) % all_present.len();
                    let (id, expected) = &all_present[pos];
                    assert!(ro.contains(id).unwrap());
                    assert_eq!(&ro.get(id).unwrap(), expected);
                    let prefix = &expected[..expected.len().min(4)];
                    assert_eq!(
                        ro.get_if_prefix(id, prefix, None).unwrap().as_ref(),
                        Some(expected)
                    );
                    assert_eq!(
                        ro.get_if_prefix(id, b"\xff\xff\xff\xff", None).unwrap(),
                        None
                    );
                }

                // Batch reads mixing staged in-memory, spilled, backing, and duplicates.
                let ids: Vec<&ObjectId> = all_present
                    .iter()
                    .map(|(id, _)| id)
                    .chain(all_present.first().map(|(id, _)| id))
                    .collect();
                let batch = ro.get_batch(&ids).unwrap();
                assert_eq!(batch.len(), ids.len());
                for (got, expected) in batch.iter().zip(
                    all_present
                        .iter()
                        .map(|(_, b)| b)
                        .chain(all_present.first().map(|(_, b)| b)),
                ) {
                    assert_eq!(got, expected);
                }

                let mut contains_ids = ids.clone();
                contains_ids.push(&missing_id);
                let present = ro.contains_batch(&contains_ids).unwrap();
                assert_eq!(present.len(), contains_ids.len());
                assert!(present[..ids.len()].iter().all(|&p| p));
                assert!(!present[ids.len()]);
                assert!(!ro.contains(&missing_id).unwrap());
                assert!(matches!(ro.get(&missing_id), Err(KernelError::NotFound(_))));
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    // Spill directory stays intact while ReadOnlyOverlayStore is alive, then is cleaned up on drop.
    assert!(spill_path.exists());
    drop(ro);
    assert!(!spill_path.exists());
}

#[test]
fn read_only_overlay_detects_corrupted_spilled_file() {
    let dir = TempStoreDir::new("read-only-corrupt-spill");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 0);

    let bytes = encoded_blob(b"spilled-payload-to-corrupt");
    let id = overlay.put(&bytes).unwrap();
    let spill_path = overlay
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .unwrap()
        .object_path(0);

    let ro = overlay.into_read_only(fs_store.clone());
    assert_eq!(ro.get(&id).unwrap(), bytes);

    // Corrupt spilled file on disk and verify integrity error is reported.
    let mut corrupted = fs::read(&spill_path).unwrap();
    corrupted[0] ^= 0xff;
    fs::write(&spill_path, &corrupted).unwrap();

    assert!(matches!(ro.get(&id), Err(KernelError::Integrity(_))));
}
