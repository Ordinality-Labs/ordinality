use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

use super::{stage_write_hook, FsStore, ObjectStore};
use crate::encoding::Canonical;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::Blob;
use crate::store::test_dir::TestDir;

fn encoded_blob(payload: &[u8]) -> Vec<u8> {
    Blob {
        content: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

#[test]
fn batch_reads_do_not_block_during_concurrent_stage_io() {
    let dir = TestDir::new("fs-batch-concurrent-reads");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let committed_bytes = encoded_blob(b"already-committed-object");
    let committed_id = store.put(&committed_bytes).unwrap();

    let batch = store.batch();
    let staged_bytes = encoded_blob(b"already-staged-object");
    let staged_id = batch.put(&staged_bytes).unwrap();
    let slow_bytes = encoded_blob(b"slow-staging-object");

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            stage_write_hook::set(move || {
                entered_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("reader thread should release writer without deadlocking");
            });
            batch.put(&slow_bytes)
        });

        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("writer should reach staging I/O");

        // While the writer is paused inside temp-file staging I/O, reads must
        // acquire BatchState immediately without blocking.
        assert!(batch.contains(&staged_id).unwrap());
        assert!(batch.contains(&committed_id).unwrap());
        assert_eq!(batch.get(&staged_id).unwrap(), staged_bytes);
        assert_eq!(batch.get(&committed_id).unwrap(), committed_bytes);
        assert_eq!(
            batch.get_batch(&[&staged_id, &committed_id]).unwrap(),
            vec![staged_bytes.clone(), committed_bytes.clone()]
        );

        release_tx.send(()).unwrap();
        let slow_id = writer.join().unwrap().unwrap();
        assert_eq!(batch.get(&slow_id).unwrap(), slow_bytes);
    });

    batch.finish().unwrap();
    assert!(store.list_temp_files().unwrap().is_empty());
    assert_eq!(store.get(&staged_id).unwrap(), staged_bytes);
    assert_eq!(store.get(&committed_id).unwrap(), committed_bytes);
}

#[test]
fn batch_concurrent_duplicate_put_deduplicates_and_removes_extra_temp() {
    let dir = TestDir::new("fs-batch-concurrent-dedup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let encoded = encoded_blob(b"concurrent-duplicate-object");
    let expected_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);

    let barrier = Arc::new(Barrier::new(2));
    std::thread::scope(|scope| {
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t1 = scope.spawn(|| {
            stage_write_hook::set(move || {
                b1.wait();
            });
            batch.put(&encoded)
        });
        let t2 = scope.spawn(|| {
            stage_write_hook::set(move || {
                b2.wait();
            });
            batch.put(&encoded)
        });
        assert_eq!(t1.join().unwrap().unwrap(), expected_id);
        assert_eq!(t2.join().unwrap().unwrap(), expected_id);
    });

    assert_eq!(batch.staged_counts(), (1, 1));
    assert_eq!(
        store.list_temp_files().unwrap().len(),
        1,
        "duplicate temp file should have been removed"
    );

    batch.finish().unwrap();
    assert!(store.list_temp_files().unwrap().is_empty());
    assert_eq!(store.get(&expected_id).unwrap(), encoded);
}
