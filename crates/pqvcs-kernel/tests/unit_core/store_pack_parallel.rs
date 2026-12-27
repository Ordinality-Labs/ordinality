use std::fs;

use crate::store_pack::make_tree_object;
use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::write_pack_stream;
use pqvcs_kernel::store::{FsStore, ObjectStore};

#[test]
fn parallel_pack_objects_is_byte_identical_to_sequential_stream_across_batches() {
    let dir_par = TestDir::new("pack-parallel-byte-id-par");
    let dir_seq = TestDir::new("pack-parallel-byte-id-seq");
    let store = FsStore::new(dir_par.path(), HashAlgorithm::Sha384);

    let mut ids = Vec::with_capacity(140);
    let mut payloads = std::collections::HashMap::with_capacity(140);
    for i in 0..140u32 {
        let encoded = if i % 3 == 0 {
            make_tree_object(24, (i % 24) as usize, i as usize).1
        } else if i % 3 == 1 {
            Blob {
                content: vec![(i % 251) as u8; 4096],
            }
            .encode()
            .unwrap()
        } else {
            Blob {
                content: format!("unique-object-{i}-payload").into_bytes(),
            }
            .encode()
            .unwrap()
        };
        let id = store.put(&encoded).unwrap();
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }

    // FsStore::pack_objects sorts by digest and uses write_pack_stream_parallel across bounded batches.
    let par_summary = store.pack_objects(&ids).unwrap();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort_by(|a, b| a.digest().cmp(b.digest()));
    let seq_packs_dir = dir_seq.path().join("packs");
    let seq_summary = write_pack_stream(&seq_packs_dir, HashAlgorithm::Sha384, sorted_ids, |id| {
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    assert_eq!(
        par_summary.pack_path.file_name(),
        seq_summary.pack_path.file_name()
    );
    assert_eq!(
        fs::read(&par_summary.pack_path).unwrap(),
        fs::read(&seq_summary.pack_path).unwrap(),
        "parallel packfile must be byte-for-byte identical to sequential packfile"
    );
    assert_eq!(
        fs::read(&par_summary.idx_path).unwrap(),
        fs::read(&seq_summary.idx_path).unwrap(),
        "parallel pack index must be byte-for-byte identical to sequential index"
    );

    // Removing loose copies leaves every object readable and hash-verified from the pack.
    store.remove_loose_objects(&ids).unwrap();
    for (id, expected) in &payloads {
        assert_eq!(store.get(id).unwrap(), *expected);
    }
}

#[test]
fn batch_written_stats_tracks_only_newly_staged_objects_and_bytes() {
    let dir = TestDir::new("batch-written-stats");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = Blob {
        content: b"alpha".to_vec(),
    }
    .encode()
    .unwrap();
    let b2 = Blob {
        content: b"beta-longer".to_vec(),
    }
    .encode()
    .unwrap();
    // Pre-existing loose object should not be counted again.
    let _ = store.put(&b1).unwrap();

    let batch = store.batch();
    let _ = batch.put(&b1).unwrap(); // already on disk
    let _ = batch.put(&b2).unwrap(); // new
    let _ = batch.put(&b2).unwrap(); // duplicate in same batch
    assert_eq!(batch.written_stats(), (1, b2.len() as u64));
    batch.finish().unwrap();
}

#[test]
fn sample_loose_shard_scales_shard_00_and_handles_missing_shard() {
    let dir = TestDir::new("sample-loose-shard");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert_eq!(store.sample_loose_shard().unwrap(), (0, 0));

    // Create a synthetic valid-length loose file directly in shard 00.
    let shard_00 = dir.path().join("objects").join("sha384").join("00");
    fs::create_dir_all(&shard_00).unwrap();
    let rest_name = "a".repeat(HashAlgorithm::Sha384.len() * 2 - 2);
    let payload = vec![b'z'; 100];
    fs::write(shard_00.join(&rest_name), &payload).unwrap();
    // Temp files in shard 00 must be ignored.
    fs::write(shard_00.join(".tmp-123-0"), b"ignored").unwrap();

    assert_eq!(store.sample_loose_shard().unwrap(), (256, 256 * 100));
}
