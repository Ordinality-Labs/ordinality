use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{rebuild_pack_index_inner, PositionalReader};
use crate::pack::{write_pack, write_v1_pack};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempPacksDir {
    path: PathBuf,
}

impl TempPacksDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqvcs-rebuild-unit-{tag}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempPacksDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_blob(content: Vec<u8>) -> (ObjectId, Vec<u8>) {
    let encoded = Blob { content }.encode().unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    (id, encoded)
}

#[test]
fn non_delta_pack_rebuild_leaves_base_cache_empty_and_matches_serial_and_parallel() {
    let dir = TempPacksDir::new("non-delta-cache");
    let mut objs = Vec::with_capacity(48);
    for i in 0..48u32 {
        let mut content = Vec::with_capacity(4096);
        if i % 2 == 0 {
            // Incompressible pseudo-random bytes -> COMP_RAW
            let mut x = i.wrapping_mul(0x9E37_79B9).wrapping_add(1);
            for _ in 0..700 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                content.extend_from_slice(&x.to_be_bytes());
            }
        } else {
            // Compressible bytes -> COMP_LZ4
            let tag = format!("entry-{i:04}-payload ");
            for _ in 0..160 {
                content.extend_from_slice(tag.as_bytes());
            }
        }
        objs.push(make_blob(content));
    }

    let summary = write_v1_pack(&dir.path, HashAlgorithm::Sha384, objs).unwrap();
    let orig_idx = fs::read(&summary.idx_path).unwrap();

    for workers in [1usize, 4usize] {
        fs::remove_file(&summary.idx_path).unwrap();
        let (rebuilt, base_cache) =
            rebuild_pack_index_inner(&summary.pack_path, Some(workers)).unwrap();
        assert_eq!(rebuilt.object_count, summary.object_count);
        assert_eq!(fs::read(&summary.idx_path).unwrap(), orig_idx);
        assert_eq!(
            base_cache.entry_count(),
            0,
            "non-delta pack must not populate base_cache (workers={workers})"
        );
        assert_eq!(base_cache.total_bytes(), 0);
    }
}

#[test]
fn delta_pack_rebuild_caches_only_referenced_bases_and_matches_serial_and_parallel() {
    let dir = TempPacksDir::new("delta-cache");
    let base_content: Vec<u8> = (0..2048u32).flat_map(|n| n.to_be_bytes()).collect();
    let mut objs = Vec::new();

    // 32 related versions so the writer emits offset deltas referencing earlier bases.
    for version in 0..32usize {
        let mut buf = base_content.clone();
        let pos = (version * 128) % (buf.len() - 32);
        buf[pos..pos + 32].fill(u8::try_from(version + 1).unwrap());
        objs.push(make_blob(buf));
    }
    // 16 unrelated full objects that should never be inserted into base_cache.
    for i in 0..16u32 {
        let mut content = Vec::with_capacity(1200);
        let mut x = i.wrapping_mul(0x85EB_CA6B).wrapping_add(7);
        for _ in 0..300 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            content.extend_from_slice(&x.to_be_bytes());
        }
        objs.push(make_blob(content));
    }

    let total_objects = objs.len();
    let summary = write_pack(&dir.path, HashAlgorithm::Sha384, objs).unwrap();
    let orig_idx = fs::read(&summary.idx_path).unwrap();

    for workers in [1usize, 4usize] {
        fs::remove_file(&summary.idx_path).unwrap();
        let (rebuilt, base_cache) =
            rebuild_pack_index_inner(&summary.pack_path, Some(workers)).unwrap();
        assert_eq!(rebuilt.object_count, summary.object_count);
        assert_eq!(fs::read(&summary.idx_path).unwrap(), orig_idx);
        assert!(
            base_cache.entry_count() > 0,
            "delta pack should cache referenced bases on demand (workers={workers})"
        );
        assert!(
            base_cache.entry_count() < total_objects,
            "base_cache should not contain every object in the pack: cached {} of {}",
            base_cache.entry_count(),
            total_objects
        );
    }
}

#[test]
fn positional_reader_ignores_external_file_cursor_seeks() {
    let dir = TempPacksDir::new("positional-reader-seek");
    let path = dir.path.join("sample.bin");
    let expected: Vec<u8> = (0..24_576u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    fs::write(&path, &expected).unwrap();

    let file = File::open(&path).unwrap();
    let mut reader = BufReader::with_capacity(4096, PositionalReader::new(&file));
    let mut actual = Vec::with_capacity(expected.len());
    let mut chunk = [0u8; 1024];

    for step in 0..(expected.len() / chunk.len()) {
        // Simulate Windows FileExt::seek_read mutating the OS kernel file cursor
        // between buffered sequential reads.
        let mut cursor_handle = &file;
        let seek_target = u64::try_from((step * 137) % 1024).unwrap();
        cursor_handle.seek(SeekFrom::Start(seek_target)).unwrap();

        reader.read_exact(&mut chunk).unwrap();
        actual.extend_from_slice(&chunk);
    }

    assert_eq!(actual, expected);
    let mut eof_probe = [0u8; 1];
    assert_eq!(reader.read(&mut eof_probe).unwrap(), 0);
}
