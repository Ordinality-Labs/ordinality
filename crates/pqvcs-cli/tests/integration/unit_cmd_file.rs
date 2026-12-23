use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use pqvcs_cli::commands::file::*;

#[test]
fn split_lines_handles_empty_lf_crlf_and_no_trailing_newline() {
    assert!(split_lines(b"").is_empty());
    assert_eq!(split_lines(b"\n"), vec![&b""[..]]);
    assert_eq!(split_lines(b"a\nb\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\r\nb\r\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\nb"), vec![&b"a"[..], &b"b"[..]]);
}

#[test]
fn parse_line_range_validates_bounds() {
    assert_eq!(parse_line_range("1,5").unwrap(), (1, 5));
    assert_eq!(parse_line_range("3,3").unwrap(), (3, 3));
    assert!(parse_line_range("0,5").is_err());
    assert!(parse_line_range("5,3").is_err());
    assert!(parse_line_range("1").is_err());
    assert!(parse_line_range("a,b").is_err());
}

#[test]
fn path_filter_matches_exact_file_and_directory_prefix() {
    let filters = vec![b"src".to_vec()];
    assert!(matches_any_filter(b"src", &filters));
    assert!(matches_any_filter(b"src/lib.rs", &filters));
    assert!(!matches_any_filter(b"src2/lib.rs", &filters));
    assert!(matches_any_filter(b"anything", &[]));
    assert!(matches_any_filter(b"anything", &[Vec::new()]));
}

#[test]
fn search_file_streaming_skips_chunked_binary_and_matches_across_chunks() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();

    // 2 MiB binary file with a NUL byte in the leading 8,192 bytes.
    let mut bin = vec![b'a'; 2 << 20];
    bin[100] = 0;
    let bin_id = store_file(&store, HashAlgorithm::Sha384, &bin, &params).unwrap();
    let matcher = PatternMatcher::compile("a", true, false).unwrap();
    let mut matches = Vec::new();
    search_file_streaming(&store, &bin_id, &matcher, |line_no, line| {
        matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert!(matches.is_empty());
    assert_eq!(
        store.gets.get(),
        2,
        "binary search should fetch only manifest + first chunk"
    );

    // >1 MiB text file with CRLF lines spanning chunk boundaries.
    let mut text = Vec::new();
    for i in 0..100_000usize {
        let line = format!("line-{i:06}-payload\r\n");
        text.extend_from_slice(line.as_bytes());
    }
    assert!(text.len() > (1 << 20));
    let text_id = store_file(&store, HashAlgorithm::Sha384, &text, &params).unwrap();
    let needle = PatternMatcher::compile("line-050000", true, false).unwrap();
    let mut text_matches = Vec::new();
    search_file_streaming(&store, &text_id, &needle, |line_no, line| {
        text_matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert_eq!(text_matches.len(), 1);
    assert_eq!(text_matches[0].0, 50_001);
    assert_eq!(text_matches[0].1, b"line-050000-payload");
}

#[test]
fn blob_cache_evicts_lru_within_byte_budget_and_supports_two_active_handles() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();
    let a_id = store_file(&store, HashAlgorithm::Sha384, &[b'a'; 64], &params).unwrap();
    let b_id = store_file(&store, HashAlgorithm::Sha384, &[b'b'; 64], &params).unwrap();
    let c_id = store_file(&store, HashAlgorithm::Sha384, &[b'c'; 64], &params).unwrap();

    // Budget fits two 64-byte blobs (128 bytes total).
    let mut cache = BlobCache::new(128);
    let a = cache.get_or_load(&store, &a_id).unwrap();
    let b = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(a.len(), 64);
    assert_eq!(b.len(), 64);
    assert_eq!(cache.total_bytes, 128);
    assert_eq!(store.gets.get(), 2);

    // Refresh `a` so `b` is least recently used.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 2);

    // Loading `c` evicts `b` while keeping `a` cached; caller still holds `b`.
    let c = cache.get_or_load(&store, &c_id).unwrap();
    assert_eq!(c.len(), 64);
    assert_eq!(b[0], b'b');
    assert_eq!(cache.total_bytes, 128);
    assert_eq!(store.gets.get(), 3);

    // `a` is a hit; `b` was evicted so reloading it hits the store.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 3);
    let _ = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(store.gets.get(), 4);

    // Even when two blobs each exceed the budget, the caller can hold both Rc handles simultaneously.
    let mut tiny_cache = BlobCache::new(32);
    let h1 = tiny_cache.get_or_load(&store, &a_id).unwrap();
    let h2 = tiny_cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(h1[0], b'a');
    assert_eq!(h2[0], b'b');
    assert_eq!(tiny_cache.entries.len(), 1);
    assert_eq!(tiny_cache.total_bytes, 64);
}
