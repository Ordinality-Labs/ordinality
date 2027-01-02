use std::collections::{BTreeMap, HashMap};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use pqvcs_kernel::chunk::{store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::materialize_tree_full;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(label: &str) -> TestDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ord-mat-stream-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    TestDir(path)
}

fn store_bytes(store: &dyn ObjectStore, bytes: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn make_chunked_payload(seed: usize) -> Vec<u8> {
    let len = usize::try_from(CHUNK_THRESHOLD)
        .unwrap()
        .saturating_add(4096);
    (0..len)
        .map(|i| u8::try_from(i.saturating_add(seed) % 251).unwrap_or(0))
        .collect()
}

fn tree_from_entries(store: &dyn ObjectStore, entries: &[(&[u8], Entry)]) -> ObjectId {
    let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for (path, entry) in entries {
        flat.insert(path.to_vec(), entry.clone());
    }
    build_tree(store, &flat).unwrap()
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    single_gets: Mutex<Vec<ObjectId>>,
    batch_ids: Mutex<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            single_gets: Mutex::new(Vec::new()),
            batch_ids: Mutex::new(Vec::new()),
        }
    }

    fn total_fetches(&self, id: &ObjectId) -> usize {
        let singles = self
            .single_gets
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| *seen == id)
            .count();
        let batches = self
            .batch_ids
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| *seen == id)
            .count();
        singles.saturating_add(batches)
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.single_gets.lock().unwrap().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batch_ids
            .lock()
            .unwrap()
            .extend(ids.iter().map(|id| (*id).clone()));
        self.inner.get_batch(ids)
    }
}

struct FailingChunkStore<'a> {
    inner: &'a dyn ObjectStore,
    fail_id: ObjectId,
}

impl ObjectStore for FailingChunkStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if *id == self.fail_id {
            return Err(KernelError::NotFound(id.clone()));
        }
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        if ids.iter().any(|id| **id == self.fail_id) {
            return Err(KernelError::NotFound(self.fail_id.clone()));
        }
        self.inner.get_batch(ids)
    }
}

#[test]
fn materialize_streams_chunked_and_inline_files_without_rereading_prefetched_manifests() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let inline_bytes = b"inline-blob-content\n";
    let inline_id = store_bytes(&store, inline_bytes);

    let regular_chunked = make_chunked_payload(7);
    let regular_chunked_id = store_bytes(&store, &regular_chunked);

    let exec_chunked = make_chunked_payload(29);
    let exec_chunked_id = store_bytes(&store, &exec_chunked);

    let link_target = b"inline.txt";
    let link_id = store_bytes(&store, link_target);

    let tree_id = tree_from_entries(
        &store,
        &[
            (
                b"inline.txt",
                Entry {
                    kind: EntryKind::File,
                    target: inline_id.clone(),
                },
            ),
            (
                b"chunked.bin",
                Entry {
                    kind: EntryKind::File,
                    target: regular_chunked_id.clone(),
                },
            ),
            (
                b"run.sh",
                Entry {
                    kind: EntryKind::Executable,
                    target: exec_chunked_id.clone(),
                },
            ),
            (
                b"link.txt",
                Entry {
                    kind: EntryKind::Symlink,
                    target: link_id.clone(),
                },
            ),
        ],
    );

    let dir = make_temp_dir("prefetch");
    let counting = CountingStore::new(&store);
    materialize_tree_full(&counting, dir.path(), &tree_id, NameFolding::default()).unwrap();

    assert_eq!(
        fs::read(dir.path().join("inline.txt")).unwrap(),
        inline_bytes
    );
    assert_eq!(
        fs::read(dir.path().join("chunked.bin")).unwrap(),
        regular_chunked
    );
    assert_eq!(fs::read(dir.path().join("run.sh")).unwrap(), exec_chunked);
    #[cfg(unix)]
    {
        let mode = fs::metadata(dir.path().join("run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o100, 0, "executable chunked file must set exec bit");
        assert_eq!(
            fs::read_link(dir.path().join("link.txt")).unwrap(),
            Path::new("inline.txt")
        );
    }

    let single_gets = counting.single_gets.lock().unwrap().clone();
    let batch_ids = counting.batch_ids.lock().unwrap().clone();
    for id in [&inline_id, &regular_chunked_id, &exec_chunked_id, &link_id] {
        assert!(
            batch_ids.contains(id),
            "expected {id} to be prefetched in get_batch"
        );
        assert!(
            !single_gets.contains(id),
            "prefetched object {id} must not be re-fetched via store.get"
        );
    }
}

#[test]
fn materialize_unlinks_partial_file_on_mid_stream_chunk_error() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let chunked_bytes = make_chunked_payload(13);
    let chunked_id = store_bytes(&store, &chunked_bytes);
    let manifest = FileManifest::decode(&store.get(&chunked_id).unwrap()).unwrap();
    let second_chunk_id = manifest
        .chunks
        .get(1)
        .expect("expected at least two chunks")
        .0
        .clone();

    let tree_id = tree_from_entries(
        &store,
        &[(
            b"nested/broken.bin",
            Entry {
                kind: EntryKind::File,
                target: chunked_id,
            },
        )],
    );

    let dir = make_temp_dir("mid-stream-err");
    let failing = FailingChunkStore {
        inner: &store,
        fail_id: second_chunk_id,
    };
    let err = materialize_tree_full(&failing, dir.path(), &tree_id, NameFolding::default());
    assert!(
        err.is_err(),
        "missing second chunk must fail materialization"
    );
    assert!(
        !dir.path().join("nested/broken.bin").exists(),
        "partially written regular file must be unlinked on mid-stream error"
    );
}

#[test]
fn materialize_create_or_replace_fails_eexist_before_reading_chunks() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let chunked_bytes = make_chunked_payload(41);
    let chunked_id = store_bytes(&store, &chunked_bytes);
    let manifest = FileManifest::decode(&store.get(&chunked_id).unwrap()).unwrap();
    assert!(manifest.chunks.len() >= 2);

    let tree_id = tree_from_entries(
        &store,
        &[(
            b"chunked.bin",
            Entry {
                kind: EntryKind::File,
                target: chunked_id,
            },
        )],
    );

    let dir = make_temp_dir("eexist-retry");
    fs::write(dir.path().join("chunked.bin"), b"stale-file").unwrap();

    let counting = CountingStore::new(&store);
    materialize_tree_full(&counting, dir.path(), &tree_id, NameFolding::default()).unwrap();

    assert_eq!(
        fs::read(dir.path().join("chunked.bin")).unwrap(),
        chunked_bytes
    );

    let mut unique_chunks: HashMap<&ObjectId, usize> = HashMap::new();
    for (chunk_id, _) in &manifest.chunks {
        *unique_chunks.entry(chunk_id).or_insert(0) += 1;
    }
    for (chunk_id, occurrences) in unique_chunks {
        assert_eq!(
            counting.total_fetches(chunk_id),
            occurrences,
            "EEXIST retry must happen before streaming chunks so {chunk_id} is not fetched twice"
        );
    }
}
