//! Unit tests for lightweight promisor probes (`try_load_promisor_ref`) and
//! promisor tree walks (`collect_promisor_entries_in_tree`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::promisor::{collect_promisor_entries_in_tree, try_load_promisor_ref};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ord-promisor-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ProbeCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
    probes: RefCell<HashMap<ObjectId, usize>>,
}

impl<'a> ProbeCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(HashMap::new()),
            probes: RefCell::new(HashMap::new()),
        }
    }

    fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }

    fn probe_count(&self, id: &ObjectId) -> usize {
        self.probes.borrow().get(id).copied().unwrap_or(0)
    }
}

impl ObjectStore for ProbeCountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        *self.probes.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner
            .get_if_prefix(id, prefix, max_uncompressed_len_hint)
    }
}

#[test]
fn fs_store_rejects_loose_uncompressed_and_compressed_blobs_without_full_decode() {
    let dir = TempDir::new("loose-probe");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // 1. Uncompressed loose blob (PNG magic skips loose compression).
    let mut png_payload = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    png_payload.resize(32 * 1024, 0x5Au8);
    let uncompressed_id = store
        .put(
            &Blob {
                content: png_payload,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let uncompressed_path = store.object_path(&uncompressed_id);
    let mut raw_disk = fs::read(&uncompressed_path).unwrap();
    assert_ne!(
        raw_disk.first(),
        Some(&0),
        "PNG blob should be stored uncompressed"
    );
    // Corrupt the last byte on disk: full `get` must detect Integrity error,
    // while `try_load_promisor_ref` must reject from the 21-byte prefix alone.
    *raw_disk.last_mut().unwrap() ^= 0xFF;
    fs::write(&uncompressed_path, &raw_disk).unwrap();
    assert!(matches!(
        store.get(&uncompressed_id),
        Err(KernelError::Integrity(_))
    ));
    assert_eq!(
        try_load_promisor_ref(&store, &uncompressed_id).unwrap(),
        None,
        "uncompressed loose blob must be rejected from leading prefix without full read/hash"
    );

    // 2. Compressed loose blob (> 8 KiB uncompressed so header len rejects without decompression).
    let compressible_id = store
        .put(
            &Blob {
                content: vec![b'A'; 32 * 1024],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let compressed_path = store.object_path(&compressible_id);
    let mut comp_disk = fs::read(&compressed_path).unwrap();
    assert_eq!(
        comp_disk.first(),
        Some(&0),
        "repetitive blob should be stored compressed"
    );
    // Corrupt compressed payload after the 12-byte header: full `get` fails,
    // while `try_load_promisor_ref` rejects via header uncompressed_len without decompressing.
    *comp_disk.last_mut().unwrap() ^= 0xFF;
    fs::write(&compressed_path, &comp_disk).unwrap();
    assert!(matches!(
        store.get(&compressible_id),
        Err(KernelError::Integrity(_))
    ));
    assert_eq!(
        try_load_promisor_ref(&store, &compressible_id).unwrap(),
        None,
        "compressed loose blob must be rejected via 12-byte header without decompression/hash"
    );

    // 3. Valid loose GitPromisorRef (including a long filter spec) is detected and verified.
    let long_filter = format!("combine:blob:none+{}", "x".repeat(2048)).into_bytes();
    let promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x11u8; 20]).unwrap(),
        filter: Some(long_filter),
    };
    let promisor_id = store.put(&promisor.encode().unwrap()).unwrap();
    assert_eq!(
        try_load_promisor_ref(&store, &promisor_id).unwrap(),
        Some(promisor)
    );

    // 4. Corrupted loose GitPromisorRef with valid 21-byte prefix still fails integrity check.
    let promisor_path = store.object_path(&promisor_id);
    let mut bad_promisor = fs::read(&promisor_path).unwrap();
    *bad_promisor.last_mut().unwrap() ^= 0x01;
    fs::write(&promisor_path, &bad_promisor).unwrap();
    assert!(matches!(
        try_load_promisor_ref(&store, &promisor_id),
        Err(CliError::Kernel(KernelError::Integrity(_)))
    ));
}

#[test]
fn fs_store_rejects_packed_blob_without_opening_pack_and_detects_packed_promisor() {
    let dir = TempDir::new("packed-probe");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let big_blob = Blob {
        content: vec![b'B'; 32 * 1024],
    }
    .encode()
    .unwrap();
    let promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x22u8; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let promisor_encoded = promisor.encode().unwrap();

    let big_blob_id = store.put(&big_blob).unwrap();
    let promisor_id = store.put(&promisor_encoded).unwrap();

    // Pack both objects and remove the loose copies so reads must use the pack.
    store
        .pack_objects(&[big_blob_id.clone(), promisor_id.clone()])
        .unwrap();
    let _ = fs::remove_file(store.object_path(&big_blob_id));
    let _ = fs::remove_file(store.object_path(&promisor_id));

    // Re-open a fresh FsStore so pack_open_count starts at 0.
    let fresh = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert_eq!(fresh.pack_cache().pack_open_count(), 0);

    // Probing the large packed blob must reject via `.idx` uncompressed_len
    // without opening the `.pack` file at all.
    assert_eq!(try_load_promisor_ref(&fresh, &big_blob_id).unwrap(), None);
    assert_eq!(
        fresh.pack_cache().pack_open_count(),
        0,
        "large packed blob must be rejected from .idx without opening .pack"
    );

    // Probing the packed GitPromisorRef must still load, verify, and decode it.
    assert_eq!(
        try_load_promisor_ref(&fresh, &promisor_id).unwrap(),
        Some(promisor)
    );
}

#[test]
fn collect_promisor_entries_deduplicates_targets_and_prunes_directories() {
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let shared_blob = mem
        .put(
            &Blob {
                content: b"regular content".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x33u8; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let shared_promisor = mem.put(&promisor.encode().unwrap()).unwrap();

    let in_cone_tree = mem
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"b1.txt".to_vec(),
                    kind: EntryKind::File,
                    target: shared_blob.clone(),
                },
                TreeEntry {
                    name: b"b2.txt".to_vec(),
                    kind: EntryKind::File,
                    target: shared_blob.clone(),
                },
                TreeEntry {
                    name: b"p1.bin".to_vec(),
                    kind: EntryKind::File,
                    target: shared_promisor.clone(),
                },
                TreeEntry {
                    name: b"p2.bin".to_vec(),
                    kind: EntryKind::File,
                    target: shared_promisor.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let pruned_leaf_tree = mem
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"ignored.bin".to_vec(),
                kind: EntryKind::File,
                target: shared_promisor.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let pruned_dir_tree = mem
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"nested".to_vec(),
                kind: EntryKind::Directory,
                target: pruned_leaf_tree.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root_tree = mem
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"in_cone".to_vec(),
                    kind: EntryKind::Directory,
                    target: in_cone_tree.clone(),
                },
                TreeEntry {
                    name: b"out_of_cone".to_vec(),
                    kind: EntryKind::Directory,
                    target: pruned_dir_tree.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let counting = ProbeCountingStore::new(&mem);
    let entries = collect_promisor_entries_in_tree(
        &counting,
        &root_tree,
        |path| path.starts_with(b"in_cone/"),
        |dir| dir == b"in_cone" || dir.starts_with(b"in_cone/"),
    )
    .unwrap();

    let mut paths: Vec<&[u8]> = entries.iter().map(|e| e.path.as_slice()).collect();
    paths.sort_unstable();
    assert_eq!(paths, vec![b"in_cone/p1.bin".as_slice(), b"in_cone/p2.bin"]);

    // Repeated leaf ObjectIds must be probed at most once per walk.
    assert_eq!(
        counting.probe_count(&shared_blob),
        1,
        "duplicate non-promisor ObjectId must only be probed once"
    );
    assert_eq!(
        counting.probe_count(&shared_promisor),
        1,
        "duplicate promisor ObjectId must only be probed once"
    );

    // Pruned directories must never have their Tree objects loaded.
    assert_eq!(
        counting.get_count(&pruned_dir_tree),
        0,
        "pruned directory Tree must not be read"
    );
    assert_eq!(
        counting.get_count(&pruned_leaf_tree),
        0,
        "nested pruned directory Tree must not be read"
    );
}
