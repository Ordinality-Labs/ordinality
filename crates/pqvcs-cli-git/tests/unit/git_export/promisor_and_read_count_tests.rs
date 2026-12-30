use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;

use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::attributes::AttributesLoader;
use pqvcs_cli_git::git::config;
use pqvcs_cli_git::git::convert::{self, AttributeScratch, FilterReusePolicy};
use pqvcs_cli_git::git::export::{BuildError, Objects, ParentDir, TreeBuilder};
use pqvcs_cli_git::git::promisor::{collect_promisor_entries_in_tree, try_load_promisor_ref};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{blob, entry, get, tree, Scratch, FORMAT};

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
    probes: RefCell<HashMap<ObjectId, usize>>,
    bytes_read: RefCell<usize>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(HashMap::new()),
            probes: RefCell::new(HashMap::new()),
            bytes_read: RefCell::new(0),
        }
    }

    fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }

    fn probe_count(&self, id: &ObjectId) -> usize {
        self.probes.borrow().get(id).copied().unwrap_or(0)
    }

    fn total_bytes_read(&self) -> usize {
        *self.bytes_read.borrow()
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let mut gets = self.gets.borrow_mut();
        let count = gets.entry(id.clone()).or_insert(0);
        *count = count.saturating_add(1);
        drop(gets);
        let bytes = self.inner.get(id)?;
        let mut total = self.bytes_read.borrow_mut();
        *total = total.saturating_add(bytes.len());
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn may_have_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len: Option<u64>,
    ) -> Result<bool, KernelError> {
        let mut probes = self.probes.borrow_mut();
        let count = probes.entry(id.clone()).or_insert(0);
        *count = count.saturating_add(1);
        drop(probes);
        self.inner.may_have_prefix(id, prefix, max_uncompressed_len)
    }
}

fn build_tree_with_store(
    scratch: &Scratch,
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    parent_ord: Option<&ObjectId>,
    parent_git: Option<&GitId>,
) -> Result<GitId, CliError> {
    let repo = &scratch.fixture.repo;
    let cfg = config::read(&scratch.git, repo).unwrap();
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let attrs = attrs_loader.load_in(store, tree_id).unwrap();
    let parent_attrs = parent_ord.map(|p| attrs_loader.load_in(store, p).unwrap());
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut objects = Objects {
        repo,
        store,
        tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(store),
        git: &scratch.git,
        cfg: &cfg,
        writer: scratch.writer(),
        reader: None,
        checker: None,
        verified_types: HashMap::new(),
    };
    let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
    let current_snapshot = convert::snapshot_for_attrs(&attrs, &driver_fingerprints);
    let parent_snapshot = parent_attrs
        .as_ref()
        .map(|a| convert::snapshot_for_attrs(a, &driver_fingerprints));
    let filter_policy = FilterReusePolicy::new(&cfg, &current_snapshot, parent_snapshot.as_ref());
    let mut budget_cache = HashMap::new();
    let mut builder = TreeBuilder::new(
        &mut objects,
        &mut attrs_loader,
        &mut budget_cache,
        &attrs,
        parent_attrs.as_deref(),
        &filter_policy,
        &mut scratch_attr,
        &[],
    );
    let parent_dir = parent_git.map(|git| ParentDir::new(parent_ord.cloned(), git.clone()));
    let git_tree = builder
        .directory(b"", Some(tree_id), parent_dir, &[])
        .map_err(|err| match err {
            BuildError::Cli(e) => e,
            BuildError::Missing(msg) => CliError::Git {
                command: "export".to_owned(),
                status: None,
                stderr: msg,
            },
        })?;
    objects.writer.flush()?;
    Ok(git_tree)
}

#[test]
fn leaf_reuses_unchanged_entries_with_zero_reads_and_reads_changed_entries_once() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let alg = repo.config().hash;

    // Configure `.gitattributes` marking `*.bin` as binary passthrough.
    let gitattrs = blob(repo, b"*.bin binary\n");
    let unchanged_txt = blob(repo, &vec![b'x'; 64 * 1024]);
    let unchanged_bin = blob(repo, &vec![0xAB; 64 * 1024]);
    let unchanged_exec = blob(repo, b"#!/bin/sh\necho unchanged\n");
    let unchanged_link = blob(repo, b"target-unchanged");

    let changed_txt_v1 = blob(repo, b"hello v1\n");
    let changed_bin_v1 = blob(repo, &[1, 2, 3, 4]);
    let changed_link_v1 = blob(repo, b"link-v1");

    let parent_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, gitattrs.clone()),
            entry(b"changed.bin", EntryKind::File, changed_bin_v1),
            entry(b"changed.link", EntryKind::Symlink, changed_link_v1),
            entry(b"changed.txt", EntryKind::File, changed_txt_v1),
            entry(b"unchanged.bin", EntryKind::File, unchanged_bin.clone()),
            entry(
                b"unchanged.exec",
                EntryKind::Executable,
                unchanged_exec.clone(),
            ),
            entry(
                b"unchanged.link",
                EntryKind::Symlink,
                unchanged_link.clone(),
            ),
            entry(b"unchanged.txt", EntryKind::File, unchanged_txt.clone()),
        ],
    );

    let parent_git_tree =
        build_tree_with_store(&scratch, repo.store(), &parent_tree, None, None).unwrap();

    // Child tree modifies changed.{txt,bin,link} and adds a chunked FileManifest.
    let changed_txt_v2 = blob(repo, b"hello v2\n");
    let changed_bin_v2 = blob(repo, &[5, 6, 7, 8, 9]);
    let changed_link_v2 = blob(repo, b"link-v2");
    let manifest_payload: Vec<u8> = (0..128 * 1024usize).map(|i| (i % 251) as u8).collect();
    let changed_manifest = store_file(
        repo.store(),
        alg,
        &manifest_payload,
        &ChunkerParams {
            min: 4 * 1024,
            avg: 8 * 1024,
            max: 16 * 1024,
            ..ChunkerParams::default()
        },
    )
    .unwrap();

    let child_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, gitattrs.clone()),
            entry(b"changed.bin", EntryKind::File, changed_bin_v2.clone()),
            entry(b"changed.link", EntryKind::Symlink, changed_link_v2.clone()),
            entry(b"changed.txt", EntryKind::File, changed_txt_v2.clone()),
            entry(b"chunked.bin", EntryKind::File, changed_manifest.clone()),
            entry(b"unchanged.bin", EntryKind::File, unchanged_bin.clone()),
            entry(
                b"unchanged.exec",
                EntryKind::Executable,
                unchanged_exec.clone(),
            ),
            entry(
                b"unchanged.link",
                EntryKind::Symlink,
                unchanged_link.clone(),
            ),
            entry(b"unchanged.txt", EntryKind::File, unchanged_txt.clone()),
        ],
    );

    let counting = CountingStore::new(repo.store());
    let child_git_tree = build_tree_with_store(
        &scratch,
        &counting,
        &child_tree,
        Some(&parent_tree),
        Some(&parent_git_tree),
    )
    .unwrap();

    // Regression assertions: zero store.get calls on unchanged reusable entries.
    assert_eq!(counting.get_count(&unchanged_txt), 0);
    assert_eq!(counting.get_count(&unchanged_bin), 0);
    assert_eq!(counting.get_count(&unchanged_exec), 0);
    assert_eq!(counting.get_count(&unchanged_link), 0);

    // Regression assertions: exactly one store.get call on each changed entry root.
    assert_eq!(counting.get_count(&changed_txt_v2), 1);
    assert_eq!(counting.get_count(&changed_bin_v2), 1);
    assert_eq!(counting.get_count(&changed_link_v2), 1);
    assert_eq!(counting.get_count(&changed_manifest), 1);

    // Verify exported Git tree contents match exactly.
    let exported = scratch.tree_of(&child_git_tree);
    assert_eq!(
        scratch.raw("blob", &get(&exported, b"changed.txt").id),
        b"hello v2\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&exported, b"changed.bin").id),
        &[5, 6, 7, 8, 9]
    );
    assert_eq!(
        scratch.raw("blob", &get(&exported, b"changed.link").id),
        b"link-v2"
    );
    assert_eq!(
        scratch.raw("blob", &get(&exported, b"chunked.bin").id),
        manifest_payload
    );
    let parent_exported = scratch.tree_of(&parent_git_tree);
    assert_eq!(
        get(&exported, b"unchanged.txt").id,
        get(&parent_exported, b"unchanged.txt").id
    );
    assert_eq!(
        get(&exported, b"unchanged.bin").id,
        get(&parent_exported, b"unchanged.bin").id
    );
    assert_eq!(
        get(&exported, b"unchanged.exec").id,
        get(&parent_exported, b"unchanged.exec").id
    );
    assert_eq!(
        get(&exported, b"unchanged.link").id,
        get(&parent_exported, b"unchanged.link").id
    );
}

#[test]
fn leaf_exports_deferred_promisor_ref_and_rejects_format_mismatch() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    let expected_git_id = GitId::new(FORMAT, &[0x42; 20]).unwrap();
    let promisor_ref = GitPromisorRef {
        id: expected_git_id.clone(),
        filter: Some(b"blob:none".to_vec()),
    };
    let promisor_id = repo.store().put(&promisor_ref.encode().unwrap()).unwrap();
    let promisor_tree = tree(
        repo,
        vec![
            entry(b"deferred.txt", EntryKind::File, promisor_id.clone()),
            entry(b"deferred.link", EntryKind::Symlink, promisor_id.clone()),
        ],
    );

    let counting = CountingStore::new(repo.store());
    let git_tree = build_tree_with_store(&scratch, &counting, &promisor_tree, None, None).unwrap();
    let exported = scratch.tree_of(&git_tree);
    assert_eq!(get(&exported, b"deferred.txt").id, expected_git_id);
    assert_eq!(get(&exported, b"deferred.link").id, expected_git_id);
    // One read per entry (2 entries referencing promisor_id), never 2 per entry.
    assert_eq!(counting.get_count(&promisor_id), 2);

    // Format mismatch (SHA-256 promisor in a SHA-1 repo) must return CliError::GitData.
    let bad_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha256, &[0x99; 32]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let bad_id = repo.store().put(&bad_promisor.encode().unwrap()).unwrap();
    let bad_tree = tree(repo, vec![entry(b"bad.txt", EntryKind::File, bad_id)]);
    let err = build_tree_with_store(&scratch, repo.store(), &bad_tree, None, None).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(_)),
        "expected CliError::GitData on promisor ObjectFormat mismatch, got {err:?}"
    );
}

#[test]
fn promisor_probe_skips_full_reads_on_loose_and_packed_non_promisor_blobs() {
    let scratch = Scratch::new();
    let store = scratch.fixture.repo.store();

    // Uncompressed loose regular blob (incompressible 32 KiB).
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut incompressible = Vec::with_capacity(32 * 1024);
    for _ in 0..(32 * 1024) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        incompressible.push((state >> 56) as u8);
    }
    let loose_raw_blob = store
        .put(
            &Blob {
                content: incompressible,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Compressed loose regular blob (compressible 32 KiB).
    let loose_comp_blob = store
        .put(
            &Blob {
                content: vec![b'b'; 32 * 1024],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Loose promisor ref.
    let loose_promisor_obj = GitPromisorRef {
        id: GitId::new(FORMAT, &[0x55; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let loose_promisor = store.put(&loose_promisor_obj.encode().unwrap()).unwrap();

    // Packed regular blob and packed promisor ref (with loose files removed).
    let packed_blob = store
        .put(
            &Blob {
                content: vec![b'c'; 32 * 1024],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let packed_promisor_obj = GitPromisorRef {
        id: GitId::new(FORMAT, &[0x66; 20]).unwrap(),
        filter: Some(b"blob:limit=1m".to_vec()),
    };
    let packed_promisor = store.put(&packed_promisor_obj.encode().unwrap()).unwrap();
    let _ = store
        .pack_objects(&[packed_blob.clone(), packed_promisor.clone()])
        .unwrap();
    let _ = fs::remove_file(store.object_path(&packed_blob));
    let _ = fs::remove_file(store.object_path(&packed_promisor));

    let counting = CountingStore::new(store);
    assert_eq!(
        try_load_promisor_ref(&counting, &loose_raw_blob).unwrap(),
        None
    );
    assert_eq!(
        try_load_promisor_ref(&counting, &loose_comp_blob).unwrap(),
        None
    );
    assert_eq!(
        try_load_promisor_ref(&counting, &packed_blob).unwrap(),
        None
    );
    assert_eq!(
        try_load_promisor_ref(&counting, &loose_promisor).unwrap(),
        Some(loose_promisor_obj)
    );
    assert_eq!(
        try_load_promisor_ref(&counting, &packed_promisor).unwrap(),
        Some(packed_promisor_obj)
    );

    // Zero full store.get reads for all non-promisor blobs!
    assert_eq!(counting.get_count(&loose_raw_blob), 0);
    assert_eq!(counting.get_count(&loose_comp_blob), 0);
    assert_eq!(counting.get_count(&packed_blob), 0);
    // Verified full store.get read for every detected GitPromisorRef!
    assert_eq!(counting.get_count(&loose_promisor), 1);
    assert_eq!(counting.get_count(&packed_promisor), 1);
}

#[test]
fn collect_promisor_entries_deduplicates_leaves_and_prunes_directories() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    let shared_blob = blob(repo, &vec![b'k'; 32 * 1024]);
    let shared_promisor_obj = GitPromisorRef {
        id: GitId::new(FORMAT, &[0x77; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let shared_promisor = repo
        .store()
        .put(&shared_promisor_obj.encode().unwrap())
        .unwrap();
    let pruned_promisor = repo
        .store()
        .put(
            &GitPromisorRef {
                id: GitId::new(FORMAT, &[0x88; 20]).unwrap(),
                filter: Some(b"blob:none".to_vec()),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let in_cone_tree = tree(
        repo,
        vec![
            entry(b"a.bin", EntryKind::File, shared_blob.clone()),
            entry(b"b.bin", EntryKind::File, shared_blob.clone()),
            entry(b"p1.bin", EntryKind::File, shared_promisor.clone()),
            entry(b"p2.bin", EntryKind::File, shared_promisor.clone()),
        ],
    );
    let pruned_leaf_tree = tree(
        repo,
        vec![entry(
            b"hidden.bin",
            EntryKind::File,
            pruned_promisor.clone(),
        )],
    );
    let pruned_dir_tree = tree(
        repo,
        vec![entry(
            b"sub",
            EntryKind::Directory,
            pruned_leaf_tree.clone(),
        )],
    );
    let root_tree = tree(
        repo,
        vec![
            entry(b"in_cone", EntryKind::Directory, in_cone_tree.clone()),
            entry(
                b"out_of_cone",
                EntryKind::Directory,
                pruned_dir_tree.clone(),
            ),
        ],
    );

    let counting = CountingStore::new(repo.store());
    let found = collect_promisor_entries_in_tree(
        &counting,
        &root_tree,
        |path| path.starts_with(b"in_cone/"),
        |dir| dir == b"in_cone" || dir.starts_with(b"in_cone/"),
    )
    .unwrap();

    // Both matching paths referencing the shared promisor target are returned.
    let mut paths: Vec<&[u8]> = found.iter().map(|e| e.path.as_slice()).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        vec![b"in_cone/p1.bin".as_slice(), b"in_cone/p2.bin".as_slice()]
    );

    // Out-of-cone Tree objects were NEVER read.
    assert_eq!(counting.get_count(&pruned_dir_tree), 0);
    assert_eq!(counting.get_count(&pruned_leaf_tree), 0);
    assert_eq!(counting.probe_count(&pruned_promisor), 0);

    // Repeated leaf ObjectIds were probed at most once per walk.
    assert_eq!(counting.probe_count(&shared_blob), 1);
    assert_eq!(counting.get_count(&shared_blob), 0);
    assert_eq!(counting.probe_count(&shared_promisor), 1);
    assert_eq!(counting.get_count(&shared_promisor), 1);
    assert!(counting.total_bytes_read() < 2048);
}

#[test]
fn benchmark_incremental_export_and_sparse_promisor_walk_io() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    // Build a directory with 64 large (64 KiB) unchanged files and 1 edited file.
    let mut parent_entries = Vec::with_capacity(65);
    let mut child_entries = Vec::with_capacity(65);
    for i in 0..64u32 {
        let name = format!("large_{i:03}.dat").into_bytes();
        let payload = vec![(i % 251) as u8; 64 * 1024];
        let id = blob(repo, &payload);
        parent_entries.push(entry(&name, EntryKind::File, id.clone()));
        child_entries.push(entry(&name, EntryKind::File, id));
    }
    let edited_v1 = blob(repo, b"edited v1\n");
    let edited_v2 = blob(repo, b"edited v2\n");
    parent_entries.push(entry(b"edited.txt", EntryKind::File, edited_v1));
    child_entries.push(entry(b"edited.txt", EntryKind::File, edited_v2.clone()));

    let parent_tree = tree(repo, parent_entries);
    let child_tree = tree(repo, child_entries);
    let parent_git_tree =
        build_tree_with_store(&scratch, repo.store(), &parent_tree, None, None).unwrap();

    let counting_export = CountingStore::new(repo.store());
    let start_export = std::time::Instant::now();
    let _child_git_tree = build_tree_with_store(
        &scratch,
        &counting_export,
        &child_tree,
        Some(&parent_tree),
        Some(&parent_git_tree),
    )
    .unwrap();
    let export_elapsed = start_export.elapsed();

    // 64 * 64 KiB = 4 MiB of unchanged files should contribute 0 bytes read;
    // only the Tree objects (~22 KiB across attrs + tree build) and edited.txt are read.
    assert_eq!(counting_export.get_count(&edited_v2), 1);
    assert!(
        counting_export.total_bytes_read() < 32 * 1024,
        "expected <32 KiB read on incremental export (4 MiB unchanged), got {} bytes in {:?}",
        counting_export.total_bytes_read(),
        export_elapsed
    );
    eprintln!(
        "[bench] incremental_export (64x64KiB unchanged + 1 edited): {} bytes read in {:?}",
        counting_export.total_bytes_read(),
        export_elapsed
    );

    // Sparse promisor walk over 8 directories (1 in-cone, 7 out-of-cone) of large blobs.
    let mut root_dirs = Vec::with_capacity(8);
    for d in 0..8u32 {
        let mut dir_entries = Vec::with_capacity(16);
        for f in 0..16u32 {
            let name = format!("f_{f:02}.dat").into_bytes();
            let id = blob(repo, &vec![((d * 16 + f) % 251) as u8; 64 * 1024]);
            dir_entries.push(entry(&name, EntryKind::File, id));
        }
        let sub = tree(repo, dir_entries);
        root_dirs.push(entry(
            format!("pkg_{d:02}").as_bytes(),
            EntryKind::Directory,
            sub,
        ));
    }
    let monorepo_root = tree(repo, root_dirs);
    let counting_walk = CountingStore::new(repo.store());
    let start_walk = std::time::Instant::now();
    let found = collect_promisor_entries_in_tree(
        &counting_walk,
        &monorepo_root,
        |path| path.starts_with(b"pkg_00/"),
        |dir| dir == b"pkg_00" || dir.starts_with(b"pkg_00/"),
    )
    .unwrap();
    let walk_elapsed = start_walk.elapsed();
    assert!(found.is_empty());
    // 8 * 16 * 64 KiB = 8 MiB of blobs; walk must read only the 2 Tree objects (< 4 KiB)!
    assert!(
        counting_walk.total_bytes_read() < 4 * 1024,
        "expected <4 KiB read on sparse promisor walk (8 MiB blobs), got {} bytes in {:?}",
        counting_walk.total_bytes_read(),
        walk_elapsed
    );
    eprintln!(
        "[bench] sparse_promisor_walk (8 dirs x 16x64KiB = 8 MiB blobs, 1 in-cone): {} bytes read in {:?}",
        counting_walk.total_bytes_read(),
        walk_elapsed
    );
}
