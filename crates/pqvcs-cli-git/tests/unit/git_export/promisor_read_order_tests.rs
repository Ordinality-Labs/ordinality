//! Regression tests for `TreeBuilder::leaf` read ordering, parent-blob reuse,
//! single-read blob/manifest export, and deferred `GitPromisorRef` handling.

use std::cell::RefCell;
use std::collections::HashMap;

use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::attributes::AttributesLoader;
use pqvcs_cli_git::git::config;
use pqvcs_cli_git::git::convert::{self, AttributeScratch, FilterReusePolicy};
use pqvcs_cli_git::git::export::{BuildError, Objects, TreeBuilder};
use pqvcs_cli_git::git::objects::{parse_tree, CatFile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{blob, entry, tree, with_tree_builder, Scratch, FORMAT};

struct PerObjectCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
}

impl<'a> PerObjectCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(HashMap::new()),
        }
    }

    fn count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }
}

impl ObjectStore for PerObjectCountingStore<'_> {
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
        *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner
            .get_if_prefix(id, prefix, max_uncompressed_len_hint)
    }
}

#[test]
fn tree_builder_leaf_reuses_unchanged_files_with_zero_reads_and_reads_changed_files_once() {
    let scratch = Scratch::new();
    // Enable autocrlf so regular text files exercise the non-passthrough clean
    // path while `.bin` files exercise the passthrough binary path via `.gitattributes`.
    scratch.git(&["config", "core.autocrlf", "true"]);
    let repo = &scratch.fixture.repo;

    let attrs_blob = blob(repo, b"*.bin -text\n");
    let unchanged_text = blob(repo, b"unchanged text\r\nline 2\r\n");
    let unchanged_bin = blob(repo, &vec![0xFFu8; 4096]);
    let unchanged_link = blob(repo, b"target-unchanged");

    let changed_text_v1 = blob(repo, b"v1 text\r\n");
    let changed_text_v2 = blob(repo, b"v2 text\r\n");
    let changed_bin_v1 = blob(repo, b"\x00\x01bin-v1");
    let changed_bin_v2 = blob(repo, b"\x00\x02bin-v2");
    let changed_chunked_v2 = blob(repo, &vec![0xABu8; (1 << 20) + 1234]);
    let changed_link_v1 = blob(repo, b"link-v1");
    let changed_link_v2 = blob(repo, b"link-v2");

    let parent_sub = tree(
        repo,
        vec![
            entry(b"unchanged.txt", EntryKind::File, unchanged_text.clone()),
            entry(b"unchanged.bin", EntryKind::File, unchanged_bin.clone()),
            entry(b"unchanged.lnk", EntryKind::Symlink, unchanged_link.clone()),
            entry(b"changed.txt", EntryKind::File, changed_text_v1),
            entry(b"changed.bin", EntryKind::File, changed_bin_v1),
            entry(b"changed.lnk", EntryKind::Symlink, changed_link_v1),
        ],
    );
    let parent_root = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(b"dir", EntryKind::Directory, parent_sub),
        ],
    );

    let child_sub = tree(
        repo,
        vec![
            entry(b"unchanged.txt", EntryKind::File, unchanged_text.clone()),
            entry(b"unchanged.bin", EntryKind::File, unchanged_bin.clone()),
            entry(b"unchanged.lnk", EntryKind::Symlink, unchanged_link.clone()),
            entry(b"changed.txt", EntryKind::File, changed_text_v2.clone()),
            entry(b"changed.bin", EntryKind::File, changed_bin_v2.clone()),
            entry(
                b"changed_chunked.bin",
                EntryKind::File,
                changed_chunked_v2.clone(),
            ),
            entry(b"changed.lnk", EntryKind::Symlink, changed_link_v2.clone()),
        ],
    );
    let child_root = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob),
            entry(b"dir", EntryKind::Directory, child_sub),
        ],
    );

    let cfg = config::read(&scratch.git, repo).unwrap();
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let parent_attrs = attrs_loader.load(repo, &parent_root).unwrap();
    let child_attrs = attrs_loader.load(repo, &child_root).unwrap();
    let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
    let parent_snapshot = convert::snapshot_for_attrs(&parent_attrs, &driver_fingerprints);
    let child_snapshot = convert::snapshot_for_attrs(&child_attrs, &driver_fingerprints);
    let filter_policy = FilterReusePolicy::new(&cfg, &child_snapshot, Some(&parent_snapshot));
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut budget_cache = HashMap::new();

    // First build the parent Git tree and flush it so parent blobs exist in Git.
    let parent_git_tree = {
        let mut objects = Objects {
            repo,
            store: repo.store(),
            tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(repo.store()),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        };
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &mut budget_cache,
            &parent_attrs,
            None,
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let id = builder
            .directory(b"", Some(&parent_root), None, &[])
            .unwrap();
        objects.writer.flush().unwrap();
        id
    };

    // Now build the child tree through a counting store wrapper.
    let counting = PerObjectCountingStore::new(repo.store());
    let child_git_tree = {
        let mut objects = Objects {
            repo,
            store: &counting,
            tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(&counting),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        };
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &mut budget_cache,
            &child_attrs,
            Some(&parent_attrs),
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let id = builder
            .directory(
                b"",
                Some(&child_root),
                Some(pqvcs_cli_git::git::export::ParentDir::new(
                    Some(parent_root.clone()),
                    parent_git_tree,
                )),
                &[],
            )
            .unwrap();
        objects.writer.flush().unwrap();
        id
    };

    // Unchanged files in the modified directory must perform ZERO store reads.
    assert_eq!(
        counting.count(&unchanged_text),
        0,
        "unchanged text file in modified dir must be reused without store.get"
    );
    assert_eq!(
        counting.count(&unchanged_bin),
        0,
        "unchanged passthrough binary file in modified dir must be reused without store.get"
    );
    assert_eq!(
        counting.count(&unchanged_link),
        0,
        "unchanged symlink in modified dir must be reused without store.get"
    );

    // Changed files must be read from ObjectStore ONCE (not twice or three times).
    assert_eq!(
        counting.count(&changed_text_v2),
        1,
        "changed text file must be read exactly once"
    );
    assert_eq!(
        counting.count(&changed_bin_v2),
        1,
        "changed passthrough binary blob must be read exactly once"
    );
    assert_eq!(
        counting.count(&changed_chunked_v2),
        1,
        "changed chunked FileManifest target must be read exactly once"
    );
    assert_eq!(
        counting.count(&changed_link_v2),
        1,
        "changed symlink must be read exactly once"
    );

    // Verify exported Git tree actually contains the expected blobs.
    let mut reader = CatFile::start(&scratch.git).unwrap();
    let (_, root_body) = reader.read(&child_git_tree).unwrap().unwrap();
    let root_entries = parse_tree(FORMAT, &root_body).unwrap();
    let dir_entry = root_entries.iter().find(|e| e.name == b"dir").unwrap();
    let (_, dir_body) = reader.read(&dir_entry.id).unwrap().unwrap();
    let dir_entries = parse_tree(FORMAT, &dir_body).unwrap();
    let txt_entry = dir_entries
        .iter()
        .find(|e| e.name == b"changed.txt")
        .unwrap();
    let (_, txt_blob) = reader.read(&txt_entry.id).unwrap().unwrap();
    assert_eq!(txt_blob, b"v2 text\n");
    let lnk_entry = dir_entries
        .iter()
        .find(|e| e.name == b"changed.lnk")
        .unwrap();
    let (_, lnk_blob) = reader.read(&lnk_entry.id).unwrap().unwrap();
    assert_eq!(lnk_blob, b"link-v2");
}

#[test]
fn tree_builder_leaf_exports_deferred_promisor_and_rejects_format_mismatch() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    let expected_git_id = GitId::new(ObjectFormat::Sha1, &[0x42u8; 20]).unwrap();
    let promisor = GitPromisorRef {
        id: expected_git_id.clone(),
        filter: Some(b"blob:none".to_vec()),
    };
    let promisor_id = repo.store().put(&promisor.encode().unwrap()).unwrap();
    let regular_id = repo
        .store()
        .put(
            &Blob {
                content: b"hello".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root_ok = tree(
        repo,
        vec![
            entry(b"deferred.bin", EntryKind::File, promisor_id),
            entry(b"local.txt", EntryKind::File, regular_id),
        ],
    );

    let exported_tree = with_tree_builder(&scratch, |builder, _| {
        let id = builder.directory(b"", Some(&root_ok), None, &[]).unwrap();
        builder.objects.writer.flush().unwrap();
        id
    });

    let mut reader = CatFile::start(&scratch.git).unwrap();
    let (_, body) = reader.read(&exported_tree).unwrap().unwrap();
    let entries = parse_tree(FORMAT, &body).unwrap();
    let deferred = entries.iter().find(|e| e.name == b"deferred.bin").unwrap();
    assert_eq!(deferred.id, expected_git_id);

    // Mismatched ObjectFormat (SHA-256 promisor inside a SHA-1 Git repo) must fail
    // with CliError::GitData.
    let wrong_fmt_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha256, &[0x99u8; 32]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let wrong_id = repo
        .store()
        .put(&wrong_fmt_promisor.encode().unwrap())
        .unwrap();
    let root_bad = tree(repo, vec![entry(b"bad.bin", EntryKind::File, wrong_id)]);
    let err = with_tree_builder(&scratch, |builder, _| {
        builder.directory(b"", Some(&root_bad), None, &[])
    })
    .expect_err("mismatched promisor ObjectFormat must fail export");
    assert!(
        matches!(err, BuildError::Cli(CliError::GitData(_))),
        "expected CliError::GitData, got {err:?}"
    );
}

#[test]
#[ignore = "benchmark: run with CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test -p pqvcs-cli-git --test unit bench_export_and_promisor_walk -- --ignored --nocapture"]
fn bench_export_and_promisor_walk() {
    use std::time::Instant;

    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    // 1. Modified directory with 100 unchanged 128 KiB files + 1 changed file.
    let mut parent_entries = Vec::new();
    let mut child_entries = Vec::new();
    let mut payload = vec![0x5Au8; 128 * 1024];
    for i in 0..100usize {
        payload[0] = (i & 0xFF) as u8;
        payload[1] = ((i >> 8) & 0xFF) as u8;
        let id = blob(repo, &payload);
        let name = format!("file_{i:03}.bin");
        parent_entries.push(entry(name.as_bytes(), EntryKind::File, id.clone()));
        child_entries.push(entry(name.as_bytes(), EntryKind::File, id));
    }
    let changed_v1 = blob(repo, b"v1");
    let changed_v2 = blob(repo, &vec![0x3Cu8; 128 * 1024]);
    parent_entries.push(entry(b"edited.bin", EntryKind::File, changed_v1));
    child_entries.push(entry(b"edited.bin", EntryKind::File, changed_v2));

    let parent_sub = tree(repo, parent_entries);
    let child_sub = tree(repo, child_entries);
    let parent_root = tree(repo, vec![entry(b"dir", EntryKind::Directory, parent_sub)]);
    let child_root = tree(repo, vec![entry(b"dir", EntryKind::Directory, child_sub)]);

    let cfg = config::read(&scratch.git, repo).unwrap();
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let parent_attrs = attrs_loader.load(repo, &parent_root).unwrap();
    let child_attrs = attrs_loader.load(repo, &child_root).unwrap();
    let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
    let parent_snapshot = convert::snapshot_for_attrs(&parent_attrs, &driver_fingerprints);
    let child_snapshot = convert::snapshot_for_attrs(&child_attrs, &driver_fingerprints);
    let filter_policy = FilterReusePolicy::new(&cfg, &child_snapshot, Some(&parent_snapshot));
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut budget_cache = HashMap::new();

    let parent_git_tree = {
        let mut objects = Objects {
            repo,
            store: repo.store(),
            tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(repo.store()),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        };
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &mut budget_cache,
            &parent_attrs,
            None,
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let id = builder
            .directory(b"", Some(&parent_root), None, &[])
            .unwrap();
        objects.writer.flush().unwrap();
        id
    };

    // Baseline simulation: pre-change export called store.get on every file in the
    // modified directory before parent reuse, plus a second store.get on the changed file.
    let t_before_export = Instant::now();
    let mut before_export_bytes = 0usize;
    let mut before_export_gets = 0usize;
    let child_sub_obj = Tree::decode(&repo.store().get(&child_root).unwrap())
        .unwrap()
        .entries()
        .iter()
        .find(|e| e.name == b"dir")
        .unwrap()
        .target
        .clone();
    let dir_tree = Tree::decode(&repo.store().get(&child_sub_obj).unwrap()).unwrap();
    for e in dir_tree.entries() {
        before_export_bytes += repo.store().get(&e.target).unwrap().len();
        before_export_gets += 1;
        if e.name == b"edited.bin" {
            before_export_bytes += repo.store().get(&e.target).unwrap().len();
            before_export_gets += 1;
        }
    }
    let before_export_ms = t_before_export.elapsed().as_secs_f64() * 1000.0;

    // After: new TreeBuilder::leaf with parent reuse first and single-read miss.
    struct ByteCountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<usize>,
        bytes: RefCell<usize>,
    }
    impl ObjectStore for ByteCountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            let out = self.inner.get(id)?;
            *self.gets.borrow_mut() += 1;
            *self.bytes.borrow_mut() += out.len();
            Ok(out)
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
            let out = self
                .inner
                .get_if_prefix(id, prefix, max_uncompressed_len_hint)?;
            if let Some(ref buf) = out {
                *self.gets.borrow_mut() += 1;
                *self.bytes.borrow_mut() += buf.len();
            }
            Ok(out)
        }
    }

    let counting = ByteCountingStore {
        inner: repo.store(),
        gets: RefCell::new(0),
        bytes: RefCell::new(0),
    };
    let t_after_export = Instant::now();
    {
        let mut objects = Objects {
            repo,
            store: &counting,
            tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(&counting),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        };
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &mut budget_cache,
            &child_attrs,
            Some(&parent_attrs),
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let _ = builder
            .directory(
                b"",
                Some(&child_root),
                Some(pqvcs_cli_git::git::export::ParentDir::new(
                    Some(parent_root.clone()),
                    parent_git_tree,
                )),
                &[],
            )
            .unwrap();
        objects.writer.flush().unwrap();
    }
    let after_export_ms = t_after_export.elapsed().as_secs_f64() * 1000.0;
    let after_export_gets = *counting.gets.borrow();
    let after_export_bytes = *counting.bytes.borrow();

    // 2. Sparse tree walk across 10 directories (1 in-cone, 9 out-of-cone), 20 blobs each.
    let promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x11u8; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let promisor_id = repo.store().put(&promisor.encode().unwrap()).unwrap();
    let mut sparse_root_entries = Vec::new();
    for d in 0..10usize {
        let mut sub_entries = Vec::new();
        for f in 0..20usize {
            payload[0] = d as u8;
            payload[1] = f as u8;
            let id = blob(repo, &payload);
            sub_entries.push(entry(
                format!("f_{f:02}.bin").as_bytes(),
                EntryKind::File,
                id,
            ));
        }
        if d == 0 {
            sub_entries.push(entry(b"deferred.bin", EntryKind::File, promisor_id.clone()));
        }
        let sub_id = tree(repo, sub_entries);
        sparse_root_entries.push(entry(
            format!("pkg_{d:02}").as_bytes(),
            EntryKind::Directory,
            sub_id,
        ));
    }
    let sparse_root = tree(repo, sparse_root_entries);

    // Baseline: full-tree walk calling store.get on every tree & leaf without pruning or probes.
    let t_before_walk = Instant::now();
    let mut before_walk_gets = 0usize;
    let mut before_walk_bytes = 0usize;
    let mut stack = vec![sparse_root.clone()];
    while let Some(tid) = stack.pop() {
        let raw = repo.store().get(&tid).unwrap();
        before_walk_gets += 1;
        before_walk_bytes += raw.len();
        let t = Tree::decode(&raw).unwrap();
        for e in t.entries() {
            match e.kind {
                EntryKind::Directory => stack.push(e.target.clone()),
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                    let raw = repo.store().get(&e.target).unwrap();
                    before_walk_gets += 1;
                    before_walk_bytes += raw.len();
                }
                _ => {}
            }
        }
    }
    let before_walk_ms = t_before_walk.elapsed().as_secs_f64() * 1000.0;

    // After: collect_promisor_entries_in_tree with cone pruning + get_if_prefix + dedup.
    let walk_counter = ByteCountingStore {
        inner: repo.store(),
        gets: RefCell::new(0),
        bytes: RefCell::new(0),
    };
    let t_after_walk = Instant::now();
    let found = pqvcs_cli_git::git::promisor::collect_promisor_entries_in_tree(
        &walk_counter,
        &sparse_root,
        |path| path.starts_with(b"pkg_00/"),
        |dir| dir == b"pkg_00" || dir.starts_with(b"pkg_00/"),
    )
    .unwrap();
    let after_walk_ms = t_after_walk.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(found.len(), 1);

    eprintln!(
        "BENCH export_modified_dir: before={before_export_ms:.2}ms ({before_export_gets} gets, {before_export_bytes} bytes) | after={after_export_ms:.2}ms ({after_export_gets} gets, {after_export_bytes} bytes)"
    );
    eprintln!(
        "BENCH sparse_promisor_walk: before={before_walk_ms:.2}ms ({before_walk_gets} gets, {before_walk_bytes} bytes) | after={after_walk_ms:.2}ms ({} gets, {} bytes)",
        *walk_counter.gets.borrow(),
        *walk_counter.bytes.borrow()
    );
}
