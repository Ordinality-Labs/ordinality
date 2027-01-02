//! Unit tests for promisor hydration (`hydrate_promisor_entries`,
//! `rewrite_tree_with_replacements`), lightweight promisor probes
//! (`try_load_promisor_ref`), and promisor tree walks
//! (`collect_promisor_entries_in_tree`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::config::{find_and_read_read_only, FoundGitConfig};
use pqvcs_cli_git::git::promisor::{
    collect_promisor_entries_in_tree, hydrate_promisor_entries, rewrite_tree_with_replacements,
    try_load_promisor_ref, PromisorKey,
};
use pqvcs_kernel::chunk::{read_file, CHUNK_THRESHOLD};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{check_object, Blob, ObjectKind};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

fn run_git_bytes(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("git")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("git should spawn");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write git stdin");
    }
    let out = child.wait_with_output().expect("wait for git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn temp_colocated_repo(tag: &str) -> (std::path::PathBuf, Repo) {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-promisor-test-{tag}-{}-{}",
        std::process::id(),
        hex::encode(ChangeId::random().expect("random id").0)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    run_git_bytes(&dir, &["init", "--quiet", "--template=", "-b", "main"], b"");
    run_git_bytes(&dir, &["config", "core.autocrlf", "false"], b"");
    run_git_bytes(&dir, &["config", "core.eol", "lf"], b"");
    let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).expect("init repo");
    (dir, repo)
}

fn hash_git_blob(dir: &Path, bytes: &[u8]) -> GitId {
    let out = run_git_bytes(dir, &["hash-object", "-w", "--stdin"], bytes);
    let hex_str = String::from_utf8(out).expect("utf8 oid");
    let raw = hex::decode(hex_str.trim()).expect("hex oid");
    GitId::new(ObjectFormat::Sha1, &raw).expect("valid sha1 oid")
}

fn put_promisor(repo: &Repo, git_id: GitId) -> ObjectId {
    let pref = GitPromisorRef {
        id: git_id,
        filter: Some(b"blob:none".to_vec()),
    };
    repo.store()
        .put(&pref.encode().expect("encode promisor"))
        .expect("store promisor")
}

fn lookup_entry(store: &dyn ObjectStore, tree_id: &ObjectId, path: &[&[u8]]) -> TreeEntry {
    let mut cur = tree_id.clone();
    let last_idx = path.len().saturating_sub(1);
    for (idx, part) in path.iter().enumerate() {
        let raw = store.get(&cur).expect("read tree");
        let tree = Tree::decode(&raw).expect("decode tree");
        let entry = tree
            .entries()
            .iter()
            .find(|e| e.name.as_slice() == *part)
            .expect("entry present");
        if idx == last_idx {
            return entry.clone();
        }
        cur = entry.target.clone();
    }
    unreachable!("non-empty path")
}

#[test]
fn hydrate_shared_oid_symlink_and_large_file_keep_distinct_object_kinds() {
    let (dir, repo) = temp_colocated_repo("symlink-file");
    let FoundGitConfig::Ready(git, cfg) = find_and_read_read_only(&repo).expect("read git config")
    else {
        panic!("expected git config to be ready");
    };

    // Payload larger than CHUNK_THRESHOLD so regular files store as FileManifest
    // while symlinks must remain raw Blob objects.
    let large_len = usize::try_from(CHUNK_THRESHOLD)
        .expect("chunk threshold fits usize")
        .saturating_add(64);
    let payload = vec![b'x'; large_len];
    let git_oid = hash_git_blob(&dir, &payload);
    let promisor_target = put_promisor(&repo, git_oid);

    // Test both orderings: file before symlink and symlink before file.
    for (file_name, link_name) in [
        (b"a_file".as_slice(), b"z_link".as_slice()),
        (b"z_file", b"a_link"),
    ] {
        let mut entries = vec![
            TreeEntry {
                name: file_name.to_vec(),
                kind: EntryKind::File,
                target: promisor_target.clone(),
            },
            TreeEntry {
                name: link_name.to_vec(),
                kind: EntryKind::Symlink,
                target: promisor_target.clone(),
            },
        ];
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree::new(entries).expect("build tree");
        let tree_id = repo
            .store()
            .put(&tree.encode().expect("encode tree"))
            .expect("store tree");

        let collected =
            collect_promisor_entries_in_tree(repo.store(), &tree_id, |_| true, |_| true)
                .expect("collect");
        assert_eq!(collected.len(), 2);

        let replacements =
            hydrate_promisor_entries(&repo, repo.store(), &git, &cfg, Some(&tree_id), &collected)
                .expect("hydrate");
        assert_eq!(replacements.len(), 2);

        let file_key = PromisorKey {
            path: file_name.to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        };
        let link_key = PromisorKey {
            path: link_name.to_vec(),
            kind: EntryKind::Symlink,
            target: promisor_target.clone(),
        };
        let file_id = replacements.get(&file_key).expect("file hydrated");
        let link_id = replacements.get(&link_key).expect("symlink hydrated");
        assert_ne!(file_id, link_id);

        let file_raw = repo.store().get(file_id).expect("read hydrated file");
        assert_eq!(
            check_object(&file_raw).expect("check file object"),
            ObjectKind::FileManifest
        );
        let link_raw = repo.store().get(link_id).expect("read hydrated symlink");
        assert_eq!(
            check_object(&link_raw).expect("check symlink object"),
            ObjectKind::Blob
        );
        let link_blob = Blob::decode(&link_raw).expect("decode symlink blob");
        assert_eq!(link_blob.content, payload);

        let rewritten_id =
            rewrite_tree_with_replacements(repo.store(), &tree_id, &replacements).expect("rewrite");
        let rewritten_file = lookup_entry(repo.store(), &rewritten_id, &[file_name]);
        let rewritten_link = lookup_entry(repo.store(), &rewritten_id, &[link_name]);
        assert_eq!(rewritten_file.target, *file_id);
        assert_eq!(rewritten_link.target, *link_id);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hydrate_shared_oid_applies_per_path_gitattributes_and_preserves_out_of_cone() {
    let (dir, repo) = temp_colocated_repo("attrs-sparse");
    let FoundGitConfig::Ready(git, cfg) = find_and_read_read_only(&repo).expect("read git config")
    else {
        panic!("expected git config to be ready");
    };

    let raw_lf = b"hello\nworld\n";
    let git_oid = hash_git_blob(&dir, raw_lf);
    let promisor_target = put_promisor(&repo, git_oid);

    let attrs_blob = repo
        .store()
        .put(
            &Blob {
                content: b"*.crlf text eol=crlf\n*.lf text eol=lf\n".to_vec(),
            }
            .encode()
            .expect("encode attrs"),
        )
        .expect("store attrs");

    let in_cone_tree = Tree::new(vec![
        TreeEntry {
            name: b"a.crlf".to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        },
        TreeEntry {
            name: b"b.lf".to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        },
        TreeEntry {
            name: b"c.crlf".to_vec(),
            kind: EntryKind::Symlink,
            target: promisor_target.clone(),
        },
    ])
    .expect("in-cone tree");
    let in_cone_id = repo
        .store()
        .put(&in_cone_tree.encode().expect("encode in-cone"))
        .expect("store in-cone");

    let out_of_cone_tree = Tree::new(vec![TreeEntry {
        name: b"shared.crlf".to_vec(),
        kind: EntryKind::File,
        target: promisor_target.clone(),
    }])
    .expect("out-of-cone tree");
    let out_of_cone_id = repo
        .store()
        .put(&out_of_cone_tree.encode().expect("encode out-of-cone"))
        .expect("store out-of-cone");

    let root_tree = Tree::new(vec![
        TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: attrs_blob,
        },
        TreeEntry {
            name: b"in-cone".to_vec(),
            kind: EntryKind::Directory,
            target: in_cone_id,
        },
        TreeEntry {
            name: b"out-of-cone".to_vec(),
            kind: EntryKind::Directory,
            target: out_of_cone_id,
        },
    ])
    .expect("root tree");
    let root_id = repo
        .store()
        .put(&root_tree.encode().expect("encode root"))
        .expect("store root");

    let collected = collect_promisor_entries_in_tree(
        repo.store(),
        &root_id,
        |path| path.starts_with(b"in-cone/"),
        |dir| dir == b"in-cone" || dir.starts_with(b"in-cone/"),
    )
    .expect("collect in-cone");
    assert_eq!(collected.len(), 3);

    let replacements =
        hydrate_promisor_entries(&repo, repo.store(), &git, &cfg, Some(&root_id), &collected)
            .expect("hydrate");
    assert_eq!(replacements.len(), 3);

    let rewritten_id =
        rewrite_tree_with_replacements(repo.store(), &root_id, &replacements).expect("rewrite");

    let crlf_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"a.crlf"]);
    let lf_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"b.lf"]);
    let link_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"c.crlf"]);
    let sparse_entry = lookup_entry(
        repo.store(),
        &rewritten_id,
        &[b"out-of-cone", b"shared.crlf"],
    );

    assert_eq!(
        read_file(repo.store(), &crlf_entry.target).expect("read crlf"),
        b"hello\r\nworld\r\n"
    );
    assert_eq!(
        read_file(repo.store(), &lf_entry.target).expect("read lf"),
        b"hello\nworld\n"
    );
    let link_blob = Blob::decode(&repo.store().get(&link_entry.target).expect("read link"))
        .expect("decode link blob");
    assert_eq!(link_blob.content, raw_lf);

    // Out-of-cone entry sharing the exact same GitPromisorRef target must remain deferred.
    assert_eq!(sparse_entry.target, promisor_target);
    assert!(
        try_load_promisor_ref(repo.store(), &sparse_entry.target)
            .expect("check promisor")
            .is_some(),
        "out-of-cone sparse entry must remain a GitPromisorRef"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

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

#[test]
fn rewrite_tree_with_replacements_prunes_untouched_directories() {
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |bytes: &[u8]| {
        mem.put(
            &Blob {
                content: bytes.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        mem.put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };
    let file_entry = |name: &[u8], target: &ObjectId| TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target: target.clone(),
    };
    let dir_entry = |name: &[u8], target: &ObjectId| TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target: target.clone(),
    };

    let old_blob = put_blob(b"old");
    let new_blob = put_blob(b"new");

    let app_untouched_sub = put_tree(vec![file_entry(b"skip.bin", &old_blob)]);
    let app_dir = put_tree(vec![
        file_entry(b"file.bin", &old_blob),
        dir_entry(b"untouched_sub", &app_untouched_sub),
    ]);
    let app_old_nested = put_tree(vec![file_entry(b"file.bin", &old_blob)]);
    let app_old_dir = put_tree(vec![dir_entry(b"nested", &app_old_nested)]);
    let other_deep = put_tree(vec![file_entry(b"deep.bin", &old_blob)]);
    let other_dir = put_tree(vec![dir_entry(b"deep", &other_deep)]);
    let root_tree = put_tree(vec![
        dir_entry(b"app", &app_dir),
        dir_entry(b"app_old", &app_old_dir),
        dir_entry(b"other", &other_dir),
        file_entry(b"root.bin", &old_blob),
    ]);

    // 1. In-cone nested replacement reads only root and `app`, pruning `app_old`,
    //    `app/untouched_sub`, and `other/deep`.
    let counting = ProbeCountingStore::new(&mem);
    let mut replacements = HashMap::new();
    replacements.insert(
        PromisorKey {
            path: b"app/file.bin".to_vec(),
            kind: EntryKind::File,
            target: old_blob.clone(),
        },
        new_blob.clone(),
    );
    let rewritten = rewrite_tree_with_replacements(&counting, &root_tree, &replacements).unwrap();
    assert_eq!(
        lookup_entry(&mem, &rewritten, &[b"app", b"file.bin"]).target,
        new_blob
    );
    assert_eq!(
        lookup_entry(&mem, &rewritten, &[b"app", b"untouched_sub"]).target,
        app_untouched_sub
    );
    assert_eq!(
        lookup_entry(&mem, &rewritten, &[b"app_old"]).target,
        app_old_dir
    );
    assert_eq!(
        lookup_entry(&mem, &rewritten, &[b"other"]).target,
        other_dir
    );
    assert_eq!(counting.get_count(&root_tree), 1);
    assert_eq!(counting.get_count(&app_dir), 1);
    assert_eq!(counting.get_count(&app_untouched_sub), 0);
    assert_eq!(counting.get_count(&app_old_dir), 0);
    assert_eq!(counting.get_count(&app_old_nested), 0);
    assert_eq!(counting.get_count(&other_dir), 0);
    assert_eq!(counting.get_count(&other_deep), 0);

    // 2. Root-level file replacement reads only root and prunes all child directories.
    let counting_root = ProbeCountingStore::new(&mem);
    let mut root_replacements = HashMap::new();
    root_replacements.insert(
        PromisorKey {
            path: b"root.bin".to_vec(),
            kind: EntryKind::File,
            target: old_blob.clone(),
        },
        new_blob.clone(),
    );
    let rewritten_root =
        rewrite_tree_with_replacements(&counting_root, &root_tree, &root_replacements).unwrap();
    assert_eq!(
        lookup_entry(&mem, &rewritten_root, &[b"root.bin"]).target,
        new_blob
    );
    assert_eq!(
        lookup_entry(&mem, &rewritten_root, &[b"app"]).target,
        app_dir
    );
    assert_eq!(counting_root.get_count(&root_tree), 1);
    assert_eq!(counting_root.get_count(&app_dir), 0);
    assert_eq!(counting_root.get_count(&app_old_dir), 0);
    assert_eq!(counting_root.get_count(&other_dir), 0);

    // 3. Non-matching kind/target leaves the tree ID unchanged while still pruning untouched dirs.
    let counting_miss = ProbeCountingStore::new(&mem);
    let mut miss_replacements = HashMap::new();
    miss_replacements.insert(
        PromisorKey {
            path: b"app/file.bin".to_vec(),
            kind: EntryKind::Executable,
            target: old_blob,
        },
        new_blob,
    );
    let unchanged =
        rewrite_tree_with_replacements(&counting_miss, &root_tree, &miss_replacements).unwrap();
    assert_eq!(unchanged, root_tree);
    assert_eq!(counting_miss.get_count(&root_tree), 1);
    assert_eq!(counting_miss.get_count(&app_dir), 1);
    assert_eq!(counting_miss.get_count(&app_untouched_sub), 0);
    assert_eq!(counting_miss.get_count(&app_old_dir), 0);
    assert_eq!(counting_miss.get_count(&other_dir), 0);
}
