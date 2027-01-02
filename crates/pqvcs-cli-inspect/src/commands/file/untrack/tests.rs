//! Unit and end-to-end tests for `ord file untrack` subtree resolution,
//! `TreeCache` reuse, `NameFolding`, `--dry-run` parity, and `WcState` delta
//! journal persistence.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::tree::{TreeCache, TreePatch};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{resolve_and_validate_untrack_paths, untrack, FileUntrackArgs};
use crate::commands::integrate::load_change;
use crate::commands::{open_index_read_only, RunContext};
use crate::ops::record;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::term::Presentation;

struct PerObjectCountingStore {
    inner: MemoryStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
}

impl PerObjectCountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: RefCell::new(HashMap::new()),
        }
    }

    fn count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }

    fn reset(&self) {
        self.gets.borrow_mut().clear();
    }
}

impl ObjectStore for PerObjectCountingStore {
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
}

fn put_blob(store: &impl ObjectStore, content: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        content,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_tree(store: &impl ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
    let mut tree_entries: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.to_vec(),
            kind: *kind,
            target: (*target).clone(),
        })
        .collect();
    tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(tree_entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_empty_tree(store: &impl ObjectStore) -> ObjectId {
    put_tree(store, &[])
}

fn make_ctx(root: &Path, key_store_path: &Path) -> RunContext {
    RunContext::resolve_from(root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(key_store_path)
}

fn enable_case_insensitive(root: &Path) {
    let cfg = root.join(".ord/config");
    let text = fs::read_to_string(&cfg).unwrap();
    let mut replaced = false;
    let mut updated: String = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            if let Some(("case_insensitive", _)) = l.split_once(" = ") {
                replaced = true;
                "case_insensitive = true\n".to_owned()
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    if !replaced {
        updated.push_str("case_insensitive = true\n");
    }
    fs::write(&cfg, updated).unwrap();
}

fn filesystem_supports_case_distinct_names() -> bool {
    let probe = TestDir::new();
    fs::write(probe.0.join("CaseProbe"), b"x\n").unwrap();
    fs::write(probe.0.join("caseprobe"), b"x\n").unwrap();
    fs::read_dir(&probe.0)
        .map(|entries| entries.count() == 2)
        .unwrap_or(false)
}

#[test]
fn resolve_skips_unrelated_sibling_trees_and_reuses_cache_for_splice() {
    let mut f = fixture();
    init(&mut f);
    fs::write(f.repo.root().join(".gitignore"), "build/\n").unwrap();

    let store = PerObjectCountingStore::new();
    let blob = put_blob(&store, b"payload\n");

    // Target subtree: build/nested/out.log
    let nested_tree = put_tree(&store, &[(b"out.log", EntryKind::File, &blob)]);
    let build_tree = put_tree(&store, &[(b"nested", EntryKind::Directory, &nested_tree)]);

    // Unrelated deep sibling subtrees that must never be decoded.
    let mut sibling_ids = Vec::new();
    let mut root_entries: Vec<(Vec<u8>, EntryKind, ObjectId)> = Vec::new();
    for i in 0..8usize {
        let leaf_tree = put_tree(&store, &[(b"mod.rs", EntryKind::File, &blob)]);
        let mid_tree = put_tree(&store, &[(b"inner", EntryKind::Directory, &leaf_tree)]);
        sibling_ids.push(leaf_tree);
        sibling_ids.push(mid_tree.clone());
        root_entries.push((
            format!("pkg_{i}").into_bytes(),
            EntryKind::Directory,
            mid_tree,
        ));
    }
    root_entries.push((b"build".to_vec(), EntryKind::Directory, build_tree.clone()));
    let root_refs: Vec<(&[u8], EntryKind, &ObjectId)> = root_entries
        .iter()
        .map(|(n, k, id)| (n.as_slice(), *k, id))
        .collect();
    let root_tree = put_tree(&store, &root_refs);

    store.reset();
    let mut cache = TreeCache::new(&store);
    let targets = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"build/nested/out.log".to_vec()],
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(targets, vec![b"build/nested/out.log".to_vec()]);

    // Only root -> build -> nested should be decoded; all sibling trees stay untouched.
    assert_eq!(store.count(&root_tree), 1);
    assert_eq!(store.count(&build_tree), 1);
    assert_eq!(store.count(&nested_tree), 1);
    for sib in &sibling_ids {
        assert_eq!(
            store.count(sib),
            0,
            "unrelated sibling tree must not be decoded during untrack resolution"
        );
    }

    // Reusing the same TreeCache for splice_into must not re-fetch already-cached trees.
    let patches = vec![(b"build/nested/out.log".to_vec(), TreePatch::Remove)];
    let _new_tree = cache.splice_into(&store, &root_tree, &patches).unwrap();
    assert_eq!(store.count(&root_tree), 1);
    assert_eq!(store.count(&build_tree), 1);
    assert_eq!(store.count(&nested_tree), 1);
}

#[test]
fn resolve_handles_empty_dirs_opaque_dirs_root_filter_and_folding_cases() {
    let mut f = fixture();
    init(&mut f);
    fs::write(
        f.repo.root().join(".gitignore"),
        "*.log\ndist/\nDir/\ndir/\nopaque\n",
    )
    .unwrap();

    let store = PerObjectCountingStore::new();
    let blob = put_blob(&store, b"data\n");
    let empty_tree = put_empty_tree(&store);
    let nested_empty_tree = put_tree(&store, &[(b"inner", EntryKind::Directory, &empty_tree)]);
    let dist_sub = put_tree(&store, &[(b"app.log", EntryKind::File, &blob)]);
    let dist_tree = put_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, &empty_tree),
            (b"sub", EntryKind::Directory, &dist_sub),
        ],
    );
    let upper_dir = put_tree(&store, &[(b"a.log", EntryKind::File, &blob)]);
    let lower_dir = put_tree(&store, &[(b"b.log", EntryKind::File, &blob)]);
    let only_empty_upper = put_empty_tree(&store);
    let non_empty_lower = put_tree(&store, &[(b"c.log", EntryKind::File, &blob)]);
    let keep_blob = put_blob(&store, b"keep\n");
    let mixed_dir = put_tree(
        &store,
        &[
            (b"ignored.log", EntryKind::File, &blob),
            (b"tracked.txt", EntryKind::File, &keep_blob),
        ],
    );

    let root_tree = put_tree(
        &store,
        &[
            (b"Dir", EntryKind::Directory, &upper_dir),
            (b"EmptySib", EntryKind::Directory, &only_empty_upper),
            (b"dir", EntryKind::Directory, &lower_dir),
            (b"dist", EntryKind::Directory, &dist_tree),
            (b"empty_dir", EntryKind::Directory, &empty_tree),
            (b"emptysib", EntryKind::Directory, &non_empty_lower),
            (b"mixed", EntryKind::Directory, &mixed_dir),
            (b"nested_empty", EntryKind::Directory, &nested_empty_tree),
            (b"opaque", EntryKind::Directory, &blob),
        ],
    );

    let strict = NameFolding::default();
    let ci = NameFolding {
        case: true,
        ..NameFolding::default()
    };

    // Empty root filter -> InvalidUsage.
    let mut cache = TreeCache::new(&store);
    let err =
        resolve_and_validate_untrack_paths(&f.repo, &mut cache, &root_tree, &[Vec::new()], strict)
            .unwrap_err();
    assert!(matches!(err, CliError::InvalidUsage(_)), "{err:?}");

    // Empty directory and nested empty directory -> PathNotFound.
    for empty_path in [&b"empty_dir"[..], &b"nested_empty"[..]] {
        let err = resolve_and_validate_untrack_paths(
            &f.repo,
            &mut cache,
            &root_tree,
            &[empty_path.to_vec()],
            strict,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::PathNotFound(ref p) if p == empty_path),
            "{err:?}"
        );
    }

    // Opaque directory (Directory targeting a non-Tree blob) -> treated as a leaf.
    let opaque_targets = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"opaque".to_vec()],
        strict,
    )
    .unwrap();
    assert_eq!(opaque_targets, vec![b"opaque".to_vec()]);

    // Nested directory expands only leaves under EmptyDirs::Omit.
    let dist_targets = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"DIST".to_vec()],
        ci,
    )
    .unwrap();
    assert_eq!(dist_targets, vec![b"dist/sub/app.log".to_vec()]);

    // Exact match wins over folded sibling when NameFolding is enabled.
    let exact_dir =
        resolve_and_validate_untrack_paths(&f.repo, &mut cache, &root_tree, &[b"Dir".to_vec()], ci)
            .unwrap();
    assert_eq!(exact_dir, vec![b"Dir/a.log".to_vec()]);

    // Ambiguous folded directory (both `Dir` and `dir` have leaves) -> AmbiguousPath.
    let ambig =
        resolve_and_validate_untrack_paths(&f.repo, &mut cache, &root_tree, &[b"DIR".to_vec()], ci)
            .unwrap_err();
    assert!(
        matches!(ambig, CliError::AmbiguousPath(ref p) if p == b"DIR"),
        "{ambig:?}"
    );

    // Folded multi-component path that uniquely identifies a child under one sibling succeeds.
    let unique_child = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"DIR/b.log".to_vec()],
        ci,
    )
    .unwrap();
    assert_eq!(unique_child, vec![b"dir/b.log".to_vec()]);

    // Folded directory where one sibling is empty and the other has leaves resolves cleanly.
    let non_empty_sib = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"EMPTYSIB".to_vec()],
        ci,
    )
    .unwrap();
    assert_eq!(non_empty_sib, vec![b"emptysib/c.log".to_vec()]);

    // Directory containing a non-ignored file -> InvalidUsage.
    let not_ignored = resolve_and_validate_untrack_paths(
        &f.repo,
        &mut cache,
        &root_tree,
        &[b"mixed".to_vec()],
        strict,
    )
    .unwrap_err();
    assert!(
        matches!(not_ignored, CliError::InvalidUsage(ref msg) if msg.contains("mixed/tracked.txt")),
        "{not_ignored:?}"
    );
}

#[test]
fn untrack_and_dry_run_match_errors_and_preserve_readonly_dry_run() {
    let mut f = fixture();
    let base_rev = init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let _ = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    // Seed a commit with sibling folded dirs (`Dir/a.log`, `dir/b.log`),
    // an ignored dir (`dist/out.log`), an empty dir (`empty`), and a non-ignored file (`keep.txt`).
    let blob = put_blob(f.repo.store(), b"content\n");
    let gi_blob = put_blob(f.repo.store(), b"*.log\ndist/\nDir/\ndir/\n");
    let empty_tree = put_empty_tree(f.repo.store());
    let upper_dir = put_tree(f.repo.store(), &[(b"a.log", EntryKind::File, &blob)]);
    let lower_dir = put_tree(f.repo.store(), &[(b"b.log", EntryKind::File, &blob)]);
    let dist_dir = put_tree(f.repo.store(), &[(b"out.log", EntryKind::File, &blob)]);
    let tree = put_tree(
        f.repo.store(),
        &[
            (b".gitignore", EntryKind::File, &gi_blob),
            (b"Dir", EntryKind::Directory, &upper_dir),
            (b"dir", EntryKind::Directory, &lower_dir),
            (b"dist", EntryKind::Directory, &dist_dir),
            (b"empty", EntryKind::Directory, &empty_tree),
            (b"keep.txt", EntryKind::File, &blob),
        ],
    );
    let rev = f
        .repo
        .store()
        .put(
            &Change {
                id: ChangeId([7; 16]),
                parents: vec![base_rev],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: b"seed".to_vec(),
                time: 1_000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let view = View::new(rev.clone(), vec![(b"main".to_vec(), rev.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();

    // Materialize matching files on disk and write .gitignore.
    fs::write(root.join(".gitignore"), b"*.log\ndist/\nDir/\ndir/\n").unwrap();
    fs::create_dir_all(root.join("Dir")).unwrap();
    fs::write(root.join("Dir/a.log"), b"content\n").unwrap();
    fs::create_dir_all(root.join("dir")).unwrap();
    fs::write(root.join("dir/b.log"), b"content\n").unwrap();
    fs::create_dir_all(root.join("dist")).unwrap();
    fs::write(root.join("dist/out.log"), b"content\n").unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("keep.txt"), b"content\n").unwrap();
    enable_case_insensitive(&root);
    drop(f.idx);
    drop(f.repo);

    let ctx = make_ctx(&root, &key_store_path);

    // Error parity between --dry-run and real untrack for missing/empty, non-ignored, and ambiguous paths.
    type ErrorCheck = fn(&CliError) -> bool;
    let mut error_cases: Vec<(&str, ErrorCheck)> = vec![
        ("empty", |e| matches!(e, CliError::PathNotFound(_))),
        ("missing.log", |e| matches!(e, CliError::PathNotFound(_))),
        ("keep.txt", |e| matches!(e, CliError::InvalidUsage(_))),
    ];
    if filesystem_supports_case_distinct_names() {
        error_cases.push(("DIR", |e| matches!(e, CliError::AmbiguousPath(_))));
    }
    for &(path, check) in &error_cases {
        let dry_err = untrack(
            &FileUntrackArgs {
                dry_run: true,
                paths: vec![PathBuf::from(path)],
            },
            &ctx,
        )
        .unwrap_err();
        assert!(
            check(&dry_err),
            "dry-run unexpected error for {path}: {dry_err:?}"
        );

        let real_err = untrack(
            &FileUntrackArgs {
                dry_run: false,
                paths: vec![PathBuf::from(path)],
            },
            &ctx,
        )
        .unwrap_err();
        assert!(
            check(&real_err),
            "real unexpected error for {path}: {real_err:?}"
        );
    }

    // Dry-run on folded `DIST` succeeds without mutating wc-state, journal, or `@`.
    let ops_before = {
        let repo = Repo::open(&root, LockMode::Read).unwrap();
        open_index_read_only(&repo).unwrap().ops().len()
    };
    let wc_state_before = fs::read(root.join(".ord/wc-state")).ok();
    let journal_before = fs::read(root.join(".ord/wc-state.journal")).ok();

    untrack(
        &FileUntrackArgs {
            dry_run: true,
            paths: vec![PathBuf::from("DIST")],
        },
        &ctx,
    )
    .unwrap();

    assert_eq!(fs::read(root.join(".ord/wc-state")).ok(), wc_state_before);
    assert_eq!(
        fs::read(root.join(".ord/wc-state.journal")).ok(),
        journal_before
    );
    let ops_after_dry = {
        let repo = Repo::open(&root, LockMode::Read).unwrap();
        open_index_read_only(&repo).unwrap().ops().len()
    };
    assert_eq!(ops_after_dry, ops_before);

    // Real untrack on folded `DIST` succeeds and removes `dist/out.log` from `@`.
    untrack(
        &FileUntrackArgs {
            dry_run: false,
            paths: vec![PathBuf::from("DIST")],
        },
        &ctx,
    )
    .unwrap();
    assert!(root.join("dist/out.log").exists());
    let repo = Repo::open(&root, LockMode::Read).unwrap();
    let idx = open_index_read_only(&repo).unwrap();
    let view = load_view(repo.store(), idx.current_view().unwrap()).unwrap();
    let cur = load_change(repo.store(), repo.workspace_working_copy(&view).unwrap()).unwrap();
    let mut cache = TreeCache::new(repo.store());
    assert!(cache
        .entry_at(&cur.tree, b"dist/out.log")
        .unwrap()
        .is_none());
    assert!(cache.entry_at(&cur.tree, b"keep.txt").unwrap().is_some());
}

#[test]
fn untrack_appends_wc_state_journal_and_compacts_when_threshold_exceeded() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    // Create enough tracked files so `.ord/wc-state` base is large enough that
    // a single-path untrack delta frame stays well below the 10% compaction limit.
    fs::create_dir_all(root.join("src")).unwrap();
    for i in 0..48usize {
        fs::write(
            root.join(format!("src/module_{i:02}_with_a_reasonably_long_name.rs")),
            format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    fs::create_dir_all(root.join("build")).unwrap();
    fs::write(root.join("build/a.log"), b"log-a\n").unwrap();
    fs::write(root.join("build/b.log"), b"log-b\n").unwrap();

    // First snapshot tracks `build/a.log` and `build/b.log`.
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    // Then ignore `build/a.log` and snapshot cleanly so `.ord/wc-state` is saved on disk.
    fs::write(root.join(".gitignore"), b"build/a.log\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    // Force a clean base `.ord/wc-state` without an active journal before testing untrack.
    let base_state = WcState::load(&f.repo).unwrap();
    base_state.save(&f.repo).unwrap();
    drop(f.idx);
    drop(f.repo);

    let wc_state_path = root.join(".ord/wc-state");
    let journal_path = root.join(".ord/wc-state.journal");
    let base_bytes_before = fs::read(&wc_state_path).unwrap();
    assert!(!journal_path.exists());

    let ctx = make_ctx(&root, &key_store_path);

    // 1. Clean working copy untrack: appends to `.ord/wc-state.journal` without rewriting `.ord/wc-state`.
    untrack(
        &FileUntrackArgs {
            dry_run: false,
            paths: vec![PathBuf::from("build/a.log")],
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        fs::read(&wc_state_path).unwrap(),
        base_bytes_before,
        "untrack must not rewrite .ord/wc-state base when journal thresholds allow"
    );
    let journal_len_after_first = fs::metadata(&journal_path).unwrap().len();
    assert!(journal_len_after_first > 40);

    // 2. Dirty working copy untrack (`.gitignore` edited right before untrack):
    //    appends a second frame preserving both the `.gitignore` upsert and `build/b.log` delete.
    fs::write(root.join(".gitignore"), b"build/a.log\nbuild/b.log\n").unwrap();
    untrack(
        &FileUntrackArgs {
            dry_run: false,
            paths: vec![PathBuf::from("build/b.log")],
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        fs::read(&wc_state_path).unwrap(),
        base_bytes_before,
        "second untrack should append another journal frame without rewriting base"
    );
    assert!(fs::metadata(&journal_path).unwrap().len() > journal_len_after_first);

    // Reloading WcState must reflect both untracked deletions and the updated `.gitignore`.
    let repo = Repo::open(&root, LockMode::Read).unwrap();
    let idx = open_index_read_only(&repo).unwrap();
    let view = load_view(repo.store(), idx.current_view().unwrap()).unwrap();
    let cur = load_change(repo.store(), repo.workspace_working_copy(&view).unwrap()).unwrap();
    let loaded = WcState::load(&repo).unwrap();
    assert!(loaded.records.get(b"build/a.log").is_none());
    assert!(loaded.records.get(b"build/b.log").is_none());
    assert!(loaded.records.get(b".gitignore").is_some());
    assert_eq!(loaded.base_tree.as_ref(), Some(&cur.tree));
    drop(idx);
    drop(repo);

    // 3. Compaction fallback: in a tiny repo where a single delta frame exceeds 10%
    //    of the base file size, untrack falls back cleanly to atomic base compaction.
    let mut small = fixture();
    init(&mut small);
    let small_root = small.repo.root().to_path_buf();
    let small_key_dir = TestDir::new();
    let small_key_store_path = small_key_dir.0.join("keys");
    let small_key_store = pqvcs_keystore::KeyStore::file(small_key_store_path.clone());
    let small_verified =
        crate::keys::ensure_key_store_outside_repo(&small_root, &small_key_store).unwrap();
    fs::write(small_root.join("tiny.log"), b"x\n").unwrap();
    let _ = crate::commands::prepare_for_status(
        &small.repo,
        &mut small.idx,
        &small.device,
        &small_verified,
    )
    .unwrap();
    fs::write(small_root.join(".gitignore"), b"tiny.log\n").unwrap();
    let _ = crate::commands::prepare_for_status(
        &small.repo,
        &mut small.idx,
        &small.device,
        &small_verified,
    )
    .unwrap();
    let small_base_state = WcState::load(&small.repo).unwrap();
    small_base_state.save(&small.repo).unwrap();
    drop(small.idx);
    drop(small.repo);

    let small_wc_path = small_root.join(".ord/wc-state");
    let small_journal_path = small_root.join(".ord/wc-state.journal");
    let small_base_before = fs::read(&small_wc_path).unwrap();
    let small_ctx = make_ctx(&small_root, &small_key_store_path);

    untrack(
        &FileUntrackArgs {
            dry_run: false,
            paths: vec![PathBuf::from("tiny.log")],
        },
        &small_ctx,
    )
    .unwrap();
    assert!(
        !small_journal_path.exists(),
        "tiny base should trigger atomic compaction without leaving a journal"
    );
    assert_ne!(fs::read(&small_wc_path).unwrap(), small_base_before);

    let small_repo = Repo::open(&small_root, LockMode::Read).unwrap();
    let small_loaded = WcState::load(&small_repo).unwrap();
    assert!(small_loaded.records.get(b"tiny.log").is_none());
}
