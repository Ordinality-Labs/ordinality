//! Parity, object-read-count, and benchmark tests for scoped tree flattening
//! across `ord file list`, `ord file search`, `ord archive`, and `ord file track`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::tree_path;
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{flatten, EmptyDirs};
use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::super::archive::{archive_from_store, ArchiveArgs, ArchiveFormat};
use super::super::file_search::PatternMatcher;
use super::super::integrate::load_change;
use super::super::RunContext;
use super::search::{search_from_store, SearchDispatchStats};
use super::track::{current_tracked_entries, track, track_dry_run_with_store, FileTrackArgs};
use super::{
    flatten_revision_tree_scoped, list_from_store, matches_any_filter, resolve_path_filters,
    FileSearchArgs,
};
use crate::ops::test_support::{fixture, init, Fixture, TestDir};
use crate::term::Presentation;

/// `ObjectStore` wrapper that counts both total `get` calls and `Tree` decodes.
struct TreeCountingStore<S> {
    inner: S,
    total_gets: AtomicUsize,
    tree_gets: AtomicUsize,
}

impl<S: ObjectStore> TreeCountingStore<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            total_gets: AtomicUsize::new(0),
            tree_gets: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.total_gets.store(0, Ordering::SeqCst);
        self.tree_gets.store(0, Ordering::SeqCst);
    }

    fn total_gets(&self) -> usize {
        self.total_gets.load(Ordering::SeqCst)
    }

    fn tree_gets(&self) -> usize {
        self.tree_gets.load(Ordering::SeqCst)
    }
}

impl<S: ObjectStore> ObjectStore for TreeCountingStore<S> {
    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.total_gets.fetch_add(1, Ordering::SeqCst);
        let bytes = self.inner.get(id)?;
        if Tree::decode(&bytes).is_ok() {
            self.tree_gets.fetch_add(1, Ordering::SeqCst);
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn put_blob(store: &MemoryStore, content: &[u8]) -> ObjectId {
    store
        .put(
            &Blob {
                content: content.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
}

fn put_tree(store: &MemoryStore, mut entries: Vec<TreeEntry>) -> ObjectId {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn full_filter_paths(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    filters: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    let bytes = store.get(tree_id)?;
    let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
    let mut full = BTreeMap::new();
    flatten(store, &tree, &mut full, None, EmptyDirs::Omit)?;
    let mut resolved = Vec::with_capacity(filters.len());
    for filter in filters {
        if filter.is_empty() {
            resolved.push(Vec::new());
            continue;
        }
        let Some(matched) =
            tree_path::resolve_path_filter(full.keys().map(Vec::as_slice), filter, folding)?
        else {
            return Err(CliError::PathNotFound(filter.clone()));
        };
        resolved.push(matched);
    }
    Ok(full
        .into_iter()
        .filter(|(p, _)| matches_any_filter(p, &resolved))
        .collect())
}

fn scoped_filter_paths(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    filters: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    let entries = flatten_revision_tree_scoped(store, tree_id, filters, folding)?;
    let resolved = resolve_path_filters(&entries, filters, folding)?;
    Ok(entries
        .iter()
        .filter(|(p, _)| matches_any_filter(p, &resolved))
        .map(|(p, e)| (p.to_vec(), e.clone()))
        .collect())
}

#[test]
fn scoped_flatten_matches_full_flatten_across_filter_variants() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = put_blob(&store, b"one");
    let b2 = put_blob(&store, b"two");
    let b3 = put_blob(&store, b"three");

    let sub_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf.txt".to_vec(),
            kind: EntryKind::File,
            target: b1.clone(),
        }],
    );
    let dir_a = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"direct.txt".to_vec(),
                kind: EntryKind::File,
                target: b2.clone(),
            },
            TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: sub_tree,
            },
        ],
    );
    let dir_b = put_tree(
        &store,
        vec![TreeEntry {
            name: b"other.txt".to_vec(),
            kind: EntryKind::File,
            target: b3.clone(),
        }],
    );
    let upper_alpha = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: b1.clone(),
        }],
    );
    let lower_alpha = put_tree(
        &store,
        vec![TreeEntry {
            name: b"b.txt".to_vec(),
            kind: EntryKind::File,
            target: b2.clone(),
        }],
    );
    let mixed = put_tree(
        &store,
        vec![TreeEntry {
            name: b"only.txt".to_vec(),
            kind: EntryKind::File,
            target: b3,
        }],
    );
    let empty_dir = put_tree(&store, Vec::new());

    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"Alpha".to_vec(),
                kind: EntryKind::Directory,
                target: upper_alpha,
            },
            TreeEntry {
                name: b"MixedCase".to_vec(),
                kind: EntryKind::Directory,
                target: mixed,
            },
            TreeEntry {
                name: b"alpha".to_vec(),
                kind: EntryKind::Directory,
                target: lower_alpha,
            },
            TreeEntry {
                name: b"dir_a".to_vec(),
                kind: EntryKind::Directory,
                target: dir_a,
            },
            TreeEntry {
                name: b"dir_b".to_vec(),
                kind: EntryKind::Directory,
                target: dir_b,
            },
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"root.txt".to_vec(),
                kind: EntryKind::File,
                target: b1,
            },
        ],
    );

    let strict = NameFolding::default();
    let case_fold = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    let success_cases: &[(&str, Vec<Vec<u8>>, NameFolding)] = &[
        ("exact file", vec![b"dir_a/sub/leaf.txt".to_vec()], strict),
        ("nested dir", vec![b"dir_a/sub".to_vec()], strict),
        (
            "overlapping parent then child",
            vec![b"dir_a".to_vec(), b"dir_a/sub/leaf.txt".to_vec()],
            strict,
        ),
        (
            "overlapping child then parent",
            vec![b"dir_a/sub".to_vec(), b"dir_a".to_vec()],
            strict,
        ),
        ("no filters", Vec::new(), strict),
        ("empty filter", vec![Vec::new()], strict),
        (
            "folded exact-match preference",
            vec![b"alpha".to_vec()],
            case_fold,
        ),
        (
            "folded unambiguous match",
            vec![b"mixedcase".to_vec()],
            case_fold,
        ),
    ];

    for (label, filters, folding) in success_cases {
        let expected = full_filter_paths(&store, &root, filters, *folding).unwrap();
        let actual = scoped_filter_paths(&store, &root, filters, *folding).unwrap();
        assert_eq!(actual, expected, "parity mismatch for case {label:?}");
    }

    // Missing path returns CliError::PathNotFound in both modes.
    let missing = vec![b"does/not/exist".to_vec()];
    let full_missing = full_filter_paths(&store, &root, &missing, strict);
    let scoped_missing = scoped_filter_paths(&store, &root, &missing, strict);
    assert!(matches!(full_missing, Err(CliError::PathNotFound(ref p)) if p == b"does/not/exist"));
    assert!(matches!(scoped_missing, Err(CliError::PathNotFound(ref p)) if p == b"does/not/exist"));

    // Empty dir under EmptyDirs::Omit produces no entries -> PathNotFound.
    let empty_filter = vec![b"empty".to_vec()];
    let full_empty = full_filter_paths(&store, &root, &empty_filter, strict);
    let scoped_empty = scoped_filter_paths(&store, &root, &empty_filter, strict);
    assert!(matches!(full_empty, Err(CliError::PathNotFound(ref p)) if p == b"empty"));
    assert!(matches!(scoped_empty, Err(CliError::PathNotFound(ref p)) if p == b"empty"));

    // Ambiguous case-folded path returns CliError::AmbiguousPath in both modes.
    let ambig = vec![b"ALPHA".to_vec()];
    let full_ambig = full_filter_paths(&store, &root, &ambig, case_fold);
    let scoped_ambig = scoped_filter_paths(&store, &root, &ambig, case_fold);
    assert!(matches!(full_ambig, Err(CliError::AmbiguousPath(ref p)) if p == b"ALPHA"));
    assert!(matches!(scoped_ambig, Err(CliError::AmbiguousPath(ref p)) if p == b"ALPHA"));
}

fn build_wide_repo_fixture(dirs: usize, files_per_dir: usize) -> (Fixture, TestDir, PathBuf) {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    for d in 0..dirs {
        let dir_path = root.join(format!("dir_{d:03}"));
        std::fs::create_dir_all(&dir_path).unwrap();
        for i in 0..files_per_dir {
            let content = if d == 42 && i == 7 {
                format!("dir {d} file {i} target-needle\n")
            } else {
                format!("dir {d} file {i} filler\n")
            };
            std::fs::write(dir_path.join(format!("file_{i:02}.txt")), content).unwrap();
        }
    }

    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    (f, key_dir, key_store_path)
}

fn current_wc_rev(f: &Fixture) -> ObjectId {
    let view_id = f.idx.current_view().unwrap();
    let view = load_view(f.repo.store(), view_id).unwrap();
    f.repo.workspace_working_copy(&view).unwrap().clone()
}

fn captured_ctx(
    root: &std::path::Path,
    key_store_path: &std::path::Path,
) -> (RunContext, OutputBuffer) {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(key_store_path)
        .with_output_buffers(stdout.clone(), stderr);
    (ctx, stdout)
}

#[test]
fn scoped_commands_read_only_ancestor_and_scoped_trees_on_200_dir_repo() {
    const DIRS: usize = 200;
    const FILES_PER_DIR: usize = 20;

    let (f, _key_dir, key_store_path) = build_wide_repo_fixture(DIRS, FILES_PER_DIR);
    let root = f.repo.root().to_path_buf();
    let rev_id = current_wc_rev(&f);
    let folding = f.repo.config().name_folding();
    let scope = vec![b"dir_042".to_vec()];
    let counted = Arc::new(TreeCountingStore::new(f.repo.store().clone()));

    // 1. `ord file list dir_042`
    counted.reset();
    let (ctx, stdout) = captured_ctx(&root, &key_store_path);
    list_from_store(counted.as_ref(), &rev_id, &scope, folding, &ctx).unwrap();
    let list_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert_eq!(list_out.lines().count(), FILES_PER_DIR);
    assert!(list_out.contains("dir_042/file_07.txt"));
    assert_eq!(
        counted.tree_gets(),
        2,
        "scoped file list should read only root + dir_042 trees"
    );

    // 2. `ord file search target-needle dir_042`
    counted.reset();
    let (ctx, stdout) = captured_ctx(&root, &key_store_path);
    let search_args = FileSearchArgs {
        revision: None,
        fixed_strings: true,
        ignore_case: false,
        context: None,
        after_context: None,
        before_context: None,
        files_with_matches: false,
        count: false,
        pattern: "target-needle".to_owned(),
        paths: vec![PathBuf::from("dir_042")],
    };
    let matcher = Arc::new(PatternMatcher::compile(&search_args.pattern, true, false).unwrap());
    let mut stats = SearchDispatchStats::default();
    search_from_store(
        Arc::clone(&counted),
        &rev_id,
        &search_args,
        matcher,
        &scope,
        folding,
        4,
        &ctx,
        &mut stats,
    )
    .unwrap();
    let search_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        search_out.contains("dir_042/file_07.txt:1:"),
        "unexpected search output: {search_out}"
    );
    assert_eq!(
        counted.tree_gets(),
        2,
        "scoped file search should read only root + dir_042 trees"
    );

    // 3. `ord archive -o out.tar dir_042`
    counted.reset();
    let out_dir = TestDir::new();
    let archive_path = out_dir.0.join("scoped.tar");
    let (ctx, stdout) = captured_ctx(&root, &key_store_path);
    let archive_args = ArchiveArgs {
        rev: None,
        format: Some(ArchiveFormat::Tar),
        prefix: None,
        output: Some(archive_path.clone()),
        paths: vec![PathBuf::from("dir_042")],
        ..ArchiveArgs::default()
    };
    let overlay = ScanOverlayStore::new(counted.as_ref(), f.repo.config().hash);
    archive_from_store(
        &f.repo,
        &overlay,
        &rev_id,
        &archive_args,
        ArchiveFormat::Tar,
        &[],
        &scope,
        folding,
        &ctx,
    )
    .unwrap();
    let archive_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        archive_out.contains("20 entries"),
        "unexpected archive output: {archive_out}"
    );
    assert!(archive_path.exists());
    assert_eq!(
        counted.tree_gets(),
        2,
        "scoped archive should read only root + dir_042 trees"
    );

    // 4. `ord file track --dry-run dir_042/new_untracked.txt`
    let new_file_rel = b"dir_042/new_untracked.txt".to_vec();
    std::fs::write(root.join("dir_042/new_untracked.txt"), b"brand new\n").unwrap();
    let track_scope = vec![new_file_rel.clone()];

    counted.reset();
    let (ctx, stdout) = captured_ctx(&root, &key_store_path);
    track_dry_run_with_store(
        &f.repo,
        counted.as_ref(),
        &f.idx,
        &track_scope,
        folding,
        &ctx,
    )
    .unwrap();
    let dry_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        dry_out.contains("would track dir_042/new_untracked.txt"),
        "unexpected dry-run track output: {dry_out}"
    );
    assert!(
        counted.tree_gets() <= 4,
        "scoped track --dry-run read {} trees (expected <= 4, far below {DIRS})",
        counted.tree_gets()
    );

    // 5. `ord file track dir_042/new_untracked.txt` (non-dry-run)
    // Verify `current_tracked_entries` before and after tracking reads only 2 trees each.
    counted.reset();
    let before =
        current_tracked_entries(&f.repo, counted.as_ref(), &f.idx, &track_scope, folding).unwrap();
    assert!(!before.contains_key(&new_file_rel));
    assert_eq!(
        counted.tree_gets(),
        2,
        "pre-track current_tracked_entries should read only root + dir_042 trees"
    );

    // Release fixture lock while keeping the temp directory alive so `track`
    // can open with LockMode::Write.
    drop(f.idx);
    drop(f.repo);
    let (ctx, stdout) = captured_ctx(&root, &key_store_path);
    track(
        &FileTrackArgs {
            dry_run: false,
            paths: vec![PathBuf::from("dir_042/new_untracked.txt")],
        },
        &ctx,
    )
    .unwrap();
    let track_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        track_out.contains("tracked dir_042/new_untracked.txt"),
        "unexpected track output: {track_out}"
    );

    let repo_after = crate::repo::Repo::open(&root, crate::repo::LockMode::Read).unwrap();
    let idx_after = crate::commands::open_index_read_only(&repo_after).unwrap();
    let counted_after = TreeCountingStore::new(repo_after.store().clone());
    let after = current_tracked_entries(
        &repo_after,
        &counted_after,
        &idx_after,
        &track_scope,
        folding,
    )
    .unwrap();
    assert!(after.contains_key(&new_file_rel));
    assert_eq!(
        counted_after.tree_gets(),
        2,
        "post-track current_tracked_entries should read only root + dir_042 trees"
    );
}

#[test]
#[ignore = "benchmark: run with CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test -p pqvcs-cli-inspect --lib bench_scoped_inspect_commands -- --ignored --nocapture"]
fn bench_scoped_inspect_commands() {
    const DIRS: usize = 200;
    const FILES_PER_DIR: usize = 20;
    const ITERS: usize = 25;

    let (f, _key_dir, key_store_path) = build_wide_repo_fixture(DIRS, FILES_PER_DIR);
    let root = f.repo.root().to_path_buf();
    let rev_id = current_wc_rev(&f);
    let change = load_change(f.repo.store(), &rev_id).unwrap();
    let folding = f.repo.config().name_folding();
    let scope = vec![b"dir_042".to_vec()];
    let counted = Arc::new(TreeCountingStore::new(f.repo.store().clone()));

    // Baseline full-tree flatten (simulating pre-patch flatten_revision_tree).
    counted.reset();
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let bytes = counted.get(&change.tree).unwrap();
        let tree = Tree::decode(&bytes).unwrap();
        let mut map = BTreeMap::new();
        flatten(counted.as_ref(), &tree, &mut map, None, EmptyDirs::Omit).unwrap();
        std::hint::black_box(map.len());
    }
    let baseline_flatten_ms = t0.elapsed().as_secs_f64() * 1000.0 / (ITERS as f64);
    let baseline_flatten_gets = counted.total_gets() / ITERS;
    let baseline_flatten_trees = counted.tree_gets() / ITERS;

    // 1. Scoped `file list`
    counted.reset();
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let (ctx, _) = captured_ctx(&root, &key_store_path);
        list_from_store(counted.as_ref(), &rev_id, &scope, folding, &ctx).unwrap();
    }
    let list_ms = t0.elapsed().as_secs_f64() * 1000.0 / (ITERS as f64);
    let list_gets = counted.total_gets() / ITERS;
    let list_trees = counted.tree_gets() / ITERS;

    // 2. Scoped `file search`
    let search_args = FileSearchArgs {
        revision: None,
        fixed_strings: true,
        ignore_case: false,
        context: None,
        after_context: None,
        before_context: None,
        files_with_matches: false,
        count: false,
        pattern: "target-needle".to_owned(),
        paths: vec![PathBuf::from("dir_042")],
    };
    let matcher = Arc::new(PatternMatcher::compile(&search_args.pattern, true, false).unwrap());
    let mut stats = SearchDispatchStats::default();
    counted.reset();
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let (ctx, _) = captured_ctx(&root, &key_store_path);
        search_from_store(
            Arc::clone(&counted),
            &rev_id,
            &search_args,
            Arc::clone(&matcher),
            &scope,
            folding,
            4,
            &ctx,
            &mut stats,
        )
        .unwrap();
    }
    let search_ms = t0.elapsed().as_secs_f64() * 1000.0 / (ITERS as f64);
    let search_gets = counted.total_gets() / ITERS;
    let search_trees = counted.tree_gets() / ITERS;

    // 3. Scoped `archive`
    let out_dir = TestDir::new();
    let archive_path = out_dir.0.join("bench.tar");
    let archive_args = ArchiveArgs {
        rev: None,
        format: Some(ArchiveFormat::Tar),
        prefix: None,
        output: Some(archive_path),
        force: true,
        paths: vec![PathBuf::from("dir_042")],
        ..ArchiveArgs::default()
    };
    counted.reset();
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let (ctx, _) = captured_ctx(&root, &key_store_path);
        let overlay = ScanOverlayStore::new(counted.as_ref(), f.repo.config().hash);
        archive_from_store(
            &f.repo,
            &overlay,
            &rev_id,
            &archive_args,
            ArchiveFormat::Tar,
            &[],
            &scope,
            folding,
            &ctx,
        )
        .unwrap();
    }
    let archive_ms = t0.elapsed().as_secs_f64() * 1000.0 / (ITERS as f64);
    let archive_gets = counted.total_gets() / ITERS;
    let archive_trees = counted.tree_gets() / ITERS;

    // 4. Scoped `file track --dry-run`
    std::fs::write(root.join("dir_042/bench_new.txt"), b"bench\n").unwrap();
    let track_scope = vec![b"dir_042/bench_new.txt".to_vec()];
    counted.reset();
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let (ctx, _) = captured_ctx(&root, &key_store_path);
        track_dry_run_with_store(
            &f.repo,
            counted.as_ref(),
            &f.idx,
            &track_scope,
            folding,
            &ctx,
        )
        .unwrap();
    }
    let track_ms = t0.elapsed().as_secs_f64() * 1000.0 / (ITERS as f64);
    let track_gets = counted.total_gets() / ITERS;
    let track_trees = counted.tree_gets() / ITERS;

    println!(
        "=== Scoped vs Full-Tree Benchmark (200 dirs x 20 files = 4000 files, {ITERS} iters) ==="
    );
    println!("baseline full flatten : {baseline_flatten_ms:.3} ms/op | gets={baseline_flatten_gets} | trees={baseline_flatten_trees}");
    println!("scoped file list      : {list_ms:.3} ms/op | gets={list_gets} | trees={list_trees}");
    println!(
        "scoped file search    : {search_ms:.3} ms/op | gets={search_gets} | trees={search_trees}"
    );
    println!("scoped archive        : {archive_ms:.3} ms/op | gets={archive_gets} | trees={archive_trees}");
    println!(
        "scoped track --dry-run: {track_ms:.3} ms/op | gets={track_gets} | trees={track_trees}"
    );
}
