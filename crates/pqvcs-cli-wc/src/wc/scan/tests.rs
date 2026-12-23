use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::Tree;

use super::*;
#[cfg(unix)]
use crate::wc::test_support::blob;
use crate::wc::test_support::{root, setup, snap_report as snap, write};
#[cfg(unix)]
use crate::wc::tree::build_tree;
use crate::wc::tree::flatten;
use pqvcs_cli_core::ops::test_support::Fixture;

fn snap_with(f: &mut Fixture, include: &[&str]) -> SnapshotReport {
    let include: Vec<Vec<u8>> = include.iter().map(|p| p.as_bytes().to_vec()).collect();
    snapshot_with(&f.repo, &mut f.idx, &f.device, &include).unwrap()
}

fn state(f: &Fixture) -> WcState {
    WcState::load(&f.repo).unwrap()
}

/// The Working_Copy_Change's Tree: path to kind and content (the target's
/// rendered ID for directories and conflicts).
fn tree(f: &Fixture) -> BTreeMap<String, (EntryKind, Vec<u8>)> {
    let store = f.repo.store();
    let (_, change) = current_change(f);
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat.into_iter()
        .map(|(p, e)| {
            let content = match e.kind {
                EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {
                    e.target.render().into_bytes()
                }
                _ => read_file(store, &e.target).unwrap(),
            };
            (String::from_utf8(p).unwrap(), (e.kind, content))
        })
        .collect()
}

const DEFAULT_CAP: u64 = pqvcs_cli_core::repo::DEFAULT_MAX_NEW_FILE_SIZE;

fn current_change(f: &Fixture) -> (ObjectId, Change) {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    (view.working_copy, change)
}

fn file(content: &str) -> (EntryKind, Vec<u8>) {
    (EntryKind::File, content.as_bytes().to_vec())
}

#[cfg(unix)]
fn set_tree(f: &mut Fixture, entries: &[(&str, Entry)]) {
    let store = f.repo.store();
    let map: BTreeMap<Vec<u8>, Entry> = entries
        .iter()
        .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
        .collect();
    let tree = build_tree(store, &map).unwrap();
    let (old, change) = current_change(f);
    let change = Change {
        tree,
        predecessors: vec![old],
        ..change
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

#[test]
fn exact_include_does_not_pull_in_case_clash_sibling() {
    let f = setup();
    let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
    write(&f, "Big.bin", &big);
    write(&f, "big.bin", &big);
    // Only case-sensitive filesystems hold both files at once.
    let entries = list_dir(&root(&f)).unwrap();
    let has_both = entries
        .iter()
        .any(|(n, _)| n.as_deref() == Some(b"Big.bin"))
        && entries
            .iter()
            .any(|(n, _)| n.as_deref() == Some(b"big.bin"));
    if !has_both {
        return;
    }
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    let mut f = Fixture {
        _dir,
        repo,
        idx,
        device,
    };

    let r = snap_with(&mut f, &["Big.bin"]);
    assert_eq!(r.too_large, [(b"big.bin".to_vec(), DEFAULT_CAP + 1)]);
    let t = tree(&f);
    assert!(t.contains_key("Big.bin"));
    assert!(!t.contains_key("big.bin"));
}

#[test]
fn resolve_include_path_does_not_traverse_directory_symlinks() {
    let f = setup();
    let target = root(&f).join("Target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("Secret.bin"), b"x").unwrap();
    let link = root(&f).join("Link");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
    if !linked {
        return;
    }
    // Must not follow `Link` to discover `Secret.bin`.
    assert_eq!(
        resolve_include_path(
            &root(&f),
            b"link/secret.bin",
            NameFolding {
                case: true,
                normalization: crate::wc::portable::Normalization::None,
            }
        ),
        b"link/secret.bin"
    );
}

#[test]
fn resolve_include_path_uses_name_folding_for_ntfs_apfs_and_hfsx() {
    use crate::wc::portable::Normalization;

    const NTFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    const APFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };

    let f = setup();
    let nfc_dir = "Caf\u{00e9}";
    let nfc_file = "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.txt";
    write(&f, nfc_file, b"ok");
    // Verify the exact directory/file spelling written by the host OS.
    let disk_path = resolve_include_path(&root(&f), nfc_file.as_bytes(), APFS);
    assert!(
        !disk_path.is_empty(),
        "expected on-disk entry for {nfc_dir}"
    );

    let nfd_lower = "cafe\u{0301}/re\u{0301}sume\u{0301}.txt".as_bytes();
    let nfd_same_case = "Cafe\u{0301}/Re\u{0301}sume\u{0301}.txt".as_bytes();

    // APFS folds both case and canonical Unicode normalization.
    assert_eq!(resolve_include_path(&root(&f), nfd_lower, APFS), disk_path);
    // HFSX folds HFS+ normalization while remaining case-sensitive.
    assert_eq!(
        resolve_include_path(&root(&f), nfd_same_case, HFSX),
        disk_path
    );
    assert_eq!(resolve_include_path(&root(&f), nfd_lower, HFSX), nfd_lower);
    // NTFS folds case only (no Unicode normalization).
    assert_eq!(
        resolve_include_path(
            &root(&f),
            "CAF\u{00c9}/R\u{00c9}SUM\u{00c9}.TXT".as_bytes(),
            NTFS
        ),
        disk_path
    );
}

#[test]
fn folded_skip_paths_match_case_and_normalization_variants_without_duplicates() {
    use crate::wc::portable::Normalization;

    const NTFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    const APFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };

    // Direct folded_path_key + skip-table invariants across NTFS, APFS, HFSX.
    assert_eq!(
        folded_path_key(NTFS, b"Sparse/File.txt"),
        folded_path_key(NTFS, b"sparse/file.txt")
    );
    assert_ne!(
        folded_path_key(NTFS, "Caf\u{00e9}/a.txt".as_bytes()),
        folded_path_key(NTFS, "Cafe\u{0301}/a.txt".as_bytes())
    );
    assert_eq!(
        folded_path_key(APFS, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(APFS, "cafe\u{0301}/file.txt".as_bytes())
    );
    assert_eq!(
        folded_path_key(HFSX, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(HFSX, "Cafe\u{0301}/File.txt".as_bytes())
    );
    assert_ne!(
        folded_path_key(HFSX, "Caf\u{00e9}/File.txt".as_bytes()),
        folded_path_key(HFSX, "cafe\u{0301}/file.txt".as_bytes())
    );

    // End-to-end sparse checkout scan: a sparse skip-worktree entry `Sparse/Hidden.txt`
    // with a differently-cased file `sparse/hidden.txt` on disk must be skipped during
    // `walk` under NTFS NameFolding and preserved once during `add_back` (no duplicates).
    let mut f = setup();
    write(&f, "Sparse/Hidden.txt", b"original");
    write(&f, "visible.txt", b"shown");
    assert!(snap(&mut f).warnings.is_empty());

    // Reopen fixture with NTFS NameFolding enabled.
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    let mut f = Fixture {
        _dir,
        repo,
        idx,
        device,
    };

    // Remove the original on-disk file and create a differently-cased file.
    let _ = fs::remove_file(root(&f).join("Sparse/Hidden.txt"));
    let _ = fs::remove_dir(root(&f).join("Sparse"));
    write(&f, "sparse/hidden.txt", b"stale wrong-case on disk");

    let rules = GitWcRules {
        symlinks_as_files: cfg!(windows),
        sparse: vec![b"Sparse/Hidden.txt".to_vec()],
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules, None).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scanned = tree(&f);
    assert!(scanned.contains_key("Sparse/Hidden.txt"), "{scanned:?}");
    assert!(
        !scanned.contains_key("sparse/hidden.txt"),
        "sparse skip-worktree path must not produce a duplicate case-colliding entry: {scanned:?}"
    );
    assert_eq!(scanned.len(), 2, "{scanned:?}");
}

#[test]
fn helpers() {
    assert!(under(b"a/b", b"a"));
    assert!(under(b"a", b"a"));
    assert!(!under(b"ab", b"a"));
    assert!(under(b"x", b""));
    assert_eq!(ancestors(b"a/b/c").collect::<Vec<_>>(), [&b"a"[..], b"a/b"]);
    let mut m = BTreeMap::new();
    for k in ["a", "a.b", "a/x", "a/y/z", "a0", "b"] {
        m.insert(k.as_bytes().to_vec(), ());
    }
    let mut got = keys_under(&m, b"a");
    got.sort();
    assert_eq!(got, [b"a".to_vec(), b"a/x".to_vec(), b"a/y/z".to_vec()]);
}

#[test]
fn clean_snapshot_skips_noop_wc_state_save_and_upgrades_freshness() {
    let mut f = setup();
    write(&f, "a.txt", b"hello");
    // Set mtime 10s in the past so SystemClock.now() is past FAST_PATH_MARGIN_NS.
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::OpenOptions::new()
        .write(true)
        .open(root(&f).join("a.txt"))
        .unwrap()
        .set_modified(past)
        .unwrap();

    // First snapshot: creates wc-state and records the file.
    let report = snap(&mut f);
    assert!(report.op.is_some());
    let saved = state(&f);
    let rec = saved.records.get(&b"a.txt"[..]).unwrap().clone();
    assert!(saved.is_fresh(&rec, rec.size, rec.mtime_ns));

    // Clean second snapshot: wc-state exists, records match, already fresh -> skip save.
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let flushes = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushes.is_empty(),
        "expected no dir flushes on clean no-op snapshot, got {flushes:?}"
    );
    assert_eq!(state(&f), saved);

    // Simulate a wc-state written right at the file's mtime (not yet fresh).
    let mut stale_written = saved.clone();
    stale_written.written_ms = rec.mtime_ns / 1_000_000;
    assert!(!stale_written.is_fresh(&rec, rec.size, rec.mtime_ns));
    stale_written.save(&f.repo).unwrap();

    // Snapshot now sees the record newly satisfy WcState::is_fresh -> saves wc-state.
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let flushes = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        !flushes.is_empty(),
        "expected wc-state save when record gains fast-path freshness"
    );
    let upgraded = state(&f);
    assert!(upgraded.written_ms > stale_written.written_ms);
    assert!(upgraded.is_fresh(&rec, rec.size, rec.mtime_ns));

    // Missing wc-state on disk must still be written even with no tree change.
    fs::remove_file(crate::wc::state::path(&f.repo)).unwrap();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert!(crate::wc::state::path(&f.repo).exists());
    assert!(!pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
}

#[test]
fn clean_and_incremental_scans_avoid_redundant_tree_puts() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        puts: std::cell::RefCell<Vec<Vec<u8>>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.puts.borrow_mut().push(encoded.to_vec());
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = setup();
    for d1 in 0..4u8 {
        for d2 in 0..4u8 {
            write(&f, &format!("d{d1}/s{d2}/a.txt"), &[d1, d2, 1]);
            write(&f, &format!("d{d1}/s{d2}/b.txt"), &[d1, d2, 2]);
        }
    }
    snap(&mut f);
    let mut state = WcState::load(&f.repo).unwrap();
    state.written_ms = state.written_ms.saturating_add(5_000);
    state.save(&f.repo).unwrap();

    // Clean scan performs zero object-store puts.
    let clean_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
    };
    let clean =
        scan_revision_with_store(&f.repo, &f.idx, &[], &clean_counter, GitWcRules::default())
            .unwrap();
    assert!(clean.changed.is_none());
    assert_eq!(
        clean_counter.puts.borrow().len(),
        0,
        "clean scan must perform zero puts"
    );

    // Single-file incremental edit writes only O(depth) Tree objects (root + d1 + d1/s2 = 3).
    write(&f, "d1/s2/a.txt", b"modified-content");
    let dirty_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
    };
    let dirty =
        scan_revision_with_store(&f.repo, &f.idx, &[], &dirty_counter, GitWcRules::default())
            .unwrap();
    assert!(dirty.changed.is_some());
    let tree_puts = dirty_counter
        .puts
        .borrow()
        .iter()
        .filter(|bytes| Tree::decode(bytes).is_ok())
        .count();
    assert_eq!(
        tree_puts, 3,
        "single-file depth-2 edit should encode only 3 ancestor trees, got {tree_puts}"
    );
}

#[cfg(unix)]
#[test]
fn execute_only_nested_repository_keeps_tracked_entries_and_warns() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "sub/a", b"tracked");
    snap(&mut f);
    write(&f, "sub/a", b"modified inside nested repo");
    fs::create_dir(root(&f).join("sub/.git")).unwrap();
    let sub = root(&f).join("sub");
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o111)).unwrap();
    if fs::read_dir(&sub).is_ok() {
        // Running as root: chmod 0111 does not deny read_dir.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let r = snap(&mut f);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(r.op, None);
    assert_eq!(tree(&f)["sub/a"], file("tracked"));
    assert_eq!(
        r.warnings,
        [Warning::NestedRepository {
            path: b"sub".to_vec()
        }]
    );
}

#[test]
fn case_variant_gitignore_follows_filesystem_case_sensitivity() {
    let mut f = setup();
    write(&f, ".GitIgnore", b"*.tmp\n");
    write(&f, "skip.tmp", b"temp");
    write(&f, "keep.txt", b"keep");
    let case_insensitive_fs = fs::symlink_metadata(root(&f).join(".gitignore")).is_ok();
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let t = tree(&f);
    assert!(t.contains_key("keep.txt"));
    if case_insensitive_fs {
        assert!(!t.contains_key("skip.tmp"));
    } else {
        assert!(t.contains_key("skip.tmp"));
    }
}

#[test]
fn ignored_directory_with_tracked_file_ignores_untracked_siblings() {
    let mut f = setup();
    write(&f, "ignored_dir/tracked.txt", b"v1");
    snap(&mut f);
    write(&f, ".gitignore", b"ignored_dir/\n");
    write(&f, "ignored_dir/tracked.txt", b"v2");
    write(&f, "ignored_dir/untracked.txt", b"should stay ignored");
    let r = snap(&mut f);
    assert!(r.op.is_some());
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let t = tree(&f);
    assert_eq!(t["ignored_dir/tracked.txt"], file("v2"));
    assert!(!t.contains_key("ignored_dir/untracked.txt"));
}

#[cfg(unix)]
#[test]
fn symlink_fast_path_respects_racy_margin_and_non_symlink_records() {
    use std::os::unix::fs::symlink;

    let mut f = setup();
    let link_path = root(&f).join("link");
    symlink("real_target", &link_path).unwrap();
    let meta = fs::symlink_metadata(&link_path).unwrap();
    let fake = blob(&f, b"fake_target");
    let mtime = mtime_ns(&meta);
    let mtime_ms = mtime / 1_000_000;
    let make_record = |written_ms: u64, state: PathState| {
        let mut s = WcState::new(written_ms);
        s.records.insert(
            b"link".to_vec(),
            WcRecord {
                state,
                size: meta.len(),
                mtime_ns: mtime,
                fingerprint: None,
            },
        );
        s
    };

    // Under 2 seconds: bypasses fast-path and reads the real link target.
    make_record(
        mtime_ms + 1_000,
        PathState::Normal(Entry {
            kind: EntryKind::Symlink,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );

    // At 2 seconds or more: trusts the fresh symlink record without reading disk.
    set_tree(&mut f, &[]);
    make_record(
        mtime_ms + 2_001,
        PathState::Normal(Entry {
            kind: EntryKind::Symlink,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"fake_target".to_vec())
    );
    let s = state(&f);
    assert!(matches!(
        &s.records[&b"link"[..]].state,
        PathState::Normal(e) if e.kind == EntryKind::Symlink && e.target == fake
    ));

    // Symlink replacing a regular file record must bypass the symlink fast-path.
    set_tree(&mut f, &[]);
    make_record(
        mtime_ms + 2_001,
        PathState::Normal(Entry {
            kind: EntryKind::File,
            target: fake.clone(),
        }),
    )
    .save(&f.repo)
    .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );

    // Non-normal record (SymlinkAsFile) must bypass the symlink fast-path.
    set_tree(&mut f, &[]);
    make_record(mtime_ms + 2_001, PathState::SymlinkAsFile { target: fake })
        .save(&f.repo)
        .unwrap();
    snap(&mut f);
    assert_eq!(
        tree(&f)["link"],
        (EntryKind::Symlink, b"real_target".to_vec())
    );
}

#[test]
fn racy_clean_scan_skips_puts_and_mixed_batches_preserve_order() {
    use pqvcs_kernel::object::Blob;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        puts: std::cell::RefCell<Vec<Vec<u8>>>,
        batch_calls: std::cell::Cell<usize>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.puts.borrow_mut().push(encoded.to_vec());
            self.inner.put(encoded)
        }
        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.batch_calls.set(self.batch_calls.get() + 1);
            for bytes in encoded {
                self.puts.borrow_mut().push(bytes.to_vec());
            }
            self.inner.put_batch(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = setup();
    // Create more than MAX_PENDING_FILES (64) files to exercise multiple parallel batches.
    for i in 0..80usize {
        write(
            &f,
            &format!("dir{:02}/file_{i:03}.txt", i % 4),
            format!("payload-{i:03}").as_bytes(),
        );
    }
    snap(&mut f);

    // Force every record inside the 2-second racy-clean window (`!is_fresh`).
    let mut racy_state = WcState::load(&f.repo).unwrap();
    let max_mtime_ms = racy_state
        .records
        .values()
        .map(|r| r.mtime_ns / 1_000_000)
        .max()
        .unwrap_or(0);
    racy_state.written_ms = max_mtime_ms;
    assert!(racy_state
        .records
        .values()
        .all(|r| !racy_state.is_fresh(r, r.size, r.mtime_ns)));
    racy_state.save(&f.repo).unwrap();

    // Racy-clean scan must hash in parallel and skip all ObjectStore puts.
    let racy_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
        batch_calls: std::cell::Cell::new(0),
    };
    let racy = scan_revision_with_store(&f.repo, &f.idx, &[], &racy_counter, GitWcRules::default())
        .unwrap();
    assert!(racy.changed.is_none());
    assert!(racy.report.warnings.is_empty());
    assert_eq!(
        racy_counter.puts.borrow().len(),
        0,
        "racy-clean scan must perform zero object-store puts"
    );
    assert_eq!(
        racy_counter.batch_calls.get(),
        0,
        "racy-clean scan must not call put_batch when no files changed"
    );

    // Mixed batch: unchanged racy-clean files + modified + new + unreadable (on Unix).
    for i in [5usize, 17, 33, 66, 75] {
        write(
            &f,
            &format!("dir{:02}/file_{i:03}.txt", i % 4),
            format!("modified-{i:03}").as_bytes(),
        );
    }
    for i in 0..5usize {
        write(
            &f,
            &format!("dir{:02}/new_{i:03}.txt", i % 4),
            format!("brand-new-{i:03}").as_bytes(),
        );
    }

    #[cfg(unix)]
    let unreadable_paths: Vec<(std::path::PathBuf, Vec<u8>)> = {
        use std::os::unix::fs::PermissionsExt;
        let candidates = [
            (
                root(&f).join("dir01/file_001.txt"),
                b"dir01/file_001.txt".to_vec(),
            ),
            (
                root(&f).join("dir03/file_071.txt"),
                b"dir03/file_071.txt".to_vec(),
            ),
        ];
        let mut locked = Vec::new();
        for (abs, rel) in candidates {
            fs::set_permissions(&abs, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::File::open(&abs).is_err() {
                locked.push((abs, rel));
            } else {
                // Running as root: chmod 000 does not deny read.
                fs::set_permissions(&abs, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        locked
    };

    let mixed_counter = CountingStore {
        inner: f.repo.store(),
        puts: std::cell::RefCell::new(Vec::new()),
        batch_calls: std::cell::Cell::new(0),
    };
    let mixed =
        scan_revision_with_store(&f.repo, &f.idx, &[], &mixed_counter, GitWcRules::default())
            .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (abs, _) in &unreadable_paths {
            fs::set_permissions(abs, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let warning_paths: Vec<Vec<u8>> = mixed
            .report
            .warnings
            .iter()
            .filter_map(|w| match w {
                Warning::Unreadable { path, .. } => Some(path.clone()),
                _ => None,
            })
            .collect();
        let expected_paths: Vec<Vec<u8>> =
            unreadable_paths.into_iter().map(|(_, rel)| rel).collect();
        assert_eq!(
            warning_paths, expected_paths,
            "unreadable warnings in mixed parallel batches must preserve walk order"
        );
    }

    assert!(mixed.changed.is_some());
    let blob_puts = mixed_counter
        .puts
        .borrow()
        .iter()
        .filter(|bytes| Blob::decode(bytes).is_ok())
        .count();
    assert_eq!(
        blob_puts, 10,
        "expected only the 5 modified + 5 new blobs to be stored, got {blob_puts}"
    );
    assert!(
        mixed_counter.batch_calls.get() > 0,
        "modified/new files should be staged via put_batch"
    );
}
