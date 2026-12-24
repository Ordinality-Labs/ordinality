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
        .any(|e| e.name.as_deref() == Some(b"Big.bin"))
        && entries
            .iter()
            .any(|e| e.name.as_deref() == Some(b"big.bin"));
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
        ..GitWcRules::default()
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
fn ignored_untracked_entries_skip_symlink_metadata_and_preserve_symlink_safety() {
    struct MetadataLogGuard;
    impl MetadataLogGuard {
        fn start() -> Self {
            SYMLINK_METADATA_LOG.with(|log| {
                *log.borrow_mut() = Some(Vec::new());
            });
            Self
        }
        fn take(&self) -> Vec<std::path::PathBuf> {
            SYMLINK_METADATA_LOG.with(|log| log.borrow_mut().take().unwrap_or_default())
        }
    }
    impl Drop for MetadataLogGuard {
        fn drop(&mut self) {
            SYMLINK_METADATA_LOG.with(|log| {
                *log.borrow_mut() = None;
            });
        }
    }

    let mut f = setup();
    write(&f, ".gitignore", b"*.ign\nignored_dir/\nlink_to_dir/\n");
    write(&f, "tracked.txt", b"hello");
    write(&f, "skip1.ign", b"ignored-1");
    write(&f, "sub/skip2.ign", b"ignored-2");
    write(&f, "ignored_dir/inside.txt", b"ignored-dir-file");
    write(&f, "real_dir/child.txt", b"child");

    #[cfg(unix)]
    let has_symlink =
        std::os::unix::fs::symlink(root(&f).join("real_dir"), root(&f).join("link_to_dir")).is_ok();
    #[cfg(windows)]
    let has_symlink =
        std::os::windows::fs::symlink_dir(root(&f).join("real_dir"), root(&f).join("link_to_dir"))
            .is_ok();

    let guard = MetadataLogGuard::start();
    let r = snap(&mut f);
    let stat_paths = guard.take();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // Ignored untracked files and directories must never trigger symlink_metadata
    // when DirEntry::file_type() provides the entry type.
    for forbidden in [
        root(&f).join("skip1.ign"),
        root(&f).join("sub/skip2.ign"),
        root(&f).join("ignored_dir"),
        root(&f).join("ignored_dir/inside.txt"),
    ] {
        assert!(
            !stat_paths.contains(&forbidden),
            "expected no symlink_metadata on ignored path {}, got {stat_paths:?}",
            forbidden.display()
        );
    }

    let t = tree(&f);
    assert!(t.contains_key("tracked.txt"));
    assert!(t.contains_key("real_dir/child.txt"));
    assert!(!t.contains_key("skip1.ign"));
    assert!(!t.contains_key("sub/skip2.ign"));
    assert!(!t.contains_key("ignored_dir/inside.txt"));
    if has_symlink {
        // Directory-only rule `link_to_dir/` must not ignore a symlink to a directory,
        // and the symlink must be recorded as a Symlink, never descended as a directory.
        assert_eq!(t["link_to_dir"].0, EntryKind::Symlink);
        assert!(!t.contains_key("link_to_dir/child.txt"));
    }
}

#[cfg(unix)]
#[test]
fn gated_seen_preserves_unmaterialized_pending_and_unwritten_conflict_add_back() {
    let mut f = setup();
    let unmat_id = blob(&f, b"unmat-recorded");
    let pending_id = blob(&f, b"pending-wanted");
    let pending_disk_id = blob(&f, b"pending-disk");
    let conflict_id = blob(&f, b"conflict-obj");
    let submod_id = blob(&f, b"submod-commit");

    let unmat_entry = Entry {
        kind: EntryKind::File,
        target: unmat_id.clone(),
    };
    let pending_entry = Entry {
        kind: EntryKind::File,
        target: pending_id.clone(),
    };
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };
    let submod_entry = Entry {
        kind: EntryKind::Submodule,
        target: submod_id.clone(),
    };

    set_tree(
        &mut f,
        &[
            ("unmat.txt", unmat_entry.clone()),
            ("pending.txt", pending_entry.clone()),
            ("conflict.txt", conflict_entry.clone()),
            ("submod", submod_entry.clone()),
        ],
    );

    let mut s = WcState::new(0);
    s.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: unmat_entry.clone(),
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(pending_entry.clone()),
                disk: pending_disk_id,
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.save(&f.repo).unwrap();

    // Put files on disk for `unmat.txt` and `submod` (as a plain dir without `.git`),
    // while leaving `pending.txt` and `conflict.txt` absent on disk.
    write(&f, "unmat.txt", b"disk-override");
    fs::create_dir(root(&f).join("submod")).unwrap();

    let r = snap(&mut f);
    assert!(
        r.warnings.contains(&Warning::UnmaterializedKept {
            path: b"unmat.txt".to_vec(),
        }),
        "expected UnmaterializedKept for unmat.txt, got {:?}",
        r.warnings
    );
    assert!(
        r.warnings.contains(&Warning::UnmaterializedKept {
            path: b"submod".to_vec(),
        }),
        "expected UnmaterializedKept for submod, got {:?}",
        r.warnings
    );

    let t = tree(&f);
    assert_eq!(t["unmat.txt"], file("unmat-recorded"));
    assert_eq!(t["pending.txt"], file("pending-wanted"));
    assert_eq!(
        t["conflict.txt"],
        (EntryKind::Conflict, conflict_id.render().into_bytes())
    );
    assert_eq!(
        t["submod"],
        (EntryKind::Submodule, submod_id.render().into_bytes())
    );

    let new_s = state(&f);
    assert!(matches!(
        new_s.records.get(&b"unmat.txt"[..]).map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(matches!(
        new_s.records.get(&b"pending.txt"[..]).map(|r| &r.state),
        Some(PathState::Pending {
            wanted: Some(_),
            ..
        })
    ));
    assert!(matches!(
        new_s.records.get(&b"conflict.txt"[..]).map(|r| &r.state),
        Some(PathState::ConflictWritten { written: None, .. })
    ));
}

#[test]
fn iter_under_and_has_key_under_cover_prefixes_siblings_and_long_paths() {
    let mut m = BTreeMap::new();
    for (k, v) in [
        ("a", 1),
        ("a-dash", 2),
        ("a.b", 3),
        ("a/x", 4),
        ("a/y/z", 5),
        ("a0", 6),
        ("b", 7),
    ] {
        m.insert(k.as_bytes().to_vec(), v);
    }

    let got: Vec<(&[u8], i32)> = iter_under(&m, b"a")
        .map(|(k, &v)| (k.as_slice(), v))
        .collect();
    assert_eq!(
        got,
        vec![(&b"a"[..], 1), (&b"a/x"[..], 4), (&b"a/y/z"[..], 5)]
    );
    assert!(has_key_under(&m, b"a"));
    assert!(has_key_under(&m, b"a/y"));
    assert!(!has_key_under(&m, b"a/z"));
    assert!(!has_key_under(&m, b"c"));
    assert_eq!(iter_under(&m, b"").count(), 7);
    assert!(has_key_under(&m, b""));

    // Path >= 512 bytes exercises the heap fallback cleanly.
    let long_prefix = vec![b'p'; 600];
    let mut long_child = long_prefix.clone();
    long_child.extend_from_slice(b"/leaf");
    m.insert(long_child.clone(), 99);
    assert!(has_key_under(&m, &long_prefix));
    let long_got: Vec<&[u8]> = iter_under(&m, &long_prefix)
        .map(|(k, _)| k.as_slice())
        .collect();
    assert_eq!(long_got, vec![long_child.as_slice()]);
}

#[test]
fn reusable_buf_reader_handles_chunked_and_multi_file_reads() {
    use std::io::Read as _;

    // Direct unit check on ReusableBufReader with small reads, Interrupted, and errors.
    struct FlakyReader {
        data: Vec<u8>,
        pos: usize,
        interrupted_once: bool,
        fail_at_end: bool,
    }
    impl io::Read for FlakyReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
            }
            if self.pos >= self.data.len() {
                if self.fail_at_end {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
                }
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len()).min(13);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let mut scratch = vec![0u8; 64];
    let ptr_before = scratch.as_ptr();
    let payload: Vec<u8> = (0..200u8).collect();
    let mut r1 = ReusableBufReader::new(
        FlakyReader {
            data: payload.clone(),
            pos: 0,
            interrupted_once: false,
            fail_at_end: false,
        },
        &mut scratch,
    );
    let mut out = Vec::new();
    let mut tmp = [0u8; 7];
    loop {
        match r1.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!(out, payload);
    assert!(r1.read_err.is_none());
    drop(r1);

    // Reuse the exact same scratch allocation for a failing read.
    assert_eq!(scratch.as_ptr(), ptr_before);
    let mut r2 = ReusableBufReader::new(
        FlakyReader {
            data: b"abc".to_vec(),
            pos: 0,
            interrupted_once: true,
            fail_at_end: true,
        },
        &mut scratch,
    );
    let mut sink = Vec::new();
    let err = r2.read_to_end(&mut sink).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        r2.read_err.as_ref().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(sink, b"abc");

    // End-to-end scan across multiple cache-miss files (small + >256 KiB + >1 MiB chunked).
    let mut f = setup();
    let small = b"small-file".to_vec();
    let medium: Vec<u8> = (0..(300 << 10)).map(|i| (i % 251) as u8).collect();
    let large: Vec<u8> = (0..(1_200 << 10)).map(|i| ((i * 7) % 251) as u8).collect();
    write(&f, "a_small.bin", &small);
    write(&f, "b_medium.bin", &medium);
    write(&f, "c_large.bin", &large);
    let r = snap_with(&mut f, &["c_large.bin"]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(r.too_large.is_empty(), "{:?}", r.too_large);
    let t = tree(&f);
    assert_eq!(t["a_small.bin"].1, small);
    assert_eq!(t["b_medium.bin"].1, medium);
    assert_eq!(t["c_large.bin"].1, large);
}

#[test]
fn scan_honors_pre_resolved_excludes_file_from_git_wc_rules() {
    let mut f = setup();
    let custom_ignore = f.repo.dir().join("custom-global-ignore");
    fs::write(&custom_ignore, b"*.secret\n").unwrap();
    write(&f, "keep.txt", b"visible");
    write(&f, "hidden.secret", b"ignored");

    // Non-colocated repo: git_excludes() would return None, so ignoring
    // `hidden.secret` proves scan.rs used GitWcRules.excludes directly.
    let rules = GitWcRules {
        excludes: Some(vec![(ExcludeSource::ExcludesFile, custom_ignore)]),
        ..GitWcRules::default()
    };
    let (report, _) =
        snapshot_with_rules(&f.repo, &mut f.idx, &f.device, &[], &[], rules, None).unwrap();
    assert!(report.op.is_some());
    let entries = tree(&f);
    assert!(entries.contains_key("keep.txt"));
    assert!(
        !entries.contains_key("hidden.secret"),
        "scan should honor ExcludeSource::ExcludesFile passed via GitWcRules"
    );
}
