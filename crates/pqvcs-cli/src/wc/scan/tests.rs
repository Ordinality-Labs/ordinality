use super::*;
use crate::ops::test_support::{fixture, init, Fixture};
use pqvcs_kernel::chunk::read_file;
use std::path::PathBuf;
fn setup() -> Fixture {
    let mut f = fixture();
    init(&mut f);
    f
}

fn root(f: &Fixture) -> PathBuf {
    f.repo.root().to_path_buf()
}

fn write(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

fn snap(f: &mut Fixture) -> SnapshotReport {
    snap_with(f, &[])
}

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

const DEFAULT_CAP: u64 = crate::repo::DEFAULT_MAX_NEW_FILE_SIZE;

fn current_change(f: &Fixture) -> (ObjectId, Change) {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    (view.working_copy, change)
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
    let config_path = root_path.join(".sor/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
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
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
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
    let home = TestDir::new("scan-sparse-folding-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let mut f = setup();
    let git_root = root(&f);
    let run_git = |args: &[&str]| {
        let out = real_git(&git_root, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "user.email", "test@example.invalid"]);
    write(&f, ".sor/git/config", b"format = 1\nobject_format = sha1\n");
    write(&f, "Sparse/Hidden.txt", b"original");
    write(&f, "visible.txt", b"shown");
    assert!(snap(&mut f).warnings.is_empty());

    run_git(&["config", "core.sparseCheckout", "true"]);
    run_git(&["add", "Sparse/Hidden.txt", "visible.txt"]);
    run_git(&["commit", "-q", "-m", "initial"]);
    run_git(&["update-index", "--skip-worktree", "Sparse/Hidden.txt"]);

    // Reopen fixture with NTFS NameFolding enabled.
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".sor/config");
    let text = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        text.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();
    let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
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

    let report = snap(&mut f);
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
    let _ = crate::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let flushes = crate::repo::dir_flush_log::take();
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
    let _ = crate::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    let flushes = crate::repo::dir_flush_log::take();
    assert!(
        !flushes.is_empty(),
        "expected wc-state save when record gains fast-path freshness"
    );
    let upgraded = state(&f);
    assert!(upgraded.written_ms > stale_written.written_ms);
    assert!(upgraded.is_fresh(&rec, rec.size, rec.mtime_ns));

    // Missing wc-state on disk must still be written even with no tree change.
    fs::remove_file(crate::wc::state::path(&f.repo)).unwrap();
    let _ = crate::repo::dir_flush_log::take();
    let report = snap(&mut f);
    assert!(report.op.is_none());
    assert!(crate::wc::state::path(&f.repo).exists());
    assert!(!crate::repo::dir_flush_log::take().is_empty());
}
