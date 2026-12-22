use std::path::PathBuf;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide};

use super::*;
use crate::git::binary::test_support::{isolate_git_env, EnvGuard, TestDir as GitTestDir};
use crate::ops::test_support::{fixture, init, Fixture, TestDir};
use crate::wc::portable::Problem;

fn setup() -> Fixture {
    let mut f = fixture();
    init(&mut f);
    f
}

fn logical_units(path: &Path) -> usize {
    path.to_str().unwrap().encode_utf16().count()
}

fn setup_long_root() -> Fixture {
    let dir = TestDir::new();
    let padding = 201usize
        .saturating_sub(logical_units(&dir.0).saturating_add(1))
        .max(1);
    let root = dir.0.join("r".repeat(padding));
    fs::create_dir(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let mut f = Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    };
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

/// Whether writing `path` creates a directory entry a scan can see. Some
/// Windows versions open a reserved device name instead (or fail), even
/// when it has an extension.
fn visible_file_supported(path: &str) -> bool {
    let dir = TestDir::new();
    let p = dir.0.join(path);
    if let Some(parent) = p.parent() {
        if fs::create_dir_all(parent).is_err() {
            eprintln!("skipping {path}: this OS does not create directory entries for reserved device names");
            return false;
        }
    }
    let visible = fs::write(&p, b"x").is_ok()
        && p.parent().is_some_and(|parent| {
            p.file_name().is_some_and(|name| {
                fs::read_dir(parent).is_ok_and(|mut entries| {
                    entries.any(|entry| entry.is_ok_and(|entry| entry.file_name() == name))
                })
            })
        });
    if !visible {
        eprintln!(
            "skipping {path}: this OS does not create directory entries for reserved device names"
        );
    }
    visible
}

fn snap(f: &mut Fixture) -> SnapshotReport {
    snap_with(f, &[])
}

fn snap_with(f: &mut Fixture, include: &[&str]) -> SnapshotReport {
    let include: Vec<Vec<u8>> = include.iter().map(|p| p.as_bytes().to_vec()).collect();
    snapshot_with(&f.repo, &mut f.idx, &f.device, &include).unwrap()
}

fn current_change(f: &Fixture) -> (ObjectId, Change) {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    (view.working_copy, change)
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

fn file(content: &str) -> (EntryKind, Vec<u8>) {
    (EntryKind::File, content.as_bytes().to_vec())
}

/// Makes the Working_Copy_Change's Tree exactly `entries`, recorded as a snapshot.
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

fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        HashAlgorithm::Sha384,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn state(f: &Fixture) -> WcState {
    WcState::load(&f.repo).unwrap()
}

/// Makes the fixture root a real, empty Git repository for tests of the
/// colocated working-copy rules.
fn init_git_repo(f: &Fixture) {
    let mut command = std::process::Command::new("git");
    crate::env::apply_to_command(&mut command);
    let output = command
        .current_dir(root(f))
        .args(["init", "--quiet", "--template=", "-b", "main"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn put_record(f: &Fixture, path: &str, state: PathState) {
    let mut s = WcState::load(&f.repo).unwrap();
    let meta = fs::symlink_metadata(root(f).join(path)).ok();
    s.records.insert(
        path.as_bytes().to_vec(),
        WcRecord {
            state,
            size: meta.as_ref().map_or(0, Metadata::len),
            mtime_ns: meta.as_ref().map_or(0, mtime_ns),
        },
    );
    s.save(&f.repo).unwrap();
}

#[test]
fn records_files_dirs_and_links_and_nothing_when_unchanged() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "d/e/b.txt", b"two");
    fs::create_dir_all(root(&f).join("empty/inner")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("d/missing", root(&f).join("link")).unwrap();
    let (rev0, before) = current_change(&f);
    let r = snap(&mut f);
    assert!(r.op.is_some());
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let t = tree(&f);
    assert_eq!(t.get("a.txt"), Some(&file("one")));
    assert_eq!(t.get("d/e/b.txt"), Some(&file("two")));
    assert!(
        !t.keys().any(|k| k.starts_with("empty")),
        "empty dirs: {t:?}"
    );
    #[cfg(unix)]
    assert_eq!(
        t.get("link"),
        Some(&(EntryKind::Symlink, b"d/missing".to_vec()))
    );
    // Same Change, old Revision as predecessor (Requirement 8.2).
    let (_, after) = current_change(&f);
    assert_eq!(after.id, before.id);
    assert_eq!(after.predecessors, vec![rev0]);
    assert_eq!(after.description, before.description);
    // Nothing changed: no Operation (Requirement 8.3).
    let n = f.idx.ops().len();
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(f.idx.ops().len(), n);
    // An edit and a deletion are recorded.
    write(&f, "a.txt", b"one!");
    fs::remove_file(root(&f).join("d/e/b.txt")).unwrap();
    assert!(snap(&mut f).op.is_some());
    let t = tree(&f);
    assert_eq!(t.get("a.txt"), Some(&file("one!")));
    assert!(!t.contains_key("d/e/b.txt"));
}

#[cfg(unix)]
#[test]
fn snapshot_refuses_an_over_budget_tree_without_recording_it() {
    let mut f = setup();
    write(&f, &format!("{}file", "d/".repeat(256)), b"nested");
    let view = f.idx.current_view().cloned();
    let oplog = f.repo.dir().join("oplog");
    let before = fs::read(&oplog).unwrap();
    assert!(matches!(
        snapshot_with(&f.repo, &mut f.idx, &f.device, &[]),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    assert_eq!(f.idx.current_view(), view.as_ref());
    assert_eq!(fs::read(&oplog).unwrap(), before);
    fs::remove_dir_all(root(&f).join("d")).unwrap();
    write(&f, "file", b"ordinary");
    assert!(snap(&mut f).op.is_some());
}

#[cfg(unix)]
#[test]
fn executable_bit_gives_the_executable_kind() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = setup();
    write(&f, "run.sh", b"#!/bin/sh\n");
    fs::set_permissions(root(&f).join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    snap(&mut f);
    assert_eq!(tree(&f)["run.sh"].0, EntryKind::Executable);
}

#[test]
fn skips_repository_dirs_ignored_untracked_paths_and_bad_names() {
    let mut f = setup();
    write(&f, "tracked.log", b"keep me");
    snap(&mut f);
    write(&f, ".gitignore", b"*.log\nbuild/\n");
    write(&f, "new.log", b"ignored");
    write(&f, "build/out", b"ignored");
    write(&f, "src/.gitignore", b"local\n");
    write(&f, "src/local", b"ignored");
    write(&f, "src/main.rs", b"fn main() {}");
    write(&f, ".git/config", b"x");
    write(&f, "sub/.sor/config", b"x");
    write(&f, "sub/file", b"x");
    write(&f, ".sor-init-abc/config", b"x");
    write(
        &f,
        "deep/.sor-init-abc",
        b"kept: only the root's are skipped",
    );
    let r = snap(&mut f);
    let t = tree(&f);
    let paths: Vec<&str> = t.keys().map(String::as_str).collect();
    assert_eq!(
        paths,
        [
            ".gitignore",
            "deep/.sor-init-abc",
            "src/.gitignore",
            "src/main.rs",
            "tracked.log"
        ]
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

/// `.Git` sits alone: next to `.git` on a case-insensitive disk (Windows)
/// both names are one directory, listed as `.git`, which is skipped.
#[test]
fn names_a_tree_cannot_hold_are_skipped_with_a_warning() {
    let mut f = setup();
    write(&f, ".Git/HEAD", b"bad name");
    write(&f, "ok", b"x");
    let r = snap(&mut f);
    assert_eq!(tree(&f).keys().collect::<Vec<_>>(), ["ok"]);
    assert_eq!(
        r.warnings,
        [Warning::BadName {
            path: b".Git".to_vec()
        }]
    );
}

#[test]
fn snapshot_skips_hfs_repository_aliases() {
    let mut f = setup();
    let alias = ".g\u{200c}it";
    write(&f, &format!("{alias}/file"), b"aliased");
    write(&f, "ok", b"ordinary");
    let report = snap(&mut f);
    assert_eq!(tree(&f).keys().collect::<Vec<_>>(), ["ok"]);
    assert_eq!(
        report.warnings,
        [Warning::BadName {
            path: alias.as_bytes().to_vec()
        }]
    );
}

#[test]
fn snapshot_keeps_tracked_hfs_aliases_without_reading_them() {
    let mut f = setup();
    let alias = ".g\u{200c}it";
    let path = format!("{alias}/note.txt");
    let entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"tracked"),
    };
    set_tree(&mut f, &[(&path, entry.clone())]);
    write(&f, &path, b"tracked");
    put_record(&f, &path, PathState::Normal(entry));
    assert_eq!(snap(&mut f).op, None);

    write(&f, &path, b"not snapshotted");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(tree(&f)[&path], file("tracked"));

    fs::rename(root(&f).join(alias), root(&f).join("renamed")).unwrap();
    assert!(snap(&mut f).op.is_some());
    assert!(!tree(&f).contains_key(&path));
    assert_eq!(tree(&f)["renamed/note.txt"], file("not snapshotted"));
}

#[test]
fn nested_repository_keeps_its_tracked_entries() {
    let mut f = setup();
    write(&f, "sub/a", b"tracked");
    snap(&mut f);
    write(&f, "sub/a", b"changed inside the nested repository");
    write(&f, "sub/b", b"new");
    fs::create_dir(root(&f).join("sub/.git")).unwrap();
    let r = snap(&mut f);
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
fn new_files_over_the_cap_need_include() {
    let mut f = setup();
    let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
    write(&f, "big.bin", &big);
    write(&f, "dir/big2.bin", &big);
    let r = snap(&mut f);
    assert_eq!(
        r.too_large,
        [
            (b"big.bin".to_vec(), DEFAULT_CAP + 1),
            (b"dir/big2.bin".to_vec(), DEFAULT_CAP + 1)
        ]
    );
    assert!(tree(&f).is_empty());
    let r = snap_with(&mut f, &["big.bin", "dir"]);
    assert!(r.too_large.is_empty());
    let t = tree(&f);
    assert_eq!(t["big.bin"].1, big);
    assert_eq!(t["dir/big2.bin"].1, big);
    // 1 MiB and over is chunked: the target is a File_Manifest (Requirement 8.4).
    let (_, change) = current_change(&f);
    let store = f.repo.store();
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let target = &root.get(b"big.bin").unwrap().target;
    assert!(store
        .get(target)
        .unwrap()
        .starts_with(b"pqvcs/manifest/v1\0"));
    // Once tracked, a larger edit is recorded without --include.
    let bigger = vec![8u8; (DEFAULT_CAP + 2) as usize];
    write(&f, "big.bin", &bigger);
    assert!(snap(&mut f).op.is_some());
    assert_eq!(tree(&f)["big.bin"].1, bigger);
}

#[test]
fn include_case_aliases_follow_repo_case_sensitivity() {
    let f = setup();
    let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
    write(&f, "Big.bin", &big);
    write(&f, "Sub/Nested.bin", &big);

    let reopen = |f: Fixture, ci: bool| -> Fixture {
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
        let updated = if ci {
            text.replace("case_insensitive = false", "case_insensitive = true")
        } else {
            text.replace("case_insensitive = true", "case_insensitive = false")
        };
        fs::write(&config_path, updated).unwrap();
        let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
        Fixture {
            _dir,
            repo,
            idx,
            device,
        }
    };

    let mut f = reopen(f, false);
    let r = snap_with(&mut f, &["big.bin", "sub"]);
    assert_eq!(r.too_large.len(), 2);
    assert!(tree(&f).is_empty());

    let mut f = reopen(f, true);
    let r = snap_with(&mut f, &["big.bin", "sub"]);
    assert!(r.too_large.is_empty());
    let t = tree(&f);
    assert_eq!(t["Big.bin"].1, big);
    assert_eq!(t["Sub/Nested.bin"].1, big);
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
        resolve_include_path(&root(&f), b"link/secret.bin"),
        b"link/secret.bin"
    );
}

const DEFAULT_CAP: u64 = crate::repo::DEFAULT_MAX_NEW_FILE_SIZE;

#[test]
fn fast_path_reuses_the_record_only_two_seconds_after_the_mtime() {
    let mut f = setup();
    write(&f, "a", b"real");
    let meta = fs::metadata(root(&f).join("a")).unwrap();
    let fake = blob(&f, b"fake");
    let fake_record = |written_ms| {
        let mut s = WcState::new(written_ms);
        s.records.insert(
            b"a".to_vec(),
            WcRecord {
                state: PathState::Normal(Entry {
                    kind: EntryKind::File,
                    target: fake.clone(),
                }),
                size: meta.len(),
                mtime_ns: mtime_ns(&meta),
            },
        );
        s
    };
    let mtime_ms = mtime_ns(&meta) / 1_000_000;
    // Under 2 seconds: the file is read.
    fake_record(mtime_ms + 1_000).save(&f.repo).unwrap();
    snap(&mut f);
    assert_eq!(tree(&f)["a"], file("real"));
    // 2 seconds or more: the record is trusted and the file isn't read.
    set_tree(&mut f, &[]);
    fake_record(mtime_ms + 2_001).save(&f.repo).unwrap();
    snap(&mut f);
    assert_eq!(tree(&f)["a"], file("fake"));
    // The new cache records the file as normal, taken when the scan began.
    let s = state(&f);
    assert!(matches!(&s.records[&b"a"[..]].state, PathState::Normal(e) if e.target == fake));
    assert!(s.written_ms >= mtime_ms);
}

#[cfg(unix)]
#[test]
fn unreadable_files_and_dirs_keep_their_entries() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = setup();
    write(&f, "secret", b"old");
    write(&f, "locked/inner", b"old inner");
    snap(&mut f);
    write(&f, "secret", b"new");
    let base = root(&f);
    let mode =
        |p: &str, m| fs::set_permissions(base.join(p), fs::Permissions::from_mode(m)).unwrap();
    mode("secret", 0o000);
    mode("locked", 0o000);
    if fs::read(root(&f).join("secret")).is_ok() {
        // Running as root: permissions don't stop reads, nothing to test.
        mode("locked", 0o755);
        return;
    }
    let r = snap(&mut f);
    mode("locked", 0o755);
    mode("secret", 0o644);
    assert_eq!(r.op, None, "unreadable paths must not read as deleted");
    let t = tree(&f);
    assert_eq!(t["secret"], file("old"));
    assert_eq!(t["locked/inner"], file("old inner"));
    let named: Vec<&[u8]> = r
        .warnings
        .iter()
        .map(|w| match w {
            Warning::Unreadable { path, .. } => path.as_slice(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(named, [&b"locked"[..], b"secret"]);
    // Readable again: the edit is recorded.
    assert!(snap(&mut f).op.is_some());
    assert_eq!(tree(&f)["secret"], file("new"));
}

#[cfg(unix)]
#[test]
fn a_socket_in_place_of_a_file_keeps_the_entry() {
    let mut f = setup();
    write(&f, "s", b"was a file");
    snap(&mut f);
    fs::remove_file(root(&f).join("s")).unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(root(&f).join("s")).unwrap();
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    assert_eq!(
        r.warnings,
        [Warning::OtherKind {
            path: b"s".to_vec()
        }]
    );
}

fn submodule_with(f: &Fixture, byte: u8) -> Entry {
    let id = GitId::new(ObjectFormat::Sha1, &[byte; 20]).unwrap();
    Entry {
        kind: EntryKind::Submodule,
        target: f
            .repo
            .store()
            .put(&GitLink { id }.encode().unwrap())
            .unwrap(),
    }
}

fn submodule(f: &Fixture) -> Entry {
    submodule_with(f, 7)
}

fn unsupported_kind(f: &Fixture, path: &str) -> bool {
    matches!(
        &state(f).records[path.as_bytes()].state,
        PathState::Unmaterialized { reason: r, .. } if r == reason::UNSUPPORTED_KIND
    )
}

#[test]
fn a_submodule_without_a_record_is_unmaterialized_not_deleted() {
    let mut f = setup();
    let sub = submodule(&f);
    set_tree(&mut f, &[("sub", sub)]);
    let before = tree(&f);
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(tree(&f), before);
    assert!(unsupported_kind(&f, "sub"));
    // Files at the path don't replace the entry and aren't recorded as stored.
    write(&f, "sub/x", b"local");
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    assert_eq!(
        r.warnings,
        [Warning::UnmaterializedKept {
            path: b"sub".to_vec()
        }]
    );
    assert_eq!(tree(&f), before);
    assert!(!state(&f).records.contains_key(&b"sub/x"[..]));
}

#[test]
fn a_submodule_with_a_nested_repository_on_disk_is_kept() {
    let mut f = setup();
    let sub = submodule(&f);
    set_tree(&mut f, &[("sub", sub)]);
    let before = tree(&f);
    write(&f, "sub/.git", b"gitdir: ../.git/modules/sub");
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    assert_eq!(
        r.warnings,
        [Warning::NestedRepository {
            path: b"sub".to_vec()
        }]
    );
    assert_eq!(tree(&f), before);
    assert!(unsupported_kind(&f, "sub"));
}

#[test]
fn unmaterialized_paths_are_kept() {
    let mut f = setup();
    let target = blob(&f, b"from linux");
    let e = Entry {
        kind: EntryKind::File,
        target,
    };
    // `dir` is a directory entry whose target is a blob (kind mismatch).
    // It has no WC_State record: flatten alone keeps it whole.
    let not_a_tree = Entry {
        kind: EntryKind::Directory,
        target: blob(&f, b"not a tree"),
    };
    set_tree(
        &mut f,
        &[
            ("CON", e.clone()),
            ("dir", not_a_tree),
            ("sub/aux", e.clone()),
        ],
    );
    put_record(
        &f,
        "CON",
        PathState::Unmaterialized {
            entry: e.clone(),
            reason: b"reserved name".to_vec(),
        },
    );
    put_record(
        &f,
        "sub/aux",
        PathState::Unmaterialized {
            entry: e.clone(),
            reason: b"reserved name".to_vec(),
        },
    );
    let before = tree(&f);
    // Nothing on disk at all: not a deletion (Requirement 8.9).
    let r = snap(&mut f);
    assert_eq!(r.op, None, "{:?}", tree(&f));
    assert_eq!(tree(&f), before);
    assert!(matches!(
        state(&f).records[&b"CON"[..]].state,
        PathState::Unmaterialized { .. }
    ));
    // Something the user put at the path doesn't replace the entry.
    let con_visible = visible_file_supported("CON");
    let aux_child_visible = visible_file_supported("sub/aux/x");
    if con_visible {
        write(&f, "CON", b"local file");
    }
    if aux_child_visible {
        write(&f, "sub/aux/x", b"local dir");
    }
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    let mut expected = Vec::new();
    if con_visible {
        expected.push(Warning::UnmaterializedKept {
            path: b"CON".to_vec(),
        });
    }
    if aux_child_visible {
        expected.push(Warning::UnmaterializedKept {
            path: b"sub/aux".to_vec(),
        });
    }
    assert_eq!(r.warnings, expected);
    // And no record claims the local bytes are stored (Checkout must rescue them).
    assert!(!state(&f).records.contains_key(&b"sub/aux/x"[..]));
    // A local symlink at the path doesn't replace the entry either.
    #[cfg(unix)]
    {
        fs::remove_file(root(&f).join("CON")).unwrap();
        std::os::unix::fs::symlink("elsewhere", root(&f).join("CON")).unwrap();
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert!(r.warnings.contains(&Warning::UnmaterializedKept {
            path: b"CON".to_vec()
        }));
        assert_eq!(tree(&f), before);
        assert!(matches!(
            state(&f).records[&b"CON"[..]].state,
            PathState::Unmaterialized { .. }
        ));
    }
}

#[test]
fn an_ignored_file_replacing_a_tracked_dir_is_not_added() {
    let mut f = setup();
    write(&f, "output/report.txt", b"tracked");
    snap(&mut f);
    write(&f, ".gitignore", b"/output\n");
    fs::remove_dir_all(root(&f).join("output")).unwrap();
    write(&f, "output", b"an ignored file");
    snap(&mut f);
    let t = tree(&f);
    assert!(!t.contains_key("output"), "{t:?}");
    assert!(!t.contains_key("output/report.txt"));
}

#[test]
fn ignored_pending_removals_stay_pending() {
    let mut f = setup();
    write(&f, ".gitignore", b"q\nignored/\n");
    write(&f, "q", b"held");
    write(&f, "ignored/r", b"held too");
    snap(&mut f);
    for p in ["q", "ignored/r"] {
        let content = fs::read(root(&f).join(p)).unwrap();
        put_record(
            &f,
            p,
            PathState::Pending {
                wanted: None,
                disk: blob(&f, &content),
                reason: crate::wc::state::reason::IN_USE.to_vec(),
            },
        );
    }
    write(&f, "ignored/untracked", b"still ignored");
    assert_eq!(snap(&mut f).op, None);
    let s = state(&f);
    for p in [&b"q"[..], b"ignored/r"] {
        assert!(
            matches!(s.records[p].state, PathState::Pending { wanted: None, .. }),
            "{p:?}"
        );
    }
    assert!(!tree(&f).contains_key("ignored/untracked"));
}

#[test]
fn pending_paths_keep_the_wanted_entry_until_the_disk_changes() {
    let mut f = setup();
    let wanted = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"wanted"),
    };
    set_tree(&mut f, &[("p", wanted.clone())]);
    write(&f, "p", b"old held");
    put_record(
        &f,
        "p",
        PathState::Pending {
            wanted: Some(wanted.clone()),
            disk: blob(&f, b"old held"),
            reason: crate::wc::state::reason::IN_USE.to_vec(),
        },
    );
    assert_eq!(snap(&mut f).op, None);
    assert!(matches!(
        state(&f).records[&b"p"[..]].state,
        PathState::Pending { .. }
    ));
    // Gone from disk: still not a deletion.
    fs::remove_file(root(&f).join("p")).unwrap();
    assert_eq!(snap(&mut f).op, None);
    assert!(matches!(
        state(&f).records[&b"p"[..]].state,
        PathState::Pending { .. }
    ));
    // The user's edit is recorded as such.
    write(&f, "p", b"user edit");
    assert!(snap(&mut f).op.is_some());
    assert_eq!(tree(&f)["p"], file("user edit"));
    assert!(matches!(
        state(&f).records[&b"p"[..]].state,
        PathState::Normal(_)
    ));
}

#[test]
fn pending_removal_and_a_large_pending_file_stay_pending() {
    let mut f = setup();
    let held = vec![1u8; (DEFAULT_CAP + 1) as usize];
    write(&f, "q", &held);
    put_record(
        &f,
        "q",
        PathState::Pending {
            wanted: None,
            disk: blob(&f, &held),
            reason: crate::wc::state::reason::READ_ONLY.to_vec(),
        },
    );
    let r = snap(&mut f);
    assert_eq!(r.op, None);
    assert!(r.too_large.is_empty());
    assert!(matches!(
        state(&f).records[&b"q"[..]].state,
        PathState::Pending { wanted: None, .. }
    ));
}

fn conflict(f: &Fixture) -> ObjectId {
    let c = Conflict {
        origin: ConflictOrigin::from_code(1).unwrap(),
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, blob(f, b"cur")),
        other: ConflictSide::entry(EntryKind::File, blob(f, b"oth")),
    };
    f.repo.store().put(&c.encode().unwrap()).unwrap()
}

#[test]
fn conflicts_are_kept_until_the_file_is_edited() {
    let mut f = setup();
    let c = conflict(&f);
    let entry = Entry {
        kind: EntryKind::Conflict,
        target: c.clone(),
    };
    set_tree(&mut f, &[("c", entry.clone()), ("gone", entry.clone())]);
    let markers = b"<<<<<<< current\ncur\n=======\noth\n>>>>>>> before agent run\n";
    write(&f, "c", markers);
    put_record(
        &f,
        "c",
        PathState::ConflictWritten {
            conflict: c.clone(),
            written: Some(blob(&f, markers)),
        },
    );
    put_record(
        &f,
        "gone",
        PathState::ConflictWritten {
            conflict: c.clone(),
            written: None,
        },
    );
    let before = tree(&f);
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(tree(&f), before);
    write(&f, "c", b"resolved");
    assert!(snap(&mut f).op.is_some());
    let t = tree(&f);
    assert_eq!(t["c"], file("resolved"));
    assert_eq!(t["gone"].0, EntryKind::Conflict);
}

#[test]
fn snapshot_preserving_conflicts_keeps_targeted_conflict_while_snapshotting_unrelated_edits() {
    let mut f = setup();
    let c = conflict(&f);
    let entry = Entry {
        kind: EntryKind::Conflict,
        target: c.clone(),
    };
    let old_u = blob(&f, b"old");
    set_tree(
        &mut f,
        &[
            ("a.txt", entry.clone()),
            ("b.txt", entry.clone()),
            (
                "u.txt",
                Entry {
                    kind: EntryKind::File,
                    target: old_u,
                },
            ),
        ],
    );
    let markers = b"<<<<<<< current\ncur\n=======\noth\n>>>>>>> before agent run\n";
    write(&f, "a.txt", markers);
    write(&f, "b.txt", markers);
    write(&f, "u.txt", b"old");
    let markers_id = blob(&f, markers);
    put_record(
        &f,
        "a.txt",
        PathState::ConflictWritten {
            conflict: c.clone(),
            written: Some(markers_id.clone()),
        },
    );
    put_record(
        &f,
        "b.txt",
        PathState::ConflictWritten {
            conflict: c.clone(),
            written: Some(markers_id),
        },
    );

    // Edit targeted conflict `a.txt` only: preserving `a.txt` records no snapshot.
    write(&f, "a.txt", b"manually edited\n");
    let report =
        snapshot_preserving_conflicts(&f.repo, &mut f.idx, &f.device, &[b"a.txt".to_vec()])
            .unwrap();
    assert_eq!(report.op, None);
    assert_eq!(tree(&f)["a.txt"].0, EntryKind::Conflict);

    // Edit unrelated `u.txt` as well: `u.txt` is snapshotted while `a.txt` stays conflicted.
    write(&f, "u.txt", b"unrelated edit\n");
    let report =
        snapshot_preserving_conflicts(&f.repo, &mut f.idx, &f.device, &[b"a.txt".to_vec()])
            .unwrap();
    assert!(report.op.is_some());
    let t = tree(&f);
    assert_eq!(t["a.txt"].0, EntryKind::Conflict);
    assert_eq!(t["b.txt"].0, EntryKind::Conflict);
    assert_eq!(t["u.txt"], file("unrelated edit\n"));
}

#[test]
fn a_link_written_as_a_file_reads_back_as_a_link() {
    let mut f = setup();
    let target = blob(&f, b"../elsewhere");
    set_tree(
        &mut f,
        &[(
            "l",
            Entry {
                kind: EntryKind::Symlink,
                target: target.clone(),
            },
        )],
    );
    write(&f, "l", b"../elsewhere");
    put_record(&f, "l", PathState::SymlinkAsFile { target });
    assert_eq!(snap(&mut f).op, None);
    write(&f, "l", b"new/target");
    assert!(snap(&mut f).op.is_some());
    assert_eq!(tree(&f)["l"], (EntryKind::Symlink, b"new/target".to_vec()));
    assert!(matches!(
        state(&f).records[&b"l"[..]].state,
        PathState::SymlinkAsFile { .. }
    ));
    // At the chunking threshold the target is still one blob.
    let long = vec![b'x'; (DEFAULT_CAP + 1) as usize];
    write(&f, "l", &long);
    assert!(snap(&mut f).op.is_some());
    let (_, change) = current_change(&f);
    let store = f.repo.store();
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let target = &root.get(b"l").unwrap().target;
    assert!(store.get(target).unwrap().starts_with(b"pqvcs/blob/v1\0"));
    assert_eq!(tree(&f)["l"], (EntryKind::Symlink, long));
}

#[test]
fn new_unportable_paths_are_warned_about_and_recorded() {
    let mut f = setup();
    if visible_file_supported("old/aux.c") {
        write(&f, "old/aux.c", b"x");
    }
    snap(&mut f);
    let nul_visible = visible_file_supported("nul.txt");
    if nul_visible {
        write(&f, "nul.txt", b"x");
    }
    write(&f, "ok.txt", b"x");
    let r = snap(&mut f);
    let mut expected = Vec::new();
    if nul_visible {
        assert!(tree(&f).contains_key("nul.txt"));
        expected.push(Warning::Portability {
            path: b"nul.txt".to_vec(),
            problem: Problem::ReservedName,
        });
    } else {
        assert!(!tree(&f).contains_key("nul.txt"));
    }
    assert_eq!(r.warnings, expected);
}

#[test]
fn scan_revision_warns_when_the_root_makes_a_new_path_too_long() {
    let f = setup_long_root();
    let root_units = logical_units(f.repo.root());
    assert_eq!(root_units, 201, "test root length calculation failed");
    let name_len = 260usize - root_units;
    let control = "b".repeat(name_len - 1);
    let name = "a".repeat(name_len);
    write(&f, &control, b"x");
    write(&f, &name, b"x");
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    assert_eq!(
        scan.report.warnings,
        [Warning::Portability {
            path: name.into_bytes(),
            problem: Problem::PathTooLong
        }]
    );
}

#[test]
fn a_damaged_cache_stops_the_snapshot() {
    let mut f = setup();
    write(&f, "a", b"x");
    fs::write(crate::wc::state::path(&f.repo), b"junk").unwrap();
    assert!(snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).is_err());
    assert_eq!(f.idx.ops().len(), 1);
}

#[test]
fn scan_revision_records_nothing_and_saves_nothing() {
    let f = setup();
    write(&f, "a", b"x");
    let n = f.idx.ops().len();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let (view, rev) = scan.changed.clone().unwrap();
    assert_eq!(view.working_copy, rev);
    assert!(f.repo.store().contains(&rev).unwrap());
    assert!(f
        .repo
        .store()
        .contains(&ObjectId::of(HashAlgorithm::Sha384, &view).unwrap())
        .unwrap());
    assert_eq!(f.idx.ops().len(), n);
    assert!(!crate::wc::state::path(&f.repo).exists());
    assert!(scan.state.records.contains_key(&b"a"[..]));
    assert_eq!(scan.report.op, None);
}

#[test]
fn git_excludes_apply_only_when_colocated() {
    let home = GitTestDir::new("scan-excludes-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let mut f = setup();
    write(&f, ".git/info/exclude", b"*.log\n");
    write(&f, "a.log", b"a");
    // Not colocated, `.sor/git/config` missing: the Snapshot reads no Git
    // file and the log file stays (Requirement 5.1).
    snap(&mut f);
    assert_eq!(tree(&f)["a.log"], file("a"));
    // Colocation writes `.sor/git/config` (Requirement 4.4); from then on
    // `.git/info/exclude` keeps new files out, but a recorded path stays.
    init_git_repo(&f);
    write(
        &f,
        ".sor/git/config",
        b"format = 1\nobject_format = sha384\n",
    );
    write(&f, "b.log", b"b");
    snap(&mut f);
    let t = tree(&f);
    assert_eq!(t["a.log"], file("a"));
    assert!(!t.contains_key("b.log"));
    // A `.gitignore` override it, a negation too.
    write(&f, ".gitignore", b"!b.log\n");
    snap(&mut f);
    assert!(tree(&f).contains_key("b.log"));
}

#[test]
fn core_excludes_file_applies_when_colocated() {
    let home = GitTestDir::new("scan-cfg-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let mut f = setup();
    write(&f, ".sor/git/config", b"format = 1\n");
    // Colocation needs `.git` to be a directory too (Requirement 4.4).
    fs::create_dir_all(root(&f).join(".git")).unwrap();
    init_git_repo(&f);
    // Git's default `$XDG_CONFIG_HOME/git/ignore`.
    let default = home.path().join("xdg").join("git").join("ignore");
    fs::create_dir_all(default.parent().unwrap()).unwrap();
    fs::write(&default, b"*.tmp\n").unwrap();
    env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
    write(&f, "x.tmp", b"x");
    write(&f, "keep.txt", b"k");
    snap(&mut f);
    let t = tree(&f);
    assert!(!t.contains_key("x.tmp"));
    assert_eq!(t["keep.txt"], file("k"));
    // The Repository's own `core.excludesFile` wins over the default one.
    let mine = root(&f).join(".git").join("mine");
    fs::create_dir_all(mine.parent().unwrap()).unwrap();
    fs::write(&mine, b"*.txt\n").unwrap();
    // Git config uses backslashes as escapes, so write the path in the
    // forward-slash form Windows Git also accepts.
    let mine_config = mine.display().to_string().replace('\\', "/");
    let cfg = format!("[core]\n\texcludesFile = {mine_config}\n");
    write(&f, ".git/config", cfg.as_bytes());
    write(&f, "y.txt", b"y");
    snap(&mut f);
    let t = tree(&f);
    assert_eq!(t["x.tmp"], file("x"));
    assert!(!t.contains_key("y.txt"));
}

#[test]
fn an_unreadable_exclude_file_keeps_the_working_copy() {
    let home = GitTestDir::new("scan-unreadable-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let mut f = setup();
    write(&f, "a", b"one");
    snap(&mut f);
    assert_eq!(tree(&f)["a"], file("one"));
    // Colocated, with a `.git/info/exclude` that is a directory, so it
    // can't be read: its patterns are missing, so the whole working copy
    // is kept as it was.
    write(&f, ".sor/git/config", b"format = 1\n");
    fs::create_dir_all(root(&f).join(".git").join("info").join("exclude")).unwrap();
    init_git_repo(&f);
    write(&f, "a", b"two");
    write(&f, "b", b"new");
    let r = snap(&mut f);
    assert_eq!(r.op, None, "an unreadable exclude file must not lose files");
    let t = tree(&f);
    assert_eq!(t["a"], file("one"));
    assert!(!t.contains_key("b"));
    match r.warnings.as_slice() {
        [Warning::Unreadable { path, .. }] => assert_eq!(path, b".git/info/exclude"),
        other => panic!("{other:?}"),
    }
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

/// Signature-dependent tests for the M3 Git working-copy rules: they
/// record snapshot Operations, so the backend filter includes them.
#[cfg(test)]
mod git_tests {
    use super::*;

    fn git(f: &Fixture, args: &[&str]) {
        let mut command = std::process::Command::new("git");
        crate::env::apply_to_command(&mut command);
        let output = command.current_dir(root(f)).args(args).output().unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    fn mark_colocated(f: &Fixture) {
        write(f, ".sor/git/config", b"format = 1\nobject_format = sha1\n");
    }

    #[test]
    fn git_symlink_placeholders_read_back_only_while_git_writes_them() {
        let home = GitTestDir::new("scan-git-symlink-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        mark_colocated(&f);
        git(&f, &["config", "--local", "core.symlinks", "false"]);

        let target = b"dir/target";
        let link = Entry {
            kind: EntryKind::Symlink,
            target: blob(&f, target),
        };
        set_tree(&mut f, &[("link", link)]);
        write(&f, "link", target);
        let r = snap(&mut f);
        assert_eq!(r.op, None, "the placeholder is still the symlink");
        assert_eq!(
            tree(&f).get("link"),
            Some(&(EntryKind::Symlink, target.to_vec()))
        );

        env.set("ORD_GIT", home.path().join("missing-git"));
        let r = snap(&mut f);
        assert_eq!(
            r.op, None,
            "an unavailable Git keeps the last matching symlink setting"
        );
        assert_eq!(
            tree(&f).get("link"),
            Some(&(EntryKind::Symlink, target.to_vec()))
        );
        env.remove("ORD_GIT");

        #[cfg(not(windows))]
        {
            git(&f, &["config", "--local", "core.symlinks", "true"]);
            let r = snap(&mut f);
            assert!(
                r.op.is_some(),
                "with symlinks enabled the same bytes are a plain file"
            );
            assert_eq!(
                tree(&f).get("link"),
                Some(&(EntryKind::File, target.to_vec()))
            );
        }
    }

    #[test]
    fn a_checkout_symlink_file_keeps_its_record_when_git_uses_files() {
        let home = GitTestDir::new("scan-checkout-symlink-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        mark_colocated(&f);
        git(&f, &["config", "--local", "core.symlinks", "false"]);

        let target = blob(&f, b"first/target");
        set_tree(
            &mut f,
            &[(
                "link",
                Entry {
                    kind: EntryKind::Symlink,
                    target: target.clone(),
                },
            )],
        );
        write(&f, "link", b"first/target");
        put_record(&f, "link", PathState::SymlinkAsFile { target });
        assert_eq!(snap(&mut f).op, None);
        assert!(matches!(
            state(&f).records[&b"link"[..]].state,
            PathState::SymlinkAsFile { .. }
        ));

        write(&f, "link", b"edited/target");
        assert!(snap(&mut f).op.is_some());
        assert_eq!(
            tree(&f).get("link"),
            Some(&(EntryKind::Symlink, b"edited/target".to_vec()))
        );
        assert!(matches!(
            state(&f).records[&b"link"[..]].state,
            PathState::SymlinkAsFile { .. }
        ));
    }

    #[test]
    fn sparse_skip_worktree_paths_are_kept_and_bridge_marks_are_not_sparse() {
        let home = GitTestDir::new("scan-sparse-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        mark_colocated(&f);

        write(&f, "sparse/keep", b"base");
        assert!(snap(&mut f).op.is_some());
        git(&f, &["add", "sparse/keep"]);
        git(&f, &["commit", "--quiet", "-m", "base"]);
        git(&f, &["config", "--local", "core.sparseCheckout", "true"]);
        git(&f, &["update-index", "--skip-worktree", "sparse/keep"]);
        fs::remove_file(root(&f).join("sparse/keep")).unwrap();

        let r = snap(&mut f);
        assert_eq!(r.op, None, "Git's sparse mark keeps the Tree entry");
        assert_eq!(tree(&f)["sparse/keep"], file("base"));

        // The same index bit is not a sparse-checkout rule when the Bridge
        // made it itself; then WC_State alone decides whether to keep it.
        write(&f, ".sor/git/skip-worktree", b"sparse/keep\0");
        let r = snap(&mut f);
        assert!(r.op.is_some());
        assert!(!tree(&f).contains_key("sparse/keep"));
    }

    #[test]
    fn malformed_git_config_fails_the_snapshot_without_changes() {
        let home = GitTestDir::new("scan-bad-config-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        mark_colocated(&f);

        write(&f, "a", b"one");
        assert!(snap(&mut f).op.is_some());
        let ops = f.idx.ops().len();
        let before = tree(&f);
        let state_before = state(&f);
        write(
            &f,
            ".git/config",
            b"[core]\n\texcludesFile = C:\\Users\\tester\\mine\n",
        );
        write(&f, "a", b"two");

        let error = snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap_err();
        match error {
            CliError::Git {
                command, stderr, ..
            } => {
                assert_eq!(command, "rev-parse");
                assert!(stderr.contains("bad config line"), "{stderr}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(f.idx.ops().len(), ops);
        assert_eq!(tree(&f), before);
        assert_eq!(state(&f), state_before);
    }

    #[test]
    fn a_sparse_checkout_file_enables_sparse_marks_through_the_config_cache() {
        let home = GitTestDir::new("scan-sparse-file-only-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        mark_colocated(&f);

        write(&f, "sparse/keep", b"base");
        assert!(snap(&mut f).op.is_some());
        git(&f, &["add", "sparse/keep"]);
        git(&f, &["commit", "--quiet", "-m", "base"]);
        git(&f, &["config", "--local", "core.sparseCheckout", "false"]);
        write(&f, ".git/info/sparse-checkout", b"sparse/keep\n");
        git(&f, &["update-index", "--skip-worktree", "sparse/keep"]);
        fs::remove_file(root(&f).join("sparse/keep")).unwrap();

        let r = snap(&mut f);
        assert_eq!(r.op, None, "the sparse file enables the mark");
        assert_eq!(tree(&f)["sparse/keep"], file("base"));
        assert!(
            root(&f).join(".sor/git/config-cache").is_file(),
            "test setup: the second snapshot must use the config cache"
        );

        let r = snap(&mut f);
        assert_eq!(r.op, None, "the cached sparse-file check keeps the entry");
        assert_eq!(tree(&f)["sparse/keep"], file("base"));

        fs::remove_file(root(&f).join(".git/info/sparse-checkout")).unwrap();
        let r = snap(&mut f);
        assert!(
            r.op.is_some(),
            "without sparse config or the file, the missing file is a deletion"
        );
        assert!(!tree(&f).contains_key("sparse/keep"));
    }

    #[test]
    fn a_submodule_path_is_not_entered() {
        let mut f = setup();
        let sub = submodule(&f);
        set_tree(&mut f, &[("sub", sub)]);
        write(&f, "sub/.Git", b"a name a Tree cannot hold");
        let before = tree(&f);
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(tree(&f), before);
        assert!(
            !r.warnings.iter().any(|warning| matches!(
                warning,
                Warning::BadName { path } if path == b"sub/.Git"
            )),
            "the walk entered the submodule: {:?}",
            r.warnings
        );
    }

    #[test]
    fn a_newer_submodule_entry_replaces_a_stale_state_record() {
        let mut f = setup();
        let first = submodule_with(&f, 7);
        set_tree(&mut f, &[("sub", first)]);
        assert!(snap(&mut f).op.is_none());
        assert!(unsupported_kind(&f, "sub"));

        let second = submodule_with(&f, 8);
        set_tree(&mut f, &[("sub", second.clone())]);
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(
            tree(&f).get("sub").map(|(kind, _)| *kind),
            Some(EntryKind::Submodule)
        );
        match state(&f).records[&b"sub"[..]].state {
            PathState::Unmaterialized { ref entry, .. } => assert_eq!(*entry, second),
            ref other => panic!("{other:?}"),
        }
    }
}

#[test]
fn add_excludes_rejects_oversized_and_non_regular_files_and_allows_symlinked_excludes_file() {
    let home = GitTestDir::new("scan-bounded-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let mut f = setup();
    init_git_repo(&f);
    write(&f, ".sor/git/config", b"format = 1\nobject_format = sha1\n");

    // Oversized .git/info/exclude fails closed with Warning::Unreadable.
    let info_exclude = root(&f).join(".git/info/exclude");
    fs::create_dir_all(info_exclude.parent().unwrap()).unwrap();
    fs::File::create(&info_exclude)
        .unwrap()
        .set_len(MAX_EXCLUDE_FILE_BYTES + 1)
        .unwrap();
    let report = snap(&mut f);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::Unreadable { .. })),
        "expected Unreadable warning for oversized .git/info/exclude: {:?}",
        report.warnings
    );
    fs::remove_file(&info_exclude).unwrap();

    #[cfg(unix)]
    {
        use rustix::fs::{mkfifoat, Mode, CWD};
        use std::os::unix::fs::symlink;

        // FIFO .git/info/exclude does not hang and warns Unreadable.
        mkfifoat(CWD, &info_exclude, Mode::RUSR | Mode::WUSR).unwrap();
        let report = snap(&mut f);
        assert!(report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::Unreadable { .. })));
        fs::remove_file(&info_exclude).unwrap();

        // Symlink to /dev/null at .git/info/exclude does not hang and warns Unreadable.
        symlink("/dev/null", &info_exclude).unwrap();
        let report = snap(&mut f);
        assert!(report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::Unreadable { .. })));
        fs::remove_file(&info_exclude).unwrap();

        // User-configured core.excludesFile symlinked to a regular file still works.
        let real_excludes = home.path().join("real-excludes");
        fs::write(&real_excludes, b"*.ignored\n").unwrap();
        let xdg_ignore = home.path().join("xdg/git/ignore");
        fs::create_dir_all(xdg_ignore.parent().unwrap()).unwrap();
        symlink(&real_excludes, &xdg_ignore).unwrap();
        env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
        write(&f, "skip.ignored", b"x");
        write(&f, "keep.txt", b"k");
        let report = snap(&mut f);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(!tree(&f).contains_key("skip.ignored"));
        assert!(tree(&f).contains_key("keep.txt"));

        // core.excludesFile symlinked to a FIFO does not hang and warns Unreadable.
        let fifo_excl = home.path().join("fifo-excludes");
        mkfifoat(CWD, &fifo_excl, Mode::RUSR | Mode::WUSR).unwrap();
        fs::remove_file(&xdg_ignore).unwrap();
        symlink(&fifo_excl, &xdg_ignore).unwrap();
        let report = snap(&mut f);
        assert!(report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::Unreadable { .. })));
    }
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
