//! Windows working-copy integration tests (Requirements 9.11, 10.1 to 10.8).
//!
//! The whole module is Windows-only: these tests exercise what NTFS, Win32
//! and Rust's Windows standard library do with names, links, locks and long
//! paths. Linux CI compiles it to nothing.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::wc::build_tree;
use pqvcs_cli::wc::checkout;
use pqvcs_cli::wc::portable::Problem;
use pqvcs_cli::wc::scan::Warning;
use pqvcs_cli::wc::state::{Entry, PathState, WcState};
use pqvcs_cli_test_support::lib_fixture::{
    blob, current_tree, file_entry as file, flatten_tree, go, read, record_restore, root,
    setup_named as fixture, snap_report as snap, write, Fixture,
};
use pqvcs_cli_test_support::TestDir;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

fn entry(f: &Fixture, kind: EntryKind, bytes: &[u8]) -> Entry {
    Entry {
        kind,
        target: blob(f, bytes),
    }
}

fn flat_tree(store: &dyn ObjectStore, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let root = Tree::decode(&store.get(tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten_tree(store, &root, b"", &mut flat);
    flat
}

fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: &str, entry: Entry) {
    let path = path.as_bytes().to_vec();
    let below: Vec<Vec<u8>> = map
        .keys()
        .filter(|k| {
            k.strip_prefix(path.as_slice())
                .is_some_and(|rest| rest.first() == Some(&b'/'))
        })
        .cloned()
        .collect();
    for key in below {
        map.remove(&key);
    }
    let ancestors: Vec<Vec<u8>> = path
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i).map(<[u8]>::to_vec))
        .collect();
    for key in ancestors {
        map.remove(&key);
    }
    map.insert(path, entry);
}

fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    flat_tree(f.repo.store(), &current_tree(f))
}

fn record_of(f: &Fixture, path: &str) -> Option<PathState> {
    WcState::load(&f.repo)
        .unwrap()
        .records
        .get(path.as_bytes())
        .map(|r| r.state.clone())
}

fn reason_of(f: &Fixture, path: &[u8]) -> Vec<u8> {
    let state = WcState::load(&f.repo).unwrap();
    match state.records.get(path).map(|r| &r.state) {
        Some(PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. }) => {
            reason.clone()
        }
        other => panic!("{} has state {other:?}", String::from_utf8_lossy(path)),
    }
}

fn reasons_of(f: &Fixture, paths: &[Vec<u8>]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    paths.iter().map(|p| (p.clone(), reason_of(f, p))).collect()
}

fn problem_reason(problem: Problem) -> Vec<u8> {
    problem.reason().as_bytes().to_vec()
}

fn root_listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".ord")
        .collect();
    names.sort();
    names
}

fn encoded_tree_unchecked(entries: &[TreeEntry]) -> Vec<u8> {
    let mut encoder = Encoder::new(DomainTag::TREE);
    encoder.list(entries, |encoder, entry| {
        encoder.bytes(&entry.name);
        encoder.u64(entry.kind.code());
        entry.target.encode_into(encoder);
    });
    encoder.finish().unwrap()
}

/// Writes bytes at their content-addressed object path without ObjectStore's
/// validity check. A crafted tree is malformed input by definition, so the
/// security test has to present one the way disk corruption or another writer
/// could; the checkout itself still runs through the library API.
fn inject_object_unchecked(f: &Fixture, encoded: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(f.repo.config().hash, encoded);
    let path = f.repo.store().object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, encoded).unwrap();
    id
}

fn replace_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i..i.saturating_add(2)) == Some(b"\r\n") {
            out.push(b'\n');
            i = i.saturating_add(2);
        } else {
            out.push(bytes[i]);
            i = i.saturating_add(1);
        }
    }
    out
}

fn line_endings_only(before: &[u8], after: &[u8]) -> bool {
    before != after && replace_crlf(before) == replace_crlf(after)
}

#[test]
fn reserved_names_and_bad_characters_are_unmaterialized() {
    let mut f = fixture("windows-names");
    let mut map = BTreeMap::new();
    for (path, bytes) in [
        ("nul.txt", &b"reserved extension"[..]),
        ("aux", b"reserved device"),
        ("a.", b"trailing dot"),
        ("a ", b"trailing space"),
        ("a:b", b"bad character"),
        ("fine", b"written"),
    ] {
        put_path(&mut map, path, file(&f, bytes));
    }
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.written, vec![b"fine".to_vec()]);
    let mut unmaterialized = report.unmaterialized.clone();
    unmaterialized.sort();
    let got = reasons_of(&f, &unmaterialized);
    let want: BTreeMap<Vec<u8>, Vec<u8>> = [
        (b"a ".to_vec(), problem_reason(Problem::TrailingDotOrSpace)),
        (b"a.".to_vec(), problem_reason(Problem::TrailingDotOrSpace)),
        (b"a:b".to_vec(), problem_reason(Problem::BadCharacter)),
        (b"aux".to_vec(), problem_reason(Problem::ReservedName)),
        (b"nul.txt".to_vec(), problem_reason(Problem::ReservedName)),
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
    assert_eq!(root_listing(&root(&f)), ["fine"]);
    assert_eq!(read(&f, "fine").unwrap(), b"written");

    let snapshot = snap(&mut f);
    assert_eq!(snapshot.op, None, "unmaterialized entries stay in the tree");
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_case_clash_on_ntfs_writes_the_first_name_only() {
    let mut f = fixture("case-clash");
    if !f.repo.config().case_insensitive {
        println!("SKIP case clash: this volume is case-sensitive or not NTFS-like");
        return;
    }
    let mut map = BTreeMap::new();
    put_path(&mut map, "README", file(&f, b"upper"));
    put_path(&mut map, "readme", file(&f, b"lower"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.unmaterialized, vec![b"readme".to_vec()]);
    assert_eq!(reason_of(&f, b"readme"), problem_reason(Problem::CaseClash));
    assert_eq!(read(&f, "README").unwrap(), b"upper");
    assert_eq!(root_listing(&root(&f)), ["README"]);
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn repository_alias_trees_are_refused_before_anything_is_written() {
    let f = fixture("repository-aliases");
    let target = blob(&f, b"must never be written");
    for (name, child) in [
        (".ORD", "config"),
        ("ord~1", "config"),
        (".git.", "hooks/x"),
        ("ORD~12", "config"),
        (".gıt", "hooks/x"),
    ] {
        let entry = TreeEntry {
            name: name.as_bytes().to_vec(),
            kind: EntryKind::File,
            target: target.clone(),
        };
        assert!(
            Tree::new(vec![entry.clone()]).is_err(),
            "Tree::new accepted {name}"
        );
        let encoded = encoded_tree_unchecked(&[entry]);
        assert!(
            Tree::decode(&encoded).is_err(),
            "Tree::decode accepted {name}"
        );

        // Present the same crafted bytes as a tree object, with a valid bait
        // file after the alias. Checkout must reject the tree before writing
        // either the aliased child or the bait.
        let mut crafted = fixture("repository-alias-checkout");
        let mut inner = BTreeMap::new();
        put_path(&mut inner, child, file(&crafted, b"evil"));
        let inner = build_tree(crafted.repo.store(), &inner).unwrap();
        let bait = file(&crafted, b"bait");
        let crafted_tree = encoded_tree_unchecked(&[
            TreeEntry {
                name: name.as_bytes().to_vec(),
                kind: EntryKind::Directory,
                target: inner,
            },
            TreeEntry {
                name: b"zz-bait".to_vec(),
                kind: bait.kind,
                target: bait.target,
            },
        ]);
        let crafted_tree = inject_object_unchecked(&crafted, &crafted_tree);
        let config_before = fs::read(crafted.repo.dir().join("config")).unwrap();
        let from = record_restore(&mut crafted, &crafted_tree);
        let result = checkout::checkout(
            &crafted.repo,
            &mut crafted.idx,
            crafted.device,
            &from,
            &crafted_tree,
        );
        assert!(
            result.is_err(),
            "checkout accepted a tree containing {name}"
        );
        assert_eq!(root_listing(&root(&crafted)), Vec::<String>::new());
        assert_eq!(
            fs::read(crafted.repo.dir().join("config")).unwrap(),
            config_before,
            "{name} reached the repository's own config"
        );
    }

    let probe = TestDir::new("git-fold-probe");
    let git_dir = probe.path().join(".git");
    fs::write(&git_dir, b"probe").unwrap();
    let folded = match fs::symlink_metadata(probe.path().join(".gıt")) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => panic!("could not probe .gıt on this volume: {e}"),
    };
    println!("NTFS fold probe: .gıt resolves to .git = {folded}");
}

#[test]
fn an_83_short_name_alias_is_unmaterialized_and_the_long_file_is_untouched() {
    let mut f = fixture("short-name-alias");
    write(&f, "longfilename.txt", b"long file bytes");
    let alias_path = root(&f).join("LONGFI~1.TXT");
    if fs::symlink_metadata(&alias_path).is_err() {
        println!("SKIP 8.3 alias: this volume does not create 8.3 short names");
        return;
    }
    assert!(snap(&mut f).op.is_some());

    let mut map = current_flat(&f);
    put_path(&mut map, "LONGFI~1.TXT", file(&f, b"alias content"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.unmaterialized, vec![b"LONGFI~1.TXT".to_vec()]);
    assert_eq!(
        reason_of(&f, b"LONGFI~1.TXT"),
        problem_reason(Problem::ShortNameAlias)
    );
    assert_eq!(read(&f, "longfilename.txt").unwrap(), b"long file bytes");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

fn long_paths_enabled() -> Option<bool> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
            "/v",
            "LongPathsEnabled",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return Some(false);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.to_ascii_lowercase().contains("longpathsenabled") {
            return line
                .split_whitespace()
                .last()
                .map(|value| value != "0x0" && value != "0");
        }
    }
    Some(false)
}

#[test]
fn a_300_character_path_round_trips_with_long_paths_disabled() {
    match long_paths_enabled() {
        Some(false) => {}
        Some(true) => {
            println!("SKIP long path: LongPathsEnabled is on in this machine's registry");
            return;
        }
        None => {
            println!("SKIP long path: could not read the LongPathsEnabled setting");
            return;
        }
    }

    let mut f = fixture("long-path");
    let first = "a".repeat(110);
    let second = "b".repeat(110);
    let leaf = "f".repeat(78);
    let rel = format!("{first}/{second}/{leaf}");
    assert_eq!(rel.len(), 300);
    let mut map = BTreeMap::new();
    put_path(&mut map, &rel, file(&f, b"long path bytes"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.written, vec![rel.as_bytes().to_vec()]);
    assert_eq!(read(&f, &rel).unwrap(), b"long path bytes");
    assert!(root(&f).join(&rel).to_string_lossy().len() > 300);
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_file_held_open_is_pending_then_completes_after_the_handle_closes() {
    use std::os::windows::fs::OpenOptionsExt;

    let mut f = fixture("held-open");
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f).op.is_some());
    let mut map = current_flat(&f);
    put_path(&mut map, "a.txt", file(&f, b"two"));
    let to = build_tree(f.repo.store(), &map).unwrap();

    let mut held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let report = go(&mut f, &to);
    assert_eq!(report.pending, vec![b"a.txt".to_vec()]);
    assert_eq!(
        reason_of(&f, b"a.txt"),
        pqvcs_cli::wc::state::reason::IN_USE.to_vec()
    );
    let mut old_bytes = Vec::new();
    std::io::Read::read_to_end(&mut held, &mut old_bytes).unwrap();
    assert_eq!(old_bytes, b"one");

    let snapshot = snap(&mut f);
    assert_eq!(
        snapshot.op, None,
        "the wanted entry stays across a snapshot"
    );
    assert_eq!(current_tree(&f), to);
    assert!(matches!(
        record_of(&f, "a.txt"),
        Some(PathState::Pending {
            wanted: Some(_),
            ..
        })
    ));

    drop(held);
    let retry = checkout::retry_pending_report(&f.repo, &mut f.idx, f.device).unwrap();
    assert_eq!(retry.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert!(matches!(record_of(&f, "a.txt"), Some(PathState::Normal(_))));
    assert_eq!(snap(&mut f).op, None);
}

#[test]
fn a_read_only_file_is_pending_with_its_own_reason() {
    let mut f = fixture("read-only");
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f).op.is_some());
    let path = root(&f).join("a.txt");
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions.clone()).unwrap();

    let mut map = current_flat(&f);
    put_path(&mut map, "a.txt", file(&f, b"two"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert_eq!(report.pending, vec![b"a.txt".to_vec()]);
    assert_eq!(
        reason_of(&f, b"a.txt"),
        pqvcs_cli::wc::state::reason::READ_ONLY.to_vec()
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&path, permissions).unwrap();
    let retry = checkout::retry_pending_report(&f.repo, &mut f.idx, f.device).unwrap();
    assert_eq!(retry.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert_eq!(snap(&mut f).op, None);
}

#[test]
fn a_junction_in_a_parent_path_is_never_written_through() {
    let mut f = fixture("junction-parent");
    let root = root(&f);
    let outside = root.parent().unwrap().join("junction-outside");
    fs::create_dir_all(&outside).unwrap();
    let link = root.join("link");
    if !try_create_junction(&link, &outside) {
        return;
    }

    let mut map = BTreeMap::new();
    put_path(&mut map, "link/x", file(&f, b"inside"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert!(
        !outside.join("x").exists(),
        "checkout wrote through the junction"
    );
    assert_eq!(
        pqvcs_cli_core::helpers::classify_path(&link).unwrap(),
        Some(pqvcs_cli_core::helpers::FsEntryKind::ReparsePoint),
        "checkout must leave a parent junction intact"
    );
    assert_eq!(report.unmaterialized, vec![b"link/x".to_vec()]);
    assert!(
        matches!(
            record_of(&f, "link/x"),
            Some(PathState::Unmaterialized { ref reason, .. })
                if reason.as_slice() == checkout::reason::PATH_IN_THE_WAY
        ),
        "expected link/x to be unmaterialized with PATH_IN_THE_WAY, got {:?}",
        record_of(&f, "link/x")
    );
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);

    let _ = fs::remove_dir(&link);
}

#[test]
fn a_leaf_junction_is_preserved_and_not_rescued_or_removed() {
    let mut f = fixture("junction-leaf");
    let root = root(&f);
    let outside = root.parent().unwrap().join("junction-leaf-outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"outside").unwrap();
    let link = root.join("link");
    if !try_create_junction(&link, &outside) {
        return;
    }

    // Checkout targeting a tracked file at the leaf junction path must leave
    // the junction intact without rescuing it as EntryKind::Symlink or
    // unlinking it with remove_dir.
    let mut map = BTreeMap::new();
    put_path(&mut map, "link", file(&f, b"tracked"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    let report = go(&mut f, &to);

    assert!(
        report.rescued.is_empty(),
        "leaf junction must not be rescued as a symlink: {report:?}"
    );
    assert_eq!(report.left, vec![b"link".to_vec()]);
    assert_eq!(
        pqvcs_cli_core::helpers::classify_path(&link).unwrap(),
        Some(pqvcs_cli_core::helpers::FsEntryKind::ReparsePoint),
        "checkout must leave a leaf junction intact during replacement"
    );
    assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"outside");

    // Checkout removing that tracked path must also leave the junction intact.
    let empty = build_tree(f.repo.store(), &BTreeMap::new()).unwrap();
    let rm_report = go(&mut f, &empty);
    assert!(
        rm_report.removed.is_empty(),
        "leaf junction must not be removed: {rm_report:?}"
    );
    assert_eq!(rm_report.left, vec![b"link".to_vec()]);
    assert_eq!(
        pqvcs_cli_core::helpers::classify_path(&link).unwrap(),
        Some(pqvcs_cli_core::helpers::FsEntryKind::ReparsePoint),
        "checkout must leave a leaf junction intact during removal"
    );
    assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"outside");

    let _ = fs::remove_dir(&link);
}

#[test]
fn a_symlink_is_real_when_allowed_and_a_plain_file_otherwise() {
    let mut f = fixture("symlink");
    let mut map = BTreeMap::new();
    put_path(&mut map, "l", entry(&f, EntryKind::Symlink, b"target.txt"));
    put_path(&mut map, "target.txt", file(&f, b"target"));
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    match record_of(&f, "l") {
        Some(PathState::Normal(_)) => {
            assert_eq!(
                fs::read_link(root(&f).join("l")).unwrap(),
                Path::new("target.txt")
            );
            println!("symlink probe: real symlink ran; SKIP fallback: this machine has symlink privilege");
        }
        Some(PathState::SymlinkAsFile { .. }) => {
            assert_eq!(read(&f, "l").unwrap(), b"target.txt");
            println!("symlink probe: no symlink privilege; plain-file fallback used");
        }
        other => panic!("unexpected symlink state: {other:?}"),
    }
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn the_executable_kind_is_kept_on_windows() {
    let mut f = fixture("executable-kind");
    let mut map = BTreeMap::new();
    put_path(
        &mut map,
        "run",
        entry(&f, EntryKind::Executable, b"#!cmd echo off\r\n"),
    );
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    assert_eq!(read(&f, "run").unwrap(), b"#!cmd echo off\r\n");
    assert_eq!(snap(&mut f).op, None);
    assert_eq!(current_flat(&f)[&b"run"[..]].kind, EntryKind::Executable);
    assert_eq!(current_tree(&f), to);
}

#[test]
fn crlf_bytes_round_trip_and_the_change_is_line_endings_only() {
    let mut f = fixture("crlf");
    let crlf = b"one\r\ntwo\r\n";
    let lf = b"one\ntwo\n";
    let mut map = BTreeMap::new();
    put_path(&mut map, "notes.txt", file(&f, crlf));
    let to = build_tree(f.repo.store(), &map).unwrap();
    go(&mut f, &to);

    assert_eq!(read(&f, "notes.txt").unwrap(), crlf);
    assert_eq!(
        snap(&mut f).op,
        None,
        "bytes are never line-ending converted"
    );

    write(&f, "notes.txt", lf);
    let snapshot = snap(&mut f);
    assert!(snapshot.op.is_some(), "the LF-only edit is still recorded");
    let entry = current_flat(&f)[&b"notes.txt"[..]].clone();
    let stored = read_file(f.repo.store(), &entry.target).unwrap();
    assert_eq!(stored, lf);
    assert!(
        line_endings_only(crlf, &stored),
        "the before/after pair is the input `ord status` must label as line endings only"
    );
}

#[test]
fn a_non_unicode_name_is_skipped_with_a_warning() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let mut f = fixture("non-unicode-name");
    let name = OsString::from_wide(&[
        u16::from(b'b'),
        u16::from(b'a'),
        u16::from(b'd'),
        0xd800,
        u16::from(b'.'),
        u16::from(b't'),
        u16::from(b'x'),
        u16::from(b't'),
    ]);
    let path = root(&f).join(&name);
    if let Err(error) = fs::write(&path, b"non-unicode") {
        println!("SKIP non-Unicode name: this machine could not create one: {error}");
        return;
    }
    write(&f, "ok", b"ok");
    let report = snap(&mut f);

    let bad_names: Vec<&Warning> = report
        .warnings
        .iter()
        .filter(|w| matches!(w, Warning::BadName { .. }))
        .collect();
    assert_eq!(bad_names.len(), 1, "{:?}", report.warnings);
    let Warning::BadName { path } = bad_names[0] else {
        panic!("not a BadName warning");
    };
    assert!(
        path.starts_with(b"bad"),
        "{}",
        String::from_utf8_lossy(path)
    );
    let flat = current_flat(&f);
    assert_eq!(flat.len(), 1, "{flat:?}");
    assert!(flat.contains_key(&b"ok"[..]));
}

fn try_create_junction(link: &Path, target: &Path) -> bool {
    let output = Command::new("cmd")
        .arg("/c")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    if !output.status.success() || fs::symlink_metadata(link).is_err() {
        println!(
            "SKIP junction: cmd /c mklink /J failed with status {:?}",
            output.status.code()
        );
        return false;
    }
    true
}

#[test]
fn scan_and_verify_do_not_descend_into_external_or_looping_junctions() {
    let mut f = fixture("junction-scan-verify");
    let root = root(&f);
    write(&f, "tracked.txt", b"hello");
    let _ = snap(&mut f);

    let outside = root.parent().unwrap().join("junction-scan-outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"external-secret").unwrap();

    let ext_link = root.join("ext_link");
    let loop_link = root.join("loop_link");
    if !try_create_junction(&ext_link, &outside) {
        return;
    }
    if !try_create_junction(&loop_link, &root) {
        let _ = fs::remove_dir(&ext_link);
        return;
    }

    let report = snap(&mut f);
    let flat = current_flat(&f);
    assert!(flat.contains_key(&b"tracked.txt"[..]));
    assert!(
        !flat.contains_key(&b"ext_link/secret.txt"[..]),
        "scan descended into external junction: {flat:?}"
    );
    assert!(
        !flat.keys().any(|k| k.starts_with(b"loop_link/")),
        "scan descended into ancestor-loop junction: {flat:?}"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::OtherKind { path } if path == b"ext_link")),
        "expected Warning::OtherKind for ext_link, got {:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::OtherKind { path } if path == b"loop_link")),
        "expected Warning::OtherKind for loop_link, got {:?}",
        report.warnings
    );

    let saved = WcState::load(&f.repo).unwrap();
    let verified = pqvcs_cli::wc::scan::verify_wc_matches_state(
        &f.repo,
        &saved,
        &pqvcs_cli::wc::GitWcRules::default(),
    )
    .unwrap();
    assert!(
        !verified,
        "verify_wc_matches_state must not treat unignored junctions as clean or loop"
    );

    let _ = fs::remove_dir(&ext_link);
    let _ = fs::remove_dir(&loop_link);
}

#[test]
fn gc_does_not_delete_or_count_files_through_abandoned_init_junctions() {
    use pqvcs_cli_test_support::{init_repo, text, OrdHarness};

    let ord = OrdHarness::shared("gc-win-junction");
    init_repo(&ord);

    let external = ord.work().parent().unwrap().join("gc-junction-outside");
    fs::create_dir_all(&external).unwrap();
    let secret = external.join("precious.bin");
    fs::write(&secret, vec![b'X'; 4096]).unwrap();

    let abandoned = ord.work().join(".ord-init-abandoned-junction");
    fs::create_dir_all(&abandoned).unwrap();
    fs::write(abandoned.join("local.tmp"), b"abcd").unwrap();
    let nested_junction = abandoned.join("escape");
    let root_junction = ord.work().join(".ord-init-root-junction");

    if !try_create_junction(&nested_junction, &external) {
        return;
    }
    if !try_create_junction(&root_junction, &external) {
        let _ = fs::remove_dir(&nested_junction);
        return;
    }

    let (bytes, files) = pqvcs_cli_core::helpers::dir_usage_no_follow(&abandoned).unwrap();
    assert_eq!((bytes, files), (4, 1));
    assert_eq!(
        pqvcs_cli_core::helpers::dir_usage_no_follow(&root_junction).unwrap(),
        (0, 0)
    );

    let gc = ord.run(["gc"]);
    assert_eq!(gc.status.code(), Some(0), "{}", text(&gc.stderr));
    assert!(
        secret.exists(),
        "ord gc deleted external file through Windows junction"
    );
    assert!(
        !abandoned.exists(),
        "abandoned real .ord-init-* directory should be removed"
    );
    assert!(
        fs::symlink_metadata(&root_junction).is_ok(),
        "root .ord-init-* junction should not be treated as a real abandoned init dir"
    );
    let _ = fs::remove_dir(&root_junction);
}

#[test]
fn resolve_rejects_conflict_root_junction_and_skips_nested_junctions() {
    use pqvcs_cli_test_support::{init_repo, inspect, text, write_work, OrdHarness};
    use pqvcs_kernel::history::{Change, View};

    let ord = OrdHarness::shared("resolve-win-junction");
    init_repo(&ord);
    write_work(&ord, "item", b"base\n");
    let save_base = ord.run(["save", "-m", "base"]);
    assert_eq!(
        save_base.status.code(),
        Some(0),
        "{}",
        text(&save_base.stderr)
    );

    // Create a file-vs-file conflict on `item` via two branches.
    let branch = ord.run(["branch", "create", "side"]);
    assert_eq!(branch.status.code(), Some(0), "{}", text(&branch.stderr));
    write_work(&ord, "item", b"main-version\n");
    let save_main = ord.run(["save", "-m", "main edit"]);
    assert_eq!(
        save_main.status.code(),
        Some(0),
        "{}",
        text(&save_main.stderr)
    );
    let sw_side = ord.run(["switch", "side"]);
    assert_eq!(sw_side.status.code(), Some(0), "{}", text(&sw_side.stderr));
    write_work(&ord, "item", b"side-version\n");
    let save_side = ord.run(["save", "-m", "side edit"]);
    assert_eq!(
        save_side.status.code(),
        Some(0),
        "{}",
        text(&save_side.stderr)
    );
    let sw_main = ord.run(["switch", "main"]);
    assert_eq!(sw_main.status.code(), Some(0), "{}", text(&sw_main.stderr));
    let merge = ord.run(["merge", "side", "-m", "merge conflict"]);
    assert_eq!(merge.status.code(), Some(0), "{}", text(&merge.stderr));

    let external = ord
        .work()
        .parent()
        .unwrap()
        .join("resolve-junction-outside");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("leak.txt"), b"must-not-ingest").unwrap();

    // Case 1: junction at conflict root must be rejected as unsupported file type.
    let item_path = ord.work().join("item");
    fs::remove_file(&item_path).unwrap();
    if !try_create_junction(&item_path, &external) {
        return;
    }
    let bad_resolve = ord.run(["resolve", "--mark-resolved", "item"]);
    assert_ne!(
        bad_resolve.status.code(),
        Some(0),
        "ord resolve must reject a junction at conflict root"
    );
    let stderr = text(&bad_resolve.stderr);
    assert!(
        stderr.contains("unsupported file type"),
        "expected unsupported file type error, got: {stderr}"
    );
    fs::remove_dir(&item_path).unwrap();

    // Case 2: real directory at conflict root with a nested junction must skip the junction.
    fs::create_dir_all(&item_path).unwrap();
    fs::write(item_path.join("real.txt"), b"kept\n").unwrap();
    let nested_junction = item_path.join("nested_link");
    if !try_create_junction(&nested_junction, &external) {
        return;
    }
    let ok_resolve = ord.run(["resolve", "--mark-resolved", "item"]);
    assert_eq!(
        ok_resolve.status.code(),
        Some(0),
        "{}",
        text(&ok_resolve.stderr)
    );
    let flat = inspect(&ord, |repo, idx| {
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        flat_tree(repo.store(), &change.tree)
    });
    assert!(
        flat.contains_key(&b"item/real.txt"[..]),
        "expected item/real.txt in resolved tree, got: {flat:?}"
    );
    assert!(
        !flat
            .keys()
            .any(|k| k.starts_with(b"item/nested_link") || k.ends_with(b"leak.txt")),
        "ord resolve ingested file or link through nested Windows junction: {flat:?}"
    );
    let _ = fs::remove_dir(&nested_junction);
}

#[test]
fn verify_wc_matches_state_detects_same_size_same_mtime_replacement() {
    let mut f = fixture("windows-verify-fingerprint");
    write(&f, "a.txt", b"aaaa");
    assert!(snap(&mut f).op.is_some());

    let mut saved = WcState::load(&f.repo).unwrap();
    let rec = saved
        .records
        .get(b"a.txt".as_slice())
        .expect("a.txt must be recorded in wc-state")
        .clone();
    assert!(
        matches!(
            rec.fingerprint,
            Some(pqvcs_cli::wc::state::WcFingerprint::Windows { .. })
        ),
        "expected Windows fingerprint in wc-state, got {:?}",
        rec.fingerprint
    );

    // Advance written_ms past the 2-second margin so the file is settled.
    saved.written_ms = (rec.mtime_ns / 1_000_000).saturating_add(5_000);
    let rules = pqvcs_cli::wc::GitWcRules::default();
    assert!(
        pqvcs_cli::wc::scan::verify_wc_matches_state(&f.repo, &saved, &rules).unwrap(),
        "unmodified settled file should verify as matching wc-state"
    );

    // Replace the file with a newly created file of identical size and mtime.
    let target = root(&f).join("a.txt");
    let orig_mtime = fs::symlink_metadata(&target).unwrap().modified().unwrap();
    let replacement = root(&f).parent().unwrap().join("a-replacement.tmp");
    {
        let mut file = fs::File::create(&replacement).unwrap();
        std::io::Write::write_all(&mut file, b"bbbb").unwrap();
        file.set_modified(orig_mtime).unwrap();
    }
    pqvcs_kernel::atomic_rename::rename_with_retry(&replacement, &target).unwrap();

    // Confirm size and mtime still match while the Windows file identity changed.
    let new_meta = fs::symlink_metadata(&target).unwrap();
    assert_eq!(new_meta.len(), rec.size);
    assert_eq!(pqvcs_cli::wc::state::mtime_ns(&new_meta), rec.mtime_ns);
    assert_ne!(
        pqvcs_cli::wc::state::fingerprint_of_path(&target),
        rec.fingerprint
    );

    assert!(
        !pqvcs_cli::wc::scan::verify_wc_matches_state(&f.repo, &saved, &rules).unwrap(),
        "verify_wc_matches_state must reject a Windows file replaced with matching size and mtime"
    );
}
