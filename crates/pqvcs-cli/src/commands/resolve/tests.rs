use super::*;
use crate::keys::{current_signer, device_signer};
use pqvcs_kernel::history::ChangeId;
use std::io::{BufRead, Cursor};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide};

use crate::wc::state::WcRecord;

fn temp_repo(label: &str) -> (PathBuf, Repo) {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = crate::test_tmp::temp_root().join(format!(
        "ord-resolve-unit-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
    (dir, repo)
}

fn store_bytes(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn side(kind: EntryKind, target: ObjectId) -> ConflictSide {
    ConflictSide {
        kind: Some(kind),
        target: Some(target),
    }
}

fn empty_side() -> ConflictSide {
    ConflictSide {
        kind: None,
        target: None,
    }
}

#[test]
fn apply_disk_state_non_unix_preserves_executable_for_file_conflict() {
    let (dir, repo) = temp_repo("file-exec");
    let id_a = store_bytes(&repo, b"#!/bin/sh\necho a\n");
    let id_b = store_bytes(&repo, b"#!/bin/sh\necho b\n");
    let conflict = MultiConflict {
        bases: vec![side(EntryKind::Executable, id_a.clone())],
        adds: vec![
            side(EntryKind::Executable, id_a),
            side(EntryKind::File, id_b),
        ],
        origin: ConflictOrigin::Merge,
    };

    fs::write(repo.root().join("deploy.sh"), b"#!/bin/sh\necho merged\n").unwrap();
    let mut flat = BTreeMap::new();
    apply_disk_state_for_platform(
        &repo,
        repo.store(),
        &mut flat,
        b"deploy.sh",
        &conflict,
        &WcState::default(),
        false,
        false,
    )
    .unwrap();

    assert_eq!(
        flat.get(b"deploy.sh".as_slice()).unwrap().kind,
        EntryKind::Executable
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_disk_state_non_unix_preserves_executable_in_dir_conflict() {
    let (dir, repo) = temp_repo("dir-exec");
    let script_id = store_bytes(&repo, b"#!/bin/sh\necho run\n");
    let note_id = store_bytes(&repo, b"readme\n");

    let mut cur_entries = BTreeMap::new();
    cur_entries.insert(
        b"deploy.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: script_id.clone(),
        },
    );
    cur_entries.insert(
        b"notes.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: note_id.clone(),
        },
    );
    let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();

    let mut other_entries = BTreeMap::new();
    other_entries.insert(
        b"sub/helper.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: script_id,
        },
    );
    let other_tree = build_tree(repo.store(), &other_entries).unwrap();

    let conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::Directory, cur_tree),
            side(EntryKind::Directory, other_tree),
        ],
        origin: ConflictOrigin::Merge,
    };

    fs::create_dir_all(repo.root().join("scripts/sub")).unwrap();
    fs::write(
        repo.root().join("scripts/deploy.sh"),
        b"#!/bin/sh\necho merged\n",
    )
    .unwrap();
    fs::write(
        repo.root().join("scripts/sub/helper.sh"),
        b"#!/bin/sh\necho helper\n",
    )
    .unwrap();
    fs::write(repo.root().join("scripts/notes.txt"), b"updated\n").unwrap();

    let mut flat = BTreeMap::new();
    apply_disk_state_for_platform(
        &repo,
        repo.store(),
        &mut flat,
        b"scripts",
        &conflict,
        &WcState::default(),
        false,
        false,
    )
    .unwrap();

    assert_eq!(
        flat.get(b"scripts/deploy.sh".as_slice()).unwrap().kind,
        EntryKind::Executable
    );
    assert_eq!(
        flat.get(b"scripts/sub/helper.sh".as_slice()).unwrap().kind,
        EntryKind::Executable
    );
    assert_eq!(
        flat.get(b"scripts/notes.txt".as_slice()).unwrap().kind,
        EntryKind::File
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_disk_state_non_unix_preserves_symlink_fallback_and_rejects_mixed() {
    let (dir, repo) = temp_repo("symlink-fallback");
    let target_a = store_bytes(&repo, b"target-a");
    let target_b = store_bytes(&repo, b"target-b");

    // 1. Symlink-only conflict resolves plain file as EntryKind::Symlink.
    let symlink_conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::Symlink, target_a.clone()),
            side(EntryKind::Symlink, target_b.clone()),
        ],
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("link"), b"target-merged").unwrap();
    let mut flat = BTreeMap::new();
    apply_disk_state_for_platform(
        &repo,
        repo.store(),
        &mut flat,
        b"link",
        &symlink_conflict,
        &WcState::default(),
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        flat.get(b"link".as_slice()).unwrap().kind,
        EntryKind::Symlink
    );

    // 2. PathState::SymlinkAsFile in WcState preserves EntryKind::Symlink.
    let mut wc_state = WcState::default();
    wc_state.records.insert(
        b"link-from-state".to_vec(),
        WcRecord {
            state: PathState::SymlinkAsFile {
                target: target_a.clone(),
            },
            size: 8,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let empty_conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![empty_side(), empty_side()],
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("link-from-state"), b"target-a").unwrap();
    apply_disk_state_for_platform(
        &repo,
        repo.store(),
        &mut flat,
        b"link-from-state",
        &empty_conflict,
        &wc_state,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        flat.get(b"link-from-state".as_slice()).unwrap().kind,
        EntryKind::Symlink
    );

    // 3. Mixed symlink-vs-file conflict returns an actionable error.
    let mixed_conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::Symlink, target_a),
            side(EntryKind::File, target_b),
        ],
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("mixed"), b"plain contents").unwrap();
    let err = apply_disk_state_for_platform(
        &repo,
        repo.store(),
        &mut flat,
        b"mixed",
        &mixed_conflict,
        &WcState::default(),
        false,
        false,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("ord resolve --take"),
        "expected guidance to use ord resolve --take, got: {msg}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prepare_tool_file_reads_torn_tail_without_modifying_oplog() {
    let (dir, repo) = temp_repo("prepare-torn-tail");
    let mut idx = super::super::open_index_write(&repo).unwrap();
    let signer = crate::keys::Signer::Device(
        pqvcs_kernel::crypto::KeyPair::generate(Profile::Default).unwrap(),
    );

    let base_blob = store_bytes(&repo, b"base\n");
    let cur_blob = store_bytes(&repo, b"current\n");
    let oth_blob = store_bytes(&repo, b"other\n");
    let conflict = Conflict {
        base: side(EntryKind::File, base_blob),
        current: side(EntryKind::File, cur_blob),
        other: side(EntryKind::File, oth_blob),
        origin: ConflictOrigin::Merge,
    };
    let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();
    let tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
        name: b"a.txt".to_vec(),
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    }])
    .unwrap();
    let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
    let change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let rev_id = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev_id.clone(), Vec::new()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev_id),
        None,
    )
    .unwrap();

    fs::write(dir.join("a.txt"), b"current\n").unwrap();

    let repo_dir = repo.dir().to_path_buf();
    drop(idx);
    drop(repo);

    // Append 40 bytes of an unfinished frame to simulate a crash tail.
    let oplog_path = repo_dir.join("oplog");
    let mut torn = fs::read(&oplog_path).unwrap();
    let prefix: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&prefix);
    fs::write(&oplog_path, &torn).unwrap();

    let entries_before = || {
        let mut names: Vec<String> = fs::read_dir(&repo_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before_names = entries_before();

    let ctx = RunContext::resolve_from(&dir, &[], None).unwrap();
    let prepared = prepare_tool_file(&ctx, &rev_id, true, b"a.txt").unwrap();
    assert_eq!(prepared.conflict_id, conflict_id);
    assert_eq!(prepared.base_bytes, b"base\n");
    assert_eq!(prepared.current_bytes, b"current\n");
    assert_eq!(prepared.other_bytes, b"other\n");
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        torn,
        "prepare_tool_file must not truncate or rewrite .ord/oplog"
    );
    assert_eq!(
        entries_before(),
        before_names,
        "prepare_tool_file must not create sidecar files in .ord"
    );

    let _ = fs::remove_dir_all(&dir);
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = ChangeId::random().unwrap().render();
        let path = crate::test_tmp::temp_root().join(format!("ord-resolve-unit-{label}-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn setup_repo_with_conflicts(
    label: &str,
    conflicts: Vec<(&[u8], Conflict)>,
) -> (TempDir, TempDir, crate::test_env::EnvGuard, RunContext) {
    let work = TempDir::new(label);
    let keys_dir = TempDir::new(&format!("{label}-keys"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys_dir.path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut env = crate::test_env::EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir.path);

    let repo = Repo::init(&work.path, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(keys_dir.path.clone());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();

    let mut flat = BTreeMap::new();
    for (path, conflict) in conflicts {
        let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
        flat.insert(
            path.to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
        if let Some(bytes) = conflict::render(repo.store(), &conflict).unwrap() {
            let full = disk_path(repo.root(), path).unwrap();
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, bytes).unwrap();
        }
    }
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(&repo, &mut idx, &signer, op_type::INIT, &view, &[rev], None).unwrap();
    let ctx = RunContext::resolve_from(&work.path, &[], None).unwrap();
    (work, keys_dir, env, ctx)
}

fn make_text_conflict(
    repo: &Repo,
    origin: ConflictOrigin,
    cur: &[u8],
    base: &[u8],
    oth: &[u8],
) -> Conflict {
    let alg = repo.config().hash;
    let put = |b: &[u8]| store_file(repo.store(), alg, b, &ChunkerParams::default()).unwrap();
    Conflict {
        origin,
        current: ConflictSide::entry(EntryKind::File, put(cur)),
        base: ConflictSide::entry(EntryKind::File, put(base)),
        other: ConflictSide::entry(EntryKind::File, put(oth)),
    }
}

#[test]
fn non_tty_fallback_prints_conflict_list_without_reading_stdin() {
    let work = TempDir::new("non-tty");
    let keys_dir = TempDir::new("non-tty-keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys_dir.path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut env = crate::test_env::EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir.path);

    let repo = Repo::init(&work.path, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours\n",
        b"base\n",
        b"theirs\n",
    );
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(keys_dir.path.clone());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    let cid = repo.store().put(&c.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(&repo, &mut idx, &signer, op_type::INIT, &view, &[rev], None).unwrap();
    drop(repo);

    let ctx = RunContext::resolve_from(&work.path, &[], None).unwrap();
    let mut input = Cursor::new(b"" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, false).unwrap();

    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("a.txt [text, merge]"), "{text}");
    assert!(text.contains("hunks:   1 conflicting hunk"), "{text}");
    assert!(text.contains("ours:"), "{text}");
}

#[test]
fn wizard_tty_handles_preview_take_skip_quit_and_origin_labels() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-flow", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c_merge = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours_a\n",
        b"base_a\n",
        b"theirs_a\n",
    );
    let c_undo = make_text_conflict(
        &repo,
        ConflictOrigin::UndoRun,
        b"cur_b\n",
        b"after_b\n",
        b"before_b\n",
    );
    let c_skip = make_text_conflict(
        &repo,
        ConflictOrigin::Rebase,
        b"ours_c\n",
        b"base_c\n",
        b"theirs_c\n",
    );
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (name, c) in [
        (b"a.txt".as_slice(), c_merge),
        (b"b.txt".as_slice(), c_undo),
        (b"c.txt".as_slice(), c_skip),
    ] {
        let cid = repo.store().put(&c.encode().unwrap()).unwrap();
        flat.insert(
            name.to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
        let bytes = conflict::render(repo.store(), &c).unwrap().unwrap();
        fs::write(work.path.join(std::str::from_utf8(name).unwrap()), bytes).unwrap();
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    // On a.txt: preview ('p'), then take ours ('o').
    // On b.txt: take current ('c').
    // On c.txt: skip ('s').
    let mut input = Cursor::new(b"p\no\nc\ns\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();

    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("<<<<<<< ours\n"), "{text}");
    assert!(text.contains("resolved a.txt (took ours)"), "{text}");
    assert!(text.contains("o=ours, b=base, t=theirs"), "{text}");
    assert!(text.contains("c=current, a=after, t=before"), "{text}");
    assert!(text.contains("resolved b.txt (took current)"), "{text}");
    assert!(text.contains("skipped c.txt"), "{text}");
    assert!(text.contains("done: 2 resolved, 1 skipped\n"), "{text}");

    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"ours_a\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"cur_b\n");
}

/// Custom `BufRead` that invokes a callback right when the wizard prompts
/// for input, proving the repository lock is NOT held while prompting.
struct HookedReader<F> {
    inner: Cursor<Vec<u8>>,
    on_read: Option<F>,
}

impl<F: FnOnce()> io::Read for HookedReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<F: FnOnce()> BufRead for HookedReader<F> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(cb) = self.on_read.take() {
            cb();
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn wizard_releases_lock_during_prompt_and_detects_concurrent_conflict_change() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-lock", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c1 = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours1\n",
        b"base1\n",
        b"theirs1\n",
    );
    let c2 = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours2\n",
        b"base2\n",
        b"theirs2\n",
    );
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid1 = repo.store().put(&c1.encode().unwrap()).unwrap();
    let cid2 = repo.store().put(&c2.encode().unwrap()).unwrap();

    let mut flat = BTreeMap::new();
    flat.insert(
        b"race.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid1,
        },
    );
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    drop(repo);

    // While blocked at the wizard prompt, acquire LockMode::Write (proving
    // no lock is held) and replace `race.txt` with a different conflict ID.
    let repo_path = work.path.clone();
    let mut reader = HookedReader {
        inner: Cursor::new(b"o\n".to_vec()),
        on_read: Some(move || {
            let repo = Repo::open(&repo_path, LockMode::Write)
                .expect("LockMode::Write must succeed while wizard is prompting");
            let (mut idx, _) = OpIndex::open(&repo).unwrap();
            let ks = KeyStore::device_default().unwrap();
            let signer = current_signer(&repo, &ks, SystemClock.now()).unwrap();
            let mut flat = BTreeMap::new();
            flat.insert(
                b"race.txt".to_vec(),
                Entry {
                    kind: EntryKind::Conflict,
                    target: cid2,
                },
            );
            let tree = build_tree(repo.store(), &flat).unwrap();
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree,
                description: vec![],
                time: SystemClock.now(),
            };
            let rev = repo.store().put(&change.encode().unwrap()).unwrap();
            let view = View::new(rev.clone(), vec![]).unwrap();
            record(
                &repo,
                &mut idx,
                &signer,
                op_type::RESTORE,
                &view,
                &[rev],
                None,
            )
            .unwrap();
        }),
    };

    let mut output = Vec::new();
    let err = resolve_interactive_in(&ctx, false, &[], &mut reader, &mut output, true).unwrap_err();
    assert!(
        err.to_string().contains("conflict changed"),
        "expected concurrent conflict change error, got: {err}"
    );
}

#[test]
fn disambiguate_tool_arg_handles_implicit_and_explicit_forms() {
    let (t, p) = disambiguate_tool_arg("", false, &[PathBuf::from("a.txt")]);
    assert_eq!(t, None);
    assert_eq!(p, vec![PathBuf::from("a.txt")]);

    let (t, p) = disambiguate_tool_arg("a.txt", false, &[]);
    assert_eq!(t, None);
    assert_eq!(p, vec![PathBuf::from("a.txt")]);

    let (t, p) = disambiguate_tool_arg("meld", false, &[PathBuf::from("a.txt")]);
    assert_eq!(t, Some("meld"));
    assert_eq!(p, vec![PathBuf::from("a.txt")]);

    let (t, p) = disambiguate_tool_arg("unknown_name", false, &[PathBuf::from("a.txt")]);
    assert_eq!(t, Some("unknown_name"));
    assert_eq!(p, vec![PathBuf::from("a.txt")]);

    let (t, p) = disambiguate_tool_arg("", true, &[]);
    assert_eq!(t, None);
    assert!(p.is_empty());
}

#[test]
fn wizard_tty_handles_base_theirs_mark_resolved_and_quit() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-all-actions", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c_a = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours_a\n",
        b"base_a\n",
        b"theirs_a\n",
    );
    let c_b = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours_b\n",
        b"base_b\n",
        b"theirs_b\n",
    );
    let c_c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours_c\n",
        b"base_c\n",
        b"theirs_c\n",
    );
    let c_d = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ours_d\n",
        b"base_d\n",
        b"theirs_d\n",
    );
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (name, c) in [
        (b"a.txt".as_slice(), c_a),
        (b"b.txt".as_slice(), c_b),
        (b"c.txt".as_slice(), c_c),
        (b"d.txt".as_slice(), c_d),
    ] {
        let cid = repo.store().put(&c.encode().unwrap()).unwrap();
        flat.insert(
            name.to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    // Cleanly edit c.txt on disk so `r` (mark-resolved) succeeds on it.
    fs::write(work.path.join("c.txt"), b"manual_c\n").unwrap();

    // a.txt -> 'b' (base)
    // b.txt -> 't' (theirs)
    // c.txt -> 'r' (mark-resolved)
    // d.txt -> 'q' (quit safely)
    let mut input = Cursor::new(b"b\nt\nr\nq\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();

    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("resolved a.txt (took base)"), "{text}");
    assert!(text.contains("resolved b.txt (took theirs)"), "{text}");
    assert!(text.contains("resolved c.txt (marked resolved)"), "{text}");
    assert!(text.contains("quit: 3 resolved, 0 skipped"), "{text}");

    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"base_a\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"theirs_b\n");
    assert_eq!(fs::read(work.path.join("c.txt")).unwrap(), b"manual_c\n");

    // d.txt must still be conflicted after quitting safely.
    let repo = Repo::open(&work.path, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let wc = load_working_copy(&repo, &idx).unwrap();
    assert_eq!(
        wc.flat.get(b"d.txt".as_slice()).map(|e| e.kind),
        Some(EntryKind::Conflict)
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for seq in chars.by_ref() {
                        if seq.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn wizard_tty_handles_multi_sided_conflict_reprompts_without_snapshot_and_prints_summary() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_body = |tag: &str| -> Vec<u8> {
        let mut s = String::new();
        for i in 1..=25 {
            if i == 2 {
                s.push_str(&format!("{tag}-\x1b[31mctrl\n"));
            } else {
                s.push_str(&format!("{tag}-line-{i}\n"));
            }
        }
        s.into_bytes()
    };
    let side1 = make_body("s1");
    let side2 = make_body("s2");
    let side3 = make_body("s3");
    let base1 = make_body("b1");
    let base2 = make_body("b2");

    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(EntryKind::File, store_bytes(&repo, &base1)),
            side(EntryKind::File, store_bytes(&repo, &base2)),
        ],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, &side1)),
            side(EntryKind::File, store_bytes(&repo, &side2)),
            side(EntryKind::File, store_bytes(&repo, &side3)),
        ],
    };

    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&mc.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"multi.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    let ops_before = idx.ops().len();
    drop(repo);

    // Add an untracked dirty file so a premature snapshot would record an op.
    fs::write(work.path.join("dirty.txt"), b"uncommitted\n").unwrap();

    // First verify invalid inputs alone (`ours`, `side-99`, `bogus`, then `q`)
    // do not take a snapshot and do not abort the wizard.
    let mut bad_input = Cursor::new(b"ours\nside-99\nbogus\nq\n" as &[u8]);
    let mut bad_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut bad_input, &mut bad_out, true).unwrap();
    let bad_text = String::from_utf8(bad_out).unwrap();
    assert!(
        bad_text.contains("side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: cannot select 'ours'"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: side 99 is out of range"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("unrecognized action; enter p, side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("quit: 0 resolved, 0 skipped\n"),
        "{bad_text}"
    );

    {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            idx.ops().len(),
            ops_before,
            "invalid wizard side choices must not take a snapshot"
        );
    }

    // Now preview (`p`) and resolve with `side-2`.
    let mut good_input = Cursor::new(b"p\nside-2\n" as &[u8]);
    let mut good_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut good_input, &mut good_out, true).unwrap();
    let good_text = String::from_utf8(good_out).unwrap();
    assert!(
        good_text.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("... (15 lines omitted)\n"),
        "{good_text}"
    );
    assert!(good_text.contains("\\x1b[31mctrl\n"), "{good_text}");
    assert!(!good_text.contains('\x1b'), "{good_text}");
    assert!(
        good_text.contains("resolved multi.txt (took side 2)\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("done: 1 resolved, 0 skipped\n"),
        "{good_text}"
    );
    assert_eq!(fs::read(work.path.join("multi.txt")).unwrap(), side2);
}

#[test]
fn wizard_tty_accepts_base_add_and_numeric_side_inputs() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi-inputs", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_mc = |tag: &str| MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b2\n").as_bytes()),
            ),
        ],
        adds: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s2\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s3\n").as_bytes()),
            ),
        ],
    };
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (name, tag) in [(b"a.txt".as_slice(), "a"), (b"b.txt", "b"), (b"c.txt", "c")] {
        let cid = repo.store().put(&make_mc(tag).encode().unwrap()).unwrap();
        flat.insert(
            name.to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    // a.txt -> base-2, b.txt -> add-2, c.txt -> 3
    let mut input = Cursor::new(b"base-2\nadd-2\n3\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("done: 3 resolved, 0 skipped\n"), "{text}");
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-b2\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"b-s2\n");
    assert_eq!(fs::read(work.path.join("c.txt")).unwrap(), b"c-s3\n");
}

#[test]
fn styled_preview_header_and_wizard_preserve_strip_ansi_parity() {
    use crate::term::{Presentation, Style, TimeFormat};

    let (work, _keys, _env, plain_ctx) = setup_repo_with_conflicts("wizard-style-parity", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ctx1\nours-\x1b[31minj\nctx2\n",
        b"ctx1\nbase-val\nctx2\n",
        b"ctx1\ntheirs-val\nctx2\n",
    );
    let plain_preview = conflict::render_preview(repo.store(), &c, PREVIEW_CONTEXT_LINES).unwrap();
    let colored_preview = interactive::style_preview(&plain_preview, Style::colored());
    assert!(colored_preview.contains("\x1b["), "{colored_preview}");
    assert!(!plain_preview.contains('\x1b'), "{plain_preview}");
    assert_eq!(strip_ansi(&colored_preview), plain_preview);

    let plain_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::plain(),
    );
    let colored_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::colored(),
    );
    assert!(colored_hdr.contains("\x1b["), "{colored_hdr}");
    assert_eq!(strip_ansi(&colored_hdr), plain_hdr);

    // Also test full interactive wizard output parity (colored vs plain).
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&c.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    let colored_ctx = plain_ctx.clone().with_presentation(Presentation {
        color: true,
        pager: false,
        time: TimeFormat::Utc,
    });

    let mut in_plain = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_plain = Vec::new();
    resolve_interactive_in(&plain_ctx, false, &[], &mut in_plain, &mut out_plain, true).unwrap();

    let mut in_colored = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut in_colored,
        &mut out_colored,
        true,
    )
    .unwrap();

    let plain_str = String::from_utf8(out_plain).unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    assert!(!plain_str.contains('\x1b'), "{plain_str}");
    assert!(colored_str.contains("\x1b["), "{colored_str}");
    assert_eq!(strip_ansi(&colored_str), plain_str);
}
