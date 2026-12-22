use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide};

use crate::wc::state::WcRecord;

fn temp_repo(label: &str) -> (PathBuf, Repo) {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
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
    let conflict = Conflict {
        base: side(EntryKind::Executable, id_a.clone()),
        current: side(EntryKind::Executable, id_a),
        other: side(EntryKind::File, id_b),
        origin: ConflictOrigin::Merge,
    };

    fs::write(repo.root().join("deploy.sh"), b"#!/bin/sh\necho merged\n").unwrap();
    let mut flat = BTreeMap::new();
    apply_disk_state_for_platform(
        &repo,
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

    let conflict = Conflict {
        base: empty_side(),
        current: side(EntryKind::Directory, cur_tree),
        other: side(EntryKind::Directory, other_tree),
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
    let symlink_conflict = Conflict {
        base: empty_side(),
        current: side(EntryKind::Symlink, target_a.clone()),
        other: side(EntryKind::Symlink, target_b.clone()),
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("link"), b"target-merged").unwrap();
    let mut flat = BTreeMap::new();
    apply_disk_state_for_platform(
        &repo,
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
        },
    );
    let empty_conflict = Conflict {
        base: empty_side(),
        current: empty_side(),
        other: empty_side(),
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("link-from-state"), b"target-a").unwrap();
    apply_disk_state_for_platform(
        &repo,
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
    let mixed_conflict = Conflict {
        base: empty_side(),
        current: side(EntryKind::Symlink, target_a),
        other: side(EntryKind::File, target_b),
        origin: ConflictOrigin::Merge,
    };
    fs::write(repo.root().join("mixed"), b"plain contents").unwrap();
    let err = apply_disk_state_for_platform(
        &repo,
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
    let prepared = prepare_tool_file(&ctx, b"a.txt").unwrap();
    assert_eq!(prepared.conflict_id, conflict_id);
    assert_eq!(prepared.base_bytes, b"base\n");
    assert_eq!(prepared.current_bytes, b"current\n");
    assert_eq!(prepared.other_bytes, b"other\n");
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        torn,
        "prepare_tool_file must not truncate or rewrite .sor/oplog"
    );
    assert_eq!(
        entries_before(),
        before_names,
        "prepare_tool_file must not create sidecar files in .sor"
    );

    let _ = fs::remove_dir_all(&dir);
}
