//! CLI integration tests for `ord resolve`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
#[cfg(unix)]
use std::path::Path;

use pqvcs_cli::wc::checkout;
use pqvcs_cli::wc::state::Entry;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, TreeEntry};

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_cli::wc::state::{PathState, WcState};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{Sor, TestDir};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn key_store(sor: &Sor) -> KeyStore {
    KeyStore::file(sor.key_dir())
}

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        &[revision],
        None,
    )
    .unwrap();
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn current_tree(repo: &Repo, idx: &OpIndex) -> Tree {
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

fn write_work(sor: &Sor, name: &str, bytes: &[u8]) {
    let path = sor.work().join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let device_key = match device {
        Signer::Device(key) => key,
        Signer::Agent { .. } => panic!("expected device signer"),
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:resolve-test".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn record_agent_run(sor: &Sor, run: [u8; 16], edit: impl FnOnce()) -> String {
    let hex = hex::encode(run);
    with_write_repo(sor, |repo, idx, device| {
        let agent = agent_signer(repo, device, run);
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
        edit();
        scan::snapshot(repo, idx, &agent).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    });
    hex
}

fn root_entry_kind(sor: &Sor, name: &[u8]) -> Option<EntryKind> {
    inspect(sor, |repo, idx| {
        current_tree(repo, idx).get(name).map(|e| e.kind)
    })
}

fn op_count(sor: &Sor) -> usize {
    inspect(sor, |_, idx| idx.ops().len())
}

fn working_tree_id(sor: &Sor) -> ObjectId {
    inspect(sor, |repo, idx| {
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        change.tree
    })
}

#[test]
fn binary_conflict_list_extract_take_current_undo_and_verify() {
    let sor = Sor::new("resolve-binary");
    init_repo(&sor);
    write_work(&sor, "blob.bin", b"\x00before");
    write_work(&sor, "clean.txt", b"unchanged\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x11; 16], || {
        write_work(&sor, "blob.bin", b"\x00after");
    });

    write_work(&sor, "blob.bin", b"\x00current");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    let undo_out = text(&undo.stdout);
    assert!(undo_out.contains("ord resolve"), "{undo_out}");
    assert!(
        !undo_out.contains("conflict files written; edit them"),
        "{undo_out}"
    );
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );

    // `ord status` shows conflict kind, side kinds, and `ord resolve` hint.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("blob.bin (binary; current: file, after: file, before: file)"),
        "{status_out}"
    );
    assert!(status_out.contains("ord resolve"), "{status_out}");

    // `ord resolve --list` displays conflict kind and side sizes.
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("blob.bin [binary]"), "{list_out}");
    assert!(list_out.contains("current: file (8 bytes)"), "{list_out}");
    assert!(list_out.contains("after:   file (6 bytes)"), "{list_out}");
    assert!(list_out.contains("before:  file (7 bytes)"), "{list_out}");

    // `ord resolve --extract` writes exact binary bytes without changing repo state.
    let ops_before = op_count(&sor);
    let tree_before = working_tree_id(&sor);
    let out_dir = TestDir::new("resolve-extract-bin");
    let extract_path = out_dir.path().join("extracted-before.bin");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_path.to_str().unwrap(),
        "--side",
        "before",
        "blob.bin",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(fs::read(&extract_path).unwrap(), b"\x00before");
    assert_eq!(op_count(&sor), ops_before);
    assert_eq!(working_tree_id(&sor), tree_before);

    // Refusing non-conflicted path lists currently conflicted paths.
    let bad = sor.run(["resolve", "--take", "current", "clean.txt"]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_err = text(&bad.stderr);
    assert!(bad_err.contains("clean.txt is not conflicted"), "{bad_err}");
    assert!(bad_err.contains("blob.bin"), "{bad_err}");

    // `ord resolve blob.bin --take current` clears EntryKind::Conflict and ConflictWritten
    // without altering disk bytes.
    let take = sor.run(["resolve", "blob.bin", "--take", "current"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );
    assert_eq!(root_entry_kind(&sor, b"blob.bin"), Some(EntryKind::File));
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::Normal(_))
        ));
    });

    // `ord verify` passes with zero errors.
    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));

    // `ord undo` immediately restores the prior EntryKind::Conflict state.
    let undo_res = sor.run(["undo"]);
    assert_eq!(
        undo_res.status.code(),
        Some(0),
        "{}",
        text(&undo_res.stderr)
    );
    assert_eq!(
        root_entry_kind(&sor, b"blob.bin"),
        Some(EntryKind::Conflict)
    );
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::ConflictWritten { .. })
        ));
    });

    // Taking `before` writes the before bytes and passes `ord verify`.
    let take_before = sor.run(["resolve", "--take", "before", "blob.bin"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(
        fs::read(sor.work().join("blob.bin")).unwrap(),
        b"\x00before"
    );
    let verify2 = sor.run(["verify"]);
    assert_eq!(verify2.status.code(), Some(0), "{}", text(&verify2.stderr));
}

#[test]
fn absent_binary_conflict_mark_resolved_and_unblocks_undo_run() {
    let sor = Sor::new("resolve-absent");
    init_repo(&sor);
    write_work(&sor, "gone.bin", b"\x00v1");
    write_work(&sor, "other.txt", b"initial\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run1_hex = record_agent_run(&sor, [0x22; 16], || {
        write_work(&sor, "gone.bin", b"\x00v2");
    });

    // Delete `gone.bin` so `current` is absent.
    fs::remove_file(sor.work().join("gone.bin")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run2_hex = record_agent_run(&sor, [0x33; 16], || {
        write_work(&sor, "other.txt", b"agent2\n");
    });

    let undo1 = sor.run(["undo", "--run", &run1_hex, "--yes"]);
    assert_eq!(undo1.status.code(), Some(0), "{}", text(&undo1.stderr));
    let undo1_out = text(&undo1.stdout);
    assert!(undo1_out.contains("ord resolve"), "{undo1_out}");
    assert!(!sor.work().join("gone.bin").exists());
    assert_eq!(
        root_entry_kind(&sor, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("gone.bin [absent]"), "{list_out}");
    assert!(list_out.contains("current: absent"), "{list_out}");

    // Extracting an absent side returns a clear error.
    let out_dir = TestDir::new("resolve-extract-absent");
    let extract_absent = sor.run([
        "resolve",
        "--extract",
        out_dir.path().join("nope").to_str().unwrap(),
        "--side",
        "current",
        "gone.bin",
    ]);
    assert_eq!(extract_absent.status.code(), Some(1));
    assert!(text(&extract_absent.stderr).contains("absent"));

    // `--mark-resolved` keeps the path absent and removes ConflictWritten.
    let mark = sor.run(["resolve", "--mark-resolved", "gone.bin"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert!(!sor.work().join("gone.bin").exists());
    assert_eq!(root_entry_kind(&sor, b"gone.bin"), None);
    inspect(&sor, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(!state.records.contains_key(b"gone.bin".as_slice()));
    });

    // `ord undo` restores the absent conflict; `--take current` clears it again.
    let undo_mark = sor.run(["undo"]);
    assert_eq!(
        undo_mark.status.code(),
        Some(0),
        "{}",
        text(&undo_mark.stderr)
    );
    assert_eq!(
        root_entry_kind(&sor, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let take = sor.run(["resolve", "--take", "current", "gone.bin"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(root_entry_kind(&sor, b"gone.bin"), None);

    // Subsequent `ord undo --run` succeeds cleanly after resolution.
    let undo2 = sor.run(["undo", "--run", &run2_hex, "--yes"]);
    assert_eq!(undo2.status.code(), Some(0), "{}", text(&undo2.stderr));
    assert_eq!(
        fs::read(sor.work().join("other.txt")).unwrap(),
        b"initial\n"
    );

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn directory_conflict_inspect_extract_take_and_undo() {
    let sor = Sor::new("resolve-dir");
    init_repo(&sor);
    write_work(&sor, "item", b"before file\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x44; 16], || {
        fs::remove_file(sor.work().join("item")).unwrap();
        write_work(&sor, "item/a.txt", b"agent dir\n");
    });

    write_work(&sor, "item/a.txt", b"device dir\n");
    write_work(&sor, "item/sub/b.txt", b"nested\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert!(text(&undo.stdout).contains("ord resolve"));
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Conflict));

    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("item (directory; current: directory, after: directory, before: file)"),
        "{status_out}"
    );

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("item [directory]"), "{list_out}");
    assert!(
        list_out.contains("current: directory (2 entries)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   directory (1 entry)"),
        "{list_out}"
    );
    assert!(list_out.contains("before:  file (12 bytes)"), "{list_out}");

    // Extract directory side to a temp path without changing repo state.
    let tree_before = working_tree_id(&sor);
    let out_dir = TestDir::new("resolve-extract-dir");
    let extract_dir = out_dir.path().join("extracted-dir");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_dir.to_str().unwrap(),
        "--side",
        "current",
        "item",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read(extract_dir.join("a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(extract_dir.join("sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(working_tree_id(&sor), tree_before);

    // Take `current` expands the directory Tree into the working copy.
    let take_cur = sor.run(["resolve", "--take", "current", "item"]);
    assert_eq!(
        take_cur.status.code(),
        Some(0),
        "{}",
        text(&take_cur.stderr)
    );
    assert_eq!(
        fs::read(sor.work().join("item/a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(sor.work().join("item/sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Directory));

    // `ord undo` restores the directory conflict, then `--take before` restores the file.
    let undo_take = sor.run(["undo"]);
    assert_eq!(
        undo_take.status.code(),
        Some(0),
        "{}",
        text(&undo_take.stderr)
    );
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::Conflict));

    let take_before = sor.run(["resolve", "--take", "before", "item"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(fs::read(sor.work().join("item")).unwrap(), b"before file\n");
    assert_eq!(root_entry_kind(&sor, b"item"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_list_reports_no_conflicts_when_clean() {
    let sor = Sor::new("resolve-clean");
    init_repo(&sor);
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");
}

#[test]
fn resolve_refuses_while_colocated_git_operation_is_in_progress_without_force() {
    let sor = Sor::new("resolve-git-in-progress");
    crate::cli_git_colocate::ok(crate::cli_git_colocate::sor_command(&sor, &["init"]));
    write_work(&sor, "blob.bin", b"\x00before");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x55; 16], || {
        write_work(&sor, "blob.bin", b"\x00after");
    });
    write_work(&sor, "blob.bin", b"\x00current");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Simulate a colocated Git merge in progress.
    fs::write(
        sor.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();

    let refused = sor.run(["resolve", "--take", "current", "blob.bin"]);
    assert_eq!(refused.status.code(), Some(1));
    let err = text(&refused.stderr);
    assert!(err.contains("Git merge is in progress"), "{err}");
    assert!(err.contains("--force"), "{err}");

    // `--force` allows resolving during an in-progress Git operation.
    let forced = sor.run(["resolve", "--force", "--take", "current", "blob.bin"]);
    assert_eq!(forced.status.code(), Some(0), "{}", text(&forced.stderr));
    assert_eq!(root_entry_kind(&sor, b"blob.bin"), Some(EntryKind::File));
}

#[cfg(unix)]
#[test]
fn symlink_conflict_inspect_extract_and_take() {
    use std::os::unix::fs::symlink;

    let sor = Sor::new("resolve-symlink");
    init_repo(&sor);
    symlink("target-before", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor, [0x66; 16], || {
        fs::remove_file(sor.work().join("link")).unwrap();
        symlink("target-after", sor.work().join("link")).unwrap();
    });
    fs::remove_file(sor.work().join("link")).unwrap();
    symlink("target-current", sor.work().join("link")).unwrap();
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("link [text]"), "{list_out}");
    assert!(
        list_out.contains("current: symlink (14 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   symlink (12 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("before:  symlink (13 bytes)"),
        "{list_out}"
    );

    let out_dir = TestDir::new("resolve-extract-link");
    let extract_link = out_dir.path().join("extracted-link");
    let extract = sor.run([
        "resolve",
        "--extract",
        extract_link.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read_link(&extract_link).unwrap().to_str().unwrap(),
        "target-before"
    );

    let take = sor.run(["resolve", "--take", "before", "link"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read_link(sor.work().join("link"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target-before"
    );
    assert_eq!(root_entry_kind(&sor, b"link"), Some(EntryKind::Symlink));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

fn init(sor: &Sor) {
    let out = sor.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

fn open_repo(sor: &Sor, mode: LockMode) -> Repo {
    Repo::open(&sor.work(), mode).unwrap()
}

fn device(sor: &Sor, repo: &Repo) -> Signer {
    let store = KeyStore::file(sor.key_dir());
    let mut sink = io::sink();
    device_signer(repo, &store, &mut sink).unwrap()
}

fn put_file(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_dir(repo: &Repo, files: &[(&[u8], &[u8])]) -> ObjectId {
    let entries: Vec<TreeEntry> = files
        .iter()
        .map(|(name, bytes)| TreeEntry {
            name: (*name).to_vec(),
            kind: EntryKind::File,
            target: put_file(repo, bytes),
        })
        .collect();
    let tree = Tree::new(entries).unwrap();
    repo.store().put(&tree.encode().unwrap()).unwrap()
}

fn put_conflict(
    repo: &Repo,
    current: ConflictSide,
    base: ConflictSide,
    other: ConflictSide,
) -> ObjectId {
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base,
        current,
        other,
    };
    repo.store().put(&conflict.encode().unwrap()).unwrap()
}

/// Replaces the working-copy tree with `entries`, records a signed operation,
/// and checks it out so `WcState` and disk match.
fn install_entries(sor: &Sor, entries: BTreeMap<Vec<u8>, Entry>) {
    let repo = open_repo(sor, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(sor, &repo);
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let tree_entries: Vec<TreeEntry> = entries
        .into_iter()
        .map(|(name, entry)| TreeEntry {
            name,
            kind: entry.kind,
            target: entry.target,
        })
        .collect();
    let target_tree = repo
        .store()
        .put(&Tree::new(tree_entries).unwrap().encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: change.id,
        parents: change.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: target_tree.clone(),
        description: change.description.clone(),
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    checkout::begin(&repo, &change.tree, &target_tree).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &[next_rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &change.tree, &target_tree).unwrap();
}

fn current_root_tree(sor: &Sor) -> Tree {
    let repo = open_repo(sor, LockMode::Read);
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

#[cfg(unix)]
fn assert_no_resolve_temp_dirs(sor: &Sor) {
    let tmp = sor.work().join(".sor/tmp");
    if !tmp.exists() {
        return;
    }
    let leftover: Vec<_> = fs::read_dir(&tmp)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("resolve-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "leftover resolve temp dirs: {leftover:?}"
    );
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn resolve_list_prints_text_binary_and_directory_conflicts_and_reflects_manual_edits() {
    let sor = Sor::new("resolve-list");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let text_conflict = put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
        );
        let bin_conflict = put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\xff")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\xff")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\xff")),
        );
        let dir_conflict = put_conflict(
            &repo,
            ConflictSide::entry(
                EntryKind::Directory,
                put_dir(&repo, &[(b"nested.txt", b"hello\n")]),
            ),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"agent file\n")),
            ConflictSide::absent(),
        );
        let mut map = BTreeMap::new();
        map.insert(
            b"notes.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: text_conflict,
            },
        );
        map.insert(
            b"asset.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: bin_conflict,
            },
        );
        map.insert(
            b"folder".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: dir_conflict,
            },
        );
        map
    };
    install_entries(&sor, entries);

    let out = sor.run(["resolve", "--list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("asset.bin [binary]\n  current: file (6 bytes)\n  after:   file (6 bytes)\n  before:  file (8 bytes)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("folder [directory]\n  current: directory (1 entry)\n  after:   file (11 bytes)\n  before:  absent\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("notes.txt [text]\n  current: file (5 bytes)\n  after:   file (5 bytes)\n  before:  file (7 bytes)\n"),
        "{stdout}"
    );

    // Manually editing the text conflict file on disk clears it on prepare.
    fs::write(sor.work().join("notes.txt"), b"manually resolved\n").unwrap();
    let out = sor.run(["resolve", "--list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(!stdout.contains("notes.txt"), "{stdout}");
    assert!(stdout.contains("asset.bin [binary]"), "{stdout}");
    assert!(stdout.contains("folder [directory]"), "{stdout}");
}

#[test]
fn resolve_side_selectors_clear_text_binary_exec_symlink_absent_and_directory_conflicts() {
    let sor = Sor::new("resolve-sides");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"text.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
                ),
            },
        );
        map.insert(
            b"keep-ours.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\x03")),
                ),
            },
        );
        map.insert(
            b"take-theirs.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\x03")),
                ),
            },
        );
        map.insert(
            b"run.sh".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"#!/bin/sh\necho a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"#!/bin/sh\necho b\n")),
                    ConflictSide::entry(
                        EntryKind::Executable,
                        put_file(&repo, b"#!/bin/sh\necho c\n"),
                    ),
                ),
            },
        );
        map.insert(
            b"link.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::Symlink, put_file(&repo, b"target-a")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"plain\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other\n")),
                ),
            },
        );
        map.insert(
            b"remove-me.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"still here\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"added by agent\n")),
                    ConflictSide::absent(),
                ),
            },
        );
        map.insert(
            b"subdir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(
                        EntryKind::Directory,
                        put_dir(&repo, &[(b"inside.txt", b"dir content\n")]),
                    ),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base file\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other file\n")),
                ),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // Untouched binary conflict starts with PathState::ConflictWritten in WcState.
    {
        let repo = open_repo(&sor, LockMode::Read);
        let state = WcState::load(&repo).unwrap();
        assert!(matches!(
            state
                .records
                .get(b"keep-ours.bin".as_slice())
                .map(|r| &r.state),
            Some(PathState::ConflictWritten { .. })
        ));
    }

    // 1. Resolve untouched binary conflict with --ours.
    let out = sor.run(["resolve", "--ours", "keep-ours.bin"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("keep-ours.bin")).unwrap(),
        b"\x00ours\x01"
    );
    {
        let repo = open_repo(&sor, LockMode::Read);
        let state = WcState::load(&repo).unwrap();
        assert!(matches!(
            state
                .records
                .get(b"keep-ours.bin".as_slice())
                .map(|r| &r.state),
            Some(PathState::Normal(Entry {
                kind: EntryKind::File,
                ..
            }))
        ));
    }
    // Subsequent ord status / snapshot keeps keep-ours.bin as EntryKind::File
    // and no longer lists it under conflicts:.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    let conflicts_section = status_out.split("conflicts:\n").nth(1).unwrap_or("");
    assert!(!conflicts_section.contains("keep-ours.bin"), "{status_out}");
    assert_eq!(
        current_root_tree(&sor).get(b"keep-ours.bin").unwrap().kind,
        EntryKind::File
    );

    // 2. Resolve text.txt with --base.
    let out = sor.run(["resolve", "--base", "text.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(fs::read(sor.work().join("text.txt")).unwrap(), b"base\n");

    // 3. Resolve link.txt and subdir with --ours.
    let out = sor.run(["resolve", "--ours", "link.txt", "subdir"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        current_root_tree(&sor).get(b"link.txt").unwrap().kind,
        EntryKind::Symlink
    );
    assert_eq!(
        fs::read(sor.work().join("subdir/inside.txt")).unwrap(),
        b"dir content\n"
    );

    // 4. Resolve all remaining conflicts (take-theirs.bin, run.sh, remove-me.txt) with --theirs and no paths.
    let out = sor.run(["resolve", "--theirs"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("take-theirs.bin")).unwrap(),
        b"\x00theirs\x03"
    );
    assert_eq!(
        current_root_tree(&sor).get(b"run.sh").unwrap().kind,
        EntryKind::Executable
    );
    assert!(!sor.work().join("remove-me.txt").exists());
    assert!(current_root_tree(&sor).get(b"remove-me.txt").is_none());

    // No conflicts remain in status or resolve --list, and verify passes.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    assert!(
        !text(&status.stdout).contains("conflicts:"),
        "{}",
        text(&status.stdout)
    );
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_external_merge_tool_applies_output_on_zero_and_keeps_conflict_on_nonzero() {
    let sor = Sor::new_executable("resolve-mergetool");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"cur-a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base-a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other-a\n")),
                ),
            },
        );
        map.insert(
            b"b.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"cur-b\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base-b\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other-b\n")),
                ),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // Failing tool exits non-zero: conflict must remain intact and temp dir cleaned up.
    let fail_script = sor.dir().join("fail-merge.sh");
    write_executable_script(
        &fail_script,
        "#!/bin/sh\necho 'ignored output' > \"$4\"\nexit 7\n",
    );
    let out = sor.run(["resolve", "--tool", fail_script.to_str().unwrap(), "a.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("exited with status 7"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        current_root_tree(&sor).get(b"a.txt").unwrap().kind,
        EntryKind::Conflict
    );
    assert_no_resolve_temp_dirs(&sor);

    // Succeeding tool concatenates base, current, and other into output.
    let ok_script = sor.dir().join("ok-merge.sh");
    write_executable_script(
        &ok_script,
        "#!/bin/sh\ncat \"$1\" \"$2\" \"$3\" > \"$4\"\nexit 0\n",
    );
    let out = sor.run(["resolve", "--tool", ok_script.to_str().unwrap(), "a.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"base-a\ncur-a\nother-a\n"
    );
    assert_eq!(
        current_root_tree(&sor).get(b"a.txt").unwrap().kind,
        EntryKind::File
    );
    assert_no_resolve_temp_dirs(&sor);

    // ORD_MERGE_TOOL with placeholder substitution resolves b.txt.
    let env_cmd = format!("{} $other $base $current $output", ok_script.display());
    let out = sor
        .command(["resolve", "b.txt"])
        .env("ORD_MERGE_TOOL", &env_cmd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"other-b\nbase-b\ncur-b\n"
    );
    assert_no_resolve_temp_dirs(&sor);

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_refuses_merge_tool_on_binary_and_directory_conflicts() {
    let sor = Sor::new("resolve-refuse-tool");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"img.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x03")),
                ),
            },
        );
        map.insert(
            b"dir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::Directory, put_dir(&repo, &[(b"f", b"x")])),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"y")),
                    ConflictSide::absent(),
                ),
            },
        );
        map.insert(
            b"clean.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: put_file(&repo, b"ok\n"),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // No selector and no tool -> clear error.
    let out = sor
        .command(["resolve", "img.bin"])
        .env_remove("ORD_MERGE_TOOL")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("ORD_MERGE_TOOL"),
        "{}",
        text(&out.stderr)
    );

    // --tool on binary conflict -> refuses and suggests --ours, --theirs, or --base.
    let out = sor.run(["resolve", "--tool", "true", "img.bin"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("binary conflict"), "{stderr}");
    assert!(stderr.contains("--ours, --theirs, or --base"), "{stderr}");

    // --tool on directory conflict -> refuses and suggests --ours, --theirs, or --base.
    let out = sor.run(["resolve", "--tool", "true", "dir"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("directory conflict"), "{stderr}");
    assert!(stderr.contains("--ours, --theirs, or --base"), "{stderr}");

    // Non-conflicted path -> clear error.
    let out = sor.run(["resolve", "--ours", "clean.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("clean.txt is not conflicted"),
        "{}",
        text(&out.stderr)
    );

    // Built-in side selector takes precedence even when ORD_MERGE_TOOL is set.
    let out = sor
        .command(["resolve", "--ours", "img.bin"])
        .env("ORD_MERGE_TOOL", "nonexistent-tool-should-not-run")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        current_root_tree(&sor).get(b"img.bin").unwrap().kind,
        EntryKind::File
    );
}

#[test]
fn undo_after_resolve_restores_previous_conflict_state() {
    let sor = Sor::new("resolve-undo");
    init(&sor);

    let conflict_id = {
        let repo = open_repo(&sor, LockMode::Write);
        put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
        )
    };
    let mut map = BTreeMap::new();
    map.insert(
        b"item.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    install_entries(&sor, map);

    let out = sor.run(["resolve", "--theirs", "item.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(fs::read(sor.work().join("item.txt")).unwrap(), b"theirs\n");
    assert_eq!(
        current_root_tree(&sor).get(b"item.txt").unwrap().kind,
        EntryKind::File
    );

    let out = sor.run(["undo"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let entry = current_root_tree(&sor).get(b"item.txt").unwrap().clone();
    assert_eq!(entry.kind, EntryKind::Conflict);
    assert_eq!(entry.target, conflict_id);
    {
        let repo = open_repo(&sor, LockMode::Read);
        assert_eq!(
            read_file(
                repo.store(),
                Conflict::decode(&repo.store().get(&entry.target).unwrap())
                    .unwrap()
                    .other
                    .target
                    .as_ref()
                    .unwrap()
            )
            .unwrap(),
            b"theirs\n"
        );
    }

    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let stdout = text(&status.stdout);
    assert!(
        stdout
            .contains("conflicts:\n  item.txt (text; current: file, after: file, before: file)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("ord resolve --list") && stdout.contains("--ours|--theirs"),
        "{stdout}"
    );

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}
