//! CLI integration tests for `ord undo` (Requirements 12, 18.4).
//!
//! These tests build repositories and Operations through the library API so
//! each undo case has an exact shape, then run `ord undo` itself as the
//! compiled CLI.

use std::fs;
use std::path::PathBuf;

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::Sor;

struct InitFixture {
    init_op: ObjectId,
    init_revision: ObjectId,
}

struct Recorded {
    op: ObjectId,
    view: ObjectId,
}

fn init_repo(sor: &Sor) -> InitFixture {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(sor);
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: empty_tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    let init_op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    assert!(snapshot_in(&repo, &mut idx, &signer).is_none());

    InitFixture {
        init_op,
        init_revision: revision,
    }
}

fn key_store(sor: &Sor) -> KeyStore {
    let dir = sor.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(sor);
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn snapshot_in(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Option<Recorded> {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    let recorded = changed.map(|(view, revision)| {
        let op = record(
            repo,
            idx,
            signer,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&revision),
            None,
        )
        .unwrap();
        let view = idx.by_id(&op).unwrap().output_view.clone();
        Recorded { op, view }
    });
    state.save(repo).unwrap();
    recorded
}

fn snapshot(sor: &Sor) -> Recorded {
    with_write_repo(sor, |repo, idx, signer| {
        snapshot_in(repo, idx, signer).expect("the edit should make a snapshot")
    })
}

fn write_work(sor: &Sor, name: &str, bytes: &[u8]) {
    fs::write(sor.work().join(name), bytes).unwrap();
}

fn read_work(sor: &Sor, name: &str) -> Vec<u8> {
    fs::read(sor.work().join(name)).unwrap()
}

fn run_undo(sor: &Sor) {
    let out = sor.run(["undo"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn root_target(repo: &Repo, view_id: &ObjectId, name: &[u8]) -> Option<ObjectId> {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    tree.entries()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.target.clone())
}

fn op_prefix(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn object_path(sor: &Sor, id: &ObjectId) -> PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    sor.work()
        .join(".sor")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn agent_for(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let device_key = match device {
        Signer::Device(key) => key,
        Signer::Agent { .. } => panic!("the fixture signer is the device key"),
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:undo-test".to_vec(),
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
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

/// Adds rescue and run closed Operations that do not change the View.
fn record_rescue_and_run_closed(sor: &Sor) {
    with_write_repo(sor, |repo, idx, signer| {
        let view_id = idx.current_view().cloned().unwrap();
        let view = load_view(repo, &view_id);
        let current = load_change(repo, &view.working_copy);
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: b"rescued by the undo test".to_vec(),
            time: SystemClock.now(),
        };
        let rescue_revision = repo.store().put(&rescue_change.encode().unwrap()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&rescue_revision),
            None,
        )
        .unwrap();

        let agent = agent_for(repo, signer, [9; 16]);
        let start = record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RUN_CLOSED,
            &view,
            &[],
            Some(&start),
        )
        .unwrap();
    });
}

#[test]
fn undo_restores_the_view_before_the_latest_undoable_operation() {
    let sor = Sor::new("undo-latest");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let operations_before = inspect(&sor, |_, idx| idx.ops().len());

    run_undo(&sor);

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), operations_before + 1);
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert_eq!(undo.input_view.as_ref(), Some(&second.view));
        assert_eq!(
            Some(&undo.output_view),
            idx.by_id(&second.op).unwrap().input_view.as_ref()
        );
        assert!(idx.by_id(&first.op).is_some());
    });
}

#[test]
fn a_second_undo_walks_to_the_next_earlier_undoable_operation() {
    let sor = Sor::new("undo-twice");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    snapshot(&sor);

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    run_undo(&sor);

    assert!(!sor.work().join("a.txt").exists());
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&first.op));
    });
}

#[test]
fn undo_op_restores_the_view_before_the_named_operation() {
    let sor = Sor::new("undo-op");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    write_work(&sor, "a.txt", b"three");
    snapshot(&sor);

    let prefix = op_prefix(&second.op);
    let out = sor.run(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert_eq!(
            Some(&undo.output_view),
            idx.by_id(&second.op).unwrap().input_view.as_ref()
        );
        assert!(idx.by_id(&second.op).unwrap().undone);
    });
}

#[test]
fn undo_op_accepts_the_hash_algorithm_prefix_and_refuses_bad_or_unknown_prefixes() {
    let sor = Sor::new("undo-op-prefix-resolution");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let before = inspect(&sor, |_, idx| idx.ops().len());
    let prefix = op_prefix(&second.op);
    let unmatched = inspect(&sor, |_, idx| {
        ('0'..='f')
            .map(|digit| digit.to_string().repeat(12))
            .find(|candidate| {
                !idx.ops()
                    .iter()
                    .any(|op| hex::encode(op.op_id.digest()).starts_with(candidate))
            })
            .unwrap()
    });

    for argument in [
        format!("sha512:{prefix}"),
        prefix[..5].to_owned(),
        format!("A{}", &prefix[1..]),
        unmatched,
    ] {
        let out = sor.run(["undo", "--op", &argument]);
        assert_eq!(out.status.code(), Some(1), "ord undo --op {argument}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unknown operation"),
            "--op {argument}, stderr: {stderr}"
        );
        assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), before);
        assert_eq!(read_work(&sor, "a.txt"), b"two");
    }

    let algorithm_prefixed = format!("sha384:{prefix}");
    let out = sor.run(["undo", "--op", &algorithm_prefixed]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op {algorithm_prefixed}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::UNDO);
        assert_eq!(
            idx.ops().last().unwrap().second_input.as_ref(),
            Some(&second.op)
        );
    });
}

#[test]
fn undo_op_refuses_a_prefix_matching_two_operations() {
    let sor = Sor::new("undo-op-ambiguous-prefix");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);

    let log_path = sor.work().join(".sor/oplog");
    let (mut log, _) = OpLogFile::open(&log_path).unwrap();
    let duplicate = log.records().last().unwrap().clone();
    log.append(&duplicate).unwrap();
    drop(log);

    let prefix = op_prefix(&first.op);
    let before = inspect(&sor, |_, idx| idx.ops().len());
    let out = sor.run(["undo", "--op", &prefix]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ambiguous operation"), "stderr: {stderr}");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), before);
        assert!(!idx.ops().iter().any(|op| op.op_type == op_type::UNDO));
    });
}

#[test]
fn undoing_an_undo_is_a_redo_and_the_next_undo_targets_the_redone_operation() {
    let sor = Sor::new("undo-redo");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    let first_undo = inspect(&sor, |_, idx| idx.ops().last().unwrap().op_id.clone());
    let prefix = op_prefix(&first_undo);
    let out = sor.run(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "redo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&sor, "a.txt"), b"two");
    inspect(&sor, |_, idx| {
        assert!(!idx.by_id(&second.op).unwrap().undone);
        let redo = idx.ops().last().unwrap();
        assert_eq!(redo.second_input.as_ref(), Some(&first_undo));
    });

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_never_removes_operations_revisions_or_objects() {
    let sor = Sor::new("undo-keeps-history");
    let fixture = init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let (operations_before, revisions_before, objects_before) = inspect(&sor, |repo, idx| {
        let operations: Vec<ObjectId> = idx.ops().iter().map(|op| op.op_id.clone()).collect();
        let revisions = idx.revisions().to_vec();
        let objects = [
            root_target(repo, &first.view, b"a.txt").unwrap(),
            root_target(repo, &second.view, b"a.txt").unwrap(),
        ];
        (operations, revisions, objects)
    });
    let operation_count_before = operations_before.len();

    run_undo(&sor);

    inspect(&sor, |repo, idx| {
        assert_eq!(idx.ops().len(), operation_count_before + 1);
        for op in operations_before {
            assert!(idx.by_id(&op).is_some(), "operation {op} remains");
        }
        assert_eq!(idx.revisions(), revisions_before.as_slice());
        for revision in revisions_before {
            assert!(repo.store().contains(&revision).unwrap());
        }
        for object in objects_before {
            assert!(repo.store().contains(&object).unwrap());
        }
        assert!(repo.store().contains(&fixture.init_revision).unwrap());
        assert!(idx.by_id(&fixture.init_op).is_some());
    });
}

#[test]
fn a_fresh_repository_reports_nothing_to_undo_and_records_nothing() {
    let sor = Sor::new("undo-fresh");
    init_repo(&sor);
    let operations_before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["undo"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nothing to undo"), "stderr: {stderr}");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), operations_before);
    });
}

#[test]
fn rescue_and_run_closed_operations_are_never_plain_undo_targets() {
    let sor = Sor::new("undo-skips-non-targets");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    record_rescue_and_run_closed(&sor);

    run_undo(&sor);

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert!(idx.by_id(&second.op).unwrap().undone);
    });
}

#[test]
fn a_checkout_failure_after_the_operation_is_recorded_reports_the_operation() {
    let sor = Sor::new("undo-recorded-then-failed");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let missing = inspect(&sor, |repo, idx| {
        let before = idx.by_id(&second.op).unwrap().input_view.clone().unwrap();
        root_target(repo, &before, b"a.txt").unwrap()
    });
    fs::remove_file(object_path(&sor, &missing)).unwrap();

    let out = sor.run(["undo"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("recorded operation sha384:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("run 'ord undo' to take it back"),
        "stderr: {stderr}"
    );
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_run_unknown_prefix_is_refused() {
    let sor = Sor::new("undo-run-unknown-from-core-tests");
    init_repo(&sor);

    let out = sor.run(["undo", "--run", "abcd", "--yes"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown agent run abcd"),
        "stderr: {stderr}"
    );
}

#[test]
fn plain_undo_after_save_prints_summary_and_notes_files_stay_on_disk() {
    let sor = Sor::new("undo-verbose-save");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"draft");
    let save_out = sor.run(["save", "-m", "draft"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "ord save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );

    let (snap_id, save_id) = inspect(&sor, |_, idx| {
        let ops = idx.ops();
        let save_op = ops.last().unwrap();
        let snap_op = &ops[ops.len() - 2];
        assert_eq!(save_op.op_type, op_type::SAVE);
        assert_eq!(snap_op.op_type, op_type::SNAPSHOT);
        (op_prefix(&snap_op.op_id), op_prefix(&save_op.op_id))
    });

    // First plain undo reverts only the SAVE and notes that files remain on disk.
    let first_undo = sor.run(["undo"]);
    assert_eq!(
        first_undo.status.code(),
        Some(0),
        "first undo failed: {}",
        String::from_utf8_lossy(&first_undo.stderr)
    );
    let stdout = String::from_utf8_lossy(&first_undo.stdout);
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
    assert!(
        stdout.contains(&format!("undid save {save_id}")),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("working-copy files unchanged"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("ord undo"), "stdout: {stdout}");
    assert_eq!(read_work(&sor, "a.txt"), b"draft");

    // Second plain undo reverts the SNAPSHOT and removes the file from disk.
    let second_undo = sor.run(["undo"]);
    assert_eq!(
        second_undo.status.code(),
        Some(0),
        "second undo failed: {}",
        String::from_utf8_lossy(&second_undo.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&second_undo.stdout);
    assert_eq!(stdout2.lines().count(), 1, "stdout: {stdout2}");
    assert!(
        stdout2.contains(&format!("undid snapshot {snap_id}")),
        "stdout: {stdout2}"
    );
    assert!(
        stdout2.contains("working-copy files updated"),
        "stdout: {stdout2}"
    );
    assert!(!sor.work().join("a.txt").exists());

    let verify = sor.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn undo_with_snapshot_reverts_save_and_snapshot_in_one_operation() {
    let sor = Sor::new("undo-with-snapshot");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"draft");
    let save_out = sor.run(["save", "-m", "draft"]);
    assert_eq!(save_out.status.code(), Some(0));

    let (ops_before, snap_op_id, save_op_id) = inspect(&sor, |_, idx| {
        let ops = idx.ops();
        (
            ops.len(),
            ops[ops.len() - 2].op_id.clone(),
            ops.last().unwrap().op_id.clone(),
        )
    });

    let out = sor.run(["undo", "--with-snapshot"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --with-snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
    assert!(
        stdout.contains(&format!("undid snapshot {}", op_prefix(&snap_op_id))),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("working-copy files updated"),
        "stdout: {stdout}"
    );
    assert!(!sor.work().join("a.txt").exists());

    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), ops_before + 1);
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&snap_op_id));
        assert!(idx.by_id(&snap_op_id).unwrap().undone);
        assert!(idx.by_id(&save_op_id).unwrap().undone);
    });

    let verify = sor.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn redo_restores_undone_state_supports_multi_step_and_re_undo() {
    let sor = Sor::new("redo-multi-step");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);

    // Undo both snapshots.
    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    run_undo(&sor);
    assert!(!sor.work().join("a.txt").exists());

    // First redo restores first snapshot.
    let redo1 = sor.run(["redo"]);
    assert_eq!(
        redo1.status.code(),
        Some(0),
        "first redo failed: {}",
        String::from_utf8_lossy(&redo1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&redo1.stdout);
    assert_eq!(stdout1.lines().count(), 1, "stdout: {stdout1}");
    assert!(
        stdout1.contains(&format!("redid snapshot {}", op_prefix(&first.op))),
        "stdout: {stdout1}"
    );
    assert!(
        stdout1.contains("working-copy files updated"),
        "stdout: {stdout1}"
    );
    assert_eq!(read_work(&sor, "a.txt"), b"one");

    // Second redo restores second snapshot.
    let redo2 = sor.run(["redo"]);
    assert_eq!(
        redo2.status.code(),
        Some(0),
        "second redo failed: {}",
        String::from_utf8_lossy(&redo2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&redo2.stdout);
    assert_eq!(stdout2.lines().count(), 1, "stdout: {stdout2}");
    assert!(
        stdout2.contains(&format!("redid snapshot {}", op_prefix(&second.op))),
        "stdout: {stdout2}"
    );
    assert_eq!(read_work(&sor, "a.txt"), b"two");

    // A subsequent undo reverts the redone state again.
    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");

    let verify = sor.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn redo_twice_or_after_new_edit_fails_with_nothing_to_redo() {
    let sor = Sor::new("redo-nothing-to-redo");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    assert_eq!(sor.run(["save", "-m", "one"]).status.code(), Some(0));

    // Redo before any undo fails and writes nothing.
    let ops_before = inspect(&sor, |_, idx| idx.ops().len());
    let out = sor.run(["redo"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ord: nothing to redo"), "stderr: {stderr}");
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), ops_before);

    // Undo once, redo once, then redo a second time -> nothing to redo, writes nothing.
    assert_eq!(sor.run(["undo", "--with-snapshot"]).status.code(), Some(0));
    assert!(!sor.work().join("a.txt").exists());
    assert_eq!(sor.run(["redo"]).status.code(), Some(0));
    assert_eq!(read_work(&sor, "a.txt"), b"one");

    let ops_after_redo = inspect(&sor, |_, idx| idx.ops().len());
    let second_redo = sor.run(["redo"]);
    assert_eq!(second_redo.status.code(), Some(1));
    let stderr2 = String::from_utf8_lossy(&second_redo.stderr);
    assert!(
        stderr2.contains("ord: nothing to redo"),
        "stderr: {stderr2}"
    );
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), ops_after_redo);

    // Undo once, then make a new saved edit -> redo fails with nothing to redo and writes nothing.
    assert_eq!(sor.run(["undo", "--with-snapshot"]).status.code(), Some(0));
    write_work(&sor, "b.txt", b"diverged");
    assert_eq!(sor.run(["save", "-m", "diverged"]).status.code(), Some(0));
    let ops_after_diverge = inspect(&sor, |_, idx| idx.ops().len());

    let diverged_redo = sor.run(["redo"]);
    assert_eq!(diverged_redo.status.code(), Some(1));
    let stderr3 = String::from_utf8_lossy(&diverged_redo.stderr);
    assert!(
        stderr3.contains("ord: nothing to redo"),
        "stderr: {stderr3}"
    );
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), ops_after_diverge);

    let verify = sor.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}
