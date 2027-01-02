//! Fault-injection tests for `ord op restore` coalesced checkout transactions.
//!
//! Verifies pre-record `after_snapshot` error wrapping, post-record
//! `CliError::RecordedThenFailed` reporting with the recorded `OP_RESTORE`
//! prefix, and crash-safe recovery on subsequent commands.

#![cfg(feature = "fault-injection")]

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::ops::{IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::{fault, marker_path};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::record::op_type;

struct ClearFaultOnDrop;

impl Drop for ClearFaultOnDrop {
    fn drop(&mut self) {
        fault::clear();
    }
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

fn inspect_ops(ord: &OrdHarness) -> Vec<IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

fn short_op_id(op: &IndexedOp) -> String {
    hex::encode(op.op_id.digest())[..12].to_owned()
}

fn setup_two_saves_and_dirty_wc(name: &str) -> (OrdHarness, IndexedOp) {
    let ord = OrdHarness::shared(name);
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();

    fs::write(ord.work().join("a.txt"), b"alpha v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");

    // Leave uncommitted edits so `prepare_for_recovery` records a SNAPSHOT.
    fs::write(ord.work().join("a.txt"), b"dirty edit\n").unwrap();
    fs::write(ord.work().join("dirty.txt"), b"uncommitted\n").unwrap();

    (ord, save_a)
}

#[test]
fn op_restore_pre_record_fault_preserves_after_snapshot_and_recovers() {
    let (ord, save_a) = setup_two_saves_and_dirty_wc("op-restore-fault-pre");
    let save_a_id = short_op_id(&save_a);

    let _guard = ClearFaultOnDrop;
    fault::set(|point| matches!(point, fault::Point::MarkerWritten));

    let failed = ord.run_in_process(["op", "restore", &save_a_id, "--yes"]);
    fault::clear();

    assert_ne!(
        failed.status.code(),
        Some(0),
        "fault at MarkerWritten must fail op restore"
    );
    let ops = inspect_ops(&ord);
    let snapshot_op = ops
        .last()
        .expect("snapshot must be recorded before transaction");
    assert_eq!(snapshot_op.op_type, op_type::SNAPSHOT);
    assert!(
        !ops.iter().any(|op| op.op_type == op_type::OP_RESTORE),
        "OP_RESTORE must not be recorded when faulting before Barrier 2"
    );

    let err_text = stderr(&failed);
    assert!(
        err_text.contains(&format!(
            "recorded operation sha384:{}",
            short_op_id(snapshot_op)
        )),
        "expected after_snapshot error mentioning snapshot op prefix, got:\n{err_text}"
    );

    // Follow-up restore clears the stale marker and completes cleanly.
    ok(
        ord.run_in_process(["op", "restore", &save_a_id, "--yes"]),
        "retry op restore",
    );
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha v1\n");
    assert!(!ord.work().join("b.txt").exists());
    assert!(!ord.work().join("dirty.txt").exists());
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(!marker_path(&repo).exists());
}

#[test]
fn op_restore_post_record_fault_reports_recorded_op_restore_and_resumes_checkout() {
    let (ord, save_a) = setup_two_saves_and_dirty_wc("op-restore-fault-post");
    let save_a_id = short_op_id(&save_a);

    let _guard = ClearFaultOnDrop;
    fault::set(|point| matches!(point, fault::Point::Started));

    let failed = ord.run_in_process(["op", "restore", &save_a_id, "--yes"]);
    fault::clear();

    assert_ne!(
        failed.status.code(),
        Some(0),
        "fault at Started must fail op restore after recording OP_RESTORE"
    );
    let ops = inspect_ops(&ord);
    let restore_op = ops.last().expect("OP_RESTORE must be recorded");
    assert_eq!(restore_op.op_type, op_type::OP_RESTORE);
    assert_eq!(restore_op.output_view, save_a.output_view);
    assert_eq!(restore_op.second_input.as_ref(), Some(&save_a.op_id));
    assert!(restore_op.created.is_empty());

    let snapshot_op = ops
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::SNAPSHOT)
        .expect("SNAPSHOT should precede OP_RESTORE");
    let err_text = stderr(&failed);
    assert!(
        err_text.contains(&format!(
            "recorded operation sha384:{}",
            short_op_id(restore_op)
        )),
        "expected RecordedThenFailed mentioning OP_RESTORE prefix {}, got:\n{err_text}",
        short_op_id(restore_op),
    );
    assert!(
        !err_text.contains(&format!(
            "recorded operation sha384:{}",
            short_op_id(snapshot_op)
        )),
        "post-record fault must report OP_RESTORE prefix, not snapshot prefix:\n{err_text}"
    );

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(
        marker_path(&repo).exists(),
        "checkout-pending marker must remain until resumed"
    );
    drop(repo);

    // Running `ord status` resumes the pending checkout and finishes materializing save_a.
    ok(ord.run_in_process(["status"]), "status resumes checkout");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha v1\n");
    assert!(!ord.work().join("b.txt").exists());
    assert!(!ord.work().join("dirty.txt").exists());
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(
        !marker_path(&repo).exists(),
        "checkout-pending marker must be cleared after resume"
    );
}
