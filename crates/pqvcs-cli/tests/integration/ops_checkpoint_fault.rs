//! Fault-injection tests for `.ord/oplog.index` checkpoint persistence, torn
//! `.ord/oplog` tails after a valid checkpoint, and read-only lock parity.

#![cfg(feature = "fault-injection")]

use std::fs;

use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::test_support::{fixture, init, snapshot};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::ops_checkpoint::{
    arm_checkpoint_fault, disarm_checkpoint_fault, index_path, CheckpointFaultPoint,
};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::KernelError;

#[test]
fn interrupted_checkpoint_writes_never_lose_committed_operations() {
    for point in [
        CheckpointFaultPoint::BeforeWrite,
        CheckpointFaultPoint::AfterPartialWrite,
        CheckpointFaultPoint::BeforeRenameLeaveTemp,
    ] {
        let mut f = fixture();
        init(&mut f);
        let idx_path = index_path(&f.repo);
        let checkpoint_before = fs::read(&idx_path).unwrap();

        arm_checkpoint_fault(point);
        let (snap_id, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"committed");
        disarm_checkpoint_fault();

        // The previous valid checkpoint must remain untouched on disk.
        assert_eq!(
            fs::read(&idx_path).unwrap(),
            checkpoint_before,
            "previous checkpoint must stay intact for {point:?}"
        );

        // Read-only open must see the committed operation via incremental tail
        // replay without modifying `.ord/oplog.index`.
        let (ro, report) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(report.unrecovered_tail_bytes, 0);
        assert_eq!(ro.ops().len(), 2);
        assert_eq!(ro.ops()[1].op_id, snap_id);
        assert_eq!(fs::read(&idx_path).unwrap(), checkpoint_before);

        // Write open catches up and atomically updates `.ord/oplog.index`.
        let (rw, open_report) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(open_report.discarded_tail_bytes, 0);
        assert_eq!(rw.ops().len(), 2);
        assert_eq!(rw.ops()[1].op_id, snap_id);
        assert_ne!(fs::read(&idx_path).unwrap(), checkpoint_before);
    }
}

#[test]
fn torn_oplog_tail_after_valid_checkpoint_respects_read_only_and_recovers_on_write() {
    let mut f = fixture();
    init(&mut f);
    let (s1, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"first");
    let oplog_path = f.repo.dir().join("oplog");
    let idx_path = index_path(&f.repo);
    let clean_oplog = fs::read(&oplog_path).unwrap();
    let clean_index = fs::read(&idx_path).unwrap();

    // Simulate a torn third frame appended after the valid checkpoint offset.
    let mut torn_oplog = clean_oplog.clone();
    torn_oplog.extend_from_slice(&[0x5a; 41]);
    fs::write(&oplog_path, &torn_oplog).unwrap();

    // Read-only open reports the unrecovered tail and modifies neither file.
    let (ro, ro_report) = OpIndex::open_read_only(&f.repo).unwrap();
    assert_eq!(ro.ops().len(), 2);
    assert_eq!(ro.ops()[1].op_id, s1);
    assert_eq!(ro_report.unrecovered_tail_bytes, 41);
    assert_eq!(ro_report.unrecovered_tail_offset, clean_oplog.len() as u64);
    assert_eq!(fs::read(&oplog_path).unwrap(), torn_oplog);
    assert_eq!(fs::read(&idx_path).unwrap(), clean_index);

    // Write open recovers the torn tail into a sidecar and truncates `.ord/oplog`.
    let (rw, open_report) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(rw.ops().len(), 2);
    assert_eq!(open_report.discarded_tail_bytes, 41);
    assert!(open_report.sidecar.is_some());
    assert_eq!(fs::read(&oplog_path).unwrap(), clean_oplog);
}

#[test]
fn corrupt_oplog_tail_after_valid_checkpoint_is_not_masked() {
    let mut f = fixture();
    init(&mut f);
    snapshot(&mut f, ChangeId::random().unwrap(), b"first");
    let oplog_path = f.repo.dir().join("oplog");
    let mut bytes = fs::read(&oplog_path).unwrap();
    // Append a tail exceeding MAX_OP_RECORD + overhead so strict tail rule rejects it.
    bytes.resize(bytes.len() + 70_000, 0);
    fs::write(&oplog_path, &bytes).unwrap();

    let ro_err = OpIndex::open_read_only(&f.repo).unwrap_err();
    assert!(
        matches!(ro_err, CliError::Kernel(KernelError::Corrupt { index: 2 })),
        "{ro_err}"
    );
    let rw_err = OpIndex::open(&f.repo).unwrap_err();
    assert!(
        matches!(rw_err, CliError::Kernel(KernelError::Corrupt { index: 2 })),
        "{rw_err}"
    );
}
