use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_ops_core::group_boundary::Tuple;

use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_ops_workflows::operations_automation::{
    BackoffSleeper, CertainFloor, FloorEvidence, OperationKind, OperationsAutomation,
    OperationsAutomationError, OperationsAutomationLimits, OperationsBackoffPolicy,
    OperationsFloorProbe, OperationsProbeError, ReadOnlyStorage, RestoreDryRunReport,
    RestoreOperation, RestorePreflightReport, UncertainFloor, MAX_OPERATIONS_PROBE_ATTEMPTS,
};

fn tuple(fill: u8) -> Tuple {
    Tuple {
        count: 7,
        end: 700,
        root: vec![fill; 48],
    }
}

fn floor(fill: u8) -> CertainFloor {
    CertainFloor {
        floor_fence: 9,
        pinned_hwm: tuple(fill),
        quorum_operators: 3,
        intersection_operators: 2,
    }
}

fn policy(max_attempts: u32) -> OperationsBackoffPolicy {
    OperationsBackoffPolicy {
        max_attempts,
        base_ms: 100,
        cap_ms: 250,
    }
}

fn controller(max_attempts: u32) -> OperationsAutomation {
    OperationsAutomation::new(
        policy(max_attempts),
        OperationsAutomationLimits {
            max_restore_objects: 4,
            max_restore_receipts: 4,
            max_export_bytes: 4096,
        },
    )
    .expect("valid controller")
}

#[derive(Debug, Default)]
struct Sleeps(Vec<u64>);

impl BackoffSleeper for Sleeps {
    fn sleep_ms(&mut self, delay_ms: u64) {
        self.0.push(delay_ms);
    }
}

#[derive(Debug)]
struct Probe {
    answers: Vec<Result<FloorEvidence, OperationsProbeError>>,
    attempts: Vec<(OperationKind, u32)>,
}

impl OperationsFloorProbe for Probe {
    fn probe_floor(
        &mut self,
        operation: OperationKind,
        attempt: u32,
    ) -> Result<FloorEvidence, OperationsProbeError> {
        self.attempts.push((operation, attempt));
        self.answers.remove(0)
    }
}

#[derive(Debug, Default)]
struct MemoryFs;

impl StorageFs for MemoryFs {
    fn read_at(
        &mut self,
        _path: &StoragePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        Ok(0)
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn restore_preflight(fill: u8) -> RestorePreflightReport {
    RestorePreflightReport {
        manifest_validated: true,
        pinned_hwm: tuple(fill),
        tombstones_closed: true,
        closure_complete: true,
        object_count: 2,
        receipt_count: 1,
        plan_digest: [fill; 48],
    }
}

#[derive(Debug)]
struct RestoreOp {
    report: RestorePreflightReport,
    dry_run: RestoreDryRunReport,
    stages: Vec<&'static str>,
}

impl RestoreOp {
    fn new(fill: u8) -> Self {
        let report = restore_preflight(fill);
        let dry_run = RestoreDryRunReport {
            object_count: report.object_count,
            receipt_count: report.receipt_count,
            plan_digest: report.plan_digest,
        };
        Self {
            report,
            dry_run,
            stages: Vec::new(),
        }
    }
}

impl RestoreOperation for RestoreOp {
    type Output = u64;

    fn preflight_restore(
        &mut self,
        _storage: &mut dyn StorageFs,
    ) -> Result<RestorePreflightReport, OperationsAutomationError> {
        self.stages.push("preflight");
        Ok(self.report.clone())
    }

    fn dry_run_restore(
        &mut self,
        _scratch: &mut dyn StorageFs,
        _preflight: &RestorePreflightReport,
    ) -> Result<RestoreDryRunReport, OperationsAutomationError> {
        self.stages.push("dry-run");
        Ok(self.dry_run.clone())
    }

    fn execute_restore(
        &mut self,
        _live: &mut dyn StorageFs,
        _preflight: &RestorePreflightReport,
        _floor: &CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError> {
        self.stages.push("execute");
        Ok(42)
    }
}

#[test]
fn backoff_is_bounded_exponential_and_capped() {
    let retry = policy(5);
    retry.validate().expect("valid retry");
    assert_eq!(retry.delay_before_retry(0), 100);
    assert_eq!(retry.delay_before_retry(1), 200);
    assert_eq!(retry.delay_before_retry(2), 250);
    assert_eq!(retry.delay_before_retry(40), 250);
    for bad in [0, MAX_OPERATIONS_PROBE_ATTEMPTS.saturating_add(1)] {
        assert!(OperationsAutomation::new(
            OperationsBackoffPolicy {
                max_attempts: bad,
                ..policy(1)
            },
            controller(1).limits(),
        )
        .is_err());
    }
}

#[test]
fn restore_runs_in_order_after_finite_unreachable_retries() {
    let automation = controller(4);
    let mut probe = Probe {
        answers: vec![
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Ok(FloorEvidence::Certain(floor(3))),
        ],
        attempts: Vec::new(),
    };
    let mut op = RestoreOp::new(3);
    let mut live = MemoryFs;
    let mut scratch = MemoryFs;
    let mut sleeps = Sleeps::default();

    let outcome = automation
        .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
        .expect("restore succeeds");
    assert_eq!(outcome.output, 42);
    assert_eq!(outcome.backoff.attempts, 3);
    assert_eq!(outcome.backoff.delays_ms, vec![100, 200]);
    assert_eq!(sleeps.0, vec![100, 200]);
    assert_eq!(
        probe.attempts,
        vec![
            (OperationKind::Restore, 1),
            (OperationKind::Restore, 2),
            (OperationKind::Restore, 3)
        ]
    );
    assert_eq!(op.stages, vec!["preflight", "dry-run", "execute"]);
}

#[test]
fn unreachable_retry_budget_is_finite_and_never_invokes_writes() {
    let automation = controller(3);
    let mut probe = Probe {
        answers: vec![
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Ok(FloorEvidence::Certain(floor(3))),
        ],
        attempts: Vec::new(),
    };
    let mut op = RestoreOp::new(3);
    let mut live = MemoryFs;
    let mut scratch = MemoryFs;
    let mut sleeps = Sleeps::default();
    let error = automation
        .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
        .unwrap_err();
    assert_eq!(
        error,
        OperationsAutomationError::QuorumUnreachable {
            attempts: 3,
            delays_ms: vec![100, 200]
        }
    );
    assert_eq!(error.code(), "ERR_OPERATIONS_QUORUM_UNREACHABLE");
    assert_eq!(op.stages, vec!["preflight"]);
    assert_eq!(sleeps.0, vec![100, 200]);
}

#[test]
fn uncertain_floor_is_terminal_and_zero_mutation_side_effects_run() {
    let automation = controller(4);
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Uncertain(
            UncertainFloor::RollbackSuspected,
        ))],
        attempts: Vec::new(),
    };
    let mut op = RestoreOp::new(3);
    let mut live = MemoryFs;
    let mut scratch = MemoryFs;
    let mut sleeps = Sleeps::default();
    let error = automation
        .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
        .unwrap_err();
    assert_eq!(
        error,
        OperationsAutomationError::UncertainFloor {
            reason: UncertainFloor::RollbackSuspected,
            attempts: 1,
            delays_ms: Vec::new()
        }
    );
    assert_eq!(error.code(), "ERR_FLOOR_ROLLBACK_UNCERTAIN");
    assert_eq!(op.stages, vec!["preflight"]);
    assert!(sleeps.0.is_empty());
}

#[test]
fn floor_pin_mismatch_and_dry_run_mismatch_block_live_execute() {
    let automation = controller(1);
    let mut wrong_floor_op = RestoreOp::new(3);
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(floor(4)))],
        attempts: Vec::new(),
    };
    let mut live = MemoryFs;
    let mut scratch = MemoryFs;
    let mut sleeps = Sleeps::default();
    let error = automation
        .run_restore(
            &mut probe,
            &mut wrong_floor_op,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .unwrap_err();
    assert_eq!(
        error,
        OperationsAutomationError::FloorPinMismatch("pinnedHwm")
    );
    assert_eq!(wrong_floor_op.stages, vec!["preflight"]);

    let mut mismatched = RestoreOp::new(3);
    mismatched.dry_run.receipt_count = 2;
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(floor(3)))],
        attempts: Vec::new(),
    };
    let mut live = MemoryFs;
    let mut scratch = MemoryFs;
    let mut sleeps = Sleeps::default();
    let error = automation
        .run_restore(
            &mut probe,
            &mut mismatched,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .unwrap_err();
    assert_eq!(
        error,
        OperationsAutomationError::DryRunMismatch("receiptCount")
    );
    assert_eq!(mismatched.stages, vec!["preflight", "dry-run"]);
}

#[test]
fn read_only_facade_delegates_reads_but_never_delegates_writes() {
    let mut inner = MemoryFs;
    let path = StoragePath::parse(b"x.bin").expect("path");
    let mut facade = ReadOnlyStorage::new(&mut inner);
    assert_eq!(
        facade.create_exclusive(&path, b"x"),
        Err(StorageFailure::PermissionDenied)
    );
    assert_eq!(
        facade.publish(&path, b"x", PublishMode::NoReplace),
        Err(StorageFailure::PermissionDenied)
    );
    assert_eq!(
        facade.sync_dir(&StoragePath::root()),
        Err(StorageFailure::PermissionDenied)
    );
    assert_eq!(facade.stat(&path), Err(StorageFailure::NotFound));
}

#[test]
fn read_only_facade_forwards_read_object_bounded_without_read_at_fallback() {
    use pqvcs_server_foundation::storage::BoundedReadError;

    struct SingleQueryInner {
        payload: Vec<u8>,
        read_at_calls: usize,
        read_object_bounded_calls: usize,
    }

    impl StorageFs for SingleQueryInner {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            self.read_at_calls += 1;
            Ok(0)
        }

        fn read_object_bounded(
            &mut self,
            path: &StoragePath,
            start_offset: u64,
            max_bytes: usize,
            stop_at_limit: bool,
        ) -> Result<Vec<u8>, BoundedReadError> {
            self.read_object_bounded_calls += 1;
            if path.as_bytes() != b"x.bin" {
                return Err(BoundedReadError::NotFoundAtStart);
            }
            let start =
                usize::try_from(start_offset).map_err(|_| BoundedReadError::OffsetOverflow {
                    offset: start_offset,
                })?;
            if start > self.payload.len() {
                return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
            }
            let tail = &self.payload[start..];
            if !stop_at_limit && tail.len() > max_bytes {
                return Err(BoundedReadError::SizeLimitExceeded { bytes_read: 0 });
            }
            Ok(tail[..tail.len().min(max_bytes)].to_vec())
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            })
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    let mut inner = SingleQueryInner {
        payload: b"bounded-payload".to_vec(),
        read_at_calls: 0,
        read_object_bounded_calls: 0,
    };
    let path = StoragePath::parse(b"x.bin").expect("path");
    let missing = StoragePath::parse(b"missing.bin").expect("missing path");
    {
        let mut facade = ReadOnlyStorage::new(&mut inner);
        assert_eq!(
            facade.read_object_bounded(&path, 0, 64, false),
            Ok(b"bounded-payload".to_vec())
        );
        assert_eq!(
            facade.read_object_bounded(&path, 0, 4, true),
            Ok(b"boun".to_vec())
        );
        assert_eq!(
            facade.read_object_bounded(&path, 0, 4, false),
            Err(BoundedReadError::SizeLimitExceeded { bytes_read: 0 })
        );
        assert_eq!(
            facade.read_object_bounded(&missing, 0, 64, false),
            Err(BoundedReadError::NotFoundAtStart)
        );
    }
    assert_eq!(inner.read_object_bounded_calls, 4);
    assert_eq!(
        inner.read_at_calls, 0,
        "ReadOnlyStorage must delegate read_object_bounded directly without read_at fallback"
    );
}
