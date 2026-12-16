//! AT-C12/AT-09 Windows/Linux real-process history-matrix evidence (task 6.14).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use pqvcs_server_core::history_checker::{
    HistoryCheckOutcome, HistoryContradictionKind, HistoryInconclusiveDimension,
};
use pqvcs_server_core::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_core::real_process_recorder::{RealProcessRecorder, RealProcessWitness};
use pqvcs_server_core::storage::{StorageFs, StoragePath};
use pqvcs_server_core::windows_history_matrix::{
    verify_windows_history_matrix, windows_matrix_fixture_digest, MatrixHostPlatform,
    WindowsHistoryCaseEvidence, WindowsHistoryMatrixCase, WindowsHistoryMatrixErrorKind,
    WindowsHistoryMatrixInput, WindowsMatrixAdapterFacts,
};
use pqvcs_server_core::StorageFailure;
use pqvcs_server_sim::real_process_matrix::matrix_paths;
use pqvcs_server_sim::RealFs;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static MATRIX_ROWS: OnceLock<Vec<WindowsHistoryCaseEvidence>> = OnceLock::new();

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let base = env::temp_dir();
        for _ in 0..100 {
            let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "pqvcs-history-matrix-{label}-{}-{count}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create temporary directory: {error}"),
            }
        }
        panic!("unable to allocate temporary directory")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn helper_binary() -> PathBuf {
    if let Some(path) = env::var_os("NEXTEST_BIN_EXE_real_process_matrix_helper") {
        return PathBuf::from(path);
    }
    if let Some(path) = env::var_os("CARGO_BIN_EXE_real_process_matrix_helper") {
        return PathBuf::from(path);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_real_process_matrix_helper"))
}

fn run_helper(
    root: &Path,
    case: WindowsHistoryMatrixCase,
    phase: &str,
    fault: Option<(u64, RealOsWriteStage)>,
) -> Output {
    let mut command = Command::new(helper_binary());
    command
        .arg("--root")
        .arg(root)
        .arg("--case")
        .arg(case.as_str())
        .arg("--phase")
        .arg(phase);
    if let Some((version, stage)) = fault {
        command
            .arg("--fault-version")
            .arg(version.to_string())
            .arg("--fault-stage")
            .arg(stage.as_str());
    }
    command.output().expect("spawn history matrix helper")
}

fn read_all<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, StorageFailure> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let mut chunk = [0u8; 8192];
        let count = storage.read_at(path, offset, &mut chunk)?;
        if count == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..count]);
        offset = offset
            .checked_add(u64::try_from(count).map_err(|_| StorageFailure::OutOfRange)?)
            .ok_or(StorageFailure::OutOfRange)?;
    }
}

fn host_platform() -> MatrixHostPlatform {
    match std::env::consts::OS {
        "windows" => MatrixHostPlatform::Windows,
        "linux" => MatrixHostPlatform::Linux,
        other => panic!("unsupported matrix host {other}"),
    }
}

fn assert_success(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn execute_case(case: WindowsHistoryMatrixCase) -> WindowsHistoryCaseEvidence {
    let temp = TestDir::new(case.as_str());
    let mut processes = 1u64;
    if case == WindowsHistoryMatrixCase::RestartFault {
        let writer = run_helper(
            &temp.path,
            case,
            "writer",
            Some((3, RealOsWriteStage::OperationReturned)),
        );
        assert_success(&writer, "restart writer");
        let recovery = run_helper(&temp.path, case, "recovery", None);
        assert_success(&recovery, "restart recovery");
        processes = 2;
    } else {
        let output = run_helper(&temp.path, case, "complete", None);
        assert_success(&output, "complete case");
    }

    let mut storage = RealFs::new(temp.path.clone());
    let canonical_history =
        read_all(&mut storage, &matrix_paths().history).expect("read canonical matrix history");
    let recorder = RealProcessRecorder::open(&mut storage, matrix_paths())
        .expect("open canonical matrix history");
    let witness: RealProcessWitness = recorder.witness().expect("matrix row is sealed");
    WindowsHistoryCaseEvidence {
        case,
        platform: host_platform(),
        canonical_history,
        witness,
        adapter: WindowsMatrixAdapterFacts {
            real_process: true,
            real_filesystem: true,
            client_facing_processes: processes,
            independent_restart: case == WindowsHistoryMatrixCase::RestartFault,
            fault_stage: (case == WindowsHistoryMatrixCase::RestartFault)
                .then_some(RealOsWriteStage::OperationReturned),
        },
    }
}

fn execute_rows() -> Vec<WindowsHistoryCaseEvidence> {
    WindowsHistoryMatrixCase::all()
        .into_iter()
        .map(execute_case)
        .collect()
}

fn rows() -> &'static [WindowsHistoryCaseEvidence] {
    MATRIX_ROWS.get_or_init(execute_rows).as_slice()
}

fn matrix_input() -> WindowsHistoryMatrixInput {
    WindowsHistoryMatrixInput {
        linux_fixture_digest: windows_matrix_fixture_digest(),
        rows: rows().to_vec(),
    }
}

// Feature: m4-server-core, Property AT-C12/AT-09: real client-facing processes execute the exact Linux history-matrix fixture and the M-LAND checker returns the required legal, minimal-contradiction, or inconclusive row outcomes
#[test]
fn positive_real_process_history_matrix_matches_mland_model_and_bounded_witnesses() {
    let input = matrix_input();
    let report = verify_windows_history_matrix(&input).expect("matrix evidence verifies");
    assert_eq!(report.platform, host_platform());
    assert_eq!(report.cases.len(), 9);
    assert_eq!(report.legal_rows, 7);
    assert_eq!(report.contradiction_rows, 1);
    assert_eq!(report.inconclusive_rows, 1);
    assert_eq!(report.linux_fixture_digest, windows_matrix_fixture_digest());

    let conflicting = report
        .cases
        .iter()
        .find(|row| row.case == WindowsHistoryMatrixCase::ConflictingIdempotencyKey)
        .expect("conflicting row");
    let HistoryCheckOutcome::Contradiction(contradiction) = &conflicting.outcome else {
        panic!("conflicting idempotency must contradict")
    };
    assert_eq!(contradiction.kind, HistoryContradictionKind::TwinCommit);
    assert_eq!(contradiction.operations.len(), 2);

    for case in [
        WindowsHistoryMatrixCase::UnresolvedInvocations,
        WindowsHistoryMatrixCase::RestartFault,
    ] {
        let row = report
            .cases
            .iter()
            .find(|candidate| candidate.case == case)
            .expect("pending row");
        let HistoryCheckOutcome::Legal(linearization) = &row.outcome else {
            panic!("pending-unknown row must serialize legally")
        };
        assert!(
            linearization
                .domains
                .iter()
                .any(|domain| !domain.pending_unknowns.is_empty()),
            "{case:?} lacks pending unknowns"
        );
    }

    let bounded = report
        .cases
        .iter()
        .find(|row| row.case == WindowsHistoryMatrixCase::BoundedWitness)
        .expect("bounded row");
    let HistoryCheckOutcome::Inconclusive(inconclusive) = &bounded.outcome else {
        panic!("bounded witness must be inconclusive")
    };
    assert_eq!(
        inconclusive.dimension,
        HistoryInconclusiveDimension::CaptureIncomplete
    );
}

// Feature: m4-server-core, Property AT-C12/AT-09: missing rows, duplicated rows, wrong platform labels, fabricated adapter claims and witness mutations fail with exact matrix refusal families
#[test]
fn negative_matrix_mutants_fail_exactly() {
    let mut missing = matrix_input();
    missing.rows.remove(0);
    let error = verify_windows_history_matrix(&missing).expect_err("missing row refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::MissingCase);
    assert_eq!(error.field, "rows");
    assert_eq!(error.position, 8);

    let mut duplicate = matrix_input();
    duplicate.rows[1] = duplicate.rows[0].clone();
    let error = verify_windows_history_matrix(&duplicate).expect_err("duplicate row refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::DuplicateCase);
    assert_eq!(error.field, "rows.case");
    assert_eq!(error.position, 1);

    let mut wrong_platform = matrix_input();
    wrong_platform.rows[0].platform = match host_platform() {
        MatrixHostPlatform::Linux => MatrixHostPlatform::Windows,
        MatrixHostPlatform::Windows => MatrixHostPlatform::Linux,
    };
    let error =
        verify_windows_history_matrix(&wrong_platform).expect_err("wrong platform label refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::PlatformMismatch);
    assert_eq!(error.field, "metadata.platform");
    assert_eq!(error.position, 0);

    let mut bad_witness = matrix_input();
    bad_witness.rows[0].witness.event_count =
        bad_witness.rows[0].witness.event_count.saturating_add(1);
    let error = verify_windows_history_matrix(&bad_witness).expect_err("witness mutant refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::WitnessMismatch);
    assert_eq!(error.field, "witness");
    assert_eq!(error.position, 0);

    let mut bad_adapter = matrix_input();
    let restart = bad_adapter
        .rows
        .iter_mut()
        .find(|row| row.case == WindowsHistoryMatrixCase::RestartFault)
        .expect("restart row");
    restart.adapter.independent_restart = false;
    let error = verify_windows_history_matrix(&bad_adapter).expect_err("adapter mutant refused");
    assert_eq!(
        error.kind,
        WindowsHistoryMatrixErrorKind::AdapterEvidenceMissing
    );
    assert_eq!(error.field, "adapter.restart_fault");
    assert_eq!(error.position, 6);

    let mut corrupt = matrix_input();
    let byte = corrupt.rows[0]
        .canonical_history
        .last_mut()
        .expect("nonempty history");
    *byte ^= 1;
    let error = verify_windows_history_matrix(&corrupt).expect_err("corrupt history refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::MalformedInput);
    assert_eq!(error.field, "canonical_history");
    assert_eq!(error.position, 0);
}
