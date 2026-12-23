//! Shared deterministic real-process scenario used by the real-OS helper and tests.

use pqvcs_server_admission::real_os_fault_runner::RealOsCanonicalVersion;
use pqvcs_server_admission::real_process_recorder::{
    InvocationCapture, InvocationOperation, PostRecoveryReadCapture, PostRecoveryReadKind,
    RealProcessCompletion, RealProcessIdentity, RealProcessRecorder, RealProcessRecorderLimits,
    RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole, ResponseCapture,
    ResponseObservation, RestartCapture, RestartCause,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_foundation::storage::{StorageFs, StorageObjectMetadata, StoragePath};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted::prepare::{HeadPosition, IfMatch};
use pqvcs_server_ops::envelope_v2::NativeHash;

use crate::SimFs;

/// Number of events before sealing.
pub const REAL_OS_SCENARIO_EVENTS: usize = 6;
/// Canonical versions including initial creation and the sealing replacement.
pub const REAL_OS_SCENARIO_VERSIONS: usize = 8;

fn typed_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; HashAlg::Sha384.width()],
    }
}

fn head(index: u64, fill: u8) -> HeadPosition {
    HeadPosition {
        index,
        entry_id: vec![fill; HashAlg::Sha384.width()],
    }
}

fn conditional(expected_head: HeadPosition) -> IfMatch {
    IfMatch {
        expected_head,
        deny_generation: 0,
        policy_generation: 0,
    }
}

/// Recorder history path shared by helper and verifier.
pub fn scenario_paths() -> RealProcessRecorderPaths {
    let path = StoragePath::parse(b"real-os/history");
    match path {
        Ok(path) => RealProcessRecorderPaths::new(path),
        Err(_) => RealProcessRecorderPaths::new(StoragePath::root()),
    }
}

/// Deterministic run metadata. The platform label is filled by each runner, so Linux and
/// Windows evidence remain honestly labeled while the scenario bytes stay deterministic there.
pub fn scenario_metadata() -> pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata
{
    pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata {
        run_id: [0x63; 16],
        profile: b"AT-C12/AT-09-real-os-fault-runner".to_vec(),
        run_seed: b"real-os-fault-seed-0001".to_vec(),
        server_version: b"pqvcs-real-os-helper-v1".to_vec(),
        client_version: b"pqvcs-real-os-client-v1".to_vec(),
        recorder_version: b"real-process-recorder-v1".to_vec(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH).into_bytes(),
        fixture_digest: typed_id(0x64),
        native_hash: NativeHash::Sha384,
    }
}

fn actor(instance: u8) -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
}

fn domain() -> [u8; 16] {
    [0x63; 16]
}

fn success(head_position: HeadPosition, receipt_fill: u8) -> ResponseObservation {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.head = Some(head_position);
    outcome.receipt = Some(typed_id(receipt_fill));
    outcome
}

fn invocation(id: u64, monotonic: u64, expected: Option<HeadPosition>) -> InvocationCapture {
    InvocationCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns: monotonic,
        operation: InvocationOperation::land_submit(
            RequestToken::from_u64(9_000u64.saturating_add(id)),
            expected.map(conditional),
        ),
        request_bytes: [b"real-os-request/".as_slice(), &[id as u8]].concat(),
        client_pin: None,
    }
}

/// First deterministic conditional invocation, exposed for stale-writer fence evidence.
pub fn scenario_first_invocation() -> InvocationCapture {
    invocation(1, 10, Some(HeadPosition::genesis()))
}

fn response(id: u64, monotonic: u64, head_position: HeadPosition) -> ResponseCapture {
    ResponseCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns: monotonic,
        outcome: success(head_position, 0x70u8.saturating_add(id as u8)),
        response_bytes: [b"real-os-response/".as_slice(), &[id as u8]].concat(),
        client_pin: None,
    }
}

/// Captures one deterministic scenario step. Valid steps are one through six.
pub fn capture_scenario_step<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    step: usize,
) -> Result<(), String> {
    let first = head(1, 0x31);
    let second = head(2, 0x32);
    match step {
        1 => {
            recorder
                .capture_invocation(storage, invocation(1, 10, Some(HeadPosition::genesis())))
                .map_err(|error| error.to_string())?;
        }
        2 => {
            recorder
                .capture_response(storage, response(1, 20, first))
                .map_err(|error| error.to_string())?;
        }
        3 => {
            recorder
                .capture_invocation(storage, invocation(2, 30, Some(first)))
                .map_err(|error| error.to_string())?;
        }
        4 => {
            recorder
                .capture_response(storage, response(2, 40, second))
                .map_err(|error| error.to_string())?;
        }
        5 => {
            recorder
                .capture_restart(
                    storage,
                    RestartCapture {
                        actor: RealProcessIdentity::new(RealProcessRole::Authority, [0xa3; 16]),
                        domain: domain(),
                        monotonic_ns: 50,
                        cause: RestartCause::ProcessKill,
                        boundary_label: b"real-os-fault-runner".to_vec(),
                    },
                )
                .map_err(|error| error.to_string())?;
        }
        6 => {
            recorder
                .capture_post_recovery_read(
                    storage,
                    PostRecoveryReadCapture {
                        request_id: RealProcessRequestId::from_u64(3),
                        actor: actor(0xc2),
                        domain: domain(),
                        monotonic_ns: 60,
                        after_restart: 1,
                        kind: PostRecoveryReadKind::FinalState,
                        outcome: success(second, 0x90),
                        read_bytes: b"real-os-final".to_vec(),
                        client_pin: None,
                    },
                )
                .map_err(|error| error.to_string())?;
        }
        _ => return Err(format!("invalid scenario step {step}")),
    }
    Ok(())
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
        if let Some(bytes) = chunk.get(..count) {
            out.extend_from_slice(bytes);
        }
        offset = offset
            .checked_add(u64::try_from(count).map_err(|_| StorageFailure::OutOfRange)?)
            .ok_or(StorageFailure::OutOfRange)?;
    }
}

fn canonical_push<S: StorageFs + ?Sized>(
    storage: &mut S,
    versions: &mut Vec<RealOsCanonicalVersion>,
) -> Result<(), String> {
    let path = scenario_paths().history;
    let bytes = read_all(storage, &path).map_err(|error| error.to_string())?;
    let metadata = storage.stat(&path).map_err(|error| error.to_string())?;
    versions.push(RealOsCanonicalVersion { bytes, metadata });
    Ok(())
}

/// Replays the deterministic scenario in `SimFs` and returns every canonical object version.
/// The reference real adapter uses the same initial zero generation/fence and one-version
/// increment rule, so these versions are byte- and metadata-exact for both filesystems.
pub fn canonical_versions() -> Result<Vec<RealOsCanonicalVersion>, String> {
    let mut storage = SimFs::new();
    let mut recorder = RealProcessRecorder::create(
        &mut storage,
        scenario_paths(),
        scenario_metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .map_err(|error| error.to_string())?;
    let mut versions = Vec::new();
    canonical_push(&mut storage, &mut versions)?;
    for step in 1..=REAL_OS_SCENARIO_EVENTS {
        capture_scenario_step(&mut recorder, &mut storage, step)
            .map_err(|error| error.to_string())?;
        canonical_push(&mut storage, &mut versions)?;
    }
    recorder
        .seal(&mut storage, RealProcessCompletion::Complete)
        .map_err(|error| error.to_string())?;
    canonical_push(&mut storage, &mut versions)?;
    if versions.len() != REAL_OS_SCENARIO_VERSIONS {
        return Err("canonical version count mismatch".to_owned());
    }
    Ok(versions)
}

/// Metadata the reference adapter must expose for `version`.
pub fn expected_metadata(version: u64) -> StorageObjectMetadata {
    StorageObjectMetadata {
        generation: version,
        fence: FenceToken::new(version),
    }
}
