//! Shared deterministic real-process scenario used by the real-OS helper and tests.

use pqvcs_server_admission::real_process_recorder::{
    InvocationCapture, InvocationOperation, PostRecoveryReadCapture, PostRecoveryReadKind,
    RealProcessIdentity, RealProcessRecorder, RealProcessRecorderPaths, RealProcessRequestId,
    RealProcessRole, ResponseCapture, ResponseObservation, RestartCapture, RestartCause,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, StorageFs, StorageObjectMetadata, StoragePath};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted_types::prepare::{HeadPosition, IfMatch};
use pqvcs_server_ops_core::envelope_v2::NativeHash;

/// Number of events before sealing.
pub const REAL_OS_SCENARIO_EVENTS: usize = 6;
/// Canonical versions including initial creation and the sealing replacement.
pub const REAL_OS_SCENARIO_VERSIONS: usize = 8;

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
        fixture_digest: TypedId::sha384_filled(0x64),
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
    outcome.receipt = Some(TypedId::sha384_filled(receipt_fill));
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

/// Metadata the reference adapter must expose for `version`.
pub fn expected_metadata(version: u64) -> StorageObjectMetadata {
    StorageObjectMetadata {
        generation: version,
        fence: FenceToken::new(version),
    }
}
