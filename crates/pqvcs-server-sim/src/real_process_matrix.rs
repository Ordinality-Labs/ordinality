//! Deterministic real-process history-matrix scenario shared by helper and verifier tests.

use pqvcs_server_admission::real_process_recorder::{
    InvocationCapture, InvocationOperation, OperationClass, PostRecoveryReadCapture,
    PostRecoveryReadKind, RealProcessIdentity, RealProcessRecorder, RealProcessRecorderErrorKind,
    RealProcessRecorderLimits, RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole,
    ResponseCapture, ResponseObservation, ResponseOutcomeClass, RestartCapture, RestartCause,
};
use pqvcs_server_admission::windows_history_matrix::{
    windows_matrix_fixture_digest, windows_matrix_run_id, WindowsHistoryMatrixCase,
    WINDOWS_MATRIX_CLIENT_VERSION, WINDOWS_MATRIX_PROFILE, WINDOWS_MATRIX_RECORDER_VERSION,
    WINDOWS_MATRIX_RUN_SEED, WINDOWS_MATRIX_SERVER_VERSION,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted::prepare::{HeadPosition, IfMatch};
use pqvcs_server_ops::envelope_v2::NativeHash;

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

fn actor(instance: u8) -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
}

fn authority() -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Authority, [0xa6; 16])
}

fn domain() -> [u8; 16] {
    [0x6d; 16]
}

fn accepted_head(head_position: HeadPosition, receipt_fill: u8) -> ResponseObservation {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.head = Some(head_position);
    outcome.receipt = Some(typed_id(receipt_fill));
    outcome
}

fn accepted_receipt(receipt_fill: u8) -> ResponseObservation {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.receipt = Some(typed_id(receipt_fill));
    outcome
}

fn conflict() -> ResponseObservation {
    ResponseObservation {
        class: ResponseOutcomeClass::Conflict,
        status: 409,
        reason_code: b"conditional-head-conflict".to_vec(),
        head: None,
        receipt: None,
        hold: None,
    }
}

fn land(token: u64, expected: Option<HeadPosition>) -> InvocationOperation {
    InvocationOperation::land_submit(RequestToken::from_u64(token), expected.map(conditional))
}

fn class_operation(class: OperationClass, token: u64) -> InvocationOperation {
    InvocationOperation {
        class,
        idempotency: Some(RequestToken::from_u64(token)),
        conditional_head: None,
        hold: None,
        expected_generation: None,
        operation_label: Vec::new(),
    }
}

fn policy_operation(generation: u64) -> InvocationOperation {
    InvocationOperation {
        class: OperationClass::PolicyUpdate,
        idempotency: None,
        conditional_head: None,
        hold: None,
        expected_generation: Some(generation),
        operation_label: Vec::new(),
    }
}

fn hold_operation(token: u64, hold_fill: u8, generation: u64) -> InvocationOperation {
    InvocationOperation {
        class: OperationClass::HoldTransition,
        idempotency: Some(RequestToken::from_u64(token)),
        conditional_head: None,
        hold: Some(typed_id(hold_fill)),
        expected_generation: Some(generation),
        operation_label: Vec::new(),
    }
}

/// Recorder path shared by every isolated matrix-case root.
pub fn matrix_paths() -> RealProcessRecorderPaths {
    match StoragePath::parse(b"matrix/history") {
        Ok(path) => RealProcessRecorderPaths::new(path),
        Err(_) => RealProcessRecorderPaths::new(StoragePath::root()),
    }
}

/// Matrix recorder limits. The bounded-witness case deliberately uses a two-event bound.
pub fn matrix_limits(case: WindowsHistoryMatrixCase) -> RealProcessRecorderLimits {
    let mut limits = RealProcessRecorderLimits::interface_default();
    if case == WindowsHistoryMatrixCase::BoundedWitness {
        limits.max_events = 2;
    }
    limits
}

/// Deterministic metadata for one case, honestly labeled with the executing host.
pub fn matrix_metadata(
    case: WindowsHistoryMatrixCase,
) -> pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata {
    pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata {
        run_id: windows_matrix_run_id(case),
        profile: WINDOWS_MATRIX_PROFILE.to_vec(),
        run_seed: WINDOWS_MATRIX_RUN_SEED.to_vec(),
        server_version: WINDOWS_MATRIX_SERVER_VERSION.to_vec(),
        client_version: WINDOWS_MATRIX_CLIENT_VERSION.to_vec(),
        recorder_version: WINDOWS_MATRIX_RECORDER_VERSION.to_vec(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH).into_bytes(),
        fixture_digest: windows_matrix_fixture_digest(),
        native_hash: NativeHash::Sha384,
    }
}

fn invoke<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    id: u64,
    at: u64,
    operation: InvocationOperation,
    request_bytes: &[u8],
) -> Result<(), String> {
    recorder
        .capture_invocation(
            storage,
            InvocationCapture {
                request_id: RealProcessRequestId::from_u64(id),
                actor: actor(0xc1),
                domain: domain(),
                monotonic_ns: at,
                operation,
                request_bytes: request_bytes.to_vec(),
                client_pin: None,
            },
        )
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn respond<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    id: u64,
    at: u64,
    outcome: ResponseObservation,
    response_bytes: &[u8],
) -> Result<(), String> {
    recorder
        .capture_response(
            storage,
            ResponseCapture {
                request_id: RealProcessRequestId::from_u64(id),
                actor: actor(0xc1),
                domain: domain(),
                monotonic_ns: at,
                outcome,
                response_bytes: response_bytes.to_vec(),
                client_pin: None,
            },
        )
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn restart<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    at: u64,
    label: &[u8],
) -> Result<(), String> {
    recorder
        .capture_restart(
            storage,
            RestartCapture {
                actor: authority(),
                domain: domain(),
                monotonic_ns: at,
                cause: RestartCause::ProcessKill,
                boundary_label: label.to_vec(),
            },
        )
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn post_read<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    id: u64,
    at: u64,
    kind: PostRecoveryReadKind,
    outcome: ResponseObservation,
    read_bytes: &[u8],
) -> Result<(), String> {
    recorder
        .capture_post_recovery_read(
            storage,
            PostRecoveryReadCapture {
                request_id: RealProcessRequestId::from_u64(id),
                actor: actor(0xc2),
                domain: domain(),
                monotonic_ns: at,
                after_restart: 1,
                kind,
                outcome,
                read_bytes: read_bytes.to_vec(),
                client_pin: None,
            },
        )
        .map_err(|error| error.to_string())?;
    Ok(())
}

struct LandPairSpec<'a> {
    id: u64,
    at: u64,
    token: u64,
    payload: &'a [u8],
    expected: Option<HeadPosition>,
    result: HeadPosition,
    receipt: u8,
}

fn land_pair<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    spec: LandPairSpec<'_>,
) -> Result<(), String> {
    invoke(
        recorder,
        storage,
        spec.id,
        spec.at,
        land(spec.token, spec.expected),
        spec.payload,
    )?;
    respond(
        recorder,
        storage,
        spec.id,
        spec.at.saturating_add(5),
        accepted_head(spec.result, spec.receipt),
        &[b"matrix-response/".as_slice(), &[spec.receipt]].concat(),
    )
}

fn capture_conditional_heads<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let first = head(1, 0x31);
    let second = head(2, 0x32);
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9101,
            payload: b"conditional/a",
            expected: Some(HeadPosition::genesis()),
            result: first.clone(),
            receipt: 0x51,
        },
    )?;
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 2,
            at: 30,
            token: 9102,
            payload: b"conditional/b",
            expected: Some(first.clone()),
            result: second,
            receipt: 0x52,
        },
    )?;
    invoke(
        recorder,
        storage,
        3,
        50,
        land(9103, Some(first)),
        b"conditional/stale",
    )?;
    respond(recorder, storage, 3, 55, conflict(), b"matrix-conflict")
}

fn capture_identity_key_policy<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    invoke(
        recorder,
        storage,
        1,
        10,
        class_operation(OperationClass::IdentityUpdate, 9201),
        b"identity/update",
    )?;
    respond(
        recorder,
        storage,
        1,
        15,
        accepted_receipt(0x61),
        b"identity/response",
    )?;
    invoke(
        recorder,
        storage,
        2,
        20,
        class_operation(OperationClass::KeyUpdate, 9202),
        b"key/update",
    )?;
    respond(
        recorder,
        storage,
        2,
        25,
        accepted_receipt(0x62),
        b"key/response",
    )?;
    invoke(
        recorder,
        storage,
        3,
        30,
        policy_operation(1),
        b"policy/update",
    )?;
    respond(
        recorder,
        storage,
        3,
        35,
        accepted_receipt(0x63),
        b"policy/response",
    )
}

fn capture_duplicate_retry<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let result = head(1, 0x33);
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9301,
            payload: b"duplicate/same-payload",
            expected: Some(HeadPosition::genesis()),
            result: result.clone(),
            receipt: 0x71,
        },
    )?;
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 2,
            at: 30,
            token: 9301,
            payload: b"duplicate/same-payload",
            expected: Some(HeadPosition::genesis()),
            result,
            receipt: 0x71,
        },
    )
}

fn capture_conflicting_key<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9401,
            payload: b"conflict/payload-a",
            expected: Some(HeadPosition::genesis()),
            result: head(1, 0x34),
            receipt: 0x74,
        },
    )?;
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 2,
            at: 30,
            token: 9401,
            payload: b"conflict/payload-b",
            expected: Some(HeadPosition::genesis()),
            result: head(1, 0x35),
            receipt: 0x75,
        },
    )
}

fn capture_hold_transitions<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    invoke(
        recorder,
        storage,
        1,
        10,
        hold_operation(9501, 0x55, 1),
        b"hold/create",
    )?;
    respond(
        recorder,
        storage,
        1,
        15,
        accepted_receipt(0x75),
        b"hold/create-response",
    )?;
    invoke(
        recorder,
        storage,
        2,
        20,
        hold_operation(9502, 0x55, 2),
        b"hold/release",
    )?;
    respond(
        recorder,
        storage,
        2,
        25,
        accepted_receipt(0x76),
        b"hold/release-response",
    )?;
    restart(recorder, storage, 30, b"matrix-hold-restart")?;
    post_read(
        recorder,
        storage,
        3,
        40,
        PostRecoveryReadKind::Hold,
        accepted_receipt(0x77),
        b"hold/post-recovery",
    )
}

fn capture_unresolved<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let first = head(1, 0x36);
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9601,
            payload: b"unresolved/base",
            expected: Some(HeadPosition::genesis()),
            result: first.clone(),
            receipt: 0x81,
        },
    )?;
    invoke(
        recorder,
        storage,
        2,
        30,
        land(9602, Some(first.clone())),
        b"unresolved/pending",
    )?;
    restart(recorder, storage, 40, b"matrix-unresolved-restart")?;
    post_read(
        recorder,
        storage,
        3,
        50,
        PostRecoveryReadKind::FinalState,
        accepted_head(first, 0x82),
        b"unresolved/final",
    )
}

/// Captures the pre-fault prefix (versions 1 and 2) of the restart case so tests can
/// pre-seed committed version 2 before spawning an armed writer for version 3.
pub fn capture_restart_fault_writer_prefix<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let first = head(1, 0x37);
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9701,
            payload: b"restart/base",
            expected: Some(HeadPosition::genesis()),
            result: first,
            receipt: 0x91,
        },
    )
}

/// Captures the armed target write (version 3) and trailing guard response (version 4)
/// of the restart case after committed version 2 is already present.
pub fn capture_restart_fault_writer_suffix<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let first = head(1, 0x37);
    invoke(
        recorder,
        storage,
        2,
        30,
        land(9702, Some(first)),
        b"restart/uncertain",
    )?;
    respond(
        recorder,
        storage,
        2,
        40,
        accepted_head(head(2, 0x38), 0x92),
        b"restart/late-response",
    )
}

/// Captures the pre-fault portion of the restart case. If the armed fault does not fire,
/// the final response is captured and the parent-side verifier rejects the row, so a
/// missing process kill cannot masquerade as fault evidence.
pub fn capture_restart_fault_writer<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    capture_restart_fault_writer_prefix(recorder, storage)?;
    capture_restart_fault_writer_suffix(recorder, storage)
}

/// Captures the independent recovery process for the restart/fault case.
pub fn capture_restart_fault_recovery<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    restart(recorder, storage, 100, b"matrix-fault/operation-returned")?;
    post_read(
        recorder,
        storage,
        3,
        110,
        PostRecoveryReadKind::FinalState,
        accepted_head(head(1, 0x37), 0x93),
        b"restart/final",
    )
}

fn capture_post_recovery_reads<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    let first = head(1, 0x39);
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9801,
            payload: b"postreads/base",
            expected: Some(HeadPosition::genesis()),
            result: first.clone(),
            receipt: 0x98,
        },
    )?;
    restart(recorder, storage, 30, b"matrix-postread-restart")?;
    post_read(
        recorder,
        storage,
        2,
        40,
        PostRecoveryReadKind::Status,
        accepted_head(first.clone(), 0x98),
        b"postread/status",
    )?;
    post_read(
        recorder,
        storage,
        3,
        50,
        PostRecoveryReadKind::Head,
        accepted_head(first.clone(), 0x99),
        b"postread/head",
    )?;
    post_read(
        recorder,
        storage,
        4,
        60,
        PostRecoveryReadKind::Policy,
        accepted_receipt(0x9a),
        b"postread/policy",
    )?;
    post_read(
        recorder,
        storage,
        5,
        70,
        PostRecoveryReadKind::Identity,
        accepted_receipt(0x9b),
        b"postread/identity",
    )?;
    post_read(
        recorder,
        storage,
        6,
        80,
        PostRecoveryReadKind::Hold,
        accepted_receipt(0x9c),
        b"postread/hold",
    )?;
    post_read(
        recorder,
        storage,
        7,
        90,
        PostRecoveryReadKind::FinalState,
        accepted_head(first, 0x98),
        b"postread/final",
    )
}

/// Captures a deliberately bounded complete observation. The third event must hit the
/// configured event bound before the helper seals the witness as inconclusive.
pub fn capture_bounded_witness<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
) -> Result<(), String> {
    land_pair(
        recorder,
        storage,
        LandPairSpec {
            id: 1,
            at: 10,
            token: 9901,
            payload: b"bounded/base",
            expected: Some(HeadPosition::genesis()),
            result: head(1, 0x3a),
            receipt: 0x9d,
        },
    )?;
    let result = recorder.capture_invocation(
        storage,
        InvocationCapture {
            request_id: RealProcessRequestId::from_u64(2),
            actor: actor(0xc1),
            domain: domain(),
            monotonic_ns: 30,
            operation: land(9902, Some(head(1, 0x3a))),
            request_bytes: b"bounded/excess".to_vec(),
            client_pin: None,
        },
    );
    match result {
        Ok(_) => Err("bounded witness accepted excess event".to_owned()),
        Err(error) if error.kind == RealProcessRecorderErrorKind::BoundsExceeded => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

/// Captures one complete non-restart matrix case.
pub fn capture_matrix_case_complete<S: StorageFs + ?Sized>(
    recorder: &mut RealProcessRecorder,
    storage: &mut S,
    case: WindowsHistoryMatrixCase,
) -> Result<(), String> {
    match case {
        WindowsHistoryMatrixCase::ConditionalHeads => capture_conditional_heads(recorder, storage),
        WindowsHistoryMatrixCase::IdentityKeyPolicyUpdates => {
            capture_identity_key_policy(recorder, storage)
        }
        WindowsHistoryMatrixCase::DuplicateIdempotencyRetry => {
            capture_duplicate_retry(recorder, storage)
        }
        WindowsHistoryMatrixCase::ConflictingIdempotencyKey => {
            capture_conflicting_key(recorder, storage)
        }
        WindowsHistoryMatrixCase::HoldTransitions => capture_hold_transitions(recorder, storage),
        WindowsHistoryMatrixCase::UnresolvedInvocations => capture_unresolved(recorder, storage),
        WindowsHistoryMatrixCase::PostRecoveryReads => {
            capture_post_recovery_reads(recorder, storage)
        }
        WindowsHistoryMatrixCase::BoundedWitness => capture_bounded_witness(recorder, storage),
        WindowsHistoryMatrixCase::RestartFault => {
            Err("restart-fault requires writer and recovery phases".to_owned())
        }
    }
}
