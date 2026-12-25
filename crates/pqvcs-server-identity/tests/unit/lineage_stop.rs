use pqvcs_server_identity::lineage_stop::{
    LineageStatus, LineageStops, StopError, StopLineage, StopRequest,
};

const ACCOUNT: [u8; 16] = [0xac; 16];
const A: [u8; 16] = [0x0a; 16];
const B: [u8; 16] = [0x0b; 16];
const KEY_A: [u8; 48] = [0x1a; 48];
const KEY_B: [u8; 48] = [0x1b; 48];

fn lineage(
    lineage: [u8; 16],
    key: [u8; 48],
    generation: u64,
    status: LineageStatus,
) -> StopLineage {
    StopLineage {
        lineage,
        account: ACCOUNT,
        key,
        generation,
        status,
        not_after_ms: 1_000,
    }
}

fn request(
    issuer: StopLineage,
    target: StopLineage,
    expected: u64,
    payload: &'static [u8],
) -> StopRequest<'static> {
    StopRequest {
        issuer,
        target,
        expected_generation: expected,
        target_key: target.key,
        payload_id: payload,
        at_ms: 10,
    }
}

#[test]
fn pure_positive_install_and_exact_duplicate() {
    let mut stops = LineageStops::default();
    let issuer = lineage(A, KEY_A, 1, LineageStatus::Active);
    let target = lineage(B, KEY_B, 1, LineageStatus::Active);
    let plan = stops
        .plan_install(&request(issuer, target, 1, b"stop"), 2)
        .expect("valid stop");
    assert_eq!(plan.installed_generation, 2);
    assert!(!plan.account_frozen);
    stops.apply(&plan);

    let duplicate_target = lineage(B, KEY_B, 2, LineageStatus::Suspended);
    let duplicate = stops
        .plan_install(&request(issuer, duplicate_target, 1, b"stop"), 1)
        .expect("exact redelivery");
    assert!(duplicate.duplicate);
}

#[test]
fn pure_reciprocal_freeze_and_stale_distinct_replay() {
    let mut stops = LineageStops::default();
    let a = lineage(A, KEY_A, 1, LineageStatus::Active);
    let b = lineage(B, KEY_B, 1, LineageStatus::Active);
    let first = stops
        .plan_install(&request(a, b, 1, b"a-stops-b"), 2)
        .expect("first");
    stops.apply(&first);

    let suspended_b = lineage(B, KEY_B, 2, LineageStatus::Suspended);
    let second = stops
        .plan_install(&request(suspended_b, a, 1, b"b-stops-a"), 1)
        .expect("stop-only reciprocal");
    assert!(second.reciprocal_freeze);
    assert!(second.account_frozen);
    stops.apply(&second);
    assert!(stops.is_frozen(&ACCOUNT));

    let stale = stops.plan_install(&request(suspended_b, a, 0, b"distinct"), 0);
    assert!(matches!(stale, Err(StopError::AlreadyStopped { .. })));
}

#[test]
fn pure_pending_signer_and_stale_generation_are_exact() {
    let stops = LineageStops::default();
    let pending = lineage(A, KEY_A, 0, LineageStatus::Pending);
    let target = lineage(B, KEY_B, 7, LineageStatus::Active);
    let err = stops
        .plan_install(&request(pending, target, 7, b"stop"), 1)
        .expect_err("pending signer");
    assert_eq!(err, StopError::PendingSigner { lineage: A });

    let active = lineage(A, KEY_A, 1, LineageStatus::Active);
    let err = stops
        .plan_install(&request(active, target, 6, b"stop"), 1)
        .expect_err("stale generation");
    assert_eq!(
        err,
        StopError::StaleGeneration {
            lineage: B,
            expected: 6,
            actual: 7,
        }
    );
}
