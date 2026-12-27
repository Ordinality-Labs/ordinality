use pqvcs_server_foundation::rec_codec::TypedId;

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_workflows::quota::{
    derive_closure_accounting, has_terminal_event_capacity, CasObjectMeasurement, GroupCharge,
    ProofIoCharge, QuotaError, RetainedBytes, RetentionVerification, MAX_LEDGER_EVENTS,
};

fn id(byte: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![byte; 48],
    }
}

#[test]
fn closure_derivation_is_exact_and_conservative() {
    let first = id(1);
    let second = id(2);
    let charge = GroupCharge {
        encoded_work_bytes: 10,
        operation_count: 2,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: 20,
        closure_objects: vec![first.clone(), second.clone()],
        object_measurements: vec![
            CasObjectMeasurement {
                object: first.clone(),
                encoded_len: 100,
            },
            CasObjectMeasurement {
                object: second.clone(),
                encoded_len: 200,
            },
        ],
        verified_retained: vec![RetentionVerification {
            object: first.clone(),
            verified_same_region: true,
            authorized_same_scope: true,
        }],
        retained: RetainedBytes::default(),
    };
    let derived = derive_closure_accounting(&charge).expect("derived closure");
    assert_eq!(derived.new_objects, vec![second]);
    assert_eq!(derived.reused_objects, vec![first]);
    assert_eq!(derived.new_cas_bytes, 200);
    assert_eq!(derived.reused_cas_bytes, 100);
}

#[test]
fn reserve_capacity_includes_terminal_events_for_all_active_reservations() {
    assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 0));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 1, 0));
    assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 3, 1));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 1));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS, u64::MAX));
}

#[test]
fn missing_closure_measurement_refuses_before_accounting() {
    let object = id(7);
    let charge = GroupCharge {
        encoded_work_bytes: 0,
        operation_count: 0,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: 0,
        closure_objects: vec![object.clone()],
        object_measurements: Vec::new(),
        verified_retained: Vec::new(),
        retained: RetainedBytes::default(),
    };
    assert_eq!(
        derive_closure_accounting(&charge),
        Err(QuotaError::IncompleteClosure { object })
    );
}
