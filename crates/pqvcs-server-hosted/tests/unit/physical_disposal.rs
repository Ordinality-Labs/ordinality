use pqvcs_server_foundation::rec_codec::TypedId;

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_hosted::physical_disposal::{
    validate_journal, DisposalRecord, PhysicalDisposalError, BASE_OUTCOME_FACTS, KIND_INTENT,
    KIND_OUTCOME, OUTCOME_ERROR, OUTCOME_INTENT,
};

fn typed(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn intent(payload_fill: u8, witness_entry_index: u64, attempt: u64) -> DisposalRecord {
    DisposalRecord {
        kind: KIND_INTENT,
        original: typed(0x06),
        original_seq: 42,
        intent_payload: typed(payload_fill),
        witness_entry_index,
        generation: 9,
        copy_id: [0x10; 16],
        ack_key: [0x20; 48],
        copy_generation: 1,
        copy_fence: 1,
        hold_digest: vec![0x55; 48],
        outcome: OUTCOME_INTENT,
        ack: Vec::new(),
        attempt,
        copy_path: b"region/copy-10.bin".to_vec(),
        status_fact_flags: 0,
    }
}

fn error_outcome(intent: &DisposalRecord) -> DisposalRecord {
    let mut outcome = intent.clone();
    outcome.kind = KIND_OUTCOME;
    outcome.outcome = OUTCOME_ERROR;
    outcome.ack = b"ack".to_vec();
    outcome.status_fact_flags = BASE_OUTCOME_FACTS;
    outcome
}

#[test]
fn replay_rejects_nonforward_supersession() {
    let error = validate_journal(vec![intent(0x12, 3, 1), intent(0x11, 1, 2)])
        .expect_err("older witness must not supersede a newer open intent");
    assert_eq!(
        error,
        PhysicalDisposalError::Corrupt("nonforward supersession")
    );
}

#[test]
fn replay_rejects_witness_regression_after_closed_attempt() {
    let newer = intent(0x12, 3, 1);
    let error = validate_journal(vec![
        newer.clone(),
        error_outcome(&newer),
        intent(0x11, 1, 2),
    ])
    .expect_err("an older witness must not restart a closed newer attempt");
    assert_eq!(
        error,
        PhysicalDisposalError::Corrupt("nonforward supersession")
    );
}

#[test]
fn replay_accepts_exact_retry_witness_and_forward_supersession() {
    let first = intent(0x11, 1, 1);
    validate_journal(vec![
        first.clone(),
        error_outcome(&first),
        intent(0x11, 1, 2),
    ])
    .expect("exact witness retry remains valid");
    validate_journal(vec![intent(0x11, 1, 1), intent(0x12, 3, 2)])
        .expect("forward witness supersession remains valid");
}
