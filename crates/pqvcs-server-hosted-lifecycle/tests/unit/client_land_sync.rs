use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted_lifecycle::client_land_sync::{
    classify_land_outcome, object_id, ClientLandSyncError, FetchedObject, LandIntentInput,
    LandNextAction, LandOutbox, LandRetryPolicy, LandTransportOutcome, RemoteCursor,
};

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn cursor(fill: u8) -> RemoteCursor {
    RemoteCursor {
        domain: [0xd0; 16],
        repo: [0xa0; 16],
        journal_log: [0x10; 16],
        repo_log: [0x11; 16],
        main_size: 2,
        main: id(fill),
        journal_size: 4,
        journal_root: id(fill.wrapping_add(1)),
        publication_serial: 6,
        publication_head: id(fill.wrapping_add(2)),
        receipt_bytes: Vec::new(),
    }
}

#[test]
fn cursor_round_trip_and_equal_size_root_change_refusal() {
    let cursor = cursor(7);
    let bytes = cursor.encode().expect("encode");
    assert_eq!(RemoteCursor::decode(&bytes).expect("decode"), cursor);
    let mut changed = cursor.clone();
    changed.main = id(8);
    assert_eq!(
        cursor.check_successor(&changed),
        Err(ClientLandSyncError::CursorRollback { field: "main" })
    );
}

#[test]
fn outbox_pending_and_completed_round_trip() {
    let pending = LandOutbox::pending(LandIntentInput {
        token: [9; 16],
        canonical_payload: b"payload".to_vec(),
        signed_intent: b"signed".to_vec(),
        entry: id(1),
        base_main_size: 2,
        base_main: id(2),
    })
    .expect("pending");
    let bytes = pending.encode().expect("encode");
    assert_eq!(LandOutbox::decode(&bytes).expect("decode"), pending);
    let completed = pending.completed(3, id(1)).expect("complete");
    let bytes = completed.encode().expect("encode completed");
    assert_eq!(
        LandOutbox::decode(&bytes).expect("decode completed"),
        completed
    );
}

#[test]
fn retry_classifier_preserves_strict_412_and_payload_422() {
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::HeadMoved,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: false,
            },
        ),
        LandNextAction::ReprepareOnActualHead {
            without_new_client_signature: true,
        }
    );
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::HeadMoved,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: true,
            },
        ),
        LandNextAction::StopPreconditionFailed
    );
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::TokenPayloadMismatch,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: false,
            },
        ),
        LandNextAction::StopTokenPayloadMismatch
    );
}

#[test]
fn fetched_object_binds_content_digest() {
    let bytes = b"object bytes".to_vec();
    let id = object_id(HashAlg::Sha384, &bytes);
    assert!(FetchedObject::new(id, bytes.clone()).is_ok());
    let wrong = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0; 48],
    };
    assert_eq!(
        FetchedObject::new(wrong, bytes),
        Err(ClientLandSyncError::ObjectIntegrity { field: "object" })
    );
}

#[test]
fn profile_set_is_not_needed_for_pure_sync_types() {
    let _ = Profile::Default;
}
