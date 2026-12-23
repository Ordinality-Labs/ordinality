//! AT-C08 evidence for M4 task 4.16 JSON and CLI parity.

use pqvcs_server_admission::cli_parity::{
    CliOutputPayload, CliParityError, CliPayloadShape, CliStream, CliStreamEvent, CliVerbInventory,
    CliVerbSpec,
};
use pqvcs_server_admission::status_mapping::{
    cli_result_for_land_next_action, cli_result_for_offline_verification, BoundedRetryAfter,
    OfflineUnverifiedCause, OfflineVerificationOutcome, CLI_EXIT_TRANSIENT, CLI_EXIT_UNVERIFIED,
};
use pqvcs_server_hosted::client_land_sync::{
    classify_land_outcome, LandNextAction, LandRetryPolicy, LandTransportOutcome,
};

fn inventory() -> CliVerbInventory {
    CliVerbInventory::new(vec![
        CliVerbSpec::new("land", "client-land", true, CliPayloadShape::Result).unwrap(),
        CliVerbSpec::new("verify", "offline-verify", true, CliPayloadShape::Result).unwrap(),
        CliVerbSpec::new("sync", "client-sync", true, CliPayloadShape::Stream).unwrap(),
        CliVerbSpec::new(
            "export proofs",
            "proof-export",
            false,
            CliPayloadShape::Stream,
        )
        .unwrap(),
    ])
    .unwrap()
}

#[test]
fn retry_exact_intent_is_one_stable_transient_result() {
    let action = classify_land_outcome(
        LandTransportOutcome::TransientFailure,
        LandRetryPolicy {
            max_attempts: 2,
            attempts_used: 1,
            strict_if_match: false,
        },
    );
    assert_eq!(action, LandNextAction::RetryExactIntent);
    let result = cli_result_for_land_next_action(action, BoundedRetryAfter::new(125).ok()).unwrap();
    assert_eq!(result.exit_code(), CLI_EXIT_TRANSIENT);

    let json = inventory()
        .render_json("land", CliOutputPayload::Result(&result))
        .unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"land\",\"ok\":false,",
            "\"error\":{\"kind\":\"transient\",\"code\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",",
            "\"message\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",\"exit_code\":6,",
            "\"status\":null,\"next_action\":{\"kind\":\"retry_exact_intent\",",
            "\"retry_after_ms\":125},\"verified_prefix\":null}}\n"
        )
    );
    assert_eq!(json.bytes().filter(|byte| *byte == b'\n').count(), 1);
    assert!(!json.as_bytes().contains(&0x1b));

    let text = inventory()
        .render_text("land", CliOutputPayload::Result(&result))
        .unwrap();
    assert!(text.contains("code: ERR_CLIENT_RETRY_EXACT_INTENT\n"));
    assert!(text.contains("exit_code: 6\n"));
    assert!(text.contains("retry_after_ms: 125\n"));
    assert!(!text.as_bytes().contains(&0x1b));
}

#[test]
fn unverified_offline_proof_is_distinct_from_transient_retry() {
    let outcome = OfflineVerificationOutcome::Unverified {
        cause: OfflineUnverifiedCause::MissingProof,
        pinned_prefix: None,
    };
    let result = cli_result_for_offline_verification(&outcome);
    assert_eq!(result.exit_code(), CLI_EXIT_UNVERIFIED);
    let json = inventory()
        .render_json("verify", CliOutputPayload::Result(&result))
        .unwrap();
    assert!(json.contains("\"kind\":\"unverified\""));
    assert!(json.contains("\"code\":\"ERR_UNVERIFIED\""));
    assert!(json.contains("\"exit_code\":7"));
    assert!(!json.contains("\"kind\":\"transient\""));
    assert!(!json.contains("private_key"));
    assert!(!json.contains("secret_key"));
    assert!(!json.as_bytes().contains(&0x1b));
}

#[test]
fn inactive_feature_is_not_advertised_and_cannot_use_output_shape() {
    let inventory = inventory();
    let advertised = inventory.advertised_json().unwrap();
    assert!(advertised.contains("\"name\":\"land\""));
    assert!(advertised.contains("\"name\":\"verify\""));
    assert!(advertised.contains("\"name\":\"sync\""));
    assert!(!advertised.contains("export proofs"));
    assert!(!advertised.contains("proof-export"));
    assert!(!advertised.contains("disabled"));

    let empty_stream = CliStream::new(vec![CliStreamEvent::Complete {
        sequence: 0,
        items: 0,
        bytes: 0,
        digest: [0; 48],
    }])
    .unwrap();
    assert_eq!(
        inventory.render_json("export proofs", CliOutputPayload::Stream(&empty_stream)),
        Err(CliParityError::InactiveVerb { position: 3 })
    );
}

#[test]
fn stream_output_is_one_bounded_terminal_stream() {
    let digest = [9; 48];
    let stream = CliStream::new(vec![
        CliStreamEvent::Item {
            sequence: 0,
            bytes: 11,
            digest,
        },
        CliStreamEvent::Complete {
            sequence: 1,
            items: 1,
            bytes: 11,
            digest,
        },
    ])
    .unwrap();
    let json = inventory()
        .render_json("sync", CliOutputPayload::Stream(&stream))
        .unwrap();
    assert!(json.contains("\"shape\":\"stream\""));
    assert!(json.contains("\"kind\":\"item\""));
    assert!(json.contains("\"kind\":\"complete\""));
    assert_eq!(json.bytes().filter(|byte| *byte == b'\n').count(), 1);
    assert!(!json.as_bytes().contains(&0x1b));

    let text = inventory()
        .render_text("sync", CliOutputPayload::Stream(&stream))
        .unwrap();
    assert!(text.contains("shape: stream\n"));
    assert!(text.contains("event: complete sequence=1 items=1 bytes=11"));
    assert!(!text.as_bytes().contains(&0x1b));
}
