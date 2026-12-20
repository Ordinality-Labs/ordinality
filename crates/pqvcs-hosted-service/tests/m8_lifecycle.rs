//! M8-2.6 retained-copy lifecycle and portable-exit regression tests.
//! All timestamps are logical fixture time; no test sleeps or reads a wall clock.

use pqvcs_hosted_service::LifecycleWorker;
use pqvcs_server_core::hosted_archive::ExportArtifact;
use pqvcs_server_core::hosted_enrollment::HostedGrant;
use pqvcs_server_core::hosted_exit::{verify_export_portable, TrustedServiceTime};
use pqvcs_server_core::hosted_scope::{HostOutcome, HostedCaller};
use pqvcs_server_core::time::TimeIntervalMs;

#[path = "support/exit_harness.rs"]
mod exit_harness;
#[path = "support/real_proof.rs"]
mod real_proof;
#[path = "support/test_store.rs"]
mod test_store;

use exit_harness::{
    admitted_exit_terms, artifact_from, default_exit_client_grants, exit_fixture, retain_at,
    EXIT_CANCEL_EXPORT_LONG, EXIT_CANCEL_EXPORT_SHORT, EXIT_EXPORTER, EXIT_NOW,
};
use test_store::{expected, input, produced, request, worker, CLIENT};

fn interval(lo_ms: u64, hi_ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::Known(TimeIntervalMs::new(lo_ms, hi_ms).unwrap())
}

#[test]
fn m8_lifecycle_checked_intervals_gate_freeze_release_expiry_and_purge() {
    let fixture = exit_fixture(31, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    let export = artifact_from(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(1_009, 1_010),
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded = pqvcs_server_core::hosted_archive::verify_export_inventory(&export).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));

    for (name, time) in [
        ("m8-purge-equality", interval(expiry, expiry)),
        ("m8-purge-straddling", interval(expiry, expiry + 1)),
    ] {
        let outcome = worker
            .run_purge_checked(&request(name), &fixture.scope, time)
            .unwrap();
        assert!(
            matches!(outcome, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
            "purge before a complete post-expiry interval must not delete: {outcome:?}"
        );
        assert!(worker
            .store_mut()
            .archive
            .is_published(&fixture.scope, receipt.proof_id));
    }

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            TrustedServiceTime::Unknown,
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(matches!(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-late-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.run_purge_checked(
            &request("m8-purge-unknown-time"),
            &fixture.scope,
            TrustedServiceTime::Unknown,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let purged = worker
        .run_purge_checked(
            &request("m8-purge-after-expiry"),
            &fixture.scope,
            interval(expiry + 1, expiry + 2),
        )
        .unwrap();
    assert!(
        matches!(purged, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "post-expiry purge did not purge exactly the expired proof: {purged:?}"
    );
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    assert!(matches!(
        restarted.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
}

#[test]
fn m8_lifecycle_cancellation_cutoff_and_grants_are_rechecked_on_every_delivery() {
    let mut fixture = exit_fixture(32, EXIT_CANCEL_EXPORT_SHORT, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-cancel-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("m8-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("m8-cancel-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 1_200);
    let second_exporter = HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER);
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("m8-queued-after-cancel"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let at_cutoff = artifact_from(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms),
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(at_cutoff.bytes, export.bytes);
    assert!(matches!(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert!(matches!(
        worker
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
}

#[test]
fn m8_lifecycle_interrupted_purge_resumes_without_duplication_or_resurrection() {
    let fixture = exit_fixture(33, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    worker.store_mut().fail_delete_after_apply_once = true;
    assert!(worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .is_err());
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let retry = worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(
        matches!(retry, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "interrupted purge did not resume exactly once: {retry:?}"
    );
    let repeat = worker
        .run_purge(&request("m8-repeat-purge"), &fixture.scope, expiry + 2)
        .unwrap();
    assert!(
        matches!(repeat, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
        "repeated purge duplicated effects: {repeat:?}"
    );

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    let service =
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&snapshot)
            .unwrap();
    assert!(matches!(
        service.read_proof_set(
            fixture.client,
            &fixture.scope,
            receipt.proof_id,
            expiry + 2,
            &fixture.scopes,
        ),
        HostOutcome::RetentionExpired
    ));
}

#[test]
fn m8_lifecycle_unsafe_and_colliding_names_are_rejected_before_worker_effects() {
    let fixture = exit_fixture(34, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let input = input(&fixture.scope);
    let valid_expected = expected(&input);
    let mut worker = worker();

    for bad_name in [
        "../proof.ocp",
        "/proof.ocp",
        "objects//proof.ocp",
        "objects/./proof.ocp",
        "objects/../proof.ocp",
        "objects/proof?.ocp",
        "objects/proof\0.ocp",
    ] {
        let mut bad = input.clone();
        bad.proof_name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-proof-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    assert!(!input.objects.is_empty());
    for bad_name in [
        "../dep.bin",
        "/dep.bin",
        "objects//dep.bin",
        "objects/./dep.bin",
        "objects/../dep.bin",
        "objects/dep?.bin",
    ] {
        let mut bad = input.clone();
        bad.objects[0].name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-object-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    let mut collision = input.clone();
    collision.objects[0].name = input.proof_name.to_ascii_uppercase();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("m8-case-colliding-name"),
            &collision,
            EXIT_NOW,
            &fixture.scopes,
            &valid_expected,
        )
        .is_err());

    let store = worker.store_mut();
    assert!(store.state.is_none());
    assert!(store.pending.is_empty());
    let counts = store.archive.counts();
    assert_eq!(counts.stage, 0);
    assert_eq!(counts.publish, 0);
}

#[test]
fn m8_lifecycle_rebuilt_false_inventory_is_detected_before_portable_release() {
    let fixture = exit_fixture(35, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let artifact = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-inventory-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    let decoded = pqvcs_server_core::hosted_archive::verify_export_inventory(&artifact).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    let replay = verify_export_portable(&artifact.bytes).unwrap();
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);

    let mut altered_package = artifact.bytes.clone();
    let last = altered_package.len() - 1;
    altered_package[last] ^= 1;
    assert!(
        pqvcs_server_core::hosted_archive::verify_export_inventory(&ExportArtifact {
            receipt: artifact.receipt.clone(),
            bytes: altered_package,
        })
        .is_err()
    );
    let mut false_receipt = artifact.clone();
    false_receipt.receipt.object_count += 1;
    assert!(pqvcs_server_core::hosted_archive::verify_export_inventory(&false_receipt).is_err());

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    assert!(
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&snapshot)
            .is_ok()
    );
    let proof_bytes = produced().proof_bytes.as_slice();
    let proof_offset = snapshot
        .windows(proof_bytes.len())
        .position(|window| window == proof_bytes)
        .expect("archived proof bytes in lifecycle snapshot");
    let mut rebuilt = snapshot;
    rebuilt[proof_offset] ^= 1;
    assert!(
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&rebuilt)
            .is_err()
    );
}

#[test]
fn m8_lifecycle_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(36, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-long-window-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-long-window-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert!(expiry < cancel.export_cutoff_ms);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}
