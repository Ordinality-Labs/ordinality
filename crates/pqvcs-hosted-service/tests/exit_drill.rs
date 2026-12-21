//! Targeted M7-2.2 durable lifecycle tests. All timestamps are logical fixture
//! time; no test sleeps or reads a wall clock.

use pqvcs_hosted_service::LifecycleWorker;
use pqvcs_server_core::hosted_archive::decode_export_package;
use pqvcs_server_core::hosted_enrollment::HostedGrant;
use pqvcs_server_core::hosted_exit::{
    evaluate_exit_access, exit_deadlines, verify_export_portable, BackupKeyErasure,
    CustodyCopyLedger, ExitAccess, HostedCopyClass, TrustedServiceTime,
};
use pqvcs_server_core::hosted_scope::{HostOutcome, HostedCaller};

#[path = "support/exit_harness.rs"]
mod exit_harness;
#[path = "support/real_proof.rs"]
mod real_proof;
#[path = "support/test_store.rs"]
mod test_store;

use exit_harness::{
    admitted_exit_terms, artifact_from, default_exit_client_grants, exit_fixture, retain_at,
    EXIT_CANCEL_EXPORT_LONG, EXIT_CANCEL_EXPORT_SHORT, EXIT_EXPORTER, EXIT_NOW, EXIT_RETENTION,
};
use test_store::{input, request, worker, CLIENT};

#[test]
fn m7exit_cutoff_before_expiry_exit_drill() {
    let mut fixture = exit_fixture(1, EXIT_CANCEL_EXPORT_SHORT, default_exit_client_grants());
    let terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    assert_eq!(expiry, EXIT_NOW + EXIT_RETENTION);

    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("exit-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded = decode_export_package(&export.bytes).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    let initial = artifact_from(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(initial.bytes, export.bytes);
    let mut chunks = initial.bytes.chunks(97);
    let mut portable_bytes = chunks.next().unwrap().to_vec();

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("exit-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_030,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("exit-cancel"),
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

    // A queued creation request after cancellation is new paid work, even when
    // the surviving exit window still permits download of the frozen artifact.
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("exit-queued-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    // Simulate service shutdown and restart before the resumed chunk. Only the
    // previously frozen artifact is downloaded; no replacement export is made.
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    let resumed_artifact = artifact_from(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(resumed_artifact.bytes, export.bytes);
    for chunk in resumed_artifact.bytes.chunks(97).skip(1) {
        portable_bytes.extend_from_slice(chunk);
    }
    assert_eq!(portable_bytes, export.bytes);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(cancel.export_cutoff_ms),
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::Unknown,
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::TimeUnavailable
    );

    let replay = verify_export_portable(&portable_bytes).unwrap();
    assert_eq!(replay.proof_count, 1);
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);
    let mut altered = portable_bytes.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(verify_export_portable(&altered).is_err());
    let truncated = &portable_bytes[..portable_bytes.len() - 1];
    assert!(verify_export_portable(truncated).is_err());

    let deadlines = exit_deadlines(EXIT_NOW, EXIT_RETENTION, Some(1_100), 100, 10, 20).unwrap();
    assert_eq!(deadlines.expires_at_ms, expiry);
    assert_eq!(deadlines.cancellation_cutoff_ms, Some(1_200));
    assert_eq!(deadlines.backup_deadline_ms, expiry + 20);
    let mut ledger = CustodyCopyLedger::default();
    for (index, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        let custodian: &[u8] = if class == HostedCopyClass::Backup {
            b"backup-custodian"
        } else {
            b"data-custodian"
        };
        ledger
            .record_copy(class, custodian, format!("copy-{index}").as_bytes())
            .unwrap();
    }

    let early = restarted
        .run_purge(&request("exit-purge-equality"), &fixture.scope, expiry)
        .unwrap();
    assert!(
        matches!(early, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty())
    );
    assert!(restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let markers = terms.permitted_residual_markers.clone();
    assert!(ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry), expiry, &markers)
        .is_err());
    let purge_report = ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry + 1), expiry, &markers)
        .unwrap();
    assert_eq!(
        purge_report.class_outcomes.len(),
        HostedCopyClass::ALL.len()
    );
    assert!(!ledger.residuals_only());
    let backup_evidence = ledger
        .retire_backups(
            TrustedServiceTime::at(deadlines.backup_deadline_ms),
            deadlines.backup_deadline_ms,
            BackupKeyErasure::VerifiablePerItem,
            true,
        )
        .unwrap();
    assert_eq!(
        backup_evidence.custodians,
        vec![b"backup-custodian".to_vec()]
    );
    assert!(ledger.residuals_only());

    let purged = restarted
        .run_purge(&request("exit-purge-late"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(matches!(purged, HostOutcome::Accepted(ref report)
        if report.purged_proof_ids == vec![receipt.proof_id] && report.purged_exports == 1));
    assert!(!restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(!matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                expiry + 2,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
    ));
}

#[test]
fn m7exit_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(2, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("long-export"),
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
            &request("long-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 2_100);
    assert!(expiry < cancel.export_cutoff_ms);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry + 1),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::RetentionExpired
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}
