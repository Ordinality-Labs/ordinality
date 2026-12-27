use pqvcs_server_proofs_change::change_proof::ProofTrustAnchors;

use pqvcs_server_hosted_runtime::hosted_exit::{
    deletion_time_permitted, evaluate_exit_access, verify_export_portable, BackupKeyErasure,
    CustodyCopyLedger, ExitAccess, HostedCopyClass, HostedExitError, TrustedServiceTime,
};

fn at(ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::at(ms)
}

#[test]
fn m7exit_time_boundaries_cover_both_orderings_and_unknown_time() {
    assert_eq!(
        evaluate_exit_access(at(120), 200, Some(120)),
        ExitAccess::Permitted
    );
    assert_eq!(
        evaluate_exit_access(at(121), 200, Some(120)),
        ExitAccess::DenyScope
    );
    assert_eq!(
        evaluate_exit_access(at(200), 200, Some(300)),
        ExitAccess::Permitted
    );
    assert_eq!(
        evaluate_exit_access(at(201), 200, Some(300)),
        ExitAccess::RetentionExpired
    );
    assert_eq!(
        evaluate_exit_access(TrustedServiceTime::Unknown, 200, Some(300)),
        ExitAccess::TimeUnavailable
    );
    assert!(!deletion_time_permitted(at(200), 200));
    assert!(deletion_time_permitted(at(201), 200));
    assert!(!deletion_time_permitted(TrustedServiceTime::Unknown, 201));
}

#[test]
fn m7exit_copy_purge_accounts_for_every_class_and_retains_markers_only() {
    let mut ledger = CustodyCopyLedger::default();
    for (index, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        let id = format!("copy-{index}");
        ledger
            .record_copy(class, b"data-custodian", id.as_bytes())
            .unwrap();
    }
    ledger
        .record_copy(HostedCopyClass::Backup, b"backup-custodian", b"backup-2")
        .unwrap();
    let retirement = ledger
        .retire_backups(at(220), 220, BackupKeyErasure::VerifiablePerItem, true)
        .unwrap();
    assert_eq!(retirement.copies_retired, 2);
    assert_eq!(retirement.custodians.len(), 2);
    let markers = vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()];
    assert_eq!(
        ledger
            .purge_after_expiry(at(200), 200, &markers)
            .unwrap_err(),
        HostedExitError::PrematurePurge
    );
    let report = ledger.purge_after_expiry(at(201), 200, &markers).unwrap();
    assert_eq!(report.class_outcomes.len(), HostedCopyClass::ALL.len());
    assert!(report.class_outcomes.iter().any(|outcome| {
        outcome.class == HostedCopyClass::QueuedCopy && outcome.copies_removed == 1
    }));
    assert!(ledger.residuals_only());
}

#[test]
fn m7exit_backup_deadline_and_unverified_key_erasure_fail_closed() {
    let mut ledger = CustodyCopyLedger::default();
    ledger
        .record_copy(HostedCopyClass::Backup, b"backup-custodian", b"backup")
        .unwrap();
    assert_eq!(
        ledger
            .retire_backups(at(221), 220, BackupKeyErasure::NotPermitted, false)
            .unwrap_err(),
        HostedExitError::BackupDeadlineMissed
    );
    assert_eq!(
        ledger
            .retire_backups(at(220), 220, BackupKeyErasure::VerifiablePerItem, false)
            .unwrap_err(),
        HostedExitError::BackupErasureUnverified
    );
}

#[test]
fn m7exit_portable_replay_refuses_empty_trust_anchors() {
    assert_eq!(
        verify_export_portable(b"not-even-decoded", &ProofTrustAnchors::empty()).unwrap_err(),
        HostedExitError::PortableReplayRefused("ERR_M7_PORTABLE_TRUST_ANCHORS")
    );
}
