use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64};
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedGrant, HostedPolicyPin, HostedScope};
use pqvcs_wire::sha384;
use std::collections::BTreeSet;

use pqvcs_server_hosted_runtime::hosted_scope::{
    encode_selection_payload, encoded_export_len, mutation_digest, sha384_parts, ExportSelection,
    HostOutcome, HostedAuditEvent, HostedCaller, HostedOperation, HostedRequestId,
    HostedScopeError, HostedScopeService, ScopedEvidence, ScopedPolicyRelease, EXPORT_TAG,
};
use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedRepositoryIdentity, RetentionTerms, TransferChoices, TransferKind,
};

fn scope(team: u8, repo: u8) -> HostedScope {
    HostedScope::new(
        [team; 16],
        HostedRepositoryIdentity::new(
            [repo; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap(),
        [team.wrapping_add(8); 16],
        [repo.wrapping_add(8); 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

fn preview(scope: &HostedScope) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::WitnessSubmitter,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::Reviewer,
            HostedGrant::RetentionAdministrator,
            HostedGrant::AuditReader,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::WitnessEvidence,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 20,
        },
        [8; 48],
    )
    .unwrap()
}

fn enroll_alpha() -> (HostedScopeService, HostedScope, HostedCaller, HostedCaller) {
    let scope = scope(1, 2);
    let all = preview(&scope).requested_grants.clone();
    let admin = HostedCaller::enrolled(scope.team_id, [10; 16]);
    let client = HostedCaller::enrolled(scope.team_id, [11; 16]);
    let mut service = HostedScopeService::new();
    assert!(matches!(
        service
            .enroll(
                &HostedRequestId::new(b"enroll".to_vec()).unwrap(),
                preview(&scope),
                vec![
                    (admin.principal_id, all.clone()),
                    (client.principal_id, all)
                ],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    (service, scope, admin, client)
}

#[test]
fn hosted_scope_cross_team_denial_is_uniform() {
    let (service, alpha, _admin, client) = enroll_alpha();
    let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
    assert_eq!(
        service.read_policy(beta_caller, &alpha),
        HostOutcome::DenyScope
    );
    assert!(matches!(
        service.read_evidence(client, &alpha, b"missing").unwrap(),
        HostOutcome::Incomplete
    ));
}

#[test]
fn hosted_scope_retry_revocation_rechecks_export_grant() {
    let (mut service, alpha, _admin, client) = enroll_alpha();
    let item = ScopedEvidence {
        scope: alpha.clone(),
        class: EvidenceClass::AcceptedProofBytes,
        label: b"proof".to_vec(),
        digest: sha384(b"proof bytes"),
        bytes: b"proof bytes".to_vec(),
    };
    assert!(matches!(
        service
            .write_evidence(
                client,
                &alpha,
                &HostedRequestId::new(b"write".to_vec()).unwrap(),
                item,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let selection = ExportSelection {
        scope: alpha.clone(),
        labels: BTreeSet::from([b"proof".to_vec()]),
    };
    let created = service
        .create_export(
            client,
            &alpha,
            &HostedRequestId::new(b"export".to_vec()).unwrap(),
            selection,
        )
        .unwrap();
    let HostOutcome::Accepted(receipt) = created else {
        panic!("export must be accepted");
    };
    let mut job_id = [0u8; 16];
    job_id.copy_from_slice(
        &mutation_digest(
            HostedOperation::ExportEvidence,
            &alpha,
            &HostedRequestId::new(b"export".to_vec()).unwrap(),
            &encode_selection_payload(&ExportSelection {
                scope: alpha.clone(),
                labels: BTreeSet::from([b"proof".to_vec()]),
            })
            .unwrap(),
        )
        .unwrap()[..16],
    );
    assert!(matches!(
        service.retry_export(client, &alpha, job_id),
        HostOutcome::InertRetry(_)
    ));
    let admin = HostedCaller::enrolled(alpha.team_id, [10; 16]);
    assert!(matches!(
        service
            .revoke_grant(
                admin,
                &alpha,
                &HostedRequestId::new(b"revoke".to_vec()).unwrap(),
                client.principal_id,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert_eq!(
        service.retry_export(client, &alpha, job_id),
        HostOutcome::DenyScope
    );
    assert_eq!(
        service.download_export(client, &alpha, job_id),
        HostOutcome::DenyScope
    );
    assert_eq!(receipt.operation, HostedOperation::ExportEvidence);
}

#[test]
fn hosted_scope_export_encoding_and_digest_parity() {
    let (mut service, alpha, _admin, client) = enroll_alpha();
    let items = [
        ScopedEvidence {
            scope: alpha.clone(),
            class: EvidenceClass::AcceptedProofBytes,
            label: b"a-proof".to_vec(),
            digest: sha384(b"alpha proof bytes"),
            bytes: b"alpha proof bytes".to_vec(),
        },
        ScopedEvidence {
            scope: alpha.clone(),
            class: EvidenceClass::WitnessEvidence,
            label: b"b-witness".to_vec(),
            digest: sha384(b"beta witness payload"),
            bytes: b"beta witness payload".to_vec(),
        },
    ];
    for (idx, item) in items.iter().enumerate() {
        assert!(matches!(
            service
                .write_evidence(
                    client,
                    &alpha,
                    &HostedRequestId::new(format!("write-{idx}").into_bytes()).unwrap(),
                    item.clone(),
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
    }

    let selection = ExportSelection {
        scope: alpha.clone(),
        labels: BTreeSet::from([b"b-witness".to_vec(), b"a-proof".to_vec()]),
    };
    let HostOutcome::Accepted(receipt) = service
        .create_export(
            client,
            &alpha,
            &HostedRequestId::new(b"export-parity".to_vec()).unwrap(),
            selection,
        )
        .unwrap()
    else {
        panic!("export must be accepted");
    };
    let job_id = receipt.object_id.expect("export job id");
    let HostOutcome::Accepted(artifact) = service.download_export(client, &alpha, job_id) else {
        panic!("export download must succeed");
    };

    let mut expected = Vec::new();
    expected.extend_from_slice(EXPORT_TAG);
    put_n(&mut expected, items.len()).unwrap();
    for item in &items {
        put_b(&mut expected, &item.scope.encode_vec().unwrap()).unwrap();
        put_u64(&mut expected, item.class.code());
        put_b(&mut expected, &item.label).unwrap();
        put_b(&mut expected, &item.digest).unwrap();
        put_b(&mut expected, &item.bytes).unwrap();
    }
    assert_eq!(artifact, expected);

    let mut digest_input = Vec::new();
    digest_input.extend_from_slice(EXPORT_TAG);
    digest_input.extend_from_slice(&expected);
    let expected_digest = sha384(&digest_input);
    assert_eq!(receipt.object_digest, expected_digest);
    assert_eq!(sha384_parts(&[EXPORT_TAG, &expected]), expected_digest);
}

#[test]
fn hosted_scope_export_rejects_oversize_and_overflow_before_materialization() {
    let (mut service, alpha, _admin, client) = enroll_alpha();
    let payload = vec![0x5a; 14 * 1024 * 1024];
    let payload_digest = sha384(&payload);
    let mut labels = BTreeSet::new();
    for idx in 0..5u8 {
        let label = format!("chunk-{idx}").into_bytes();
        labels.insert(label.clone());
        assert!(matches!(
            service
                .write_evidence(
                    client,
                    &alpha,
                    &HostedRequestId::new(format!("write-oversize-{idx}").into_bytes()).unwrap(),
                    ScopedEvidence {
                        scope: alpha.clone(),
                        class: EvidenceClass::AcceptedProofBytes,
                        label,
                        digest: payload_digest,
                        bytes: payload.clone(),
                    },
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
    }

    let count_before = service.mutation_count(&alpha);
    let err = service
        .create_export(
            client,
            &alpha,
            &HostedRequestId::new(b"export-oversize".to_vec()).unwrap(),
            ExportSelection {
                scope: alpha.clone(),
                labels,
            },
        )
        .unwrap_err();
    assert_eq!(err, HostedScopeError::MalformedInput("export artifact"));
    assert_eq!(service.mutation_count(&alpha), count_before);

    let sample = ScopedEvidence {
        scope: alpha,
        class: EvidenceClass::AcceptedProofBytes,
        label: b"x".to_vec(),
        digest: [0u8; 48],
        bytes: Vec::new(),
    };
    assert_eq!(encoded_export_len(&[&sample], usize::MAX), None);
}

#[test]
fn hosted_scope_export_idempotency_retry_and_conflict_before_lookup() {
    let (mut service, alpha, admin, client) = enroll_alpha();
    assert!(matches!(
        service
            .write_evidence(
                client,
                &alpha,
                &HostedRequestId::new(b"write-1".to_vec()).unwrap(),
                ScopedEvidence {
                    scope: alpha.clone(),
                    class: EvidenceClass::AcceptedProofBytes,
                    label: b"proof-a".to_vec(),
                    digest: sha384(b"proof-a-bytes"),
                    bytes: b"proof-a-bytes".to_vec(),
                },
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let req_id = HostedRequestId::new(b"export-idempotent".to_vec()).unwrap();
    let selection_a = ExportSelection {
        scope: alpha.clone(),
        labels: BTreeSet::from([b"proof-a".to_vec()]),
    };
    let HostOutcome::Accepted(receipt) = service
        .create_export(client, &alpha, &req_id, selection_a.clone())
        .unwrap()
    else {
        panic!("initial export must be accepted");
    };
    let count_after_create = service.mutation_count(&alpha);

    // Exact retry returns InertRetry without incrementing mutation count.
    assert_eq!(
        service
            .create_export(client, &alpha, &req_id, selection_a.clone())
            .unwrap(),
        HostOutcome::InertRetry(receipt)
    );
    assert_eq!(service.mutation_count(&alpha), count_after_create);

    // Same request ID with different selection (even referencing missing evidence)
    // resolves as Conflict before evidence lookup.
    let selection_missing = ExportSelection {
        scope: alpha.clone(),
        labels: BTreeSet::from([b"missing-label".to_vec()]),
    };
    assert_eq!(
        service
            .create_export(client, &alpha, &req_id, selection_missing)
            .unwrap(),
        HostOutcome::Conflict
    );
    assert_eq!(service.mutation_count(&alpha), count_after_create);

    // Authorization still runs before idempotency replay.
    assert!(matches!(
        service
            .revoke_grant(
                admin,
                &alpha,
                &HostedRequestId::new(b"revoke-exporter".to_vec()).unwrap(),
                client.principal_id,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert_eq!(
        service
            .create_export(client, &alpha, &req_id, selection_a)
            .unwrap(),
        HostOutcome::DenyScope
    );
}

#[test]
fn publish_policy_refuses_different_release_at_u64_max_epoch() {
    let (mut service, alpha, _admin, client) = enroll_alpha();
    let active_bytes = b"policy-max-a".to_vec();
    let active_digest =
        pqvcs_server_proofs_change::change_proof::canonical_policy_digest(&active_bytes);
    let active_pin = HostedPolicyPin {
        policy_id: [40; 48],
        epoch: u64::MAX,
        digest: active_digest,
    };
    service.policies.entry(alpha.clone()).or_default().active = Some(active_pin);

    let next_bytes = b"policy-max-b".to_vec();
    let next = ScopedPolicyRelease {
        scope: alpha.clone(),
        team_id: alpha.team_id,
        repository: alpha.repository.repository_id,
        branch_or_target: alpha.target.clone(),
        policy_id: [40; 48],
        epoch: u64::MAX,
        version: u64::MAX,
        digest: pqvcs_server_proofs_change::change_proof::canonical_policy_digest(&next_bytes),
        predecessor_policy_digest: Some(active_digest),
        policy_bytes: next_bytes,
        signer_key_id: [7; 48],
        bytes: b"signed-max-b".to_vec(),
    };
    let outcome = service
        .publish_policy(
            client,
            &alpha,
            &HostedRequestId::new(b"publish-max-b".to_vec()).unwrap(),
            next,
        )
        .unwrap();
    assert_eq!(outcome, HostOutcome::Conflict);
    assert_eq!(service.active_policy_pin(&alpha), Some(active_pin));
    assert_eq!(service.policy_activation_count(&alpha), 0);
}

#[test]
fn hosted_scope_read_audit_empty_for_enrolled_scope() {
    let (service, alpha, admin, _client) = enroll_alpha();
    assert_eq!(
        service.read_audit(admin, &alpha),
        HostOutcome::Accepted(Vec::new())
    );
}

#[test]
fn hosted_scope_read_audit_isolates_tenants_and_preserves_order() {
    let (mut service, alpha, admin_a, client_a) = enroll_alpha();
    let alpha_repo2 = scope(1, 3);
    let beta = scope(2, 2);

    let alpha_repo2_grants = preview(&alpha_repo2).requested_grants.clone();
    assert!(matches!(
        service
            .enroll(
                &HostedRequestId::new(b"enroll-alpha-repo2".to_vec()).unwrap(),
                preview(&alpha_repo2),
                vec![
                    (admin_a.principal_id, alpha_repo2_grants.clone()),
                    (client_a.principal_id, alpha_repo2_grants),
                ],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let admin_b = HostedCaller::enrolled(beta.team_id, [20; 16]);
    let client_b = HostedCaller::enrolled(beta.team_id, [21; 16]);
    let beta_grants = preview(&beta).requested_grants.clone();
    assert!(matches!(
        service
            .enroll(
                &HostedRequestId::new(b"enroll-beta".to_vec()).unwrap(),
                preview(&beta),
                vec![
                    (admin_b.principal_id, beta_grants.clone()),
                    (client_b.principal_id, beta_grants),
                ],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let write = |svc: &mut HostedScopeService,
                 caller: HostedCaller,
                 sc: &HostedScope,
                 req: &[u8],
                 label: &[u8],
                 body: &[u8]| {
        let outcome = svc
            .write_evidence(
                caller,
                sc,
                &HostedRequestId::new(req.to_vec()).unwrap(),
                ScopedEvidence {
                    scope: sc.clone(),
                    class: EvidenceClass::AcceptedProofBytes,
                    label: label.to_vec(),
                    digest: sha384(body),
                    bytes: body.to_vec(),
                },
            )
            .unwrap();
        let HostOutcome::Accepted(receipt) = outcome else {
            panic!("expected accepted write");
        };
        receipt
    };

    let a1 = write(&mut service, client_a, &alpha, b"a-w1", b"p1", b"alpha-1");
    let b1 = write(&mut service, client_b, &beta, b"b-w1", b"p1", b"beta-1");
    let a2_repo2 = write(
        &mut service,
        client_a,
        &alpha_repo2,
        b"a2-w1",
        b"p1",
        b"alpha-repo2-1",
    );
    let HostOutcome::Accepted(a_export) = service
        .create_export(
            client_a,
            &alpha,
            &HostedRequestId::new(b"a-exp1".to_vec()).unwrap(),
            ExportSelection {
                scope: alpha.clone(),
                labels: BTreeSet::from([b"p1".to_vec()]),
            },
        )
        .unwrap()
    else {
        panic!("expected accepted export");
    };
    let b2 = write(&mut service, client_b, &beta, b"b-w2", b"p2", b"beta-2");
    let HostOutcome::Accepted(a_retention) = service
        .change_retention(
            admin_a,
            &alpha,
            &HostedRequestId::new(b"a-ret1".to_vec()).unwrap(),
            1,
            RetentionTerms {
                retention_ms: 200,
                cancellation_export_ms: 40,
            },
        )
        .unwrap()
    else {
        panic!("expected accepted retention change");
    };

    let HostOutcome::Accepted(alpha_events) = service.read_audit(admin_a, &alpha) else {
        panic!("alpha admin must read alpha audit");
    };
    assert_eq!(
        alpha_events,
        vec![
            HostedAuditEvent {
                scope: alpha.clone(),
                actor: client_a.principal_id,
                operation: HostedOperation::WriteEvidence,
                object_digest: a1.object_digest,
                revision: a1.revision,
                result: "host-accepted",
            },
            HostedAuditEvent {
                scope: alpha.clone(),
                actor: client_a.principal_id,
                operation: HostedOperation::ExportEvidence,
                object_digest: a_export.object_digest,
                revision: a_export.revision,
                result: "host-accepted",
            },
            HostedAuditEvent {
                scope: alpha.clone(),
                actor: admin_a.principal_id,
                operation: HostedOperation::ChangeRetention,
                object_digest: a_retention.object_digest,
                revision: a_retention.revision,
                result: "host-accepted",
            },
        ]
    );

    let HostOutcome::Accepted(alpha_repo2_events) = service.read_audit(admin_a, &alpha_repo2)
    else {
        panic!("alpha admin must read alpha_repo2 audit");
    };
    assert_eq!(
        alpha_repo2_events,
        vec![HostedAuditEvent {
            scope: alpha_repo2.clone(),
            actor: client_a.principal_id,
            operation: HostedOperation::WriteEvidence,
            object_digest: a2_repo2.object_digest,
            revision: a2_repo2.revision,
            result: "host-accepted",
        }]
    );

    let HostOutcome::Accepted(beta_events) = service.read_audit(admin_b, &beta) else {
        panic!("beta admin must read beta audit");
    };
    assert_eq!(
        beta_events,
        vec![
            HostedAuditEvent {
                scope: beta.clone(),
                actor: client_b.principal_id,
                operation: HostedOperation::WriteEvidence,
                object_digest: b1.object_digest,
                revision: b1.revision,
                result: "host-accepted",
            },
            HostedAuditEvent {
                scope: beta.clone(),
                actor: client_b.principal_id,
                operation: HostedOperation::WriteEvidence,
                object_digest: b2.object_digest,
                revision: b2.revision,
                result: "host-accepted",
            },
        ]
    );
}

#[test]
fn hosted_scope_read_audit_denies_cross_team_unauthorized_and_unenrolled() {
    let (mut service, alpha, admin, client) = enroll_alpha();
    let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
    let unenrolled_scope = scope(9, 9);

    assert_eq!(
        service.read_audit(beta_caller, &alpha),
        HostOutcome::DenyScope
    );
    assert_eq!(
        service.read_audit(admin, &unenrolled_scope),
        HostOutcome::DenyScope
    );

    assert!(matches!(
        service
            .revoke_grant(
                admin,
                &alpha,
                &HostedRequestId::new(b"revoke-audit-reader".to_vec()).unwrap(),
                client.principal_id,
                HostedGrant::AuditReader,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert_eq!(service.read_audit(client, &alpha), HostOutcome::DenyScope);
}

#[test]
fn hosted_scope_audit_ignores_retry_conflict_and_denied_calls() {
    let (mut service, alpha, admin, client) = enroll_alpha();
    let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
    let req = HostedRequestId::new(b"write-1".to_vec()).unwrap();
    let item = ScopedEvidence {
        scope: alpha.clone(),
        class: EvidenceClass::AcceptedProofBytes,
        label: b"proof".to_vec(),
        digest: sha384(b"proof-v1"),
        bytes: b"proof-v1".to_vec(),
    };

    assert!(matches!(
        service
            .write_evidence(client, &alpha, &req, item.clone())
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        service.write_evidence(client, &alpha, &req, item).unwrap(),
        HostOutcome::InertRetry(_)
    ));
    let conflicting_item = ScopedEvidence {
        scope: alpha.clone(),
        class: EvidenceClass::AcceptedProofBytes,
        label: b"proof".to_vec(),
        digest: sha384(b"proof-v2"),
        bytes: b"proof-v2".to_vec(),
    };
    assert_eq!(
        service
            .write_evidence(client, &alpha, &req, conflicting_item.clone())
            .unwrap(),
        HostOutcome::Conflict
    );
    assert_eq!(
        service
            .write_evidence(
                beta_caller,
                &alpha,
                &HostedRequestId::new(b"denied-write".to_vec()).unwrap(),
                conflicting_item,
            )
            .unwrap(),
        HostOutcome::DenyScope
    );

    let HostOutcome::Accepted(events) = service.read_audit(admin, &alpha) else {
        panic!("admin must read alpha audit");
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation, HostedOperation::WriteEvidence);
}
