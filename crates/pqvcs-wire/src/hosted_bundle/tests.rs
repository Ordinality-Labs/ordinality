use super::{
    BTreeSet, EnrollmentBundlePayload, EvidenceClass, HostedBundleError, HostedGrant,
    HostedRepositoryIdentity, RetentionTerms, SignedEnrollmentBundle, TransferChoices,
    TransferKind,
};

fn sample_bundle() -> SignedEnrollmentBundle {
    SignedEnrollmentBundle {
        payload: EnrollmentBundlePayload {
            team_id: [1; 16],
            repository_id: Some([2; 16]),
            authority_journal_id: [3; 16],
            target_log_id: [4; 16],
            target: b"refs/heads/main".to_vec(),
            trusted_policy_publisher: [5; 48],
            publisher_public_key: vec![0xaa; 64],
            witness_roster_digest: [6; 48],
            requested_grants: BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::EvidenceWriter,
            ]),
            transfer_choices: TransferChoices::none()
                .with(TransferKind::PolicyDistribution)
                .with(TransferKind::EvidenceRetention),
            selected_evidence: BTreeSet::from([
                EvidenceClass::PolicyReleases,
                EvidenceClass::AcceptedProofBytes,
            ]),
            retention_terms: RetentionTerms {
                retention_ms: 86_400_000,
                cancellation_export_ms: 3_600_000,
            },
            endpoint: "127.0.0.1:8443".to_owned(),
            service_identity: "appliance.ordinality.local".to_owned(),
            ca_cert_der: vec![0x30, 0x82, 0x01, 0x0a],
            service_leaf_digest: [7; 48],
        },
        signature_algorithm: b"pqvcs-sig-composite-v1".to_vec(),
        signature: vec![0xbb; 96],
    }
}

#[test]
fn bundle_round_trips_text_and_canonical_bytes() {
    let bundle = sample_bundle();
    let text = bundle.encode_text().unwrap();
    let decoded = SignedEnrollmentBundle::decode_text(&text).unwrap();
    assert_eq!(bundle, decoded);
    assert_eq!(
        bundle.payload.canonical_bytes().unwrap(),
        decoded.payload.canonical_bytes().unwrap()
    );
}

#[test]
fn bundle_to_preview_checks_optional_repository_id() {
    let bundle = sample_bundle();
    let matching = HostedRepositoryIdentity::new(
        [2; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-default-v1".to_vec(),
    )
    .unwrap();
    let preview = bundle.payload.to_preview(matching).unwrap();
    assert_eq!(preview.scope.team_id, [1; 16]);
    assert_eq!(preview.trusted_policy_publisher, [5; 48]);

    let wrong = HostedRepositoryIdentity::new(
        [9; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-default-v1".to_vec(),
    )
    .unwrap();
    assert!(bundle.payload.to_preview(wrong).is_err());
}

#[test]
fn bundle_rejects_unknown_keys_and_accepts_omitted_repository() {
    let mut bundle = sample_bundle();
    let text = bundle.encode_text().unwrap();
    let with_unknown = format!("{text}injected_unauthenticated = malicious\n");
    assert_eq!(
        SignedEnrollmentBundle::decode_text(&with_unknown).unwrap_err(),
        HostedBundleError::Malformed("unknown bundle key")
    );

    bundle.payload.repository_id = None;
    let no_repo_text = bundle.encode_text().unwrap();
    assert!(!no_repo_text.contains("repository ="));
    let decoded = SignedEnrollmentBundle::decode_text(&no_repo_text).unwrap();
    assert_eq!(decoded, bundle);
    assert_eq!(decoded.payload.repository_id, None);
}
