//! Offline ML-DSA-87 commercial license verification, admission boundary
//! enforcement, enterprise daemon gating, and `pqvcs-appliance license-status`
//! inspection tests.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedAdmissionRequest, ScopedServiceAdmission,
    SignedRevisionInputs,
};
use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, register_repository,
    revoke_user_credential, sign_es256_jwt, BootstrapOptions, OidcConfig, OidcGroupBinding,
    RegisterRepoOptions,
};
use pqvcs_hosted_service::daemon_backup::BACKUP_DAEMON_KIND;
use pqvcs_hosted_service::daemon_config::DaemonConfig;
use pqvcs_hosted_service::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use pqvcs_hosted_service::daemon_witness::WITNESS_DAEMON_KIND;
use pqvcs_hosted_service::license::{
    inspect_license_file, is_pinned_vendor_issuer_key, load_and_verify_license,
    load_and_verify_pinned_license, pinned_vendor_issuer_keys, ApplianceLicensePayload,
    EnterpriseEntitlement, LicenseError, LicenseGate, LicenseInspectionReport, LicenseStatus,
    LicenseTier, SignedApplianceLicense, VerifiedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_ops::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

const BUILD: [u8; 48] = [5; 48];
const TENANT: [u8; 16] = [9; 16];
const OPERATOR: [u8; 16] = [12; 16];

fn random_hex8() -> String {
    let mut buf = [0u8; 8];
    SystemRandom::new().fill(&mut buf).expect("rng");
    hex::encode(buf)
}

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", random_hex8()));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn sample_payload(entitlements: BTreeSet<EnterpriseEntitlement>) -> ApplianceLicensePayload {
    ApplianceLicensePayload {
        tenant_id: TENANT,
        tier: LicenseTier::Enterprise,
        max_seats: 100,
        max_repos: 50,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 7 * 24 * 60 * 60 * 1000,
        entitlements,
        extra_quotas: std::collections::BTreeMap::new(),
    }
}

fn scope() -> HostedScope {
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

fn admission_fixture() -> (
    SignedRevisionInputs,
    FixtureControlDomain,
    HostedScope,
    HostedScopeService,
) {
    let scope = scope();
    let terms = ExternalTermsV1 {
        tenant_id: TENANT,
        environment: b"production".to_vec(),
        cohort: b"self-hosted-single-tenant".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 1_700_000_000_000,
        effective_end_ms: 2_200_000_000_000,
        allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"customer-dc".to_vec()],
        custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    };
    let digest = terms.digest().unwrap();
    let g1 = |seed: u8| G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: digest,
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    };
    let approval = ExternalApprovalV1 {
        tenant_id: TENANT,
        revision: 1,
        terms_digest: digest,
        founder: g1(1),
        operations: g1(2),
        legal: g1(3),
        tenant_consent: TenantConsent {
            tenant_id: TENANT,
            revision: 1,
            accepted_at_ms: 1_700_000_000_010,
            accepted_terms_digest: digest,
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: digest,
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 2_200_000_000_000,
        revoked_at_ms: None,
    };
    let terms_bytes = terms.encode_vec().unwrap();
    let approval_bytes = approval.encode_vec().unwrap();
    let inputs = SignedRevisionInputs::decode(&terms_bytes, &approval_bytes).unwrap();
    let domain = FixtureControlDomain::new([42; 16]).unwrap();

    let all_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]);
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        all_grants.clone(),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::WitnessEvidence,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap();
    let mut service = HostedScopeService::new();
    let outcome = service
        .enroll(
            &HostedRequestId::new(b"enroll-license-test".to_vec()).unwrap(),
            preview,
            vec![(OPERATOR, all_grants)],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));

    (inputs, domain, scope, service)
}

fn make_request<'a>(
    inputs: &SignedRevisionInputs,
    domain: FixtureControlDomain,
    scope: &'a HostedScope,
    revoked: &'a BTreeSet<[u8; 48]>,
    operation: HostedOperation,
    time_ms: u64,
) -> ScopedAdmissionRequest<'a> {
    ScopedAdmissionRequest {
        credential: ControlCredential::IsolatedFixture(domain),
        caller: HostedCaller::enrolled(scope.team_id, OPERATOR),
        scope,
        operation,
        tenant_id: TENANT,
        terms_revision: inputs.revision(),
        terms_digest: Some(inputs.terms_digest()),
        build_digest: Some(BUILD),
        trusted_time: Some(TimeIntervalMs::new(time_ms, time_ms).unwrap()),
        revoked_signer_keys: revoked,
    }
}

#[test]
fn offline_mldsa87_license_sign_verify_and_tamper_detection() {
    let issuer = ml_dsa_keypair();
    let other_issuer = ml_dsa_keypair();
    let payload = sample_payload(EnterpriseEntitlement::all_set());

    let signed = SignedApplianceLicense::sign(payload.clone(), &issuer).expect("sign license");
    let text = signed.encode_text().expect("encode text");
    let decoded = SignedApplianceLicense::decode_text(&text).expect("decode text");
    assert_eq!(decoded, signed);

    let verified = decoded
        .verify(issuer.public())
        .expect("verify with matching ML-DSA-87 issuer key");
    assert_eq!(verified.payload(), &payload);

    // Wrong issuer key must fail closed.
    assert_eq!(
        decoded.verify(other_issuer.public()),
        Err(LicenseError::IssuerKeyMismatch)
    );

    // Tampered payload field must fail ML-DSA-87 signature verification.
    let mut tampered = decoded.clone();
    tampered.payload.max_seats = 9999;
    assert_eq!(
        tampered.verify(issuer.public()),
        Err(LicenseError::InvalidSignature)
    );

    // Tampered signature byte must fail verification.
    let mut bad_sig = decoded.clone();
    bad_sig.signature[0] ^= 0xff;
    assert_eq!(
        bad_sig.verify(issuer.public()),
        Err(LicenseError::InvalidSignature)
    );

    // Non-ML-DSA-87 composite key must be rejected.
    let composite = KeyPair::generate_exportable(Profile::Default)
        .expect("composite keygen")
        .0;
    assert_eq!(
        SignedApplianceLicense::sign(payload, &composite),
        Err(LicenseError::UnsupportedAlgorithm)
    );
}

#[test]
fn license_temporal_status_and_grace_window_boundaries() {
    let issuer = ml_dsa_keypair();
    let payload = sample_payload(EnterpriseEntitlement::all_set());
    let grace_end = payload.grace_ends_at_ms();
    let verified = SignedApplianceLicense::sign(payload.clone(), &issuer)
        .unwrap()
        .verify(issuer.public())
        .unwrap();

    assert_eq!(
        verified.status_at(payload.issued_at_ms - 1),
        LicenseStatus::NotYetValid
    );
    assert_eq!(
        verified.status_at(payload.issued_at_ms),
        LicenseStatus::Active
    );
    assert_eq!(
        verified.status_at(payload.expires_at_ms),
        LicenseStatus::Active
    );
    assert_eq!(
        verified.status_at(payload.expires_at_ms + 1),
        LicenseStatus::InGracePeriod {
            grace_ends_at_ms: grace_end
        }
    );
    assert_eq!(
        verified.status_at(grace_end),
        LicenseStatus::InGracePeriod {
            grace_ends_at_ms: grace_end
        }
    );
    assert_eq!(
        verified.status_at(grace_end + 1),
        LicenseStatus::Expired {
            grace_ends_at_ms: grace_end
        }
    );
}

#[test]
fn admission_enforces_license_on_writes_and_keeps_export_and_audit_permanently_unlocked() {
    let (inputs, domain, scope, service) = admission_fixture();
    let revoked = BTreeSet::new();
    let issuer = ml_dsa_keypair();
    let payload = sample_payload(EnterpriseEntitlement::all_set());
    let active_time = payload.issued_at_ms + 1_000;
    let grace_time = payload.expires_at_ms + 1_000;
    let expired_time = payload.grace_ends_at_ms() + 1_000;

    let verified = SignedApplianceLicense::sign(payload, &issuer)
        .unwrap()
        .verify(issuer.public())
        .unwrap();
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain)
        .with_license_gate(LicenseGate::verified(verified));

    // Active license unlocks enterprise write operations.
    for write_op in [
        HostedOperation::PublishPolicy,
        HostedOperation::SubmitWitness,
        HostedOperation::WriteEvidence,
        HostedOperation::ChangeRetention,
    ] {
        let req = make_request(&inputs, domain, &scope, &revoked, write_op, active_time);
        let admitted = admission.admit_scoped_operation(&service, req, || 42u8);
        assert!(
            admitted.is_ok(),
            "active license should unlock {write_op:?}"
        );
    }

    // Grace period still unlocks enterprise writes.
    let grace_req = make_request(
        &inputs,
        domain,
        &scope,
        &revoked,
        HostedOperation::PublishPolicy,
        grace_time,
    );
    assert!(admission
        .admit_scoped_operation(&service, grace_req, || 1u8)
        .is_ok());

    // Past grace period: enterprise writes fail closed before payload closure runs.
    for write_op in [
        HostedOperation::PublishPolicy,
        HostedOperation::SubmitWitness,
        HostedOperation::WriteEvidence,
        HostedOperation::ChangeRetention,
    ] {
        let mut payload_called = false;
        let req = make_request(&inputs, domain, &scope, &revoked, write_op, expired_time);
        let err = admission
            .admit_scoped_operation(&service, req, || {
                payload_called = true;
                1u8
            })
            .expect_err("expired license past grace must fail closed on enterprise writes");
        assert!(!payload_called, "payload must never run on license denial");
        assert_eq!(err.code(), "ERR_LICENSE_EXPIRED");
        assert!(err.to_string().contains("pqvcs-appliance export"));
    }

    // Past grace period: export and read-only audit/evidence/policy remain permanently unlocked!
    for read_op in [
        HostedOperation::ExportEvidence,
        HostedOperation::ReadAudit,
        HostedOperation::ReadEvidence,
        HostedOperation::ReadPolicy,
    ] {
        let req = make_request(&inputs, domain, &scope, &revoked, read_op, expired_time);
        let admitted = admission.admit_scoped_operation(&service, req, || 7u8);
        assert!(
            admitted.is_ok(),
            "{read_op:?} must remain permanently unlocked after expiry"
        );
    }

    // Missing or tampered license: writes fail closed, export & read-only audit remain unlocked!
    for (gate, expected_code) in [
        (LicenseGate::missing(), "ERR_LICENSE_MISSING"),
        (
            LicenseGate::invalid(LicenseError::InvalidSignature),
            "ERR_LICENSE_INVALID_SIGNATURE",
        ),
    ] {
        let gated = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain)
            .with_license_gate(gate);

        let write_req = make_request(
            &inputs,
            domain,
            &scope,
            &revoked,
            HostedOperation::PublishPolicy,
            active_time,
        );
        let err = gated
            .admit_scoped_operation(&service, write_req, || 1u8)
            .expect_err("missing/tampered license must block enterprise writes");
        assert_eq!(err.code(), expected_code);

        let export_req = make_request(
            &inputs,
            domain,
            &scope,
            &revoked,
            HostedOperation::ExportEvidence,
            active_time,
        );
        assert!(gated
            .admit_scoped_operation(&service, export_req, || 1u8)
            .is_ok());

        let audit_req = make_request(
            &inputs,
            domain,
            &scope,
            &revoked,
            HostedOperation::ReadAudit,
            active_time,
        );
        assert!(gated
            .admit_scoped_operation(&service, audit_req, || 1u8)
            .is_ok());
    }
}

#[test]
fn daemons_fail_closed_when_appliance_license_missing_tampered_unentitled_or_expired() {
    let dir = temp_dir("pqvcs-license-daemon-test");
    let opts = BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    };
    let out = bootstrap_appliance(&opts).expect("bootstrap appliance");

    // Valid pilot license unlocks all daemons.
    let w1 = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect("witness-1 should load with valid pilot license");
    assert!(w1.license.is_some());
    assert!(DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND).is_ok());
    assert!(DaemonConfig::load(&out.telemetry_config, TELEMETRY_DAEMON_KIND).is_ok());

    // Tampered license file causes daemons to fail closed.
    let orig_license = fs::read_to_string(&out.license_file).expect("read license.txt");
    let tampered = orig_license.replace("max_seats = 25", "max_seats = 999");
    fs::write(&out.license_file, &tampered).expect("write tampered license");
    let err = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect_err("tampered license must reject witness daemon");
    assert_eq!(err.code(), "ERR_LICENSE_INVALID_SIGNATURE");

    // Restore valid license and verify expiration past grace fails closed via check_time_ms.
    fs::write(&out.license_file, &orig_license).expect("restore license");
    let verified: VerifiedApplianceLicense =
        load_and_verify_license(&out.license_file, &out.license_issuer_public_key)
            .expect("verify restored license");
    let past_grace = verified.payload().grace_ends_at_ms() + 1_000;
    let orig_backup_conf = fs::read_to_string(&out.backup_config).expect("read backup.conf");
    let expired_backup_conf = format!("{orig_backup_conf}license.check_time_ms = {past_grace}\n");
    fs::write(&out.backup_config, expired_backup_conf).expect("write expired check_time");
    let err = DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND)
        .expect_err("expired license past grace must reject backup daemon");
    assert_eq!(err.code(), "ERR_LICENSE_EXPIRED");
    fs::write(&out.backup_config, orig_backup_conf).expect("restore backup.conf");

    // License without MultiWitnessOrchestration rejects witness-operator but unlocks backup-custody.
    let issuer = ml_dsa_keypair();
    let pub_bytes = PublicKeyFile {
        key: issuer.public().clone(),
    }
    .encode()
    .expect("encode issuer pub");
    fs::write(&out.license_issuer_public_key, pub_bytes).expect("write issuer pub");
    let mut partial_payload = verified.payload().clone();
    partial_payload.entitlements = BTreeSet::from([EnterpriseEntitlement::BackupCustodyDaemons]);
    let partial_license = SignedApplianceLicense::sign(partial_payload, &issuer)
        .unwrap()
        .encode_text()
        .unwrap();
    fs::write(&out.license_file, partial_license).expect("write partial license");

    let err = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect_err("witness daemon must require MultiWitnessOrchestration");
    assert_eq!(err.code(), "ERR_LICENSE_ENTITLEMENT_MISSING");
    assert!(DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND).is_ok());

    // Removing license.file from daemon config in self-hosted-single-tenant mode fails closed.
    let orig_tel_conf = fs::read_to_string(&out.telemetry_config).expect("read telemetry.conf");
    let no_license_conf: String = orig_tel_conf
        .lines()
        .filter(|line| !line.starts_with("license."))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&out.telemetry_config, no_license_conf)
        .expect("write telemetry.conf without license");
    let err = DaemonConfig::load(&out.telemetry_config, TELEMETRY_DAEMON_KIND)
        .expect_err("missing license in self-hosted mode must fail closed");
    assert_eq!(err.code(), "ERR_LICENSE_MISSING");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn license_status_inspection_reports_active_grace_expired_and_tampered() {
    let dir = temp_dir("pqvcs-license-inspect-test");
    let issuer = ml_dsa_keypair();
    let payload = sample_payload(EnterpriseEntitlement::all_set());
    let signed = SignedApplianceLicense::sign(payload.clone(), &issuer).unwrap();

    let lic_path = dir.join("license.txt");
    let pub_path = dir.join("license-issuer.pub");
    fs::write(&lic_path, signed.encode_text().unwrap()).unwrap();
    fs::write(
        &pub_path,
        PublicKeyFile {
            key: issuer.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    // Active report
    let active: LicenseInspectionReport =
        inspect_license_file(&lic_path, &pub_path, payload.issued_at_ms + 1_000);
    assert!(active.signature_valid);
    assert_eq!(active.status, "active");
    assert!(active.enterprise_writes_unlocked);
    assert_eq!(active.entitlements.len(), 5);
    assert!(active.render_text().contains("permanently unlocked"));
    assert_eq!(active.to_json()["status"], "active");

    // Grace period report
    let grace = inspect_license_file(&lic_path, &pub_path, payload.expires_at_ms + 1_000);
    assert!(grace.signature_valid);
    assert_eq!(grace.status, "grace-period");
    assert!(grace.enterprise_writes_unlocked);
    assert!(grace.diagnostic.is_some());

    // Expired report
    let expired = inspect_license_file(&lic_path, &pub_path, payload.grace_ends_at_ms() + 1_000);
    assert!(expired.signature_valid);
    assert_eq!(expired.status, "expired");
    assert!(!expired.enterprise_writes_unlocked);
    assert!(expired.entitlements.is_empty());
    assert!(expired.render_text().contains("Renewal instructions"));

    // Tampered report
    let tampered_text = fs::read_to_string(&lic_path)
        .unwrap()
        .replace("max_repos = 50", "max_repos = 500");
    fs::write(&lic_path, tampered_text).unwrap();
    let tampered = inspect_license_file(&lic_path, &pub_path, payload.issued_at_ms + 1_000);
    assert!(!tampered.signature_valid);
    assert_eq!(tampered.status, "ERR_LICENSE_INVALID_SIGNATURE");
    assert!(!tampered.enterprise_writes_unlocked);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bootstrap_rejects_omitted_license_unless_local_evaluation_pilot_is_explicit() {
    let dir = temp_dir("pqvcs-bootstrap-no-pilot-flag");
    let err = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    })
    .expect_err("production bootstrap without --license-file must fail closed");
    assert!(
        err.contains("ERR_LICENSE_MISSING"),
        "expected ERR_LICENSE_MISSING, got: {err}"
    );
    assert!(err.contains("--local-evaluation-pilot"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pinned_vendor_root_verification_rejects_unpinned_self_signed_keys() {
    let dir = temp_dir("pqvcs-pinned-vendor-root-test");
    let local_issuer = ml_dsa_keypair();
    let test_root = ml_dsa_keypair();
    assert!(!is_pinned_vendor_issuer_key(local_issuer.public()));
    assert!(!pinned_vendor_issuer_keys().is_empty());

    let payload = sample_payload(EnterpriseEntitlement::all_set());
    let local_signed = SignedApplianceLicense::sign(payload.clone(), &local_issuer).unwrap();
    let root_signed = SignedApplianceLicense::sign(payload, &test_root).unwrap();

    let local_lic = dir.join("local-license.txt");
    let local_pub = dir.join("local-issuer.pub");
    let root_lic = dir.join("root-license.txt");
    let root_pub = dir.join("root-issuer.pub");
    fs::write(&local_lic, local_signed.encode_text().unwrap()).unwrap();
    fs::write(
        &local_pub,
        PublicKeyFile {
            key: local_issuer.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    fs::write(&root_lic, root_signed.encode_text().unwrap()).unwrap();
    fs::write(
        &root_pub,
        PublicKeyFile {
            key: test_root.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    // Production compiled-in vendor root rejects self-signed local keys.
    assert_eq!(
        LicenseGate::load_from_files_pinned(&local_lic, Some(&local_pub)),
        LicenseGate::Invalid(LicenseError::IssuerKeyMismatch)
    );
    assert_eq!(
        LicenseGate::load_from_files_pinned(&local_lic, None),
        LicenseGate::Invalid(LicenseError::IssuerKeyMismatch)
    );

    // Explicit pinned root set accepts matching key and rejects non-matching key.
    let pinned_set = vec![test_root.public().clone()];
    assert!(load_and_verify_pinned_license(&root_lic, Some(&root_pub), &pinned_set).is_ok());
    assert!(load_and_verify_pinned_license(&root_lic, None, &pinned_set).is_ok());
    assert_eq!(
        load_and_verify_pinned_license(&local_lic, Some(&local_pub), &pinned_set),
        Err(LicenseError::IssuerKeyMismatch)
    );
    assert_eq!(
        LicenseGate::load_from_files_with_roots(&local_lic, Some(&local_pub), &pinned_set),
        LicenseGate::Invalid(LicenseError::IssuerKeyMismatch)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_quota_enforcement_for_max_repos_max_seats_and_license_status_usage() {
    use pqvcs_hosted_service::appliance::OidcExchangeServer;
    use pqvcs_kernel::crypto::SecretKey;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = temp_dir("pqvcs-quota-enforcement-test");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap local evaluation pilot");

    // Re-sign the appliance license with tight quotas: max_repos = 2, max_seats = 1.
    let issuer_sec_text =
        fs::read_to_string(dir.join("keys").join("license-issuer.key")).expect("read issuer key");
    let (_sec, issuer_pair) =
        SecretKey::from_text_with_key_pair(&issuer_sec_text).expect("parse issuer key");
    let tenant_id = out.scope.team_id;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let write_quota_license = |max_seats: u64, max_repos: u64| {
        let payload = ApplianceLicensePayload {
            tenant_id,
            tier: LicenseTier::Enterprise,
            max_seats,
            max_repos,
            issued_at_ms: now_ms.saturating_sub(60_000),
            expires_at_ms: now_ms.saturating_add(3_600_000),
            grace_window_ms: 60_000,
            entitlements: EnterpriseEntitlement::all_set(),
            extra_quotas: std::collections::BTreeMap::new(),
        };
        let text = SignedApplianceLicense::sign(payload, &issuer_pair)
            .expect("sign quota license")
            .encode_text()
            .expect("encode quota license");
        fs::write(&out.license_file, text).expect("write quota license");
    };
    write_quota_license(1, 2);

    // 1. Repository quota: bootstrap already registered 1 repo; adding a 2nd succeeds, 3rd fails with ERR_LICENSE_QUOTA_EXCEEDED.
    register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms,
            ..RegisterRepoOptions::default()
        },
    )
    .expect("2nd repository within max_repos=2 should succeed");

    let repo_err = register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms,
            ..RegisterRepoOptions::default()
        },
    )
    .expect_err("3rd repository must fail with ERR_LICENSE_QUOTA_EXCEEDED");
    assert!(
        repo_err.contains("ERR_LICENSE_QUOTA_EXCEEDED"),
        "expected ERR_LICENSE_QUOTA_EXCEEDED, got: {repo_err}"
    );

    // Increasing max_repos capacity unlocks registration.
    write_quota_license(1, 3);
    register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms,
            ..RegisterRepoOptions::default()
        },
    )
    .expect("3rd repository should succeed after max_repos increases to 3");

    // 2. OIDC seat quota (max_seats = 1): Alice succeeds, Alice refresh succeeds, Bob fails, revoking Alice lets Bob succeed.
    let idp_key = generate_es256_signing_key().expect("es256 key");
    let make_jwt = |sub: &str| {
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": sub,
            "email": sub,
            "groups": ["engineering"],
            "iat": now_secs.saturating_sub(10),
            "exp": now_secs + 3600,
        });
        sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt")
    };
    let (alice_jwt, jwk) = make_jwt("alice@example.com");
    let (bob_jwt, _) = make_jwt("bob@example.com");

    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.com".to_owned(),
            audience: "ordinality-appliance".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 600,
            jwks: vec![jwk],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
            group_bindings: vec![OidcGroupBinding {
                group: "engineering".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms,
    )
    .expect("configure_oidc");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");

    let post_exchange = |jwt: &str| -> (u16, Value) {
        let body = json!({"id_token": jwt}).to_string();
        let raw = format!(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca_der.clone()))
            .expect("add CA");
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let sni = rustls::pki_types::ServerName::try_from("appliance.ordinality.local".to_owned())
            .expect("SNI");
        let conn = rustls::ClientConnection::new(Arc::new(cfg), sni).expect("client conn");
        let tcp = TcpStream::connect(handle.addr()).expect("connect");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(raw.as_bytes()).expect("write");
        tls.flush().expect("flush");
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let text = String::from_utf8(resp).expect("utf8");
        let (head, body_text) = text.split_once("\r\n\r\n").expect("HTTP sep");
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("status");
        (status, serde_json::from_str(body_text).expect("json"))
    };

    // Alice takes seat 1/1.
    let (status, _) = post_exchange(&alice_jwt);
    assert_eq!(status, 200, "first OIDC seat should succeed");

    // Existing active seat (Alice) can refresh her short-lived certificate at capacity.
    let (status, _) = post_exchange(&alice_jwt);
    assert_eq!(
        status, 200,
        "existing active OIDC user must be able to refresh certificate at capacity"
    );

    // New subject (Bob) is rejected with 403 + ERR_LICENSE_QUOTA_EXCEEDED.
    let (status, body) = post_exchange(&bob_jwt);
    assert_eq!(status, 403, "new subject over max_seats must be rejected");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("ERR_LICENSE_QUOTA_EXCEEDED"),
        "expected ERR_LICENSE_QUOTA_EXCEEDED, got: {body}"
    );

    // 3. license-status reports active seats (1/1) and active repos (3/3) in both text and JSON.
    let report = inspect_license_file(&out.license_file, &out.license_issuer_public_key, now_ms);
    assert_eq!(report.active_seats, Some(1));
    assert_eq!(report.max_seats, Some(1));
    assert_eq!(report.active_repos, Some(3));
    assert_eq!(report.max_repos, Some(3));
    let text = report.render_text();
    assert!(text.contains("Seats usage:                1/1"), "{text}");
    assert!(text.contains("Repositories usage:         3/3"), "{text}");
    let json_report = report.to_json();
    assert_eq!(json_report["activeSeats"], 1);
    assert_eq!(json_report["maxSeats"], 1);
    assert_eq!(json_report["activeRepos"], 3);
    assert_eq!(json_report["maxRepos"], 3);

    // 4. Revoking Alice immediately frees her seat so Bob can log in.
    revoke_user_credential(&dir, "alice@example.com", now_ms).expect("revoke Alice");
    let after_revoke =
        inspect_license_file(&out.license_file, &out.license_issuer_public_key, now_ms);
    assert_eq!(after_revoke.active_seats, Some(0));

    let (status, body) = post_exchange(&bob_jwt);
    assert_eq!(
        status, 200,
        "new subject should succeed after revoke frees a seat: {body}"
    );

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
