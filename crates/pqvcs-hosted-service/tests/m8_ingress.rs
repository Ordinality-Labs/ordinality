//! M8-2.3 encrypted intake and fail-closed production dispatch tests.
//!
//! All credentials, certificates, terms, approvals and scopes in this suite are
//! synthetic local-only fixtures. External G1 remains closed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_hosted_net::tls::{
    cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsPhase, TlsServiceConfig, TlsTrust,
    TLS13_PROTOCOL,
};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireScope,
    HostedTransport, PeerCredential, PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedServiceAdmission, SignedRevisionInputs,
};
use pqvcs_hosted_service::ingress::{
    route_operation, DynamicIngressContext, EncryptedIntakeListener, IdentityBoundNonceGuard,
    IngressContextProvider, IngressError, IngressEvaluationSnapshot, IngressEvaluationView,
    PayloadScopeError, PayloadScopeExtractor, ProductionDispatcher, DENY_SCOPE_OUTCOME,
};
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, OperationRequest, TransactionCoordinator,
    TransactionCoverage, TransactionDisposition, TransactionFailure,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_server_core::storage::{FenceToken, StoragePath};
use pqvcs_server_core::time::TimeIntervalMs;

const BUILD: [u8; 48] = [0xBB; 48];
const TENANT: [u8; 16] = [0xAA; 16];

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

fn principal_id(identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-principal/v1\0".to_vec();
    preimage.extend_from_slice(identity.as_bytes());
    let d = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn wire_scope(team: u8, repo: u8, target: &str) -> WireScope {
    WireScope::new([team; 16], [repo; 16], [0x33; 16], [0x44; 16], target).unwrap()
}

fn core_scope(team: u8, repo: u8, target: &str) -> HostedScope {
    HostedScope::new(
        [team; 16],
        HostedRepositoryIdentity::new([repo; 16], 5, b"sha384".to_vec(), b"strict".to_vec())
            .unwrap(),
        [0x33; 16],
        [0x44; 16],
        target.as_bytes().to_vec(),
    )
    .unwrap()
}

fn signature_for(terms: &ExternalTermsV1, seed: u8) -> G1Signature {
    G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: terms.digest().unwrap(),
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}

fn signed_fixture_inputs(scope: &HostedScope) -> SignedRevisionInputs {
    let terms = ExternalTermsV1 {
        tenant_id: TENANT,
        environment: b"production".to_vec(),
        cohort: b"fixture-cohort".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 10,
        effective_end_ms: 10_000,
        allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-fixture".to_vec()],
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
    let terms_digest = terms.digest().unwrap();
    let approval = ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest,
        founder: signature_for(&terms, 1),
        operations: signature_for(&terms, 2),
        legal: signature_for(&terms, 3),
        tenant_consent: TenantConsent {
            tenant_id: terms.tenant_id,
            revision: terms.revision,
            accepted_at_ms: 11,
            accepted_terms_digest: terms_digest,
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest,
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 10_000,
        revoked_at_ms: None,
    };
    SignedRevisionInputs::decode(
        &terms.encode_vec().unwrap(),
        &approval.encode_vec().unwrap(),
    )
    .unwrap()
}

fn build_fixture(
    client_identity: &str,
    ws: &WireScope,
    cs: &HostedScope,
    grants: BTreeSet<HostedGrant>,
) -> (ScopedServiceAdmission, DynamicIngressContext) {
    let inputs = signed_fixture_inputs(cs);
    let terms_digest = inputs.terms_digest();
    let domain = FixtureControlDomain::new([0x55; 16]).unwrap();
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs, domain);

    let mut scope_service = HostedScopeService::new();
    let preview = EnrollmentPreview::new(
        cs.clone(),
        [7; 48],
        grants.clone(),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::AcceptedProofBytes,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap();
    let outcome = scope_service
        .enroll(
            &HostedRequestId::new(b"enroll-m8-ingress".to_vec()).unwrap(),
            preview,
            vec![(principal_id(client_identity), grants)],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));

    let mut enrolled_scopes = BTreeMap::new();
    enrolled_scopes.insert(ws.clone(), cs.clone());

    let ctx = DynamicIngressContext::new(IngressEvaluationSnapshot {
        scope_service,
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: TENANT,
        terms_revision: 1,
        terms_digest: Some(terms_digest),
        build_digest: Some(BUILD),
        trusted_time: Some(TimeIntervalMs::new(100, 100).unwrap()),
        revoked_signer_keys: BTreeSet::new(),
        enrolled_scopes,
    });
    (admission, ctx)
}

struct CountingHandler {
    calls: Arc<AtomicU64>,
}

impl ServiceHandler for CountingHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        HostedResponse::accepted(request.request_id, b"ok".to_vec())
    }
}

struct StaticScopeExtractor(Option<WireScope>);
impl PayloadScopeExtractor for StaticScopeExtractor {
    fn extract_scope(
        &self,
        _operation: &str,
        _payload: &[u8],
    ) -> Result<Option<WireScope>, PayloadScopeError> {
        Ok(self.0.clone())
    }
}

fn req(scope: &WireScope, op: &str, id: &[u8]) -> HostedRequest {
    HostedRequest {
        scope: scope.clone(),
        operation: op.to_owned(),
        request_id: id.to_vec(),
        expected_revision: 0,
        payload: b"synthetic-payload".to_vec(),
    }
}

#[test]
fn m8_ingress_route_allowlist_and_unknown_route_denied_before_body() {
    assert_eq!(
        route_operation("archive"),
        Some(HostedOperation::WriteEvidence)
    );
    assert_eq!(
        route_operation("policy-publish"),
        Some(HostedOperation::PublishPolicy)
    );
    assert_eq!(route_operation("enroll"), None);
    assert_eq!(route_operation("unknown-route"), None);

    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let (admission, ctx) = build_fixture(
        "client-a1",
        &ws,
        &cs,
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::new(
        admission,
        ctx,
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );
    let resp = dispatcher
        .handle_authenticated(
            PeerRole::Client,
            "client-a1",
            req(&ws, "not-a-route", b"r1"),
        )
        .unwrap();
    assert_eq!(resp.outcome, DENY_SCOPE_OUTCOME);
    let enroll_resp = dispatcher
        .handle_authenticated(PeerRole::Client, "client-a1", req(&ws, "enroll", b"r2"))
        .unwrap();
    assert_eq!(enroll_resp.outcome, DENY_SCOPE_OUTCOME);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let counters = dispatcher.counters();
    assert_eq!(counters.denied_route, 2);
    assert_eq!(counters.payload_loads, 0);
    assert_eq!(counters.dispatched_effects, 0);
}

#[test]
fn m8_ingress_external_closed_and_wrong_domain_deny_before_body() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let (fixture_admission, ctx) = build_fixture(
        "client-a1",
        &ws,
        &cs,
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );
    let external_admission =
        ScopedServiceAdmission::external_closed(fixture_admission.inputs().clone());
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::new(
        external_admission,
        ctx.clone(),
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );
    let resp = dispatcher
        .handle_authenticated(PeerRole::Client, "client-a1", req(&ws, "archive", b"r1"))
        .unwrap();
    assert_eq!(resp.outcome, DENY_SCOPE_OUTCOME);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(dispatcher.counters().payload_loads, 0);
    assert_eq!(dispatcher.counters().dispatched_effects, 0);

    // Wrong trust domain on fixture admission also denies before body load.
    ctx.update(|s| s.credential = ControlCredential::ExternalProduction);
    let dispatcher2 = ProductionDispatcher::new(
        fixture_admission,
        ctx,
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );
    let resp2 = dispatcher2
        .handle_authenticated(PeerRole::Client, "client-a1", req(&ws, "archive", b"r2"))
        .unwrap();
    assert_eq!(resp2.outcome, DENY_SCOPE_OUTCOME);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(dispatcher2.counters().payload_loads, 0);
}

#[test]
fn m8_ingress_foreign_copy_decoded_scope_denied_with_zero_state_delta() {
    let beta_ws = wire_scope(0xB0, 0xB1, "refs/heads/beta");
    let beta_cs = core_scope(0xB0, 0xB1, "refs/heads/beta");
    let alpha_ws = wire_scope(0xA0, 0xA1, "refs/heads/alpha");
    let (admission, ctx) = build_fixture(
        "client-b1",
        &beta_ws,
        &beta_cs,
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        ctx,
        StaticScopeExtractor(Some(alpha_ws)),
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );
    let resp = dispatcher
        .handle_authenticated(
            PeerRole::Client,
            "client-b1",
            req(&beta_ws, "archive", b"copy1"),
        )
        .unwrap();
    assert_eq!(resp.outcome, DENY_SCOPE_OUTCOME);
    assert!(resp.result.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let counters = dispatcher.counters();
    assert_eq!(counters.denied_scope_mismatch, 1);
    assert_eq!(counters.dispatched_effects, 0);
}

#[test]
fn m8_ingress_identity_bound_nonce_redemption_and_isolation() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(16);
    let nonce = [0x42; 16];
    assert!(guard
        .redeem("client-a1", "archive", &ws, nonce, 100, 1_000)
        .is_ok());
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 101, 1_000),
        Err(IngressError::NonceReused)
    );
    assert!(guard
        .redeem("client-a2", "archive", &ws, nonce, 102, 1_000)
        .is_ok());
    assert!(guard
        .redeem("client-a1", "archive", &ws, nonce, 1_001, 2_000)
        .is_ok());
}

#[test]
fn m8_ingress_retry_and_job_rechecks_stop_after_revocation_or_unknown_time() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let (admission, ctx) = build_fixture(
        "client-a1",
        &ws,
        &cs,
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::new(
        admission,
        ctx.clone(),
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );
    assert!(dispatcher
        .recheck_before_effect("client-a1", "archive", &ws)
        .is_ok());
    assert!(dispatcher.recheck_job("client-a1", "archive", &ws).is_ok());

    ctx.update(|s| s.trusted_time = None);
    assert_eq!(
        dispatcher
            .recheck_before_effect("client-a1", "archive", &ws)
            .unwrap_err()
            .code(),
        "ERR_EXTERNAL_TIME_UNKNOWN"
    );
    assert_eq!(
        dispatcher
            .recheck_job("client-a1", "archive", &ws)
            .unwrap_err()
            .code(),
        "ERR_EXTERNAL_TIME_UNKNOWN"
    );

    ctx.update(|s| {
        s.trusted_time = Some(TimeIntervalMs::new(100, 100).unwrap());
        s.revoked_signer_keys.insert([1; 48]);
    });
    assert!(dispatcher.recheck_job("client-a1", "archive", &ws).is_err());
    let counters = dispatcher.counters();
    assert_eq!(counters.recheck_admitted, 1);
    assert_eq!(counters.recheck_denied, 1);
    assert_eq!(counters.job_recheck_admitted, 1);
    assert_eq!(counters.job_recheck_denied, 2);
}

type OperationKey = (Vec<u8>, Vec<u8>);
type StoredIntent = (OperationIntent, Option<FencedCommitReceipt>);

#[derive(Default)]
struct MemTxStore {
    intents: BTreeMap<OperationKey, StoredIntent>,
    state_rev: u64,
    fence: u64,
}

impl FencedTransactionStore for MemTxStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        match self.intents.get(&(operation.to_vec(), request_id.to_vec())) {
            None => Ok(FencedResolution::Absent),
            Some((intent, None)) => Ok(FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: 1,
            }),
            Some((intent, Some(receipt))) => Ok(FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            }),
        }
    }
    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        _commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some((existing, _)) = self.intents.get(&key) {
            if existing != intent {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(());
        }
        self.intents.insert(key, (intent.clone(), None));
        Ok(())
    }
    fn write_no_replace(
        &mut self,
        _path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        Ok(ImmutableWriteReceipt {
            digest: sha384(bytes),
            generation: 1,
            fence: FenceToken::new(1),
            existed: false,
        })
    }
    fn delete_no_replace(
        &mut self,
        _path: &StoragePath,
        _generation: u64,
        _fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        if commit.expected_revision != self.state_rev {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: self.state_rev,
            });
        }
        self.state_rev += 1;
        self.fence += 1;
        let receipt = FencedCommitReceipt {
            revision: self.state_rev,
            fence: FenceToken::new(self.fence),
            result: commit.result.clone(),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: sha384(&[]),
            quota_digest: sha384(&[]),
            effect_digest: sha384(&[&commit.state[..], &commit.result[..]].concat()),
        };
        self.intents.insert(
            (intent.operation.clone(), intent.request_id.clone()),
            (intent.clone(), Some(receipt.clone())),
        );
        Ok(receipt)
    }
}

struct FlagCoverage(bool);
impl TransactionCoverage for FlagCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(self.0)
    }
}

#[test]
fn m8_ingress_fenced_store_exact_retry_conflict_and_coverage() {
    let mut coord = TransactionCoordinator::new(MemTxStore::default(), FlagCoverage(true));
    let make_req = |digest: [u8; 48]| OperationRequest {
        intent: OperationIntent {
            operation: b"archive".to_vec(),
            request_id: b"req-1".to_vec(),
            subject: b"subj-1".to_vec(),
            actor: b"client-a1".to_vec(),
            request_digest: digest,
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-v1".to_vec(),
            result: b"ok".to_vec(),
            audit: b"audit-v1".to_vec(),
            outbox: Vec::new(),
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };
    let first = coord.execute(make_req([0x11; 48])).unwrap();
    assert_eq!(first.disposition, TransactionDisposition::Accepted);
    let retry = coord.execute(make_req([0x11; 48])).unwrap();
    assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
    assert_eq!(retry.receipt, first.receipt);
    let conflict = coord.execute(make_req([0x22; 48])).unwrap_err();
    assert!(matches!(conflict, TransactionFailure::Conflict(_)));

    let mut uncovered = TransactionCoordinator::new(MemTxStore::default(), FlagCoverage(false));
    let err = uncovered.execute(make_req([0x33; 48])).unwrap_err();
    assert_eq!(err, TransactionFailure::Indeterminate);
}

// --- Minimal DER X.509v3 fixture generator using aws-lc-rs (no extra deps) ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_bitstring(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_cn(cn: &str) -> Vec<u8> {
    // DN: SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String(cn) } } }
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn der_ecdsa_p256_spki(pub_bytes: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1), prime256v1 (1.2.840.10045.3.1.7)
    let alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    der_seq(&[alg, der_bitstring(pub_bytes)])
}

fn der_sig_alg_ecdsa_sha256() -> Vec<u8> {
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_octet(value));
    der_seq(&parts)
}

fn make_cert(
    issuer_cn: &str,
    subject_cn: &str,
    serial: u8,
    subject_pub: &[u8],
    is_ca: bool,
    san_dns: Option<&str>,
    signer: &EcdsaKeyPair,
) -> Vec<u8> {
    let rng = SystemRandom::new();
    let version = der_tlv(0xa0, &der_int(&[2]));
    let serial_num = der_int(&[serial]);
    let sig_alg = der_sig_alg_ecdsa_sha256();
    let issuer = der_cn(issuer_cn);
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"400101000000Z"),
    ]);
    let subject = der_cn(subject_cn);
    let spki = der_ecdsa_p256_spki(subject_pub);

    let mut exts = Vec::new();
    if is_ca {
        // BasicConstraints (2.5.29.19): cA=TRUE
        let bc = der_seq(&[der_tlv(0x01, &[0xff])]);
        exts.push(der_ext(&[0x55, 0x1d, 0x13], true, &bc));
        // KeyUsage (2.5.29.15): keyCertSign (bit 5) + cRLSign (bit 6)
        exts.push(der_ext(
            &[0x55, 0x1d, 0x0f],
            true,
            &der_tlv(0x03, &[0x01, 0x06]),
        ));
    } else if let Some(dns) = san_dns {
        // SubjectAltName (2.5.29.17): dNSName [2]
        let san = der_seq(&[der_tlv(0x82, dns.as_bytes())]);
        exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &san));
    }
    let ext_seq = der_tlv(0xa3, &der_seq(&exts));

    let tbs = der_seq(&[
        version,
        serial_num,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
        ext_seq,
    ]);
    let sig = signer.sign(&rng, &tbs).unwrap();
    der_seq(&[tbs, sig_alg, der_bitstring(sig.as_ref())])
}

fn gen_p256() -> (EcdsaKeyPair, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    (kp, pkcs8.as_ref().to_vec())
}

#[test]
fn m8_ingress_tls13_end_to_end_dispatch() {
    let (ca_kp, _ca_pkcs8) = gen_p256();
    let ca_der = make_cert(
        "fixture-ca",
        "fixture-ca",
        1,
        ca_kp.public_key().as_ref(),
        true,
        None,
        &ca_kp,
    );

    let (svc_kp, svc_pkcs8) = gen_p256();
    let svc_der = make_cert(
        "fixture-ca",
        "service",
        2,
        svc_kp.public_key().as_ref(),
        false,
        Some("service"),
        &ca_kp,
    );
    let svc_mat = TlsIdentityMaterial::from_der(vec![svc_der.clone()], svc_pkcs8);

    let (cli_kp, cli_pkcs8) = gen_p256();
    let cli_der = make_cert(
        "fixture-ca",
        "client-a1",
        3,
        cli_kp.public_key().as_ref(),
        false,
        Some("client-a1"),
        &ca_kp,
    );
    let cli_mat = TlsIdentityMaterial::from_der(vec![cli_der.clone()], cli_pkcs8);

    let mut pins = BTreeMap::new();
    pins.insert(
        "service".into(),
        PeerPin {
            role: PeerRole::Operator,
            leaf_digests: BTreeSet::from([cert_digest(&svc_der)]),
        },
    );
    pins.insert(
        "client-a1".into(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([cert_digest(&cli_der)]),
        },
    );
    let trust = TlsTrust {
        root_certs_der: vec![ca_der],
        pins,
        revoked_leaf_digests: BTreeSet::new(),
    };

    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let (admission, ctx) = build_fixture(
        "client-a1",
        &ws,
        &cs,
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::new(
        admission,
        ctx,
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    )
    .with_nonce_guard(IdentityBoundNonceGuard::default(), true);

    let peer = PeerCredential::client("client-a1", vec![0x77; 32]).allow_scope(ws.clone());
    let framed = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".into(),
        peers: vec![peer.clone()],
    };
    let tls_cfg = TlsServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        service_material: svc_mat,
        trust: trust.clone(),
        framed,
    };
    let listener = EncryptedIntakeListener::bind(tls_cfg, dispatcher).unwrap();
    let addr = listener.local_addr().unwrap();
    let server_obs = listener.observations();

    let server = std::thread::spawn(move || {
        listener.serve_once().unwrap();
    });

    let client = TlsClient::new(addr, peer, &cli_mat, trust, "service").unwrap();
    let client_obs = client.observations();
    let resp = client
        .exchange(
            req(&ws, "archive", b"tls-req-1"),
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap();
    server.join().unwrap();

    assert_eq!(resp.outcome, "host-accepted");
    assert_eq!(resp.result, b"ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let s_rec = server_obs.records();
    assert_eq!(s_rec.len(), 1);
    assert_eq!(s_rec[0].protocol, TLS13_PROTOCOL);
    assert!(s_rec[0].alpn_match);
    assert!(s_rec[0].pin_match);
    assert_eq!(s_rec[0].reached, TlsPhase::PeerVerification);
    assert_eq!(s_rec[0].failure_phase, None);

    let c_rec = client_obs.records();
    assert_eq!(c_rec.len(), 1);
    assert_eq!(c_rec[0].protocol, TLS13_PROTOCOL);
    assert!(c_rec[0].alpn_match);
    assert!(c_rec[0].pin_match);
    assert_eq!(c_rec[0].reached, TlsPhase::FrameExchange);
    assert_eq!(c_rec[0].failure_phase, None);
}

type PendingEntry = ([u8; 48], Option<Vec<u8>>);

#[derive(Default)]
struct MemHostedStateStore {
    snapshots: BTreeMap<Vec<u8>, StateSnapshot>,
    journals: BTreeMap<Vec<u8>, Vec<pqvcs_hosted_store::JournalEntry>>,
    pending: BTreeMap<(Vec<u8>, Vec<u8>), PendingEntry>,
}

impl HostedStateStore for MemHostedStateStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.snapshots.get(subject).cloned())
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let current = self.snapshots.get(subject);
        let actual_revision = current.map_or(0, |s| s.revision);
        let actual_fence = current.map_or(0, |s| s.fence.get());
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision + 1;
        self.snapshots.insert(
            subject.to_vec(),
            StateSnapshot {
                bytes: state.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(
        &mut self,
        subject: &[u8],
    ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure> {
        Ok(self
            .snapshots
            .get(subject)
            .cloned()
            .map(|head| pqvcs_hosted_store::JournalSnapshot {
                head,
                entries: self.journals.get(subject).cloned().unwrap_or_default(),
            }))
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let current = self.snapshots.get(subject);
        let actual_revision = current.map_or(0, |s| s.revision);
        let actual_fence = current.map_or(0, |s| s.fence.get());
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision + 1;
        self.snapshots.insert(
            subject.to_vec(),
            StateSnapshot {
                bytes: head.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        self.journals
            .entry(subject.to_vec())
            .or_default()
            .push(pqvcs_hosted_store::JournalEntry {
                sequence: revision,
                payload: event.to_vec(),
            });
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((existing, _)) = self.pending.get(&key) {
            return if *existing == request_digest {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        self.pending.insert(key, (request_digest, None));
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        let Some((existing, _)) = self.pending.get(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *existing != request_digest {
            return Err(StorageFailure::Corrupted);
        }
        self.pending
            .insert(key, (request_digest, Some(result.to_vec())));
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        match self.pending.get(&key) {
            None => Ok(PendingResolution::Absent),
            Some((digest, None)) => Ok(PendingResolution::Pending {
                request_digest: *digest,
            }),
            Some((digest, Some(result))) => Ok(PendingResolution::Completed {
                request_digest: *digest,
                result: result.clone(),
            }),
        }
    }
}

struct BorrowedControlPlaneProvider {
    service: Arc<ControlPlaneService<MemHostedStateStore>>,
    credential: ControlCredential,
    tenant_id: [u8; 16],
    terms_revision: u64,
    terms_digest: [u8; 48],
    build_digest: Option<[u8; 48]>,
    trusted_time: TimeIntervalMs,
    revoked_signer_keys: BTreeSet<[u8; 48]>,
    configured_scopes: BTreeMap<WireScope, HostedScope>,
}

impl IngressContextProvider for BorrowedControlPlaneProvider {
    fn with_snapshot<R>(
        &self,
        _f: impl FnOnce(&IngressEvaluationSnapshot) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        panic!("ProductionDispatcher must use with_scope_admission instead of with_snapshot");
    }

    fn with_scope_admission<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&IngressEvaluationView<'_>) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        self.service
            .with_admission_scope(wire_scope, |scope_service, replayed_core| {
                let core_scope = match (self.configured_scopes.get(wire_scope), replayed_core) {
                    (Some(configured), Some(replayed)) if configured != replayed => {
                        return Err(IngressError::InternalError);
                    }
                    (Some(configured), _) => configured,
                    (None, Some(replayed)) => replayed,
                    (None, None) => return Err(IngressError::UnknownScope),
                };
                let view = IngressEvaluationView {
                    scope_service,
                    core_scope,
                    credential: self.credential,
                    tenant_id: self.tenant_id,
                    terms_revision: self.terms_revision,
                    terms_digest: Some(self.terms_digest),
                    build_digest: self.build_digest,
                    trusted_time: Some(self.trusted_time),
                    revoked_signer_keys: &self.revoked_signer_keys,
                };
                f(&view)
            })
            .map_err(|_| IngressError::InternalError)?
    }
}

fn enroll_control_plane(
    cs: &HostedScope,
    client_identity: &str,
    grants: BTreeSet<HostedGrant>,
) -> Arc<ControlPlaneService<MemHostedStateStore>> {
    let service = Arc::new(ControlPlaneService::open(MemHostedStateStore::default()).unwrap());
    let preview = EnrollmentPreview::new(
        cs.clone(),
        [7; 48],
        grants,
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::AcceptedProofBytes,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap();
    let resp = service
        .enroll_bootstrap(
            "local-operator",
            b"enroll-m8-borrowed".to_vec(),
            &preview.encode_vec().unwrap(),
            &[client_identity],
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    service
}

#[test]
fn borrowed_scope_admission_matches_dynamic_context_across_dispatch_and_rechecks() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let grants = BTreeSet::from([HostedGrant::EvidenceWriter]);

    let (dyn_admission, dyn_ctx) = build_fixture("client-a1", &ws, &cs, grants.clone());
    let dyn_calls = Arc::new(AtomicU64::new(0));
    let dyn_dispatcher = ProductionDispatcher::new(
        dyn_admission,
        dyn_ctx,
        CountingHandler {
            calls: Arc::clone(&dyn_calls),
        },
    );

    let inputs = signed_fixture_inputs(&cs);
    let terms_digest = inputs.terms_digest();
    let domain = FixtureControlDomain::new([0x55; 16]).unwrap();
    let borrowed_admission = ScopedServiceAdmission::isolated_fixture_control(inputs, domain);
    let control_plane = enroll_control_plane(&cs, "client-a1", grants);
    let provider = BorrowedControlPlaneProvider {
        service: control_plane,
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: TENANT,
        terms_revision: 1,
        terms_digest,
        build_digest: Some(BUILD),
        trusted_time: TimeIntervalMs::new(100, 100).unwrap(),
        revoked_signer_keys: BTreeSet::new(),
        configured_scopes: BTreeMap::from([(ws.clone(), cs.clone())]),
    };
    let borrowed_calls = Arc::new(AtomicU64::new(0));
    let borrowed_dispatcher = ProductionDispatcher::new(
        borrowed_admission,
        provider,
        CountingHandler {
            calls: Arc::clone(&borrowed_calls),
        },
    );

    // 1. handle_authenticated parity for authorized request
    let dyn_resp = dyn_dispatcher
        .handle_authenticated(PeerRole::Client, "client-a1", req(&ws, "archive", b"r1"))
        .unwrap();
    let borrowed_resp = borrowed_dispatcher
        .handle_authenticated(PeerRole::Client, "client-a1", req(&ws, "archive", b"r1"))
        .unwrap();
    assert_eq!(borrowed_resp.outcome, "host-accepted");
    assert_eq!(borrowed_resp.outcome, dyn_resp.outcome);
    assert_eq!(borrowed_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dyn_calls.load(Ordering::SeqCst), 1);

    // 2. recheck_before_effect parity
    let dyn_recheck = dyn_dispatcher
        .recheck_before_effect("client-a1", "archive", &ws)
        .unwrap();
    let borrowed_recheck = borrowed_dispatcher
        .recheck_before_effect("client-a1", "archive", &ws)
        .unwrap();
    assert_eq!(borrowed_recheck, dyn_recheck);

    // 3. recheck_job parity
    let dyn_job = dyn_dispatcher
        .recheck_job("client-a1", "archive", &ws)
        .unwrap();
    let borrowed_job = borrowed_dispatcher
        .recheck_job("client-a1", "archive", &ws)
        .unwrap();
    assert_eq!(borrowed_job, dyn_job);

    // 4. Unauthorized caller fails closed before payload load
    let denied = borrowed_dispatcher
        .handle_authenticated(PeerRole::Client, "intruder", req(&ws, "archive", b"r2"))
        .unwrap();
    assert_eq!(denied.outcome, DENY_SCOPE_OUTCOME);
    assert_eq!(borrowed_calls.load(Ordering::SeqCst), 1);
    let counters = borrowed_dispatcher.counters();
    assert_eq!(counters.admitted, 1);
    assert_eq!(counters.denied_admission, 1);
    assert_eq!(counters.payload_loads, 1);
    assert_eq!(counters.recheck_admitted, 2);
    assert_eq!(counters.job_recheck_admitted, 1);
}

#[test]
fn borrowed_scope_admission_rejects_unknown_scope_and_configured_replayed_conflict() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let cs = core_scope(0x01, 0x02, "refs/heads/main");
    let unknown_ws = wire_scope(0x09, 0x09, "refs/heads/unknown");
    let conflicting_cs = HostedScope::new(
        [0x01; 16],
        HostedRepositoryIdentity::new([0x02; 16], 6, b"sha384".to_vec(), b"strict".to_vec())
            .unwrap(),
        [0x33; 16],
        [0x44; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap();
    assert_ne!(cs, conflicting_cs);

    let inputs = signed_fixture_inputs(&cs);
    let terms_digest = inputs.terms_digest();
    let domain = FixtureControlDomain::new([0x55; 16]).unwrap();
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs, domain);
    let control_plane = enroll_control_plane(
        &cs,
        "client-a1",
        BTreeSet::from([HostedGrant::EvidenceWriter]),
    );

    let provider = BorrowedControlPlaneProvider {
        service: control_plane,
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: TENANT,
        terms_revision: 1,
        terms_digest,
        build_digest: Some(BUILD),
        trusted_time: TimeIntervalMs::new(100, 100).unwrap(),
        revoked_signer_keys: BTreeSet::new(),
        configured_scopes: BTreeMap::from([(ws.clone(), conflicting_cs)]),
    };
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = ProductionDispatcher::new(
        admission,
        provider,
        CountingHandler {
            calls: Arc::clone(&calls),
        },
    );

    // Unknown scope denies cleanly across all boundaries.
    let resp = dispatcher
        .handle_authenticated(
            PeerRole::Client,
            "client-a1",
            req(&unknown_ws, "archive", b"r-unknown"),
        )
        .unwrap();
    assert_eq!(resp.outcome, DENY_SCOPE_OUTCOME);
    assert_eq!(
        dispatcher.recheck_before_effect("client-a1", "archive", &unknown_ws),
        Err(IngressError::UnknownScope)
    );
    assert_eq!(
        dispatcher.recheck_job("client-a1", "archive", &unknown_ws),
        Err(IngressError::UnknownScope)
    );

    // Configured vs replayed scope mismatch fails closed with InternalError.
    let conflict_resp = dispatcher
        .handle_authenticated(
            PeerRole::Client,
            "client-a1",
            req(&ws, "archive", b"r-conflict"),
        )
        .unwrap();
    assert_eq!(
        conflict_resp.outcome,
        IngressError::InternalError.public_outcome()
    );
    assert_eq!(
        dispatcher.recheck_before_effect("client-a1", "archive", &ws),
        Err(IngressError::InternalError)
    );
    assert_eq!(
        dispatcher.recheck_job("client-a1", "archive", &ws),
        Err(IngressError::InternalError)
    );

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let counters = dispatcher.counters();
    assert_eq!(counters.denied_unknown_scope, 1);
    assert_eq!(counters.denied_admission, 1);
    assert_eq!(counters.payload_loads, 0);
    assert_eq!(counters.recheck_denied, 2);
    assert_eq!(counters.job_recheck_denied, 2);
}
