use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{
    ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID, PROFILE_STRICT_ID,
};
use pqvcs_server_identity::authority_event::{AuthorityEvent, TAG as EVENT_TAG};
use pqvcs_server_identity::endorsement::{self, KeyClass, Role};
use pqvcs_server_identity::logkeycert_v2::{
    self, CertPackage, CertScope, LogKeyCertV2, ROOT_ALG_HSS,
};
use pqvcs_server_identity::repo_binding::RepoBinding;
use pqvcs_wire::sha384;

// Feature: m4-server-core, Property AT-06/AT-07: certificate lifecycle activation, binding, rotation and q conflict
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_identity::authority_event;
use pqvcs_server_identity::certificate_lifecycle::{
    signed_header_bytes, signing_input, typed_key_ids, CertificateLifecycle,
    CompositeCertificateVerifier, ExternalVerificationRefusal, LifecycleError, LifecycleEvidence,
    RootPin, RootQLedger, SignerDirectory, SignerRecord, SigningPins, StrictMlDsaVerifier,
    UsageExpectation, AUTH_INPUT_PREFIX, COMPOSITE_PUBLIC_KEY_LEN, ML_DSA87_PUBLIC_KEY_LEN,
};
use pqvcs_server_identity::logkeycert_v2::TAG as CERT_TAG;
use pqvcs_server_identity::repo_binding::{Ctx, HashAlgorithm, PayloadId};
use pqvcs_server_identity::strict_cert_fixtures::{
    decode_vector, primary_certificate_fixture, replay_certificate_fixture, strict_package_bytes,
    VECTOR_Q0, VECTOR_REPLAY_Q0,
};
use pqvcs_wire_test_support::wire as e;

const DOMAIN: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const JOURNAL: [u8; 16] = [0xaa; 16];
const PRIOR_POLICY: [u8; 48] = [0x66; 48];
const SIG_LEN: usize = 4_627;

type StrictFixtureState = (
    CertificateLifecycle,
    RootQLedger,
    [u8; 48],
    Vec<u8>,
    LogKeyCertV2,
    Vec<[u8; 48]>,
);

fn strict_fixture() -> StrictFixtureState {
    let vector = decode_vector(&VECTOR_Q0).unwrap();
    let root = RootPin::new(
        DOMAIN,
        Profile::Strict,
        ROOT_ALG_HSS.to_vec(),
        vector.public_key.to_vec(),
    )
    .unwrap();
    let lifecycle = CertificateLifecycle::new(DOMAIN, JOURNAL, ProfileSet::all(), root).unwrap();
    let fixture = primary_certificate_fixture().unwrap();
    let package =
        strict_package_bytes(&fixture.certificate_payload, VECTOR_Q0.q, &vector.signature).unwrap();
    let cert = logkeycert_v2::decode(&fixture.certificate_payload, &ProfileSet::all()).unwrap();
    let (_, components) = typed_key_ids(&cert.log_key_alg, &cert.log_key).unwrap();
    (
        lifecycle,
        RootQLedger::default(),
        sha384(&fixture.certificate_payload),
        package,
        cert,
        components,
    )
}

fn usage_for_cert(
    cert: &LogKeyCertV2,
    cert_id: [u8; 48],
    components: Vec<[u8; 48]>,
) -> UsageExpectation {
    let CertScope::ExactLog(log) = cert.scope else {
        panic!("fixture is exact-log")
    };
    UsageExpectation {
        log,
        kind: 1,
        profile: cert.log_profile,
        usage: 1,
        hash_alg: cert.hash_alg.clone(),
        cert: cert_id,
        epoch: cert.epoch,
        signer_key_ids: components,
        repo: None,
        position: 0,
        at_ms: 1_500,
    }
}

#[test]
fn strict_bootstrap_positive_and_explicit_scope_profile_time_mutants() {
    let (mut lifecycle, mut ledger, cert_id, package, cert, components) = strict_fixture();
    let admission = lifecycle
        .activate_bootstrap(cert_id, &package, &mut ledger, None, 1_500)
        .unwrap();
    assert_eq!(admission.certificate_id, cert_id);
    assert_eq!(admission.q, Some(0));
    assert_eq!(ledger.len(), 1);

    let expectation = usage_for_cert(&cert, cert_id, components.clone());
    let verified = lifecycle.verify_usage(&expectation).unwrap();
    assert_eq!(verified.certificate_id, cert_id);

    let mut wrong_profile = expectation.clone();
    wrong_profile.profile = Profile::Default;
    assert_eq!(
        lifecycle.verify_usage(&wrong_profile),
        Err(LifecycleError::ProfileMismatch)
    );

    let mut wrong_log = expectation.clone();
    wrong_log.log = [0x99; 16];
    assert_eq!(
        lifecycle.verify_usage(&wrong_log),
        Err(LifecycleError::ScopeMismatch)
    );

    let mut wrong_usage = expectation.clone();
    wrong_usage.usage = 4;
    assert_eq!(
        lifecycle.verify_usage(&wrong_usage),
        Err(LifecycleError::UsageMismatch)
    );

    let mut expired = expectation.clone();
    expired.at_ms = 2_000;
    assert_eq!(
        lifecycle.verify_usage(&expired),
        Err(LifecycleError::CertificateExpired)
    );

    let mut early = expectation;
    early.at_ms = 999;
    assert_eq!(
        lifecycle.verify_usage(&early),
        Err(LifecycleError::NotYetValid)
    );
}

#[test]
fn strict_replayed_q_distinct_digest_halts_and_retains_conflict() {
    let (mut lifecycle, mut ledger, cert_id, package, cert, components) = strict_fixture();
    lifecycle
        .activate_bootstrap(cert_id, &package, &mut ledger, None, 1_500)
        .unwrap();

    let replay_fixture = replay_certificate_fixture().unwrap();
    let replay_vector = decode_vector(&VECTOR_REPLAY_Q0).unwrap();
    let replay_package = strict_package_bytes(
        &replay_fixture.certificate_payload,
        VECTOR_REPLAY_Q0.q,
        &replay_vector.signature,
    )
    .unwrap();
    let error = lifecycle
        .admit_certificate(&replay_package, &mut ledger, None)
        .unwrap_err();
    let LifecycleError::QConflict(conflict) = error else {
        panic!("expected q conflict, got {error:?}")
    };
    assert_eq!(conflict.q, 0);
    assert_ne!(conflict.first_digest, conflict.conflicting_digest);
    assert_eq!(ledger.conflict(), Some(conflict.as_ref()));
    assert_eq!(conflict.first_package, package);
    assert_eq!(conflict.conflicting_package, replay_package);
    assert!(lifecycle.halted());

    let expectation = usage_for_cert(&cert, cert_id, components);
    assert_eq!(
        lifecycle.verify_usage(&expectation),
        Err(LifecycleError::LifecycleHalted)
    );
}

#[derive(Debug)]
struct AcceptingComposite;

impl CompositeCertificateVerifier for AcceptingComposite {
    fn verify_certificate(
        &self,
        package: &CertPackage,
        _digest48: &[u8; 48],
        _root: &RootPin,
    ) -> Result<(), ExternalVerificationRefusal> {
        if package.root_signature == b"root-ok" {
            Ok(())
        } else {
            Err(ExternalVerificationRefusal)
        }
    }
}

struct TestKey {
    pair: PqdsaKeyPair,
    record: SignerRecord,
}

impl TestKey {
    fn new(class: KeyClass) -> Self {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let record =
            SignerRecord::new(class, Profile::Strict, ALG_STRICT.to_vec(), public, false).unwrap();
        Self { pair, record }
    }

    fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; SIG_LEN];
        self.pair.sign(input, &mut sig).unwrap();
        sig
    }
}

fn composite_root() -> RootPin {
    let mut public = vec![0u8; COMPOSITE_PUBLIC_KEY_LEN];
    public[ML_DSA87_PUBLIC_KEY_LEN] = 4;
    RootPin::new(DOMAIN, Profile::Default, ALG_COMPOSITE_RFC.to_vec(), public).unwrap()
}

fn cert_payload(
    root: &RootPin,
    key: &SignerRecord,
    epoch: u64,
    previous: &[u8],
    hash_alg: &[u8],
) -> Vec<u8> {
    let mut out = CERT_TAG.to_vec();
    out.extend(e::b(&DOMAIN));
    out.extend(e::u(2));
    out.extend(e::b(&[]));
    out.extend(e::u(1));
    out.extend(e::b(PROFILE_STRICT_ID));
    out.extend(e::b(&root.root_key_id));
    out.extend(e::b(PROFILE_DEFAULT_ID));
    out.extend(e::u(1));
    out.extend(e::b(hash_alg));
    out.extend(e::b(&key.key_id));
    out.extend(e::b(ALG_STRICT));
    out.extend(e::b(&key.public_key));
    out.extend(e::u(100));
    out.extend(e::u(10_000));
    out.extend(e::u(epoch));
    out.extend(e::b(previous));
    out.extend(e::u(if epoch == 0 { 0 } else { 1 }));
    out
}

fn composite_package(payload: &[u8]) -> Vec<u8> {
    let mut out = e::b(payload);
    out.extend(e::b(ALG_COMPOSITE_RFC));
    out.extend(e::b(&[]));
    out.extend(e::b(b"root-ok"));
    out
}

fn package(role: Role, key: &TestKey, input: &[u8]) -> endorsement::Package {
    endorsement::Package {
        role,
        signer: Digest48::from_array(key.record.key_id),
        sig_alg: ALG_STRICT.to_vec(),
        sig: key.sign(input),
    }
}

fn subject_bytes(seq: u64, op: u64, cert: [u8; 48], epoch: u64, prev: &[u8]) -> Vec<u8> {
    let mut out = EVENT_TAG.to_vec();
    out.extend(e::u(7));
    out.extend(e::b(&DOMAIN));
    out.extend(e::u(seq));
    out.extend(e::b(&[0x44; 48]));
    out.extend(e::b(&JOURNAL));
    out.extend(e::u(op));
    out.extend(e::b(&[0; 16]));
    out.extend(e::u(1));
    out.extend(e::b(&cert));
    out.extend(e::u(epoch));
    out.extend(e::b(prev));
    out
}

struct EventEvidence {
    event: AuthorityEvent,
    package_list: Vec<u8>,
}

fn make_event(
    seq: u64,
    op: u64,
    cert: [u8; 48],
    epoch: u64,
    prev: &[u8],
    admin: &TestKey,
    predecessor: Option<&TestKey>,
) -> EventEvidence {
    make_event_with_target(seq, op, cert, epoch, prev, admin, predecessor, JOURNAL)
}

#[allow(clippy::too_many_arguments)]
fn make_event_with_target(
    seq: u64,
    op: u64,
    cert: [u8; 48],
    epoch: u64,
    prev: &[u8],
    admin: &TestKey,
    predecessor: Option<&TestKey>,
    target_log: [u8; 16],
) -> EventEvidence {
    let subject = subject_bytes(seq, op, cert, epoch, prev);
    let pins = SigningPins {
        domain: DOMAIN,
        journal: JOURNAL,
        target_log,
        policy_epoch: 7,
        prior_policy: PRIOR_POLICY,
    };
    let admin_input = signing_input(&pins, Role::AdminApprove, &admin.record, &subject).unwrap();
    let mut packages = vec![package(Role::AdminApprove, admin, &admin_input)];
    if let Some(predecessor) = predecessor {
        let input =
            signing_input(&pins, Role::PredecessorLog, &predecessor.record, &subject).unwrap();
        packages.push(package(Role::PredecessorLog, predecessor, &input));
    }
    let package_list = endorsement::encode_packages(&packages).unwrap();
    let mut bytes = subject;
    bytes.extend(e::b(&sha384(&package_list)));
    let event = authority_event::decode(&bytes, &ProfileSet::all()).unwrap();
    EventEvidence {
        event,
        package_list,
    }
}

fn exact_cert_payload(
    root: &RootPin,
    key: &SignerRecord,
    log: [u8; 16],
    kind_mask: u64,
) -> Vec<u8> {
    let mut out = CERT_TAG.to_vec();
    out.extend(e::b(&DOMAIN));
    out.extend(e::u(1));
    out.extend(e::b(&log));
    out.extend(e::u(kind_mask));
    out.extend(e::b(PROFILE_STRICT_ID));
    out.extend(e::b(&root.root_key_id));
    out.extend(e::b(PROFILE_DEFAULT_ID));
    out.extend(e::u(1));
    out.extend(e::b(b"sha384"));
    out.extend(e::b(&key.key_id));
    out.extend(e::b(ALG_STRICT));
    out.extend(e::b(&key.public_key));
    out.extend(e::u(100));
    out.extend(e::u(10_000));
    out.extend(e::u(0));
    out.extend(e::b(&[]));
    out.extend(e::u(0));
    out
}

fn exact_subject_bytes(seq: u64, op: u64, log: [u8; 16], kind: u64, cert: [u8; 48]) -> Vec<u8> {
    let mut out = EVENT_TAG.to_vec();
    out.extend(e::u(7));
    out.extend(e::b(&DOMAIN));
    out.extend(e::u(seq));
    out.extend(e::b(&[0x44; 48]));
    out.extend(e::b(&JOURNAL));
    out.extend(e::u(op));
    out.extend(e::b(&log));
    out.extend(e::u(kind));
    out.extend(e::b(&cert));
    out.extend(e::u(0));
    out.extend(e::b(&[]));
    out
}

fn make_exact_event(
    seq: u64,
    op: u64,
    log: [u8; 16],
    kind: u64,
    cert: [u8; 48],
    admin: &TestKey,
) -> EventEvidence {
    let subject = exact_subject_bytes(seq, op, log, kind, cert);
    let pins = SigningPins {
        domain: DOMAIN,
        journal: JOURNAL,
        target_log: log,
        policy_epoch: 7,
        prior_policy: PRIOR_POLICY,
    };
    let input = signing_input(&pins, Role::AdminApprove, &admin.record, &subject).unwrap();
    let packages = vec![package(Role::AdminApprove, admin, &input)];
    let package_list = endorsement::encode_packages(&packages).unwrap();
    let mut bytes = subject;
    bytes.extend(e::b(&sha384(&package_list)));
    let event = authority_event::decode(&bytes, &ProfileSet::all()).unwrap();
    EventEvidence {
        event,
        package_list,
    }
}

fn evidence<'a>(
    certificate_package: Option<&'a [u8]>,
    package_list: &'a [u8],
    signers: &'a SignerDirectory,
) -> LifecycleEvidence<'a> {
    static VERIFIER: StrictMlDsaVerifier = StrictMlDsaVerifier;
    static COMPOSITE: AcceptingComposite = AcceptingComposite;
    LifecycleEvidence {
        certificate_package,
        package_list,
        policy_epoch: 7,
        prior_policy: PRIOR_POLICY,
        signers,
        admin_threshold: 1,
        signature_verifier: &VERIFIER,
        composite_root_verifier: Some(&COMPOSITE),
        at_ms: 1_000,
    }
}

type CohortState = (
    CertificateLifecycle,
    RootQLedger,
    TestKey,
    TestKey,
    TestKey,
    [u8; 48],
    Vec<u8>,
    [u8; 48],
    Vec<u8>,
);

fn cohort_state() -> CohortState {
    let root = composite_root();
    let lifecycle =
        CertificateLifecycle::new(DOMAIN, JOURNAL, ProfileSet::all(), root.clone()).unwrap();
    let admin = TestKey::new(KeyClass::Admin);
    let log0 = TestKey::new(KeyClass::Log);
    let log1 = TestKey::new(KeyClass::Log);
    let payload0 = cert_payload(&root, &log0.record, 0, &[], b"sha384");
    let cert0 = sha384(&payload0);
    let payload1 = cert_payload(&root, &log1.record, 1, &cert0, b"sha384");
    let cert1 = sha384(&payload1);
    (
        lifecycle,
        RootQLedger::default(),
        admin,
        log0,
        log1,
        cert0,
        composite_package(&payload0),
        cert1,
        composite_package(&payload1),
    )
}

#[test]
fn cohort_positive_activation_binding_rotation_and_revocation() {
    let (mut lifecycle, mut ledger, admin, log0, log1, cert0, package0, cert1, package1) =
        cohort_state();
    let signers = SignerDirectory::new(vec![
        admin.record.clone(),
        log0.record.clone(),
        log1.record.clone(),
    ])
    .unwrap();

    let first = make_event(10, 3, cert0, 0, &[], &admin, None);
    lifecycle
        .apply_lifecycle_event(
            &first.event,
            &evidence(Some(&package0), &first.package_list, &signers),
            &mut ledger,
        )
        .unwrap();

    let repo = [0x33; 16];
    let target_log = [0x44; 16];
    let binding = RepoBinding {
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo,
            target_log,
            policy_epoch: 7,
        },
        home: DOMAIN,
        owner: [0x77; 16],
        template: PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![0x12; 48],
        },
        region: b"test-region".to_vec(),
        cert: cert0,
    };
    lifecycle.apply_repo_binding(&binding, 11).unwrap();

    let use0 = UsageExpectation {
        log: target_log,
        kind: 1,
        profile: Profile::Strict,
        usage: 1,
        hash_alg: b"sha384".to_vec(),
        cert: cert0,
        epoch: 0,
        signer_key_ids: log0.record.component_key_ids.clone(),
        repo: Some(repo),
        position: 11,
        at_ms: 1_000,
    };
    assert_eq!(lifecycle.verify_usage(&use0).unwrap().certificate_id, cert0);

    let rotate = make_event(20, 3, cert1, 1, &cert0, &admin, Some(&log0));
    lifecycle
        .apply_lifecycle_event(
            &rotate.event,
            &evidence(Some(&package1), &rotate.package_list, &signers),
            &mut ledger,
        )
        .unwrap();
    assert_eq!(
        lifecycle.verify_usage(&UsageExpectation {
            position: 20,
            ..use0.clone()
        }),
        Err(LifecycleError::CertificateNotActive)
    );

    let use1 = UsageExpectation {
        cert: cert1,
        epoch: 1,
        signer_key_ids: log1.record.component_key_ids.clone(),
        position: 20,
        ..use0.clone()
    };
    assert_eq!(lifecycle.verify_usage(&use1).unwrap().certificate_id, cert1);

    let revoke = make_event(30, 4, cert1, 1, &cert0, &admin, None);
    lifecycle
        .apply_lifecycle_event(
            &revoke.event,
            &evidence(None, &revoke.package_list, &signers),
            &mut ledger,
        )
        .unwrap();
    assert_eq!(
        lifecycle.verify_usage(&UsageExpectation {
            position: 30,
            ..use1
        }),
        Err(LifecycleError::RevokedSigner)
    );
}

#[test]
fn rotation_requires_contiguous_epoch_predecessor_and_role8() {
    let (mut lifecycle, mut ledger, admin, log0, log1, cert0, package0, cert1, package1) =
        cohort_state();
    let signers = SignerDirectory::new(vec![
        admin.record.clone(),
        log0.record.clone(),
        log1.record.clone(),
    ])
    .unwrap();
    let first = make_event(10, 3, cert0, 0, &[], &admin, None);
    lifecycle
        .apply_lifecycle_event(
            &first.event,
            &evidence(Some(&package0), &first.package_list, &signers),
            &mut ledger,
        )
        .unwrap();

    let missing_role8 = make_event(20, 3, cert1, 1, &cert0, &admin, None);
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &missing_role8.event,
            &evidence(Some(&package1), &missing_role8.package_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::MissingPredecessor)
    );

    let wrong_prev = make_event(20, 3, cert1, 1, &[0x99; 48], &admin, Some(&log0));
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &wrong_prev.event,
            &evidence(Some(&package1), &wrong_prev.package_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::PreviousCertificateMismatch)
    );

    let repeat_initial = make_event(20, 3, cert0, 0, &[], &admin, None);
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &repeat_initial.event,
            &evidence(Some(&package0), &repeat_initial.package_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::ActivationConflict)
    );
}

#[test]
fn revoked_signer_wrong_scope_signature_and_authdigest_are_rejected() {
    let (mut lifecycle, mut ledger, admin, log0, _log1, cert0, package0, _cert1, _package1) =
        cohort_state();
    let signers = SignerDirectory::new(vec![admin.record.clone(), log0.record.clone()]).unwrap();

    let payload_len = u32::from_be_bytes(package0[..4].try_into().unwrap()) as usize;
    let payload = &package0[4..4 + payload_len];
    let mut wrong_root_alg = e::b(payload);
    wrong_root_alg.extend(e::b(ALG_COMPOSITE_INTERIM));
    wrong_root_alg.extend(e::b(&[]));
    wrong_root_alg.extend(e::b(b"root-ok"));
    let good = make_event(10, 3, cert0, 0, &[], &admin, None);
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &good.event,
            &evidence(Some(&wrong_root_alg), &good.package_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::RootMismatch)
    );

    let wrong_target = make_event_with_target(10, 3, cert0, 0, &[], &admin, None, [0xee; 16]);
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &wrong_target.event,
            &evidence(Some(&package0), &wrong_target.package_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::InvalidSignature)
    );

    let mut bad_digest_list = good.package_list.clone();
    let last = bad_digest_list.len() - 1;
    bad_digest_list[last] ^= 1;
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &good.event,
            &evidence(Some(&package0), &bad_digest_list, &signers),
            &mut ledger,
        ),
        Err(LifecycleError::AuthDigestMismatch)
    );

    let mut revoked_admin = admin.record.clone();
    revoked_admin.revoked = true;
    let revoked_signers = SignerDirectory::new(vec![revoked_admin, log0.record.clone()]).unwrap();
    assert_eq!(
        lifecycle.apply_lifecycle_event(
            &good.event,
            &evidence(Some(&package0), &good.package_list, &revoked_signers),
            &mut ledger,
        ),
        Err(LifecycleError::RevokedSigner)
    );
}

#[test]
fn cohort_use_requires_prior_exact_repo_binding() {
    let (mut lifecycle, mut ledger, admin, log0, _log1, cert0, package0, _cert1, _package1) =
        cohort_state();
    let signers = SignerDirectory::new(vec![admin.record.clone(), log0.record.clone()]).unwrap();
    let first = make_event(10, 3, cert0, 0, &[], &admin, None);
    lifecycle
        .apply_lifecycle_event(
            &first.event,
            &evidence(Some(&package0), &first.package_list, &signers),
            &mut ledger,
        )
        .unwrap();

    let expectation = UsageExpectation {
        log: [0x44; 16],
        kind: 1,
        profile: Profile::Strict,
        usage: 1,
        hash_alg: b"sha384".to_vec(),
        cert: cert0,
        epoch: 0,
        signer_key_ids: log0.record.component_key_ids.clone(),
        repo: Some([0x33; 16]),
        position: 10,
        at_ms: 1_000,
    };
    assert_eq!(
        lifecycle.verify_usage(&expectation),
        Err(LifecycleError::RepoBindingMissing)
    );
}

#[test]
fn bootstrap_after_ordered_journal_replay_is_rejected() {
    let (mut lifecycle, mut ledger, admin, log0, _log1, cert0, package0, _cert1, _package1) =
        cohort_state();
    let signers = SignerDirectory::new(vec![admin.record.clone(), log0.record.clone()]).unwrap();
    let first = make_event(10, 3, cert0, 0, &[], &admin, None);
    lifecycle
        .apply_lifecycle_event(
            &first.event,
            &evidence(Some(&package0), &first.package_list, &signers),
            &mut ledger,
        )
        .unwrap();
    assert_eq!(
        lifecycle.activate_bootstrap(cert0, &package0, &mut ledger, None, 1_000),
        Err(LifecycleError::EventOrder)
    );
}

#[test]
fn detached_authorization_input_uses_wire_sh_ctx_and_k_widths() {
    let admin = TestKey::new(KeyClass::Admin);
    let pins = SigningPins {
        domain: DOMAIN,
        journal: JOURNAL,
        target_log: JOURNAL,
        policy_epoch: 7,
        prior_policy: PRIOR_POLICY,
    };
    let subject = b"subject";
    let input = signing_input(&pins, Role::AdminApprove, &admin.record, subject).unwrap();
    let sh_len = signed_header_bytes(&admin.record).unwrap().len();
    assert_eq!(sh_len, 96);
    let ctx_len = 20 + 20 + 4 + 20 + 8;
    let tag_len = 4 + EVENT_TAG.len();
    let k_offset = AUTH_INPUT_PREFIX.len() + sh_len + ctx_len + 8 + tag_len + 8;
    assert_eq!(
        input.get(k_offset..k_offset + 4),
        Some(48u32.to_be_bytes().as_slice())
    );
    assert_eq!(
        input.get(k_offset + 4..k_offset + 52),
        Some(admin.record.key_id.as_slice())
    );
    let subject_len_offset = k_offset + 52;
    assert_eq!(
        input.get(subject_len_offset..subject_len_offset + 4),
        Some(7u32.to_be_bytes().as_slice())
    );
    assert!(input.ends_with(&PRIOR_POLICY));
}

#[test]
fn exact_log_type7_activation_use_and_revocation_positive() {
    let root = composite_root();
    let mut lifecycle =
        CertificateLifecycle::new(DOMAIN, JOURNAL, ProfileSet::all(), root.clone()).unwrap();
    let mut ledger = RootQLedger::default();
    let admin = TestKey::new(KeyClass::Admin);
    let log_key = TestKey::new(KeyClass::Log);
    let signers = SignerDirectory::new(vec![admin.record.clone(), log_key.record.clone()]).unwrap();
    let exact_log = [0x55; 16];
    let payload = exact_cert_payload(&root, &log_key.record, exact_log, 2);
    let cert = sha384(&payload);
    let package = composite_package(&payload);

    let activate = make_exact_event(5, 1, exact_log, 2, cert, &admin);
    lifecycle
        .apply_lifecycle_event(
            &activate.event,
            &evidence(Some(&package), &activate.package_list, &signers),
            &mut ledger,
        )
        .unwrap();
    let expectation = UsageExpectation {
        log: exact_log,
        kind: 2,
        profile: Profile::Strict,
        usage: 1,
        hash_alg: b"sha384".to_vec(),
        cert,
        epoch: 0,
        signer_key_ids: log_key.record.component_key_ids.clone(),
        repo: None,
        position: 5,
        at_ms: 1_000,
    };
    assert_eq!(
        lifecycle.verify_usage(&expectation).unwrap().certificate_id,
        cert
    );

    let revoke = make_exact_event(8, 2, exact_log, 2, cert, &admin);
    lifecycle
        .apply_lifecycle_event(
            &revoke.event,
            &evidence(None, &revoke.package_list, &signers),
            &mut ledger,
        )
        .unwrap();
    assert_eq!(
        lifecycle.verify_usage(&UsageExpectation {
            position: 8,
            ..expectation
        }),
        Err(LifecycleError::RevokedSigner)
    );
}
