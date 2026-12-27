use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::authority_event::{self};
use pqvcs_server_identity::certificate_lifecycle::{LifecycleError, LifecycleEvidence, RootPin};
use pqvcs_server_identity::logkeycert_v2;
use pqvcs_server_identity::root_transition::{AuthDigest, RootSigCheck};
use pqvcs_server_proofs_core::bootstrap_validator::{self, BootstrapError};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

// Cold section-7 trust positives and single-field negatives.

use crate::custody_fixture::{composite, fixture};
use aws_lc_rs::digest;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID};
use pqvcs_server_identity::certificate_lifecycle::{
    typed_key_ids, CompositeCertificateVerifier, ExternalVerificationRefusal,
    LifecycleSignatureVerifier, SignatureVerificationRefusal, SignerDirectory, SignerRecord,
    UsageExpectation,
};
use pqvcs_server_identity::endorsement::{self, KeyClass, Role};
use pqvcs_server_identity::logkeycert_v2::{
    CertPackage, KIND_IDENTITY, KIND_JOURNAL, KIND_REPO, TAG as CERT_TAG, USAGE_CHECKPOINT,
};
use pqvcs_server_identity::repo_binding::{
    Ctx, Expect as BindingExpect, HashAlgorithm, PayloadId, RepoBinding,
};
use pqvcs_server_proofs_core::bootstrap_validator::{FirstBinding, SignatureRefusal};
use pqvcs_server_proofs_core::cold_trust::{
    verify_cold_trust, ColdTrustError, LifecycleOccurrence, RepoBindingOccurrence,
    VerifiedColdTrust,
};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_server_proofs_custody::genesis_container::GenesisContainer;
use pqvcs_wire_test_support::wire as e;

fn sha(bytes: &[u8]) -> [u8; 48] {
    digest::digest(&digest::SHA384, bytes)
        .as_ref()
        .try_into()
        .unwrap()
}
fn object_hash(bytes: &[u8]) -> Digest48 {
    Digest48::from_array(sha(bytes))
}

#[derive(Debug)]
struct NativeSha384;
impl NativeHasher for NativeSha384 {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        (alg == HashAlg::Sha384).then(|| sha(bytes).to_vec())
    }
}

#[derive(Debug, Default)]
struct AcceptBootstrap;
impl bootstrap_validator::BootstrapSignatureVerifier for AcceptBootstrap {
    fn verify_root(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8; 48],
        _: &[u8],
    ) -> Result<(), SignatureRefusal> {
        Ok(())
    }
    fn verify_role(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<(), SignatureRefusal> {
        Ok(())
    }
}

#[derive(Debug)]
struct AcceptComposite;
impl CompositeCertificateVerifier for AcceptComposite {
    fn verify_certificate(
        &self,
        package: &CertPackage,
        _: &[u8; 48],
        _: &RootPin,
    ) -> Result<(), ExternalVerificationRefusal> {
        if package.root_signature == b"root-ok" {
            Ok(())
        } else {
            Err(ExternalVerificationRefusal)
        }
    }
}

#[derive(Debug)]
struct AcceptLifecycle;
impl LifecycleSignatureVerifier for AcceptLifecycle {
    fn verify_signature(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        Ok(())
    }
}

#[derive(Debug)]
struct Sha384Digest;
impl AuthDigest for Sha384Digest {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        sha(bytes)
    }
}

#[derive(Debug)]
struct NoRootSignatures;
impl RootSigCheck for NoRootSignatures {
    fn verifies(
        &self,
        _: &[u8; 48],
        _: &[u8],
        _: &pqvcs_server_identity::authority_event::RootPackage,
    ) -> bool {
        false
    }
}

fn split_typed(typed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut r = pqvcs_server_foundation::rec_codec::Reader::new(typed);
    let alg = r.b().unwrap().bytes.to_vec();
    let public = r.b().unwrap().bytes.to_vec();
    r.finish().unwrap();
    (alg, public)
}

fn composite_parts(seed: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>, [u8; 48]) {
    let typed = composite(seed, seed.wrapping_add(1));
    let (alg, public) = split_typed(&typed);
    let id = typed_key_ids(&alg, &public).unwrap().0;
    (typed, alg, public, id)
}

#[allow(clippy::too_many_arguments)]
fn scoped_cert(
    root_id: [u8; 48],
    scope: u64,
    log: &[u8],
    kind_mask: u64,
    key_public: &[u8],
    key_id: [u8; 48],
    epoch: u64,
    previous: &[u8],
) -> Vec<u8> {
    let payload = [
        CERT_TAG.to_vec(),
        e::b(&[0xd0; 16]),
        e::u(scope),
        e::b(log),
        e::u(kind_mask),
        e::b(PROFILE_DEFAULT_ID),
        e::b(&root_id),
        e::b(PROFILE_DEFAULT_ID),
        e::u(USAGE_CHECKPOINT),
        e::b(b"sha384"),
        e::b(&key_id),
        e::b(ALG_COMPOSITE_RFC),
        e::b(key_public),
        e::u(100),
        e::u(10_000),
        e::u(epoch),
        e::b(previous),
        e::u(if epoch == 0 { 0 } else { 1 }),
    ]
    .concat();
    [
        e::b(&payload),
        e::b(ALG_COMPOSITE_RFC),
        e::b(b""),
        e::b(b"root-ok"),
    ]
    .concat()
}

fn exact_cert(
    root_id: [u8; 48],
    log: [u8; 16],
    kind_mask: u64,
    key_public: &[u8],
    key_id: [u8; 48],
    epoch: u64,
    previous: &[u8],
) -> Vec<u8> {
    scoped_cert(
        root_id, 1, &log, kind_mask, key_public, key_id, epoch, previous,
    )
}

fn domain_repo_cert(root_id: [u8; 48], key_public: &[u8], key_id: [u8; 48]) -> Vec<u8> {
    scoped_cert(root_id, 2, &[], KIND_REPO, key_public, key_id, 0, &[])
}

fn cert_payload_id(package: &[u8]) -> [u8; 48] {
    let decoded = logkeycert_v2::decode_package(package, &ProfileSet::all()).unwrap();
    sha(&decoded.payload)
}

struct Coherent {
    container: Vec<u8>,
    pin: PinFile,
    binding: Vec<u8>,
    expect: BindingExpect,
    authorizations: Vec<pqvcs_server_proofs_custody::genesis_container::RolePackage>,
    genesis: GenesisContainer,
    journal_cert: Vec<u8>,
    identity_cert: Vec<u8>,
    repo_cert: Vec<u8>,
    rotated_journal_cert: Vec<u8>,
    admin: SignerRecord,
    journal_log_record: SignerRecord,
}

fn coherent() -> Coherent {
    let base = fixture();
    let (_, root_alg, root_public, root_id) = composite_parts(0x60);
    let (_, _, journal_public, journal_id) = composite_parts(0x30);
    let (_, _, identity_public, identity_id) = composite_parts(0x38);
    let (_, _, rotated_public, rotated_id) = composite_parts(0x40);
    let (_, _, repo_public, repo_id) = composite_parts(0x48);
    let journal = [1u8; 16];
    let identity = [2u8; 16];
    let journal_cert = exact_cert(
        root_id,
        journal,
        KIND_JOURNAL,
        &journal_public,
        journal_id,
        0,
        &[],
    );
    let identity_cert = exact_cert(
        root_id,
        identity,
        KIND_IDENTITY,
        &identity_public,
        identity_id,
        0,
        &[],
    );
    let rotated_journal_cert = exact_cert(
        root_id,
        journal,
        KIND_JOURNAL,
        &rotated_public,
        rotated_id,
        1,
        &cert_payload_id(&journal_cert),
    );
    let repo_cert = domain_repo_cert(root_id, &repo_public, repo_id);
    let certs = vec![
        journal_cert.clone(),
        identity_cert.clone(),
        repo_cert.clone(),
    ];
    let mut raw_ids: Vec<[u8; 48]> = certs.iter().map(|cert| cert_payload_id(cert)).collect();
    raw_ids.sort();
    let ids: Vec<Vec<u8>> = raw_ids.iter().map(|id| e::b(id)).collect();

    let roster_field = base
        .g
        .0
        .iter()
        .find(|(name, _)| *name == "roster")
        .unwrap()
        .1
        .clone();
    let roster_bytes = roster_field[4..].to_vec();
    let mut f = base
        .with_g("proposerTypedPK", e::b(&composite(0x41, 0x42)))
        .with_g("rootKeyBytes", e::b(&root_public))
        .with_g("rootKeyID", e::b(&root_id))
        .with_g("bootstrapCerts", e::list(&ids))
        .with_g("witnessPolicyDigest", e::b(&sha(&roster_bytes)))
        .with_g("closedAtMs", e::u(1_000));
    f.certs = certs;
    f.root = [e::b(&root_alg), e::b(b""), e::b(b"root-ok")].concat();

    let mut genesis =
        GenesisContainer::decode(&f.bytes(), &ProfileSet::all(), &object_hash).unwrap();
    let admin_keys = genesis.body().unwrap().recovery.admins.clone();
    for (package, (_, typed)) in genesis
        .packages
        .iter_mut()
        .filter(|p| p.role == 3)
        .zip(admin_keys.iter())
    {
        let (algorithm, public) = split_typed(typed);
        package.signer = typed_key_ids(&algorithm, &public).unwrap().0;
        package.sig_alg = algorithm;
    }
    genesis
        .packages
        .sort_by_key(|package| (package.role, package.signer));
    let container = genesis.encode().unwrap();
    let genesis = GenesisContainer::decode(&container, &ProfileSet::all(), &object_hash).unwrap();
    let body = genesis.body().unwrap();

    let template_digest = sha(&body.initial_repo_policy);
    let expect = BindingExpect {
        ctx: Ctx {
            domain: genesis.event.domain,
            journal: body.journal_log,
            repo: [0x32; 16],
            target_log: [0x33; 16],
            policy_epoch: 0,
        },
        genesis_template: PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: template_digest.to_vec(),
        },
        genesis_region: body.region_tag.clone(),
        repo_already_bound: false,
        target_log_already_bound: false,
    };
    let binding = RepoBinding {
        ctx: expect.ctx,
        home: expect.ctx.domain,
        owner: body.initial_owner,
        template: expect.genesis_template.clone(),
        region: body.region_tag.clone(),
        cert: cert_payload_id(&repo_cert),
    }
    .encode()
    .unwrap();
    let authorizations = genesis
        .packages
        .iter()
        .filter(|p| matches!(p.role, 3 | 4))
        .cloned()
        .collect();

    let mut typed_owner = Vec::new();
    pqvcs_server_foundation::rec_codec::put_b(&mut typed_owner, &body.proposer_alg).unwrap();
    pqvcs_server_foundation::rec_codec::put_b(&mut typed_owner, &body.proposer_public).unwrap();
    let pin = PinFile {
        domain: genesis.event.domain,
        genesis: TypedId {
            alg: HashAlg::Sha384,
            digest: sha(&genesis.genesis).to_vec(),
        },
        root_profile: PROFILE_DEFAULT_ID.to_vec(),
        root_alg: body.root_algorithm.clone(),
        root_public: body.root_key_bytes.clone(),
        root_id: body.root_key_id,
        native_hash: body.native_hash.clone(),
        region: body.region_tag.clone(),
        owner: body.initial_owner,
        owner_typed_pk: typed_owner,
        recovery: sha(&genesis.recovery_bytes().unwrap()),
        policy: sha(&body.initial_repo_policy),
        origin: body.publication_origin.clone(),
        roster: sha(&genesis.roster_bytes().unwrap()),
        publisher_note_key: b"pub+zz".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    };
    let admin = SignerRecord::new(
        KeyClass::Admin,
        Profile::Strict,
        ALG_STRICT.to_vec(),
        vec![0x51; 2592],
        false,
    )
    .unwrap();
    let journal_log_record = SignerRecord::new(
        KeyClass::Log,
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        journal_public,
        false,
    )
    .unwrap();
    Coherent {
        container,
        pin,
        binding,
        expect,
        authorizations,
        genesis,
        journal_cert,
        identity_cert,
        repo_cert,
        rotated_journal_cert,
        admin,
        journal_log_record,
    }
}

fn cert_item(package: &[u8], activation_seq: u64, header_hash: &[u8]) -> Vec<u8> {
    let body = [e::b(package), e::u(activation_seq), e::b(header_hash)].concat();
    [e::u(1), e::b(&body)].concat()
}

fn bootstrap_item(container: &[u8]) -> Vec<u8> {
    [e::u(0), e::b(container)].concat()
}

fn repo_binding_event(c: &Coherent, seq: u64) -> Vec<u8> {
    let mut event = authority_event::TAG.to_vec();
    event.extend(e::u(8));
    event.extend(e::b(&c.genesis.event.domain));
    event.extend(e::u(seq));
    event.extend(e::b(&[0x43; 48]));
    event.extend(e::b(&c.genesis.body().unwrap().journal_log));
    event.extend(e::b(&c.binding));
    event.extend(e::b(&[0x77; 48]));
    authority_event::decode(&event, &ProfileSet::all()).unwrap();
    event
}

fn event_header_hash(event: &[u8]) -> Vec<u8> {
    sha(&event[..65 + 48]).to_vec()
}

fn lifecycle_occurrence<'a>(
    event: &'a [u8],
    package_list: &'a [u8],
    signers: &'a SignerDirectory,
    verifier: &'a AcceptLifecycle,
    composite: &'a AcceptComposite,
) -> LifecycleOccurrence<'a> {
    LifecycleOccurrence {
        event_bytes: event,
        evidence: LifecycleEvidence {
            certificate_package: None,
            package_list,
            policy_epoch: 0,
            prior_policy: [0x66; 48],
            signers,
            admin_threshold: 1,
            signature_verifier: verifier,
            composite_root_verifier: Some(composite),
            at_ms: 1_500,
        },
    }
}

fn package_list_admin(c: &Coherent) -> Vec<u8> {
    let admin_package = endorsement::Package {
        role: Role::AdminApprove,
        signer: Digest48::from_array(c.admin.key_id),
        sig_alg: ALG_STRICT.to_vec(),
        sig: b"accepted-admin".to_vec(),
    };
    endorsement::encode_packages(&[admin_package]).unwrap()
}

fn package_list_with_predecessor(c: &Coherent) -> Vec<u8> {
    let admin_package = endorsement::Package {
        role: Role::AdminApprove,
        signer: Digest48::from_array(c.admin.key_id),
        sig_alg: ALG_STRICT.to_vec(),
        sig: b"accepted-admin".to_vec(),
    };
    let predecessor_package = endorsement::Package {
        role: Role::PredecessorLog,
        signer: Digest48::from_array(c.journal_log_record.key_id),
        sig_alg: ALG_COMPOSITE_RFC.to_vec(),
        sig: b"accepted-predecessor".to_vec(),
    };
    endorsement::encode_packages(&[admin_package, predecessor_package]).unwrap()
}

fn type7_rotation_event(c: &Coherent, seq: u64) -> (Vec<u8>, Vec<u8>) {
    let cert = cert_payload_id(&c.rotated_journal_cert);
    let prev = cert_payload_id(&c.journal_cert);
    let mut event = authority_event::TAG.to_vec();
    event.extend(e::u(7));
    event.extend(e::b(&c.genesis.event.domain));
    event.extend(e::u(seq));
    event.extend(e::b(&[0x44; 48]));
    event.extend(e::b(&c.genesis.body().unwrap().journal_log));
    event.extend(e::u(1));
    event.extend(e::b(&[1u8; 16]));
    event.extend(e::u(3));
    event.extend(e::b(&cert));
    event.extend(e::u(1));
    event.extend(e::b(&prev));
    let package_list = package_list_with_predecessor(c);
    event.extend(e::b(&sha(&package_list)));
    authority_event::decode(&event, &ProfileSet::all()).unwrap();
    (event, package_list)
}

fn type7_revocation_event(c: &Coherent, seq: u64) -> (Vec<u8>, Vec<u8>) {
    let cert = cert_payload_id(&c.rotated_journal_cert);
    let prev = cert_payload_id(&c.journal_cert);
    let mut event = authority_event::TAG.to_vec();
    event.extend(e::u(7));
    event.extend(e::b(&c.genesis.event.domain));
    event.extend(e::u(seq));
    event.extend(e::b(&[0x45; 48]));
    event.extend(e::b(&c.genesis.body().unwrap().journal_log));
    event.extend(e::u(2));
    event.extend(e::b(&[1u8; 16]));
    event.extend(e::u(3));
    event.extend(e::b(&cert));
    event.extend(e::u(1));
    event.extend(e::b(&prev));
    let package_list = package_list_admin(c);
    event.extend(e::b(&sha(&package_list)));
    authority_event::decode(&event, &ProfileSet::all()).unwrap();
    (event, package_list)
}

struct PositiveArtifacts {
    items: Vec<Vec<u8>>,
    event: Vec<u8>,
    packages: Vec<u8>,
    signers: SignerDirectory,
}

fn positive_items(c: &Coherent, event_hash: &[u8]) -> Vec<Vec<u8>> {
    let genesis_hash = sha(&c.genesis.genesis);
    let mut kind1 = vec![
        (
            cert_payload_id(&c.journal_cert),
            cert_item(&c.journal_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.identity_cert),
            cert_item(&c.identity_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.repo_cert),
            cert_item(&c.repo_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.rotated_journal_cert),
            cert_item(&c.rotated_journal_cert, 5, event_hash),
        ),
    ];
    kind1.sort_by_key(|(id, _)| *id);
    let mut items = vec![bootstrap_item(&c.container)];
    items.extend(kind1.into_iter().map(|(_, item)| item));
    items
}

fn positive_artifacts(c: &Coherent) -> PositiveArtifacts {
    let (event, packages) = type7_rotation_event(c, 5);
    let items = positive_items(c, &event_header_hash(&event));
    let signers =
        SignerDirectory::new(vec![c.admin.clone(), c.journal_log_record.clone()]).unwrap();
    PositiveArtifacts {
        items,
        event,
        packages,
        signers,
    }
}

fn verify_items(
    c: &Coherent,
    items: &[Vec<u8>],
    lifecycle_events: &[LifecycleOccurrence<'_>],
) -> Result<VerifiedColdTrust, ColdTrustError> {
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    let binding = RepoBinding::decode(&c.binding, &c.expect).unwrap();
    let binding_event = repo_binding_event(c, 1);
    let repo_bindings = [RepoBindingOccurrence {
        event_bytes: &binding_event,
        binding,
    }];
    verify_cold_trust(
        &refs,
        &c.pin,
        FirstBinding {
            bytes: &c.binding,
            expect: &c.expect,
            authorizations: &c.authorizations,
        },
        &repo_bindings,
        lifecycle_events,
        &[],
        &ProfileSet::all(),
        &object_hash,
        &NativeSha384,
        &AcceptBootstrap,
        Some(&AcceptComposite),
        &Sha384Digest,
        &NoRootSignatures,
    )
}

#[test]
fn at06_positive_cold_pin_bootstrap_and_later_certificate_chain() {
    let c = coherent();
    let artifacts = positive_artifacts(&c);
    let verifier = AcceptLifecycle;
    let composite = AcceptComposite;
    let occurrence = lifecycle_occurrence(
        &artifacts.event,
        &artifacts.packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    let verified = verify_items(&c, &artifacts.items, &[occurrence]).unwrap();
    assert_eq!(verified.certificate_ids.len(), 4);
    assert_eq!(verified.bootstrap.first_binding.ctx.repo, c.expect.ctx.repo);
    assert_eq!(verified.root_transitions.len(), 0);
    let rotated = cert_payload_id(&c.rotated_journal_cert);
    assert!(verified.certificate_ids.contains(&rotated));

    let (_, repo_alg, repo_public, _) = composite_parts(0x48);
    let (_, repo_components) = typed_key_ids(&repo_alg, &repo_public).unwrap();
    let repo_usage = UsageExpectation {
        log: c.expect.ctx.target_log,
        kind: 1,
        profile: Profile::Default,
        usage: USAGE_CHECKPOINT,
        hash_alg: b"sha384".to_vec(),
        cert: cert_payload_id(&c.repo_cert),
        epoch: 0,
        signer_key_ids: repo_components,
        repo: Some(c.expect.ctx.repo),
        position: 1,
        at_ms: 1_500,
    };
    assert!(verified.lifecycle.verify_usage(&repo_usage).is_ok());
}

#[test]
fn at06_mutant_substituted_domain_pin_is_rejected() {
    let mut c = coherent();
    let artifacts = positive_artifacts(&c);
    let verifier = AcceptLifecycle;
    let composite = AcceptComposite;
    let occurrence = lifecycle_occurrence(
        &artifacts.event,
        &artifacts.packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    c.pin.domain[0] ^= 1;
    let error = verify_items(&c, &artifacts.items, &[occurrence]).unwrap_err();
    assert!(matches!(
        error,
        ColdTrustError::Bootstrap(BootstrapError::Pin(_))
    ));
}

#[test]
fn at06_mutant_substituted_lifecycle_header_is_rejected() {
    let c = coherent();
    let artifacts = positive_artifacts(&c);
    let verifier = AcceptLifecycle;
    let composite = AcceptComposite;
    let occurrence = lifecycle_occurrence(
        &artifacts.event,
        &artifacts.packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    let rotated_id = cert_payload_id(&c.rotated_journal_cert);
    let mut ordered_ids = [
        cert_payload_id(&c.journal_cert),
        cert_payload_id(&c.identity_cert),
        cert_payload_id(&c.repo_cert),
        rotated_id,
    ];
    ordered_ids.sort();
    let index = 1 + ordered_ids.iter().position(|id| *id == rotated_id).unwrap();
    let mut substituted = artifacts.items.clone();
    let at = substituted[index].len() - 1;
    substituted[index][at] ^= 1;
    let error = verify_items(&c, &substituted, &[occurrence]).unwrap_err();
    assert!(matches!(
        error,
        ColdTrustError::ScopeMismatch {
            field: "lifecycleHeaderHash",
            ..
        }
    ));
}

#[test]
fn at_a_gen_mutant_missing_or_unused_committed_occurrence_is_rejected() {
    let c = coherent();
    let artifacts = positive_artifacts(&c);
    let missing = verify_items(&c, &artifacts.items, &[]).unwrap_err();
    assert!(matches!(
        missing,
        ColdTrustError::MissingOccurrence { seq: 5 }
    ));

    let verifier = AcceptLifecycle;
    let composite = AcceptComposite;
    let occurrence = lifecycle_occurrence(
        &artifacts.event,
        &artifacts.packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    let genesis_hash = sha(&c.genesis.genesis);
    let mut seq0 = [
        (
            cert_payload_id(&c.journal_cert),
            cert_item(&c.journal_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.identity_cert),
            cert_item(&c.identity_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.repo_cert),
            cert_item(&c.repo_cert, 0, &genesis_hash),
        ),
    ];
    seq0.sort_by_key(|(id, _)| *id);
    let mut bootstrap_only = vec![bootstrap_item(&c.container)];
    bootstrap_only.extend(seq0.into_iter().map(|(_, item)| item));
    let unused = verify_items(&c, &bootstrap_only, &[occurrence]).unwrap_err();
    assert!(matches!(
        unused,
        ColdTrustError::UnusedOccurrence { seq: 5 }
    ));
}

#[test]
fn at_a_gen_mutant_unknown_duplicate_and_unordered_items_fail_exactly() {
    let c = coherent();
    let artifacts = positive_artifacts(&c);

    let mut unknown = artifacts.items.clone();
    unknown[1][7] = 9;
    let error = verify_items(&c, &unknown, &[]).unwrap_err();
    assert!(matches!(
        error,
        ColdTrustError::Item(pqvcs_server_foundation::wire::WireError {
            kind: pqvcs_server_foundation::wire::WireErrorKind::InvalidValue,
            offset: 7,
            ..
        })
    ));

    let mut duplicate = artifacts.items.clone();
    duplicate.insert(2, duplicate[1].clone());
    let error = verify_items(&c, &duplicate, &[]).unwrap_err();
    assert!(matches!(
        error,
        ColdTrustError::Ordering(pqvcs_server_foundation::wire::WireError {
            kind: pqvcs_server_foundation::wire::WireErrorKind::InvalidValue,
            field: "itemOrder",
            ..
        })
    ));

    let mut reordered = artifacts.items.clone();
    reordered.swap(1, 2);
    let error = verify_items(&c, &reordered, &[]).unwrap_err();
    assert!(matches!(error, ColdTrustError::Ordering(_)));
}

#[test]
fn committed_revocation_is_replayed_and_revokes_later_usage() {
    let c = coherent();
    let artifacts = positive_artifacts(&c);
    let (revocation_event, revocation_packages) = type7_revocation_event(&c, 7);
    let verifier = AcceptLifecycle;
    let composite = AcceptComposite;
    let activation = lifecycle_occurrence(
        &artifacts.event,
        &artifacts.packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    let revocation = lifecycle_occurrence(
        &revocation_event,
        &revocation_packages,
        &artifacts.signers,
        &verifier,
        &composite,
    );
    let verified = verify_items(&c, &artifacts.items, &[activation, revocation]).unwrap();

    let (_, rotated_alg, rotated_public, _) = composite_parts(0x40);
    let (_, rotated_components) = typed_key_ids(&rotated_alg, &rotated_public).unwrap();
    let mut usage = UsageExpectation {
        log: [1u8; 16],
        kind: 3,
        profile: Profile::Default,
        usage: USAGE_CHECKPOINT,
        hash_alg: b"sha384".to_vec(),
        cert: cert_payload_id(&c.rotated_journal_cert),
        epoch: 1,
        signer_key_ids: rotated_components,
        repo: None,
        position: 6,
        at_ms: 1_500,
    };
    assert!(verified.lifecycle.verify_usage(&usage).is_ok());
    usage.position = 7;
    assert!(matches!(
        verified.lifecycle.verify_usage(&usage),
        Err(LifecycleError::RevokedSigner)
    ));
}

#[test]
fn sequence_zero_item_must_commit_exact_bootstrap_package() {
    let c = coherent();
    let genesis_hash = sha(&c.genesis.genesis);
    let mut mutated = c.journal_cert.clone();
    let last = mutated.len() - 1;
    mutated[last] ^= 1;
    let mut entries = [
        (
            cert_payload_id(&c.journal_cert),
            cert_item(&mutated, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.identity_cert),
            cert_item(&c.identity_cert, 0, &genesis_hash),
        ),
        (
            cert_payload_id(&c.repo_cert),
            cert_item(&c.repo_cert, 0, &genesis_hash),
        ),
    ];
    entries.sort_by_key(|(id, _)| *id);
    let mut items = vec![bootstrap_item(&c.container)];
    items.extend(entries.into_iter().map(|(_, item)| item));
    let error = verify_items(&c, &items, &[]).unwrap_err();
    assert!(matches!(
        error,
        ColdTrustError::ScopeMismatch {
            field: "certPackage",
            ..
        }
    ));
}
