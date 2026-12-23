//! AT-06/AT-18 warm artifact evidence: audit-client extension of pinned Flog/J state,
//! artifact digest binding, contiguous publication suffixes, incomplete evidence and rollback refusal.

use std::collections::BTreeSet;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Ctx};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::wire::{SignedHeader, ALG_COMPOSITE_RFC};
use pqvcs_server_hosted::artifact_export::{ArtifactExportScope, ArtifactExportSelector};
use pqvcs_server_hosted::artifact_ingest::TAG as ARTIFACT_TAG;
use pqvcs_server_hosted::artifact_ingest::{
    decode_statement, role9_signing_input, ArtifactDestination, ArtifactSignatureVerifier,
};
use pqvcs_server_hosted::artifact_warm::{
    verify_warm_artifact_evidence, WarmArtifactAuditInput, WarmArtifactAuditReport,
    WarmArtifactDependency, WarmArtifactError, WarmArtifactEvidence,
};
use pqvcs_server_identity::authority_event::Body;
use pqvcs_server_identity::authority_event::{
    AuthorityEvent, EventType, Genesis, ProjectionBody, RootPackage,
};
use pqvcs_server_identity::certificate_lifecycle::{
    typed_key_ids, CertificateLifecycle, RootPin, RootQLedger,
};
use pqvcs_server_identity::checkpoint_v2::{CheckpointKind, CheckpointV2};
use pqvcs_server_identity::endorsement::Package;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::repo_binding::{HashAlgorithm, PayloadId, RepoBinding};
use pqvcs_server_identity::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use pqvcs_server_ops::locator::parse_canonical;
use pqvcs_server_ops::locator::Locator;
use pqvcs_server_proofs::bootstrap_validator::ValidatedBootstrap;
use pqvcs_server_proofs::cold_trust::VerifiedColdTrust;
use pqvcs_server_proofs::external_pin::PinFile;
use pqvcs_server_proofs::genesis_container::GenesisContainer;
use pqvcs_server_proofs::manifest_subject_replay::{ArtifactPromotionFacts, ReplayedSubject};
use pqvcs_server_proofs::native_role_paths::{
    NativeHeadRole, TrustedNativeHead, VerifiedNativeHead, VerifiedNativeRolePaths,
};
use pqvcs_server_proofs::note_time::{
    PublicationNoteRole, VerifiedNoteTime, VerifiedPublicationNote,
};
use pqvcs_server_proofs::offline_bundle::{OfflineBundleBudget, OfflineBundleInput};
use pqvcs_server_proofs::projected_carrier::CarrierKind;
use pqvcs_server_proofs::proof_checkpoints::ProofCheckpointBudget;
use pqvcs_server_proofs::proof_checkpoints::{ProofCheckpointDependency, ProofCheckpointPin};
use pqvcs_server_proofs::proof_composition::ProofCompositionRequirements;
use pqvcs_server_proofs::proof_composition::{ProofCompletion, ProofComposition, ProofSubjectPin};
use pqvcs_server_proofs::proof_preimage::{DependencyCensus, ProofPreimageDictionary};
use pqvcs_server_proofs::proof_preimage::{NativeHasher, PreimageForm, PreimageItem};
use pqvcs_server_proofs::publication_roles::{VerifiedPublicationLeaf, VerifiedPublicationRoles};
use pqvcs_server_proofs::suffix_preimages::{PolicySnapshot, VerifiedHistory, WarmStart};
use pqvcs_wire::capsule::{Id, SubjectKind};
use pqvcs_wire::signer_roster::{Operator, Roster};
use std::collections::BTreeMap;

const DOMAIN: [u8; 16] = [1; 16];
const REPO: [u8; 16] = [2; 16];
const JOURNAL: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [12; 16];
const IDENTITY: [u8; 16] = [5; 16];
const ORIGIN: &[u8] = b"test-origin";
const COVER_SIZE: u64 = 8;
const TARGET_COVER_SIZE: u64 = 12;
const PRIOR_SIZE: u64 = 4;
const PRIOR_TARGET_SIZE: u64 = 6;
const SEQ: u64 = 7;
const INDEX: u64 = 6;
const ALG: &[u8] = b"ML-DSA-87";

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % alg.width();
        out[slot] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    Some(out)
}
fn hash(bytes: &[u8]) -> Vec<u8> {
    fake_hash(HashAlg::Sha384, bytes).expect("hash")
}
fn typed(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}
fn typed_digest(digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest,
    }
}
fn capsule_id(id: &TypedId) -> Id {
    (id.alg.name().to_vec(), id.digest.clone())
}
fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}
fn b32(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("test length")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}
fn list32(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = u32::try_from(items.len())
        .expect("test count")
        .to_be_bytes()
        .to_vec();
    for item in items {
        out.extend_from_slice(item);
    }
    out
}
fn d16(bytes: [u8; 16]) -> Vec<u8> {
    b32(&bytes)
}
fn wire_id(id: &TypedId) -> Vec<u8> {
    [b32(id.alg.name()), b32(&id.digest)].concat()
}

struct Key {
    public: Vec<u8>,
    signer: [u8; 48],
}
impl Key {
    fn new() -> Self {
        let public = vec![0x42; 2592];
        let (_, components) = typed_key_ids(ALG, &public).expect("typed key");
        Self {
            public,
            signer: components[0],
        }
    }
    fn sign(input: &[u8]) -> Vec<u8> {
        [b"test-signature:".as_slice(), input].concat()
    }
}

struct Verifier;
impl ArtifactSignatureVerifier for Verifier {
    fn verify_artifact_signature(
        &self,
        algorithm: &[u8],
        _public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == ALG && signature == Key::sign(input)
    }
}
struct TestHasher;
impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        fake_hash(alg, bytes)
    }
}

fn statement(key: &Key, artifact: &TypedId) -> Vec<u8> {
    let mut out = ARTIFACT_TAG.to_vec();
    put_b(&mut out, pqvcs_server_foundation::wire::PROFILE_STRICT_ID).unwrap();
    put_b(&mut out, ALG).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key.signer).unwrap();
    put_b(&mut out, ALG).unwrap();
    put_b(&mut out, &key.public).unwrap();
    put_b(&mut out, artifact.alg.name()).unwrap();
    put_b(&mut out, &artifact.digest).unwrap();
    put_u64(&mut out, 100);
    for claim in [
        b"artifact".as_slice(),
        b"repo".as_slice(),
        b"rev".as_slice(),
        b"".as_slice(),
        b"ci".as_slice(),
    ] {
        put_b(&mut out, claim).unwrap();
    }
    put_u64(&mut out, 1_700_000_000_000);
    out
}

fn package(role: Role, signer: [u8; 48], signature: Vec<u8>) -> Package {
    Package {
        role,
        signer: Digest48::from_array(signer),
        sig_alg: ALG.to_vec(),
        sig: signature,
    }
}

fn encode_envelope(envelope: &pqvcs_server_ops::envelope_v2::EnvelopeV2) -> Vec<u8> {
    [
        pqvcs_server_ops::envelope_v2::TAG.to_vec(),
        u64be(envelope.index),
        b32(&envelope.prev_entry_hash),
        b32(&envelope.entry_id),
        b32(&envelope.signature_hash),
        u64be(envelope.server_time_ms),
        u64be(envelope.identity_position),
        b32(b""),
        d16(envelope.domain),
        d16(envelope.journal),
        u64be(envelope.seq),
        d16(envelope.repo),
        b32(&envelope.merge_record),
        b32(&envelope.evidence_ref),
        b32(&envelope.policy_ref),
        b32(&envelope.time_ref),
        u64be(envelope.identity_size),
        b32(&envelope.identity_root),
    ]
    .concat()
}

fn locator() -> Locator {
    let text = format!(
        "/_id/v1/{}/{}/r/sha384:{}",
        "01".repeat(16),
        "02".repeat(16),
        "ab".repeat(48)
    );
    parse_canonical(&text).unwrap()
}

fn root_material() -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let algorithm = ALG_COMPOSITE_RFC.to_vec();
    let mut public = vec![7u8; 2_689];
    public[2_592] = 4;
    let root = RootPin::new(DOMAIN, Profile::Default, algorithm.clone(), public.clone()).unwrap();
    (algorithm, public, root.root_key_id)
}

fn pin_file() -> PinFile {
    let (root_alg, root_public, root_id) = root_material();
    PinFile {
        domain: DOMAIN,
        genesis: typed(0x10),
        root_profile: pqvcs_server_foundation::wire::PROFILE_DEFAULT_ID.to_vec(),
        root_alg,
        root_public,
        root_id,
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [8; 16],
        owner_typed_pk: b"owner-key".to_vec(),
        recovery: [9; 48],
        policy: [10; 48],
        origin: ORIGIN.to_vec(),
        roster: [11; 48],
        publisher_note_key: b"publisher".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

fn roster() -> Roster {
    Roster {
        log: [6; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![Operator {
            id: [7; 16],
            note_keys: vec![b"note-key".to_vec()],
            strict_pk: None,
            monitor_pk: b"monitor".to_vec(),
        }],
    }
}

fn authority_roster() -> pqvcs_server_identity::authority_event::Roster {
    pqvcs_server_identity::authority_event::Roster {
        publication_log: [6; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![pqvcs_server_identity::authority_event::Operator {
            id: [7; 16],
            note_verifier_keys: vec![b"note-key".to_vec()],
            strict_typed_pk: Vec::new(),
            monitor_typed_pk: b"monitor".to_vec(),
        }],
    }
}

fn cold_trust() -> VerifiedColdTrust {
    let (root_alg, root_public, root_id) = root_material();
    let genesis = Genesis {
        journal_log: JOURNAL,
        identity_log: IDENTITY,
        log_profile: Profile::Default,
        native_hash: b"sha384".to_vec(),
        root_profile: Profile::Default,
        root_algorithm: root_alg.clone(),
        root_key_bytes: root_public.clone(),
        root_key_id: root_id,
        region_tag: b"test-region".to_vec(),
        recovery: pqvcs_server_identity::authority_event::RecoveryPolicy {
            mode: 1,
            threshold: 0,
            admin_required_at_enroll: 0,
            admins: Vec::new(),
            personal_recovery_typed_pk: b"recovery".to_vec(),
            notice_typed_pk: b"notice".to_vec(),
        },
        initial_repo_policy: b"policy".to_vec(),
        bootstrap_certs: Vec::new(),
        publication_origin: ORIGIN.to_vec(),
        witness_policy_digest: [11; 48],
        min_auth_write_version: 2,
        legacy_cuts: Vec::new(),
        closed_at_ms: 0,
        initial_owner: [8; 16],
        proposer_key: [12; 48],
        proposer_alg: b"key-alg".to_vec(),
        proposer_public: b"public".to_vec(),
        roster_epoch: 0,
        roster: authority_roster(),
        storage_role: 1,
    };
    let container = GenesisContainer {
        genesis: b"genesis-payload".to_vec(),
        event: AuthorityEvent {
            event_type: EventType::AuthorityGenesis,
            domain: DOMAIN,
            seq: 0,
            prev_header_hash: Vec::new(),
            body: Body::Genesis(Box::new(genesis)),
        },
        root_package: RootPackage {
            alg: root_alg.clone(),
            index: Vec::new(),
            sig: b"root-signature".to_vec(),
        },
        cert_packages: Vec::new(),
        packages: Vec::new(),
        legacy_proofs: Vec::new(),
    };
    let first_binding = RepoBinding {
        ctx: pqvcs_server_identity::repo_binding::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET,
            policy_epoch: 0,
        },
        home: DOMAIN,
        owner: [8; 16],
        template: PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![13; 48],
        },
        region: b"test-region".to_vec(),
        cert: [14; 48],
    };
    let root = RootPin::new(DOMAIN, Profile::Default, root_alg, root_public).unwrap();
    VerifiedColdTrust {
        bootstrap: ValidatedBootstrap {
            genesis: container,
            first_binding,
        },
        lifecycle: CertificateLifecycle::new(DOMAIN, JOURNAL, ProfileSet::all(), root).unwrap(),
        root_ledger: RootQLedger::default(),
        certificate_ids: Vec::new(),
        root_transitions: Vec::new(),
    }
}

fn checkpoint(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> CheckpointV2 {
    CheckpointV2 {
        header: SignedHeader {
            profile: Profile::Default,
            algorithm: ALG_COMPOSITE_RFC.to_vec(),
            key_ids: vec![[fill; 48], [fill.wrapping_add(1); 48]],
        },
        domain: DOMAIN,
        log,
        kind,
        profile: Profile::Default,
        native_hash: b"sha384".to_vec(),
        cert: [fill; 48],
        epoch: 1,
        size,
        native_root: (b"sha384".to_vec(), vec![fill; 48]),
        cut_size: size,
        cut_root: (b"sha384".to_vec(), vec![fill.wrapping_add(2); 48]),
        identity_size: size,
        identity_root: (b"sha384".to_vec(), vec![fill.wrapping_add(3); 48]),
        heartbeat_serial: size,
        publication_position: size,
        origin: ORIGIN.to_vec(),
        anchor_index: 0,
        anchor_payload_hash: Vec::new(),
        checkpoint_ms: 1_000,
        covered_through_ms: 1_000,
    }
}

fn native_head(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> VerifiedNativeHead {
    VerifiedNativeHead {
        role: NativeHeadRole::TargetCover,
        payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill.wrapping_add(4); 48],
        },
        checkpoint: checkpoint(log, kind, size, fill),
        signed_head: vec![fill; 8],
    }
}

fn native() -> VerifiedNativeRolePaths {
    VerifiedNativeRolePaths {
        capsule_binding: typed(0x20),
        target_cover: native_head(TARGET, CheckpointKind::Artifact, TARGET_COVER_SIZE, 0x38),
        target_anchor: native_head(IDENTITY, CheckpointKind::Identity, TARGET_COVER_SIZE, 0x31),
        journal_cover: native_head(JOURNAL, CheckpointKind::AuthorityJournal, COVER_SIZE, 0x32),
        journal_anchor: native_head(IDENTITY, CheckpointKind::Identity, COVER_SIZE, 0x33),
        prior_target: Some(native_head(
            TARGET,
            CheckpointKind::Artifact,
            PRIOR_TARGET_SIZE,
            0x39,
        )),
        prior_journal: Some(native_head(
            JOURNAL,
            CheckpointKind::AuthorityJournal,
            PRIOR_SIZE,
            0x35,
        )),
        historical_heads: Vec::new(),
    }
}

fn warm_start(first_seq: u64, fill: u8) -> WarmStart {
    WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: b"policy".to_vec(),
        genesis_region: b"test-region".to_vec(),
        bindings: BTreeMap::from([(REPO, TARGET)]),
        first_seq,
        native_hash: HashAlg::Sha384,
        prior_header_digest: vec![fill; 48],
        identity_size: first_seq,
        identity_root: vec![fill.wrapping_add(1); 48],
        policies: vec![
            PolicySnapshot {
                repo: None,
                payload: b"domain-policy".to_vec(),
            },
            PolicySnapshot {
                repo: Some(REPO),
                payload: b"repo-policy".to_vec(),
            },
        ],
    }
}

fn history() -> VerifiedHistory {
    VerifiedHistory {
        first_seq: PRIOR_SIZE,
        last_seq: COVER_SIZE - 1,
        event_count: usize::try_from(COVER_SIZE - PRIOR_SIZE).unwrap(),
        dictionary: ProofPreimageDictionary {
            preimages: Vec::new(),
            objects: Vec::new(),
        },
        census: DependencyCensus::default(),
        final_policies: BTreeMap::new(),
        warm_start: Some(warm_start(PRIOR_SIZE, 0x40)),
        end_start: warm_start(COVER_SIZE, 0x41),
    }
}

fn parsed_note(tree_size: u64, fill: u8) -> pqvcs_server_proofs::note_time::ParsedPublicationNote {
    pqvcs_server_proofs::note_time::ParsedPublicationNote {
        note_text: vec![fill; 4],
        digest32: [fill; 32],
        origin: ORIGIN.to_vec(),
        tree_size,
        root: [fill; 32],
        extensions: Vec::new(),
        signature_count: 1,
    }
}

fn verified_note(role: PublicationNoteRole, tree_size: u64, fill: u8) -> VerifiedPublicationNote {
    VerifiedPublicationNote {
        role,
        note: parsed_note(tree_size, fill),
        operators: BTreeSet::from([[7; 16]]),
        quorum: WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
    }
}

fn note_time() -> VerifiedNoteTime {
    VerifiedNoteTime {
        capsule_binding: typed(0x20),
        roster: roster(),
        covering_note: verified_note(PublicationNoteRole::Covering, COVER_SIZE, 0x50),
        prior_note: Some(verified_note(PublicationNoteRole::Prior, PRIOR_SIZE, 0x51)),
        transition_notes: Vec::new(),
        time_materials: Vec::new(),
        missing_time_refs: Vec::new(),
        witness_quorum: WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
        freshness: FreshnessStatus::NotEvaluated,
        time_tier: TimeTier::Unknown,
    }
}

fn publication_state(cover: bool) -> BTreeMap<([u8; 16], CheckpointKind), CheckpointV2> {
    BTreeMap::from([
        (
            (TARGET, CheckpointKind::Artifact),
            checkpoint(
                TARGET,
                CheckpointKind::Artifact,
                if cover {
                    TARGET_COVER_SIZE
                } else {
                    PRIOR_TARGET_SIZE
                },
                if cover { 0x38 } else { 0x39 },
            ),
        ),
        (
            (JOURNAL, CheckpointKind::AuthorityJournal),
            checkpoint(
                JOURNAL,
                CheckpointKind::AuthorityJournal,
                if cover { COVER_SIZE } else { PRIOR_SIZE },
                if cover { 0x32 } else { 0x35 },
            ),
        ),
    ])
}

fn publication_leaf(position: u64) -> VerifiedPublicationLeaf {
    let checkpoint = checkpoint(TARGET, CheckpointKind::Artifact, TARGET_COVER_SIZE, 0x38);
    VerifiedPublicationLeaf {
        position,
        checkpoint_payload: vec![0x70, position as u8],
        payload_id: typed(0x70),
        checkpoint,
        signed_checkpoint: vec![0x71, position as u8],
    }
}

fn publication_output(cover: bool) -> VerifiedPublicationRoles {
    let (first, size, digest) = if cover {
        (PRIOR_SIZE, COVER_SIZE, [0x50; 32])
    } else {
        (0, PRIOR_SIZE, [0x51; 32])
    };
    let leaves = if cover {
        (first..size).map(publication_leaf).collect()
    } else {
        Vec::new()
    };
    VerifiedPublicationRoles {
        first_position: first,
        covering_size: size,
        covering_note_digest: digest,
        prior_note_digest: cover.then_some([0x51; 32]),
        leaves,
        leaf_proofs: BTreeSet::new(),
        extension_proofs: BTreeSet::new(),
        dependent_pairs: 0,
        max_cut: Some(COVER_SIZE - 1),
        native_head_payloads: BTreeSet::new(),
        log_states: publication_state(cover),
    }
}

fn trusted(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> TrustedNativeHead {
    let checkpoint = checkpoint(log, kind, size, fill);
    TrustedNativeHead {
        payload: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill.wrapping_add(4); 48],
        },
        size,
        root: TypedId {
            alg: HashAlg::Sha384,
            digest: checkpoint.native_root.1,
        },
    }
}

fn warm_pin() -> ProofCheckpointPin {
    let pin = pin_file();
    ProofCheckpointPin {
        locator: locator(),
        target_log: TARGET,
        target_kind: CheckpointKind::Artifact,
        journal_log: JOURNAL,
        target: trusted(TARGET, CheckpointKind::Artifact, PRIOR_TARGET_SIZE, 0x39),
        journal: trusted(JOURNAL, CheckpointKind::AuthorityJournal, PRIOR_SIZE, 0x35),
        history: warm_start(PRIOR_SIZE, 0x40),
        publication_size: PRIOR_SIZE,
        publication_note_digest: [0x51; 32],
        publication_log_states: publication_state(false),
        genesis: pin.genesis,
        root_key_id: pin.root_id,
    }
}

pub(crate) struct Fixture {
    key: Key,
    pub(crate) artifact: TypedId,
    subject_id: TypedId,
    destination: ArtifactDestination,
    pub(crate) preimage_item: Vec<u8>,
    pub(crate) manifest: Vec<u8>,
    pin: PinFile,
    locator: Locator,
    composition: ProofComposition,
    pub(crate) replayed: ReplayedSubject,
    native: VerifiedNativeRolePaths,
    history: VerifiedHistory,
    note_time: VerifiedNoteTime,
    publication: VerifiedPublicationRoles,
    prior_publication: VerifiedPublicationRoles,
    cold_trust: VerifiedColdTrust,
    warm_pin: ProofCheckpointPin,
}

pub(crate) fn fixture() -> Fixture {
    let key = Key::new();
    let artifact = typed_digest(hash(b"artifact-content"));
    let payload = statement(&key, &artifact);
    let subject_id = typed_digest(hash(&payload));
    let destination = ArtifactDestination {
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        },
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        parent: [5; 48],
        prior_policy: [6; 48],
        account: [7; 16],
        lineage: [8; 16],
        nonce: [9; 16],
        acceptance_upper_ms: 1_000,
    };
    let decoded = decode_statement(&payload, &ProfileSet::all()).expect("statement");
    let role9_input = role9_signing_input(&destination, &decoded, &payload).expect("role9 input");
    let role1_sig = Key::sign(&payload);
    let envelope = pqvcs_server_ops::envelope_v2::EnvelopeV2 {
        index: INDEX,
        prev_entry_hash: vec![0; 48],
        entry_id: subject_id.digest.clone(),
        signature_hash: hash(&role1_sig),
        server_time_ms: 1,
        identity_position: 1,
        domain: DOMAIN,
        journal: JOURNAL,
        seq: SEQ,
        repo: REPO,
        merge_record: Vec::new(),
        evidence_ref: vec![4; 48],
        policy_ref: vec![6; 48],
        time_ref: vec![5; 48],
        identity_size: 1,
        identity_root: vec![3; 48],
    };
    let envelope_bytes = encode_envelope(&envelope);
    let packages = vec![
        package(Role::OriginalSubject, key.signer, role1_sig),
        package(
            Role::ScopedArtifactPromotion,
            key.signer,
            Key::sign(&role9_input),
        ),
    ];
    let preimage = PreimageItem {
        seq: SEQ,
        form: PreimageForm::ProjectedEntry,
        subject: subject_id.clone(),
        payload,
        envelope: envelope_bytes.clone(),
        packages,
        evidence: Vec::new(),
    };
    let preimage_item = preimage.encode().expect("preimage");
    let manifest = [
        u64be(2),
        d16(DOMAIN),
        d16(REPO),
        wire_id(&subject_id),
        wire_id(&artifact),
        u64be(SEQ),
        u64be(INDEX),
        list32(&[]),
        list32(&[]),
    ]
    .concat();
    let subject_pin = ProofSubjectPin {
        kind: SubjectKind::Artifact,
        domain: DOMAIN,
        repo: REPO,
        journal_log: JOURNAL,
        target_log: TARGET,
        subject: subject_id.clone(),
        result: artifact.clone(),
        seq: SEQ,
        index: INDEX,
        objects: BTreeSet::new(),
        statements: BTreeSet::new(),
    };
    let composition = ProofComposition {
        completion: ProofCompletion::Complete,
        missing_dependencies: BTreeSet::new(),
        subject: subject_pin,
        status: VerifierStatus {
            integrity: IntegrityStatus::Passed,
            order: OrderStatus::Ordered,
            authorization: AuthorizationStatus::Authorized,
            witness_quorum: WitnessQuorumStatus::Met {
                required: 1,
                seen: 1,
            },
            strict_witness: StrictWitnessStatus::NotRequired,
            freshness: FreshnessStatus::NotEvaluated,
            time_tier: TimeTier::Unknown,
            time_interval_ms: None,
            approval_assurance: ApprovalAssurance::NotRequired,
            legacy_unbound: LegacyUnbound::NotLegacy,
            redaction_status: RedactionStatus::NotRedacted,
            flags: BTreeSet::new(),
        },
        journal_coverage: Some((PRIOR_SIZE, COVER_SIZE - 1)),
        publication_covering_size: Some(COVER_SIZE),
        publication_max_cut: Some(COVER_SIZE - 1),
        requirements: ProofCompositionRequirements::structural(),
    };
    let projection = ProjectionBody {
        journal_log: JOURNAL,
        request: [1; 16],
        actor: key.signer,
        candidate: subject_id.digest.clone(),
        repo: REPO,
        expected_head: vec![0; 48],
        new_head: vec![0; 48],
        repo_index: INDEX,
        envelope_digest: hash(&envelope_bytes),
        identity_size: 1,
        identity_root: vec![3; 48],
        policy: vec![6; 48],
        decision: vec![4; 48],
        evidence_set: vec![5; 48],
        object_closure: vec![6; 48],
        witness_policy: [8; 48],
        stamp: 1,
    };
    let replayed = ReplayedSubject {
        kind: SubjectKind::Artifact,
        journal_event: AuthorityEvent {
            event_type: EventType::ArtifactAccepted,
            domain: DOMAIN,
            seq: SEQ,
            prev_header_hash: vec![9; 48],
            body: Body::Projection(Box::new(projection)),
        },
        envelope,
        carrier: CarrierKind::Flog,
        artifact_object: Some(artifact.clone()),
        land_result: None,
        receipt_envelope: None,
    };
    Fixture {
        key,
        artifact,
        subject_id,
        destination,
        preimage_item,
        manifest,
        pin: pin_file(),
        locator: locator(),
        composition,
        replayed,
        native: native(),
        history: history(),
        note_time: note_time(),
        publication: publication_output(true),
        prior_publication: publication_output(false),
        cold_trust: cold_trust(),
        warm_pin: warm_pin(),
    }
}

fn selector(f: &Fixture) -> ArtifactExportSelector {
    ArtifactExportSelector {
        repo: REPO,
        subject: capsule_id(&f.subject_id),
        result: capsule_id(&f.artifact),
        seq: SEQ,
        index: INDEX,
        profile: Profile::Default,
    }
}

fn scope() -> ArtifactExportScope {
    ArtifactExportScope {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: REPO,
        target_log: TARGET,
        policy_epoch: 7,
    }
}

pub(crate) fn run(f: &Fixture) -> Result<WarmArtifactAuditReport, WarmArtifactError> {
    let selector = selector(f);
    let sections = (1..=12u64)
        .map(
            |kind| pqvcs_server_proofs::offline_bundle::OfflineBundleSectionInput {
                kind,
                items: if kind == 6 {
                    vec![f.preimage_item.as_slice()]
                } else {
                    Vec::new()
                },
            },
        )
        .collect();
    let evidence = WarmArtifactEvidence {
        bundle: OfflineBundleInput {
            manifest_bytes: &f.manifest,
            sections,
            profile: Profile::Default,
        },
        composition: &f.composition,
        native: &f.native,
        history: &f.history,
        note_time: &f.note_time,
        publication: &f.publication,
        prior_publication: Some(&f.prior_publication),
        cold_trust: &f.cold_trust,
        subject: &f.replayed,
        promotion_facts: ArtifactPromotionFacts {
            promotion_signature_valid: true,
            release_key_enrolled: true,
            exact_destination_scope: true,
            authorized_at_acceptance: true,
        },
        destination: &f.destination,
    };
    let input = WarmArtifactAuditInput {
        selector: &selector,
        locator: &f.locator,
        pin: &f.pin,
        warm_pin: &f.warm_pin,
        scope: scope(),
        evidence,
        checkpoint_budget: ProofCheckpointBudget::default(),
        capsule_budget: OfflineBundleBudget::default(),
    };
    verify_warm_artifact_evidence(&input, &ProfileSet::all(), &Verifier, &TestHasher)
}

#[test]
fn positive_warm_artifact_extension_exposes_successor_pin() {
    let f = fixture();
    let report = run(&f).expect("valid warm artifact extension");
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert!(report.missing_dependencies.is_empty());
    assert_eq!(report.statement.as_ref(), Some(&f.subject_id));
    assert_eq!(report.artifact.as_ref(), Some(&f.artifact));
    assert_eq!(report.signer_key, Some(f.key.signer));
    let successor = report.successor.expect("successor");
    assert_eq!(successor.target_log, TARGET);
    assert_eq!(successor.target_kind, CheckpointKind::Artifact);
    assert_eq!(successor.target.size, TARGET_COVER_SIZE);
    assert_eq!(successor.journal.size, COVER_SIZE);
    assert_eq!(successor.publication_size, COVER_SIZE);
    assert_eq!(successor.history.first_seq, COVER_SIZE);
}

#[test]
fn swapped_artifact_digest_is_hard_refusal() {
    let mut f = fixture();
    let swapped = typed_digest(hash(b"different-artifact"));
    f.replayed.artifact_object = Some(swapped);
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::InvalidEvidence {
            field: "artifactObject"
        }
    );
}

#[test]
fn swapped_artifact_digest_inside_statement_is_hard_refusal() {
    let mut f = fixture();
    let mut preimage = PreimageItem::decode(&f.preimage_item).expect("preimage");
    let wrong = typed_digest(hash(b"wrong-artifact"));
    preimage.payload = statement(&f.key, &wrong);
    f.preimage_item = preimage.encode().expect("encode");
    let error = run(&f).unwrap_err();
    assert!(matches!(
        error,
        WarmArtifactError::InvalidEvidence {
            field: "subjectPayload" | "artifactObject"
        }
    ));
}

#[test]
fn missing_publication_suffix_is_rejected() {
    let mut f = fixture();
    f.publication.first_position = PRIOR_SIZE + 1;
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::MissingSuffix {
            field: "publication.firstPosition"
        }
    );

    let mut f = fixture();
    f.publication.leaves.pop();
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::MissingSuffix {
            field: "publication.leaves"
        }
    );
}

#[test]
fn artifact_journal_and_publication_rollback_are_rejected() {
    let mut f = fixture();
    f.warm_pin.target.size = INDEX + 1;
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::Rollback {
            field: "artifact.index"
        }
    );

    let mut f = fixture();
    f.warm_pin.journal.size = COVER_SIZE + 1;
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::Rollback {
            field: "journal.seq"
        }
    );

    let mut f = fixture();
    f.publication.first_position = PRIOR_SIZE - 1;
    let error = run(&f).unwrap_err();
    assert_eq!(
        error,
        WarmArtifactError::Rollback {
            field: "publication.firstPosition"
        }
    );
}

#[test]
fn cold_or_incomplete_evidence_never_exposes_successor() {
    let mut f = fixture();
    f.native.prior_target = None;
    let report = run(&f).expect("missing warm boundary is incomplete");
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report.successor.is_none());
    assert!(report
        .missing_dependencies
        .contains(&WarmArtifactDependency::Checkpoint(
            ProofCheckpointDependency::NativeTargetBoundary
        )));

    let mut f = fixture();
    f.composition.completion = ProofCompletion::Incomplete;
    let report = run(&f).expect("incomplete report");
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report.successor.is_none());
    assert!(report
        .missing_dependencies
        .contains(&WarmArtifactDependency::Checkpoint(
            ProofCheckpointDependency::CompleteProof
        )));
    assert_eq!(
        report
            .checkpoint
            .and_then(|checkpoint| checkpoint.successor),
        None
    );
}

#[test]
fn mismatched_envelope_digest_or_destination_native_hash_is_refused() {
    let mut f = fixture();
    let pqvcs_server_identity::authority_event::Body::Projection(pb) =
        &mut f.replayed.journal_event.body
    else {
        panic!("artifact projection")
    };
    pb.envelope_digest[0] ^= 1;
    assert_eq!(
        run(&f).unwrap_err(),
        WarmArtifactError::InvalidEvidence {
            field: "envelopeDigest"
        }
    );

    let mut f = fixture();
    f.destination.native_hash = HashAlg::Sha512;
    assert_eq!(
        run(&f).unwrap_err(),
        WarmArtifactError::InvalidEvidence {
            field: "destination.nativeHash"
        }
    );
}

#[test]
fn mutated_role1_or_role9_signature_is_hard_refusal() {
    let mut f = fixture();
    let mut preimage = PreimageItem::decode(&f.preimage_item).expect("preimage");
    preimage.packages[0].sig[4] ^= 1;
    f.preimage_item = preimage.encode().expect("encode");
    assert_eq!(
        run(&f).unwrap_err(),
        WarmArtifactError::InvalidSignature {
            field: "artifact.signature"
        }
    );

    let mut f = fixture();
    let mut preimage = PreimageItem::decode(&f.preimage_item).expect("preimage");
    preimage.packages[1].sig[4] ^= 1;
    f.preimage_item = preimage.encode().expect("encode");
    assert_eq!(
        run(&f).unwrap_err(),
        WarmArtifactError::InvalidSignature {
            field: "role9.signature"
        }
    );
}
