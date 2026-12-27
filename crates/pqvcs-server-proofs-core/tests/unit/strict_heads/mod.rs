use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::checkpoint_v2::CheckpointV2;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::verify::StrictWitnessStatus;
use pqvcs_server_ops_core::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_proofs_core::native_role_paths::{
    NativeHeadRole, VerifiedNativeHead, VerifiedNativeRolePaths,
};
use pqvcs_server_proofs_core::note_time::VerifiedNoteTime;

// Feature: m4-server-core, Property AT-07/AT-18: strict native-head witness assurance and exact substitutions

use aws_lc_rs::digest;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::wire::{SignedHeader, ALG_STRICT, PROFILE_STRICT_ID};
use pqvcs_server_identity::checkpoint_v2::CheckpointKind;
use pqvcs_server_identity::verify::{FreshnessStatus, TimeTier, WitnessQuorumStatus};
use pqvcs_server_proofs_core::note_time::{
    ParsedPublicationNote, PublicationNoteRole, VerifiedPublicationNote,
};
use pqvcs_server_proofs_core::strict_heads::{
    verify_strict_heads, StrictHeadError, StrictHeadErrorKind, StrictHeadNeed, StrictHeadsInput,
    StrictWitnessSignatureVerifier, VerifiedStrictHeads, STRICT_HEAD_SECTION,
};
use pqvcs_wire::capsule::{Capsule, Manifest, Section, SubjectKind};
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire_test_support::wire as e;

const DOMAIN: [u8; 16] = [9; 16];
const ORIGIN: &[u8] = b"log.example/publication";
const NOTE_TEXT: &[u8] =
    b"log.example/publication\n999\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}

fn strict_pk(fill: u8) -> Vec<u8> {
    [e::b(ALG_STRICT), e::b(&strict_public(fill))].concat()
}

fn key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    sha384_array(&[e::b(algorithm), e::b(public)].concat())
}

fn operator_key(operator: u8) -> [u8; 48] {
    key_id(ALG_STRICT, &strict_public(operator))
}

fn operator(id: u8) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: vec![vec![id, 1]],
        strict_pk: Some(strict_pk(id)),
        monitor_pk: strict_pk(id.saturating_add(20)),
    }
}

fn roster() -> Roster {
    Roster {
        log: [7; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 1,
        q: 2,
        operators: vec![operator(1), operator(2), operator(3)],
    }
}

fn kind_code(kind: CheckpointKind) -> u64 {
    match kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }
}

fn checkpoint(
    log_fill: u8,
    kind: CheckpointKind,
    size: u64,
    cut_size: u64,
    publication_position: u64,
    fill: u8,
) -> CheckpointV2 {
    CheckpointV2 {
        header: SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![[fill; 48]],
        },
        domain: DOMAIN,
        log: [log_fill; 16],
        kind,
        profile: Profile::Strict,
        native_hash: b"sha384".to_vec(),
        cert: [fill; 48],
        epoch: 0,
        size,
        native_root: (b"sha384".to_vec(), vec![fill; 48]),
        cut_size,
        cut_root: (b"sha384".to_vec(), vec![fill.saturating_add(1); 48]),
        identity_size: size.saturating_sub(1),
        identity_root: (b"sha384".to_vec(), vec![fill.saturating_add(2); 48]),
        heartbeat_serial: size,
        publication_position,
        origin: ORIGIN.to_vec(),
        anchor_index: publication_position.saturating_sub(1),
        anchor_payload_hash: vec![fill.saturating_add(3); 48],
        checkpoint_ms: 1_000,
        covered_through_ms: 999,
    }
}

fn head(role: NativeHeadRole, checkpoint: CheckpointV2, fill: u8) -> VerifiedNativeHead {
    VerifiedNativeHead {
        role,
        payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        },
        checkpoint,
        signed_head: vec![fill, 0xaa],
    }
}

fn unbound_capsule_binding() -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0; 48],
    }
}

fn heads() -> VerifiedNativeRolePaths {
    VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        target_cover: head(
            NativeHeadRole::TargetCover,
            checkpoint(2, CheckpointKind::Repo, 10, 5, 8, 0x21),
            0x21,
        ),
        target_anchor: head(
            NativeHeadRole::TargetAnchor,
            checkpoint(3, CheckpointKind::Identity, 9, 5, 7, 0x31),
            0x31,
        ),
        journal_cover: head(
            NativeHeadRole::JournalCover,
            checkpoint(4, CheckpointKind::AuthorityJournal, 5, 5, 9, 0x41),
            0x41,
        ),
        journal_anchor: head(
            NativeHeadRole::JournalAnchor,
            checkpoint(3, CheckpointKind::Identity, 4, 4, 8, 0x51),
            0x51,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    }
}

fn covering_note() -> VerifiedPublicationNote {
    VerifiedPublicationNote {
        role: PublicationNoteRole::Covering,
        note: ParsedPublicationNote {
            note_text: NOTE_TEXT.to_vec(),
            digest32: [0; 32],
            origin: ORIGIN.to_vec(),
            tree_size: 999,
            root: [0; 32],
            extensions: Vec::new(),
            signature_count: 1,
        },
        operators: [[1; 16], [2; 16]].into_iter().collect(),
        quorum: WitnessQuorumStatus::Met {
            required: 2,
            seen: 2,
        },
    }
}

fn note_time(roster: Roster) -> VerifiedNoteTime {
    VerifiedNoteTime {
        capsule_binding: unbound_capsule_binding(),
        roster,
        covering_note: covering_note(),
        prior_note: None,
        transition_notes: Vec::new(),
        time_materials: Vec::new(),
        missing_time_refs: Vec::new(),
        witness_quorum: WitnessQuorumStatus::Met {
            required: 2,
            seen: 2,
        },
        freshness: FreshnessStatus::Fresh,
        time_tier: TimeTier::OperatorBoundedTime,
    }
}

#[derive(Debug)]
struct NativeSha384;

impl NativeDigest for NativeSha384 {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        (algorithm == b"sha384").then(|| sha384(bytes))
    }
}

#[derive(Debug)]
struct TestKeys;

impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| key_id(algorithm, public))
    }
}

#[derive(Debug)]
struct StrictSignatures {
    enabled: bool,
}

impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        _statement: &StrictWitnessV1,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        if algorithm != ALG_STRICT || !self.enabled {
            return None;
        }
        Some(signature.starts_with(b"ok"))
    }
}

struct Fixture {
    heads: VerifiedNativeRolePaths,
    note_time: VerifiedNoteTime,
    profiles: ProfileSet,
    keys: TestKeys,
    native: NativeSha384,
    signatures: StrictSignatures,
    note_digest: Vec<u8>,
}

fn fixture() -> Fixture {
    Fixture {
        heads: heads(),
        note_time: note_time(roster()),
        profiles: ProfileSet::all(),
        keys: TestKeys,
        native: NativeSha384,
        signatures: StrictSignatures { enabled: true },
        note_digest: sha384(NOTE_TEXT),
    }
}

#[derive(Clone)]
struct WitnessFields {
    operator: u8,
    roster_epoch: u64,
    domain: [u8; 16],
    log: [u8; 16],
    kind: u64,
    size: u64,
    native_root: (Vec<u8>, Vec<u8>),
    cut_size: u64,
    cut_root: (Vec<u8>, Vec<u8>),
    head_payload: (Vec<u8>, Vec<u8>),
    origin: Vec<u8>,
    publication_position: u64,
    note_digest: Vec<u8>,
}

fn fields_for(head: &VerifiedNativeHead, operator: u8, note_digest: &[u8]) -> WitnessFields {
    let checkpoint = &head.checkpoint;
    WitnessFields {
        operator,
        roster_epoch: 0,
        domain: checkpoint.domain,
        log: checkpoint.log,
        kind: kind_code(checkpoint.kind),
        size: checkpoint.size,
        native_root: checkpoint.native_root.clone(),
        cut_size: checkpoint.cut_size,
        cut_root: checkpoint.cut_root.clone(),
        head_payload: (
            head.payload_id.alg.name().to_vec(),
            head.payload_id.digest.clone(),
        ),
        origin: checkpoint.origin.clone(),
        publication_position: checkpoint.publication_position,
        note_digest: note_digest.to_vec(),
    }
}

fn sh_strict_key(key: [u8; 48]) -> Vec<u8> {
    [
        e::b(PROFILE_STRICT_ID),
        e::b(ALG_STRICT),
        e::list(&[e::b(&key)]),
    ]
    .concat()
}

fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [e::b(&id.0), e::b(&id.1)].concat()
}

fn encode_witness_with_header(fields: &WitnessFields, header: &[u8]) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(header);
    out.extend(e::b(&[fields.operator; 16]));
    out.extend(e::u(fields.roster_epoch));
    out.extend(e::b(&fields.domain));
    out.extend(e::b(&fields.log));
    out.extend(e::u(fields.kind));
    out.extend(e::u(fields.size));
    out.extend(typed_id_parts(&fields.native_root));
    out.extend(e::u(fields.cut_size));
    out.extend(typed_id_parts(&fields.cut_root));
    out.extend(typed_id_parts(&fields.head_payload));
    out.extend(e::b(&fields.origin));
    out.extend(e::u(fields.publication_position));
    out.extend(e::b(&fields.note_digest));
    out
}

fn encode_witness(fields: &WitnessFields) -> Vec<u8> {
    encode_witness_with_header(fields, &sh_strict_key(operator_key(fields.operator)))
}

fn sign_payload(payload: &[u8], signature: &[u8]) -> Vec<u8> {
    [e::b(payload), e::b(ALG_STRICT), e::b(signature)].concat()
}

fn witness_item(
    fixture: &Fixture,
    head: &VerifiedNativeHead,
    operator: u8,
    signature: &[u8],
) -> Vec<u8> {
    let fields = fields_for(head, operator, &fixture.note_digest);
    sign_payload(&encode_witness(&fields), signature)
}

fn canonical(mut items: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    items.sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
    items
}

fn positive_items(fixture: &Fixture) -> Vec<Vec<u8>> {
    canonical(vec![
        witness_item(fixture, &fixture.heads.target_cover, 1, b"ok"),
        witness_item(fixture, &fixture.heads.target_cover, 2, b"ok"),
        witness_item(fixture, &fixture.heads.journal_cover, 1, b"ok"),
        witness_item(fixture, &fixture.heads.journal_cover, 2, b"ok"),
    ])
}

fn required(fixture: &Fixture) -> Vec<StrictHeadNeed> {
    vec![
        StrictHeadNeed::exact(&fixture.heads.target_cover),
        StrictHeadNeed::exact(&fixture.heads.journal_cover),
    ]
}

fn capsule_for<'a>(items: &'a [Vec<u8>]) -> Capsule<'a> {
    Capsule {
        manifest_bytes: b"",
        manifest: Manifest {
            subject_kind: SubjectKind::Land,
            domain: DOMAIN,
            repo: [8; 16],
            subject: (b"sha384".to_vec(), vec![1; 48]),
            result: (b"sha384".to_vec(), vec![2; 48]),
            seq: 1,
            index: 1,
            objects: Vec::new(),
            statements: Vec::new(),
        },
        manifest_hash: [0; 48],
        manifest_hash_at: 0,
        sections: (1..=12)
            .map(|kind| Section {
                kind,
                items: if kind == STRICT_HEAD_SECTION {
                    items.iter().map(Vec::as_slice).collect()
                } else {
                    Vec::new()
                },
            })
            .collect(),
    }
}

fn capsule_binding_for(capsule: &Capsule<'_>) -> TypedId {
    let preimage = pqvcs_wire::capsule::stage_binding_preimage(capsule).unwrap();
    TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(&preimage),
    }
}

fn bound_outputs(
    fixture: &Fixture,
    capsule: &Capsule<'_>,
) -> (VerifiedNativeRolePaths, VerifiedNoteTime) {
    let binding = capsule_binding_for(capsule);
    let mut heads = fixture.heads.clone();
    let mut note_time = fixture.note_time.clone();
    heads.capsule_binding = binding.clone();
    note_time.capsule_binding = binding;
    (heads, note_time)
}

fn verify_items(
    fixture: &Fixture,
    items: &[Vec<u8>],
    required: &[StrictHeadNeed],
) -> Result<VerifiedStrictHeads, StrictHeadError> {
    let capsule = capsule_for(items);
    let (heads, note_time) = bound_outputs(fixture, &capsule);
    let input = StrictHeadsInput {
        capsule: &capsule,
        profiles: &fixture.profiles,
        heads: &heads,
        note_time: &note_time,
        keys: &fixture.keys,
        native: &fixture.native,
        signatures: &fixture.signatures,
        required,
    };
    verify_strict_heads(&input)
}

fn verify_with_profiles(
    fixture: &Fixture,
    items: &[Vec<u8>],
    required: &[StrictHeadNeed],
    profiles: &ProfileSet,
) -> Result<VerifiedStrictHeads, StrictHeadError> {
    let capsule = capsule_for(items);
    let (heads, note_time) = bound_outputs(fixture, &capsule);
    let input = StrictHeadsInput {
        capsule: &capsule,
        profiles,
        heads: &heads,
        note_time: &note_time,
        keys: &fixture.keys,
        native: &fixture.native,
        signatures: &fixture.signatures,
        required,
    };
    verify_strict_heads(&input)
}

mod part_1;
