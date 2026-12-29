use std::collections::BTreeMap;

use aws_lc_rs::digest;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::{
    BoundedReadError, CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_ops_core::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_proofs_core::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_core::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;
use pqvcs_server_proofs_witness::publication_pair::{
    PublicationCadence, PublicationCause, PublicationCut, PublicationHead, PublicationOutcome,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
};
use pqvcs_server_proofs_witness::witness_quorum::WitnessQuorumVerifiers;
use pqvcs_server_proofs_witness::witness_quorum_v2::{WitnessQuorumV2Paths, WitnessQuorumV2Pins};
use pqvcs_wire::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterScopePins,
    RosterTransition, RosterTransitionCut, RosterTransitionVerifier, VerifiedRosterEpoch,
};
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire::wire::{ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const REPO: [u8; 16] = [0x44; 16];
const TEAM: [u8; 16] = [0x55; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1_A: &[u8] = b"n1+aaaa";
const OP1_B: &[u8] = b"n1+bbbb";
const OP2_A: &[u8] = b"n2+aaaa";
const OP2_B: &[u8] = b"n2+bbbb";
const OP3_A: &[u8] = b"n3+aaaa";
const OP3_B: &[u8] = b"n3+bbbb";
const OP4_A: &[u8] = b"n4+aaaa";
const OP4_B: &[u8] = b"n4+bbbb";
const OP4_C: &[u8] = b"n4+cccc";
const SIGNER: [u8; 48] = [77; 48];
const SIGNER_IDS: [[u8; 48]; 1] = [SIGNER];
const POLICY_ID: [u8; 48] = [31; 48];

fn b(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("u32 len")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(&sha384(bytes));
    out
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize]);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize]);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize]
        } else {
            b'='
        });
    }
    out
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[derive(Debug)]
struct ShaHasher;
impl NativeHasher for ShaHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

#[derive(Debug)]
struct TestKeys;
impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

fn signer_key(name: &str) -> Vec<u8> {
    match name {
        "pub" => PUBLISHER.to_vec(),
        "op1a" => OP1_A.to_vec(),
        "op1b" => OP1_B.to_vec(),
        "op2a" => OP2_A.to_vec(),
        "op2b" => OP2_B.to_vec(),
        "op3a" => OP3_A.to_vec(),
        "op3b" => OP3_B.to_vec(),
        "op4a" => OP4_A.to_vec(),
        "op4b" => OP4_B.to_vec(),
        "op4c" => OP4_C.to_vec(),
        other => [b"attacker+".as_slice(), other.as_bytes()].concat(),
    }
}

fn note_signature(key: &[u8], note_text: &[u8]) -> Vec<u8> {
    sha256(&[b"v2-unit-note-sig/v1\0".as_slice(), &b(key), &b(note_text)].concat())
}

#[derive(Debug)]
struct Notes;
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let sep = signed_note.windows(2).rposition(|w| w == b"\n\n")?;
        let text = std::str::from_utf8(signed_note.get(sep.saturating_add(2)..)?).ok()?;
        let mut keys = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("— ") else {
                continue;
            };
            let (name, signature) = rest.split_once(' ')?;
            let key = signer_key(name);
            if base64_encode(&note_signature(&key, note_text)).as_slice() != signature.as_bytes() {
                return None;
            }
            keys.push(key);
        }
        Some(keys)
    }
}

#[derive(Debug)]
struct StrictSignatures;
impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        _statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        let expected = sha256(&[b"v2-unit-strict-sig/v1\0".as_slice(), payload].concat());
        (algorithm == ALG_STRICT).then(|| signature == expected)
    }
}

fn strict_signature(payload: &[u8]) -> Vec<u8> {
    sha256(&[b"v2-unit-strict-sig/v1\0".as_slice(), payload].concat())
}

fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}

fn operator_key(op: u8) -> [u8; 48] {
    sha384_array(&[b(ALG_STRICT), b(&strict_public(op))].concat())
}

fn sh_for(profile: &[u8], alg: &[u8], key: [u8; 48]) -> Vec<u8> {
    let mut out = b(profile);
    out.extend(b(alg));
    if alg == ALG_STRICT {
        out.extend((1u32).to_be_bytes());
        out.extend(b(&key));
    } else {
        out.extend((2u32).to_be_bytes());
        out.extend(b(&key));
        let mut second = key;
        second[0] ^= 1;
        out.extend(b(&second));
    }
    out
}

fn make_operator(id_fill: u8, note_keys: &[&[u8]], strict: bool) -> Operator {
    let monitor_pk = if strict {
        [b(ALG_STRICT), b(&strict_public(id_fill.wrapping_add(10)))].concat()
    } else {
        let public = [
            vec![id_fill.wrapping_add(10); 2_592],
            vec![id_fill.wrapping_add(20); 97],
        ]
        .concat();
        [b(ALG_COMPOSITE_RFC), b(&public)].concat()
    };
    Operator {
        id: [id_fill; 16],
        note_keys: note_keys.iter().map(|k| (*k).to_vec()).collect(),
        strict_pk: strict.then(|| [b(ALG_STRICT), b(&strict_public(id_fill))].concat()),
        monitor_pk,
    }
}

fn roster(epoch: u64, strict: bool) -> Roster {
    let op4_second = if epoch == 0 { OP4_B } else { OP4_C };
    Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            make_operator(1, &[OP1_A, OP1_B], strict),
            make_operator(2, &[OP2_A, OP2_B], strict),
            make_operator(3, &[OP3_A, OP3_B], strict),
            make_operator(4, &[OP4_A, op4_second], strict),
        ],
    }
}

fn publication_pins(profiles: ProfileSet) -> PublicationPins {
    PublicationPins {
        profiles,
        native: NativeHash::Sha384,
        origin: ORIGIN.to_vec(),
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
    }
}

pub(super) fn v2_paths() -> WitnessQuorumV2Paths {
    WitnessQuorumV2Paths::new(
        path("pub/witness-v2/global.bin"),
        path("pub/witness-v2/epochs"),
        path("pub/witness-v2/notes"),
        path("pub/witness-v2/strict"),
        path("pub/witness-v2/receipts"),
        path("pub/witness-v2/intents"),
        path("pub/witness-v2/transitions"),
    )
    .expect("distinct v2 paths")
}

pub(super) fn v2_pins(profiles: ProfileSet) -> WitnessQuorumV2Pins {
    WitnessQuorumV2Pins {
        publication: publication_pins(profiles),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}

pub(super) fn policy(fill: u8, epoch: u64) -> RosterPolicyPin {
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}

fn scope_pins(profiles: ProfileSet, policy: RosterPolicyPin) -> RosterScopePins<'static> {
    RosterScopePins {
        profiles,
        authority_domain: DOMAIN,
        journal: JOURNAL_LOG,
        repository: REPO,
        team: TEAM,
        target: TARGET,
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN,
        policy,
        policy_signer_key_ids: &SIGNER_IDS,
        witness_publisher_note_key: PUBLISHER,
    }
}

fn scope() -> RosterEpochScope {
    RosterEpochScope {
        authority_domain: DOMAIN,
        journal: JOURNAL_LOG,
        repository: REPO,
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
    }
}

pub(super) fn genesis_epoch(profiles: ProfileSet) -> VerifiedRosterEpoch {
    let strict = profiles.contains(Profile::Strict);
    VerifiedRosterEpoch::genesis(
        &roster(0, strict).encode().expect("roster"),
        &scope_pins(profiles, policy(40, 7)),
    )
    .expect("genesis roster")
}

struct FixedVerifier {
    authority: Option<PriorAuthorityFacts>,
    commit: Option<PolicyCommitFacts>,
}

impl RosterTransitionVerifier for FixedVerifier {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        _payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        signature_algorithm == header.algorithm && signature == b"valid signature"
    }

    fn authority_facts(
        &self,
        _transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        (evidence == b"authority")
            .then(|| self.authority.clone())
            .flatten()
    }

    fn policy_commit_facts(
        &self,
        _transition: &RosterTransition,
        _transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        (evidence == b"policy")
            .then(|| self.commit.clone())
            .flatten()
    }
}

pub(super) fn transition_for(
    prior: &VerifiedRosterEpoch,
    next_epoch: u64,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
    head: &PublicationHead,
    receipt: &[u8],
) -> (VerifiedRosterEpoch, Vec<u8>) {
    let next_roster = roster(next_epoch, true).encode().expect("next roster");
    let transition = RosterTransition {
        header: SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![SIGNER],
            profile_offset: 0,
        },
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL_LOG,
            repo: Some(REPO),
            target_log: PUBLICATION_LOG,
            policy_epoch: successor_policy.epoch,
        },
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        prior_policy_digest: prior_policy.digest,
        from_epoch: prior.roster().epoch,
        from_roster: prior.roster_digest(),
        previous_transition: prior.transition_id(),
        to_epoch: next_epoch,
        to_roster: sha384_array(&next_roster),
        next_roster_bytes: next_roster,
        last_old_size: head.tree_size,
        last_old_root: head.dependent_payload_id.clone(),
        last_old_receipt: sha384_array(receipt),
    };
    let payload = transition.encode().expect("transition encode");
    let package = [
        b(&payload),
        b(ALG_STRICT),
        b(b"valid signature"),
        b(b"authority"),
        b(b"policy"),
    ]
    .concat();
    let transition_id = RosterTransition::transition_id(&payload);
    let cut = RosterTransitionCut {
        last_old_size: transition.last_old_size,
        last_old_root: transition.last_old_root.clone(),
        last_old_receipt: transition.last_old_receipt,
    };
    let verifier = FixedVerifier {
        authority: Some(PriorAuthorityFacts {
            scope: scope(),
            policy: prior_policy,
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            cut: cut.clone(),
            signer_key_ids: vec![SIGNER],
        }),
        commit: Some(PolicyCommitFacts {
            scope: scope(),
            prior_policy,
            successor_policy,
            transition_id,
            to_roster: transition.to_roster,
            cut,
        }),
    };
    let next = prior
        .verify_transition(
            &package,
            &scope_pins(ProfileSet::all(), prior_policy),
            &verifier,
        )
        .expect("authorized transition");
    (next, package)
}

#[allow(clippy::too_many_arguments)]
fn checkpoint(
    profile: &[u8],
    alg: &[u8],
    log: [u8; 16],
    kind: u64,
    size: u64,
    root: u8,
    serial: u64,
    position: u64,
    anchor_index: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    let id = |fill: u8| [b(b"sha384"), b(&[fill; 48])].concat();
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh_for(profile, alg, [7; 48]),
        b(&DOMAIN),
        b(&log),
        u64be(kind),
        b(profile),
        b(b"sha384"),
        b(&[0x20; 48]),
        u64be(0),
        u64be(size),
        id(root),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

pub(super) struct Frame {
    pub(super) head: PublicationHead,
    pub(super) anchor: Vec<u8>,
    pub(super) dependent: Vec<u8>,
}

pub(super) fn build_frame(profiles: &ProfileSet, serial: u64, anchor_pos: u64) -> Frame {
    let (profile_bytes, alg_bytes) = if profiles.contains(Profile::Strict) {
        (PROFILE_STRICT_ID, ALG_STRICT)
    } else {
        (PROFILE_DEFAULT_ID, ALG_COMPOSITE_RFC)
    };
    let anchor = checkpoint(
        profile_bytes,
        alg_bytes,
        IDENTITY_LOG,
        2,
        7,
        0x32,
        serial,
        anchor_pos,
        0,
        b"",
        serial * 1_000,
    );
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(
        profile_bytes,
        alg_bytes,
        JOURNAL_LOG,
        3,
        40,
        0x31,
        serial,
        anchor_pos + 1,
        anchor_pos,
        &anchor_hash,
        serial * 1_000,
    );
    let mut pair_fs = RecordingFloorFs::new();
    let mut publisher = PublicationPairPublisher::new(
        &mut pair_fs,
        PublicationPaths::new(
            path("pub/pair-state.bin"),
            path("pub/head.bin"),
            path("pub/leaves"),
        )
        .expect("pair paths"),
        publication_pins(profiles.clone()),
        PublicationCadence::default_delta().expect("cadence"),
        0,
    )
    .expect("pair publisher");
    let cut = PublicationCut {
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
    };
    let outcome = publisher
        .publish_pair(
            serial * 1_000,
            PublicationCause::DependentActivity,
            PublicationPairInput {
                cut: &cut,
                anchor_payload: &anchor,
                dependent_payload: &dependent,
            },
            &ShaHasher,
        )
        .expect("publish pair");
    let PublicationOutcome::Published(report) = outcome else {
        panic!("expected published pair");
    };
    Frame {
        head: report.head,
        anchor,
        dependent,
    }
}

pub(super) fn signed_note(size: u64, root: &[u8], signers: &[&str]) -> Vec<u8> {
    let mut text = ORIGIN.to_vec();
    text.extend_from_slice(b"\n");
    text.extend_from_slice(size.to_string().as_bytes());
    text.extend_from_slice(b"\n");
    text.extend_from_slice(&base64_encode(root));
    text.extend_from_slice(b"\n");
    let mut out = text.clone();
    out.extend_from_slice(b"\n");
    for signer in signers {
        let key = signer_key(signer);
        out.extend_from_slice("— ".as_bytes());
        out.extend_from_slice(signer.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(&base64_encode(&note_signature(&key, &text)));
        out.extend_from_slice(b"\n");
    }
    out
}

pub(super) fn strict_items(
    frame: &Frame,
    note: &[u8],
    operators: &[u8],
    epoch: u64,
) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins(ProfileSet::all());
    let mut out = Vec::new();
    for (payload, pin) in [
        (&frame.anchor, &pins.identity),
        (&frame.dependent, &pins.dependent),
    ] {
        let cp = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for op in operators {
            let mut stmt = strict_witness::TAG.to_vec();
            stmt.extend(sh_for(PROFILE_STRICT_ID, ALG_STRICT, operator_key(*op)));
            stmt.extend(b(&[*op; 16]));
            stmt.extend(u64be(epoch));
            stmt.extend(b(&cp.domain));
            stmt.extend(b(&cp.log));
            stmt.extend(u64be(match cp.kind {
                CheckpointKind::Repo => 1,
                CheckpointKind::Identity => 2,
                CheckpointKind::AuthorityJournal => 3,
                CheckpointKind::Artifact => 4,
            }));
            stmt.extend(u64be(cp.size));
            stmt.extend([b(&cp.native_root.0), b(&cp.native_root.1)].concat());
            stmt.extend(u64be(cp.cut_size));
            stmt.extend([b(&cp.cut_root.0), b(&cp.cut_root.1)].concat());
            stmt.extend([b(b"sha384"), b(&payload_id)].concat());
            stmt.extend(b(&cp.origin));
            stmt.extend(u64be(cp.publication_position));
            stmt.extend(b(&note_digest));
            let sig = strict_signature(&stmt);
            out.push([b(&stmt), b(ALG_STRICT), b(&sig)].concat());
        }
    }
    out
}

pub(super) fn verifiers() -> WitnessQuorumVerifiers<'static> {
    WitnessQuorumVerifiers {
        notes: &Notes,
        strict_signatures: &StrictSignatures,
        native: &ShaHasher,
        keys: &TestKeys,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Op {
    CreateBatch(Vec<StoragePath>),
    SyncDirs(Vec<StoragePath>),
    ReadBounded(StoragePath),
}

pub(super) struct RecordingFloorFs {
    objects: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
    pub(super) create_single_calls: Vec<StoragePath>,
    pub(super) create_batch_calls: Vec<Vec<StoragePath>>,
    pub(super) sync_dir_calls: Vec<StoragePath>,
    pub(super) sync_dirs_calls: Vec<Vec<StoragePath>>,
    pub(super) read_bounded_calls: Vec<StoragePath>,
    pub(super) ops: Vec<Op>,
    pub(super) truncate_outcomes: bool,
}

impl RecordingFloorFs {
    pub(super) fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            create_single_calls: Vec::new(),
            create_batch_calls: Vec::new(),
            sync_dir_calls: Vec::new(),
            sync_dirs_calls: Vec::new(),
            read_bounded_calls: Vec::new(),
            ops: Vec::new(),
            truncate_outcomes: false,
        }
    }

    pub(super) fn reset_counters(&mut self) {
        self.create_single_calls.clear();
        self.create_batch_calls.clear();
        self.sync_dir_calls.clear();
        self.sync_dirs_calls.clear();
        self.read_bounded_calls.clear();
        self.ops.clear();
    }

    pub(super) fn insert_raw(&mut self, path: StoragePath, bytes: Vec<u8>) {
        self.objects.insert(path, (bytes, 1, 1));
    }
}

impl StorageFs for RecordingFloorFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some((bytes, _, _)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return Ok(0);
        }
        let slice = &bytes[start..];
        let n = slice.len().min(buf.len());
        buf[..n].copy_from_slice(&slice[..n]);
        Ok(n)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        self.read_bounded_calls.push(path.clone());
        self.ops.push(Op::ReadBounded(path.clone()));
        if max_bytes == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }
        let Some((bytes, _, _)) = self.objects.get(path) else {
            return Err(BoundedReadError::NotFoundAtStart);
        };
        let start = usize::try_from(start_offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return Ok(Vec::new());
        }
        let slice = &bytes[start..];
        if slice.len() > max_bytes {
            if stop_at_limit {
                return Ok(slice[..max_bytes].to_vec());
            }
            return Err(BoundedReadError::SizeLimitExceeded {
                bytes_read: max_bytes,
            });
        }
        Ok(slice.to_vec())
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: *generation,
            fence: FenceToken::new(*fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_single_calls.push(path.clone());
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), (bytes.to_vec(), 1, 1));
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        let batch_paths: Vec<StoragePath> = items.iter().map(|(p, _)| (*p).clone()).collect();
        self.create_batch_calls.push(batch_paths.clone());
        self.ops.push(Op::CreateBatch(batch_paths));
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            if self.objects.contains_key(*path) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                self.objects
                    .insert((*path).clone(), ((*bytes).to_vec(), 1, 1));
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        if self.truncate_outcomes {
            outcomes.pop();
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let (generation, fence) = match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                (1, 1)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some((_, g, f)) = self.objects.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if *g != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: *g,
                    });
                }
                if *f != fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: *f,
                    });
                }
                (generation + 1, fence.get() + 1)
            }
        };
        self.objects
            .insert(path.clone(), (bytes.to_vec(), generation, fence));
        Ok(PublishReceipt {
            generation,
            fence: FenceToken::new(fence),
        })
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.sync_dir_calls.push(path.clone());
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        let dirs: Vec<StoragePath> = paths.iter().map(|p| (*p).clone()).collect();
        self.sync_dirs_calls.push(dirs.clone());
        self.ops.push(Op::SyncDirs(dirs));
        Ok(())
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        let prefix_segs: Vec<&[u8]> = prefix.segments().collect();
        let mut matched = Vec::new();
        for key in self.objects.keys() {
            let key_segs: Vec<&[u8]> = key.segments().collect();
            if key_segs.len() >= prefix_segs.len() && key_segs[..prefix_segs.len()] == prefix_segs {
                if matched.len() >= max_entries {
                    return Err(StorageFailure::BoundsExceeded);
                }
                matched.push(key.clone());
            }
        }
        Ok(Some(matched))
    }
}

impl FloorStorageFs for RecordingFloorFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok((*generation, FenceToken::new(*fence)))
    }
}
