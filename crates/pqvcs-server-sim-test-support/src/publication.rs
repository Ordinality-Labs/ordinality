//! Shared publication-pair, checkpoint, and witness-quorum fixtures for `pqvcs-server-sim` tests.

use aws_lc_rs::digest;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_identity::checkpoint_v2::{CheckpointKind, CheckpointPin, CheckpointV2};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_proofs::note_time::NoteSignatureVerifier;
use pqvcs_server_proofs::publication_pair::{
    PublicationCadence, PublicationCause, PublicationCut, PublicationHead, PublicationOutcome,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
};
use pqvcs_server_proofs::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_proofs::witness_quorum::{
    WitnessQuorumInput, WitnessQuorumPaths, WitnessQuorumPins, WitnessQuorumVerifiers,
};
use pqvcs_server_sim_fs::SimFs;
use pqvcs_wire::signer_roster::{Operator, Roster};

use super::b;
use super::encoding::sha384_array;
use super::helpers::RingNativeHasher;

pub const DOMAIN: [u8; 16] = [0xd0; 16];
pub const IDENTITY_LOG: [u8; 16] = [0x11; 16];
pub const JOURNAL_LOG: [u8; 16] = [0x33; 16];
pub const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
pub const ORIGIN: &[u8] = b"authority.example/private-c2sp";
pub const STRICT: &[u8] = b"pqvcs-profile-strict-v1";
pub const ALG_STRICT: &[u8] = b"ML-DSA-87";
pub const PUBLISHER: &[u8] = b"pub+zzzz";
pub const OP1_A: &[u8] = b"n1+aaaa";
pub const OP1_B: &[u8] = b"n1+bbbb";
pub const OP2: &[u8] = b"n2+cccc";
pub const OP3: &[u8] = b"n3+dddd";
pub const OP4: &[u8] = b"n4+eeee";

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn d(bytes: [u8; 16]) -> Vec<u8> {
    b(&bytes)
}

fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}

fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

pub fn sh() -> Vec<u8> {
    let mut out = b(STRICT);
    out.extend(b(ALG_STRICT));
    out.extend((1u32).to_be_bytes());
    out.extend(b(&[7; 48]));
    out
}

pub fn sh_strict_key(key: [u8; 48]) -> Vec<u8> {
    [
        b(STRICT),
        b(ALG_STRICT),
        (1u32).to_be_bytes().to_vec(),
        b(&key),
    ]
    .concat()
}

pub fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}

pub fn strict_pk(fill: u8) -> Vec<u8> {
    [b(ALG_STRICT), b(&strict_public(fill))].concat()
}

pub fn operator_key(operator: u8) -> [u8; 48] {
    sha384_array(&[b(ALG_STRICT), b(&strict_public(operator))].concat())
}

pub fn operator(id: u8, note_keys: &[&[u8]]) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: note_keys.iter().map(|key| key.to_vec()).collect(),
        strict_pk: Some(strict_pk(id)),
        monitor_pk: strict_pk(id.saturating_add(20)),
    }
}

pub fn roster(publication_log: [u8; 16], origin: &[u8]) -> Roster {
    Roster {
        log: publication_log,
        origin: origin.to_vec(),
        epoch: 0,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, &[OP1_A, OP1_B]),
            operator(2, &[OP2]),
            operator(3, &[OP3]),
            operator(4, &[OP4]),
        ],
    }
}

pub fn publication_paths() -> PublicationPaths {
    PublicationPaths::new(
        path("pub/pair-state.bin"),
        path("pub/head.bin"),
        path("pub/leaves"),
    )
    .expect("distinct paths")
}

pub fn publication_pins(
    domain: [u8; 16],
    identity_log: [u8; 16],
    journal_log: [u8; 16],
    origin: &[u8],
) -> PublicationPins {
    PublicationPins {
        identity: CheckpointPin {
            domain,
            log: identity_log,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain,
            log: journal_log,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: origin.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::all(),
    }
}

pub fn publisher<'a>(
    fs: &'a mut SimFs,
    domain: [u8; 16],
    identity_log: [u8; 16],
    journal_log: [u8; 16],
    origin: &[u8],
) -> PublicationPairPublisher<&'a mut SimFs> {
    PublicationPairPublisher::new(
        fs,
        publication_paths(),
        publication_pins(domain, identity_log, journal_log, origin),
        PublicationCadence::default_delta().expect("default cadence"),
        0,
    )
    .expect("valid publisher")
}

#[allow(clippy::too_many_arguments)]
pub fn checkpoint(
    domain: [u8; 16],
    origin: &[u8],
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
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh(),
        d(domain),
        d(log),
        u64be(kind),
        b(STRICT),
        b(b"sha384"),
        k(0x20),
        u64be(0),
        u64be(size),
        id(root),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(origin),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
pub fn pair(
    domain: [u8; 16],
    origin: &[u8],
    identity_log: [u8; 16],
    journal_log: [u8; 16],
    serial: u64,
    anchor_position: u64,
    time_ms: u64,
    tweak_root: u8,
) -> (Vec<u8>, Vec<u8>) {
    let anchor = checkpoint(
        domain,
        origin,
        identity_log,
        2,
        7,
        0x32,
        serial,
        anchor_position,
        0,
        b"",
        time_ms,
    );
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(
        domain,
        origin,
        journal_log,
        3,
        40,
        tweak_root,
        serial,
        anchor_position + 1,
        anchor_position,
        &anchor_hash,
        time_ms,
    );
    (anchor, dependent)
}

pub fn cut() -> PublicationCut {
    PublicationCut {
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
    }
}

pub fn pair_input<'a>(
    anchor: &'a [u8],
    dependent: &'a [u8],
    cut: &'a PublicationCut,
) -> PublicationPairInput<'a> {
    PublicationPairInput {
        anchor_payload: anchor,
        dependent_payload: dependent,
        cut,
    }
}

pub fn quorum_paths() -> WitnessQuorumPaths {
    WitnessQuorumPaths::new(
        path("pub/quorum-state.bin"),
        path("pub/notes"),
        path("pub/strict"),
    )
    .expect("distinct quorum paths")
}

pub fn quorum_pins(
    publication: PublicationPins,
    roster: Roster,
    publisher_note_key: &[u8],
) -> WitnessQuorumPins {
    WitnessQuorumPins {
        publication,
        roster,
        publisher_note_key: publisher_note_key.to_vec(),
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StrictSignatures;

impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        _statement: &StrictWitnessV1,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        (algorithm == ALG_STRICT).then(|| signature.starts_with(b"ok"))
    }
}

pub fn verifiers<'a>(
    notes: &'a dyn NoteSignatureVerifier,
    strict_signatures: &'a dyn StrictWitnessSignatureVerifier,
    native: &'a dyn pqvcs_server_proofs::proof_preimage::NativeHasher,
    keys: &'a dyn KeyIdDerivation,
) -> WitnessQuorumVerifiers<'a> {
    WitnessQuorumVerifiers {
        notes,
        strict_signatures,
        native,
        keys,
    }
}

fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}

pub fn witness_payload_with_key(
    checkpoint: &CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    key: [u8; 48],
    note_digest: &[u8],
) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(sh_strict_key(key));
    out.extend(b(&[operator; 16]));
    out.extend(u64be(0));
    out.extend(b(&checkpoint.domain));
    out.extend(b(&checkpoint.log));
    out.extend(u64be(match checkpoint.kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }));
    out.extend(u64be(checkpoint.size));
    out.extend(typed_id_parts(&checkpoint.native_root));
    out.extend(u64be(checkpoint.cut_size));
    out.extend(typed_id_parts(&checkpoint.cut_root));
    out.extend([b(b"sha384"), b(payload_id)].concat());
    out.extend(b(&checkpoint.origin));
    out.extend(u64be(checkpoint.publication_position));
    out.extend(b(note_digest));
    out
}

pub fn witness_payload(
    checkpoint: &CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    note_digest: &[u8],
) -> Vec<u8> {
    witness_payload_with_key(
        checkpoint,
        payload_id,
        operator,
        operator_key(operator),
        note_digest,
    )
}

#[derive(Clone)]
pub struct WitnessFixture {
    pub fs: SimFs,
    pub head: PublicationHead,
    pub anchor: Vec<u8>,
    pub dependent: Vec<u8>,
}

pub fn witness_fixture(
    domain: [u8; 16],
    origin: &[u8],
    identity_log: [u8; 16],
    journal_log: [u8; 16],
) -> WitnessFixture {
    let mut fs = SimFs::new();
    let (anchor, dependent) = pair(domain, origin, identity_log, journal_log, 1, 0, 1_000, 0x31);
    let cut = cut();
    let outcome = {
        let mut pub_pair = PublicationPairPublisher::new(
            &mut fs,
            publication_paths(),
            publication_pins(domain, identity_log, journal_log, origin),
            PublicationCadence::default_delta().expect("cadence"),
            0,
        )
        .expect("publisher");
        pub_pair
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                pair_input(&anchor, &dependent, &cut),
                &RingNativeHasher,
            )
            .expect("pair")
    };
    let PublicationOutcome::Published(report) = outcome else {
        panic!("pair must publish")
    };
    WitnessFixture {
        fs,
        head: report.head,
        anchor,
        dependent,
    }
}

pub fn quorum_input<'a>(
    head: &'a PublicationHead,
    anchor: &'a [u8],
    dependent: &'a [u8],
    note: &'a [u8],
    strict: &'a [&'a [u8]],
) -> WitnessQuorumInput<'a> {
    WitnessQuorumInput {
        head,
        anchor_payload: anchor,
        dependent_payload: dependent,
        signed_note: note,
        strict_items: strict,
    }
}
