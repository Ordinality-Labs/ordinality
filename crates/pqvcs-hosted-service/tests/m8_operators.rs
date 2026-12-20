//! M8-2.5 independently operated witness rotation integration tests.
#![allow(dead_code, unused_imports)]

use aws_lc_rs::digest;
use pqvcs_server_core::checkpoint_v2::{self, CheckpointKind, CheckpointPin};
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use pqvcs_server_core::hosted_witness::{
    HostedWitnessCompletion, HostedWitnessCoordinator, HostedWitnessOutcome, HostedWitnessPaths,
    HostedWitnessRequest, WitnessChainLink, WitnessPolicyPin, WitnessPublicationPin,
    WitnessRosterPin,
};
use pqvcs_server_core::identity_replay::KeyIdDerivation;
use pqvcs_server_core::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_core::proof_preimage::NativeHasher;
use pqvcs_server_core::publication_pair::{
    PublicationCadence, PublicationCause, PublicationOutcome, PublicationPairInput,
    PublicationPairPublisher, PublicationPaths, PublicationPins,
};
use pqvcs_server_core::rec_codec::{Ctx, HashAlg, SignedHeader, TypedId};
use pqvcs_server_core::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterScopePins,
    RosterTransition, RosterTransitionVerifier, VerifiedRosterEpoch,
};
use pqvcs_server_core::signer_roster::{Operator, Roster};
use pqvcs_server_core::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_core::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_core::time::TimeIntervalMs;
use pqvcs_server_core::witness_intake_reconciliation::{
    IntakeObligation, MonitorCheckQuorum, ProtectedWriteRefusal, ReconciliationMutationOutcome,
    ReconciliationPaths, WitnessIntakeReconciliation, WitnessIntakeReconciliationPin,
};
use pqvcs_server_core::witness_quorum::{WitnessQuorumInput, WitnessQuorumVerifiers};
use pqvcs_server_core::witness_quorum_v2::{
    WitnessQuorumPublisherV2, WitnessQuorumV2Error, WitnessQuorumV2Outcome, WitnessQuorumV2Paths,
    WitnessQuorumV2Pins,
};
use pqvcs_server_core::{ProfileSet, PublicationCut, StoragePath};
use pqvcs_server_sim::SimFs;

use std::collections::BTreeSet;

const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const REPO: [u8; 16] = [0x44; 16];
const TEAM: [u8; 16] = [0x55; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const STRICT: &[u8] = b"pqvcs-profile-strict-v1";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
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
const OP4_D: &[u8] = b"n4+dddd";
const SIGNER: [u8; 48] = [77; 48];
const SIGNER_IDS: [[u8; 48]; 1] = [SIGNER];
const POLICY_ID: [u8; 48] = [31; 48];

fn b(x: &[u8]) -> Vec<u8> {
    let mut out = (x.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(x);
    out
}
fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn d(x: [u8; 16]) -> Vec<u8> {
    b(&x)
}
fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}
fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}
fn typed(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}
fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}
fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}
fn sh() -> Vec<u8> {
    let mut out = b(STRICT);
    out.extend(b(ALG_STRICT));
    out.extend((1u32).to_be_bytes());
    out.extend(b(&[7; 48]));
    out
}
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

struct Hasher;
impl NativeHasher for Hasher {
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
        "op4d" => OP4_D.to_vec(),
        other => [b"attacker+".as_slice(), other.as_bytes()].concat(),
    }
}
fn note_signature(key: &[u8], note_text: &[u8]) -> Vec<u8> {
    sha256(
        &[
            b"m7-test-note-signature/v1\0".as_slice(),
            &b(key),
            &b(note_text),
        ]
        .concat(),
    )
}
#[derive(Debug)]
struct Notes;
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let separator = signed_note
            .windows(2)
            .rposition(|window| window == b"\n\n")?;
        let signature_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(signature_bytes).ok()?;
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
        let expected = sha256(&[b"m7-test-strict-signature/v1\0".as_slice(), payload].concat());
        (algorithm == ALG_STRICT).then(|| signature == expected)
    }
}
fn strict_signature(payload: &[u8]) -> Vec<u8> {
    sha256(&[b"m7-test-strict-signature/v1\0".as_slice(), payload].concat())
}

fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}
fn strict_pk(fill: u8) -> Vec<u8> {
    [b(ALG_STRICT), b(&strict_public(fill))].concat()
}
fn operator_key(operator: u8) -> [u8; 48] {
    sha384_array(&[b(ALG_STRICT), b(&strict_public(operator))].concat())
}
fn operator(id: u8, note_keys: &[&[u8]]) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: note_keys.iter().map(|key| key.to_vec()).collect(),
        strict_pk: Some(strict_pk(id)),
        monitor_pk: strict_pk(id.saturating_add(20)),
    }
}
fn roster(epoch: u64) -> Roster {
    let op4_second = match epoch {
        0 => OP4_B,
        1 => OP4_C,
        _ => OP4_D,
    };
    Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, &[OP1_A, OP1_B]),
            operator(2, &[OP2_A, OP2_B]),
            operator(3, &[OP3_A, OP3_B]),
            operator(4, &[OP4_A, op4_second]),
        ],
    }
}
fn publication_pins() -> PublicationPins {
    PublicationPins {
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
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::all(),
    }
}
fn v2_paths() -> WitnessQuorumV2Paths {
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
fn v2_pins() -> WitnessQuorumV2Pins {
    WitnessQuorumV2Pins {
        publication: publication_pins(),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}
fn v2_publisher(fs: &mut SimFs) -> WitnessQuorumPublisherV2<&mut SimFs> {
    WitnessQuorumPublisherV2::new(fs, v2_paths(), v2_pins()).expect("valid v2 publisher")
}

fn policy(fill: u8, epoch: u64) -> RosterPolicyPin {
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}
fn scope_pins(policy: RosterPolicyPin) -> RosterScopePins<'static> {
    RosterScopePins {
        profiles: ProfileSet::all(),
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
fn genesis_epoch() -> VerifiedRosterEpoch {
    VerifiedRosterEpoch::genesis(
        &roster(0).encode().expect("roster"),
        &scope_pins(policy(40, 7)),
    )
    .expect("genesis roster")
}

fn transition_for(
    prior: &VerifiedRosterEpoch,
    next_epoch: u64,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
    head: &pqvcs_server_core::PublicationHead,
    receipt: &[u8],
) -> (VerifiedRosterEpoch, Vec<u8>) {
    let next_roster = roster(next_epoch).encode().expect("next roster");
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
    let cut = pqvcs_server_core::roster_transition::RosterTransitionCut {
        last_old_size: transition.last_old_size,
        last_old_root: transition.last_old_root.clone(),
        last_old_receipt: transition.last_old_receipt,
    };
    let verifier = FixedVerifier {
        signature_valid: true,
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
        .verify_transition(&package, &scope_pins(prior_policy), &verifier)
        .expect("authorized transition");
    (next, package)
}
struct FixedVerifier {
    authority: Option<PriorAuthorityFacts>,
    commit: Option<PolicyCommitFacts>,
    signature_valid: bool,
}
impl RosterTransitionVerifier for FixedVerifier {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        _payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.signature_valid
            && signature_algorithm == header.algorithm
            && signature == b"valid signature"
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

#[allow(clippy::too_many_arguments)]
fn checkpoint(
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
        d(DOMAIN),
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
        b(ORIGIN),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}
fn cut() -> PublicationCut {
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
#[derive(Clone)]
struct Frame {
    head: pqvcs_server_core::PublicationHead,
    anchor: Vec<u8>,
    dependent: Vec<u8>,
}
fn publish_frame(fs: &mut SimFs, serial: u64, anchor_position: u64) -> Frame {
    let anchor = checkpoint(
        IDENTITY_LOG,
        2,
        7,
        0x32,
        serial,
        anchor_position,
        0,
        b"",
        serial.saturating_mul(1_000),
    );
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(
        JOURNAL_LOG,
        3,
        40,
        0x31,
        serial,
        anchor_position.saturating_add(1),
        anchor_position,
        &anchor_hash,
        serial.saturating_mul(1_000),
    );
    let outcome = {
        let mut publisher = PublicationPairPublisher::new(
            &mut *fs,
            PublicationPaths::new(
                path("pub/pair-state.bin"),
                path("pub/head.bin"),
                path("pub/leaves"),
            )
            .expect("paths"),
            publication_pins(),
            PublicationCadence::default_delta().expect("cadence"),
            0,
        )
        .expect("pair publisher");
        publisher
            .publish_pair(
                serial.saturating_mul(1_000),
                PublicationCause::DependentActivity,
                PublicationPairInput {
                    anchor_payload: &anchor,
                    dependent_payload: &dependent,
                    cut: &cut(),
                },
                &Hasher,
            )
            .expect("pair")
    };
    let PublicationOutcome::Published(report) = outcome else {
        panic!("pair must publish")
    };
    Frame {
        head: report.head,
        anchor,
        dependent,
    }
}

fn signed_note(size: u64, root: &[u8], signers: &[&str]) -> Vec<u8> {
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
fn signer_names(ops: &[u8], epoch: u64) -> Vec<&'static str> {
    let mut out = vec!["pub"];
    for op in ops {
        match op {
            1 => out.extend(["op1a", "op1b"]),
            2 => out.extend(["op2a", "op2b"]),
            3 => out.extend(["op3a", "op3b"]),
            4 => {
                out.push("op4a");
                out.push(match epoch {
                    0 => "op4b",
                    1 => "op4c",
                    _ => "op4d",
                });
            }
            _ => {}
        }
    }
    out
}

fn sh_strict_key(key: [u8; 48]) -> Vec<u8> {
    [
        b(STRICT),
        b(ALG_STRICT),
        (1u32).to_be_bytes().to_vec(),
        b(&key),
    ]
    .concat()
}
fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}
fn witness_payload(
    checkpoint: &pqvcs_server_core::checkpoint_v2::CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    note_digest: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(sh_strict_key(operator_key(operator)));
    out.extend(b(&[operator; 16]));
    out.extend(u64be(epoch));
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
fn strict_items(frame: &Frame, note: &[u8], operators: &[u8], epoch: u64) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let mut out = Vec::new();
    for (payload, pin) in [
        (&frame.anchor, &pins.identity),
        (&frame.dependent, &pins.dependent),
    ] {
        let checkpoint = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for operator in operators {
            let statement =
                witness_payload(&checkpoint, &payload_id, *operator, &note_digest, epoch);
            let signature = strict_signature(&statement);
            out.push([b(&statement), b(ALG_STRICT), b(&signature)].concat());
        }
    }
    out
}
fn input<'a>(frame: &'a Frame, note: &'a [u8], strict: &'a [&'a [u8]]) -> WitnessQuorumInput<'a> {
    WitnessQuorumInput {
        head: &frame.head,
        anchor_payload: &frame.anchor,
        dependent_payload: &frame.dependent,
        signed_note: note,
        strict_items: strict,
    }
}
fn verifiers<'a>(notes: &'a Notes) -> WitnessQuorumVerifiers<'a> {
    WitnessQuorumVerifiers {
        notes,
        strict_signatures: &StrictSignatures,
        native: &Hasher,
        keys: &TestKeys,
    }
}
fn publish(
    frame: &Frame,
    epoch: &VerifiedRosterEpoch,
    operators: &[u8],
    fs: &mut SimFs,
) -> (WitnessQuorumV2Outcome, Vec<u8>, Vec<Vec<u8>>) {
    let names = signer_names(operators, epoch.roster().epoch);
    let note = signed_note(frame.head.tree_size, &frame.head.tree_root, &names);
    let strict = strict_items(frame, &note, operators, epoch.roster().epoch);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let outcome = v2_publisher(fs)
        .publish_signed_note(epoch, input(frame, &note, &strict_refs), verifiers(&Notes))
        .expect("witness publication");
    (outcome, note, strict)
}

fn published_receipt(outcome: WitnessQuorumV2Outcome) -> Vec<u8> {
    let WitnessQuorumV2Outcome::Published(report) = outcome else {
        panic!("must publish")
    };
    report.receipt.bytes.clone()
}

fn hosted_scope() -> HostedScope {
    let repository = HostedRepositoryIdentity::new(
        REPO,
        1,
        b"sha384".to_vec(),
        b"test-signature-profile".to_vec(),
    )
    .expect("repository identity");
    HostedScope::new(
        TEAM,
        repository,
        JOURNAL_LOG,
        PUBLICATION_LOG,
        TARGET.to_vec(),
    )
    .expect("hosted scope")
}
fn roster_pin(epoch: &VerifiedRosterEpoch) -> WitnessRosterPin {
    WitnessRosterPin {
        digest: epoch.roster_digest(),
        epoch: epoch.roster().epoch,
        q: epoch.roster().q,
        f: epoch.roster().f,
        operators: epoch
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
    }
}
fn publication_pin(
    report: &pqvcs_server_core::witness_quorum::WitnessQuorumReport,
) -> WitnessPublicationPin {
    let mut strict_heads: Vec<TypedId> = report
        .strict_heads
        .iter()
        .map(|head| head.payload.clone())
        .collect();
    strict_heads.sort();
    strict_heads.dedup();
    WitnessPublicationPin {
        origin: ORIGIN.to_vec(),
        tree_size: report.tree_size,
        tree_root: report.tree_root.clone(),
        strict_heads,
    }
}
fn witness_request(
    id: &[u8],
    report: &pqvcs_server_core::witness_quorum::WitnessQuorumReport,
    epoch: &VerifiedRosterEpoch,
) -> HostedWitnessRequest {
    let policy = epoch.policy();
    HostedWitnessRequest {
        request_id: id.to_vec(),
        policy: WitnessPolicyPin {
            policy_id: policy.policy_id,
            digest: policy.digest,
            epoch: policy.epoch,
            version: 1,
        },
        roster: roster_pin(epoch),
        publication: publication_pin(report),
    }
}
fn epoch_policy(epoch: &VerifiedRosterEpoch) -> WitnessPolicyPin {
    let policy = epoch.policy();
    WitnessPolicyPin {
        policy_id: policy.policy_id,
        digest: policy.digest,
        epoch: policy.epoch,
        version: 1,
    }
}

fn coordinator_paths() -> HostedWitnessPaths {
    HostedWitnessPaths::new(
        path("pub/hosted-witness/state.bin"),
        path("pub/hosted-witness/requests"),
        path("pub/hosted-witness/receipts"),
    )
    .expect("coordinator paths")
}

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedResponse, HostedScope as WireHostedScope,
    OperatorTransport as _, TransportError,
};
use pqvcs_hosted_service::operators::{
    collect_operator_components, exchange_operator_component, IndependentOperatorBinding,
    IndependentOperatorBindings, OperatorEndpoint, OperatorExchangeBatch, OperatorExchangeError,
    OperatorNoteComponent, OperatorNoteSignature, OperatorWitnessChallenge,
    WitnessOperatorComponentPaths, WitnessPublicationArtifacts, WitnessRotationService,
};
use std::time::Duration;

fn independent_bindings() -> IndependentOperatorBindings {
    IndependentOperatorBindings::new(
        [1u8, 2, 3, 4]
            .into_iter()
            .map(|operator| IndependentOperatorBinding {
                operator: [operator; 16],
                process_identity: format!("operator-process-{operator}").into_bytes(),
                key_custody: [operator.saturating_add(0x30); 16],
                failure_domain: [operator.saturating_add(0x60); 16],
            })
            .collect(),
    )
    .expect("independent bindings")
}

fn operator_component_paths() -> WitnessOperatorComponentPaths {
    WitnessOperatorComponentPaths::new(path("operator-components")).expect("component paths")
}

fn rotation_service(fs: &mut SimFs) -> WitnessRotationService<&mut SimFs> {
    WitnessRotationService::new(
        fs,
        v2_paths(),
        v2_pins(),
        independent_bindings(),
        operator_component_paths(),
    )
    .expect("rotation service")
}

fn unsigned_note(size: u64, root: &[u8]) -> Vec<u8> {
    let mut text = ORIGIN.to_vec();
    text.extend_from_slice(b"\n");
    text.extend_from_slice(size.to_string().as_bytes());
    text.extend_from_slice(b"\n");
    text.extend_from_slice(&base64_encode(root));
    text.extend_from_slice(b"\n");
    text
}

fn signer_names_for_operator(operator_id: u8, epoch: u64) -> Vec<&'static str> {
    match operator_id {
        1 => vec!["op1a", "op1b"],
        2 => vec!["op2a", "op2b"],
        3 => vec!["op3a", "op3b"],
        4 => vec![
            "op4a",
            match epoch {
                0 => "op4b",
                1 => "op4c",
                _ => "op4d",
            },
        ],
        _ => Vec::new(),
    }
}

fn operated_batch(
    frame: &Frame,
    epoch: &VerifiedRosterEpoch,
    operators: &[u8],
) -> OperatorExchangeBatch {
    let note_text = unsigned_note(frame.head.tree_size, &frame.head.tree_root);
    let checkpoint_ms = frame.head.checkpoint_ms;
    let time = TimeIntervalMs::new(checkpoint_ms.saturating_sub(10), checkpoint_ms).expect("time");
    let roster_epoch = epoch.roster().epoch;
    let mut components = Vec::new();
    for operator_id in operators.iter().copied() {
        let mut signatures: Vec<OperatorNoteSignature> =
            signer_names_for_operator(operator_id, roster_epoch)
                .into_iter()
                .map(|name| {
                    let key = signer_key(name);
                    OperatorNoteSignature {
                        signer_label: name.as_bytes().to_vec(),
                        signature: note_signature(&key, &note_text),
                    }
                })
                .collect();
        signatures.sort();
        components.push(OperatorNoteComponent {
            operator: [operator_id; 16],
            roster_epoch,
            roster_digest: epoch.roster_digest(),
            observed: time,
            signatures,
            strict_items: Vec::new(),
        });
    }
    components.sort_by_key(|component| component.operator);
    let mut batch = OperatorExchangeBatch {
        note_text,
        publisher_signer: b"pub".to_vec(),
        publisher_signature: note_signature(
            PUBLISHER,
            &unsigned_note(frame.head.tree_size, &frame.head.tree_root),
        ),
        components,
        service_time: time,
        max_component_age_ms: 1_000,
    };
    let signed = batch.assemble_signed_note();
    for component in &mut batch.components {
        let operator_id = component.operator[0];
        component.strict_items = strict_items(frame, &signed, &[operator_id], roster_epoch);
        component.strict_items.sort();
    }
    batch
}

fn publish_operated(
    frame: &Frame,
    epoch: &VerifiedRosterEpoch,
    operators: &[u8],
    fs: &mut SimFs,
) -> (WitnessQuorumV2Outcome, OperatorExchangeBatch) {
    let batch = operated_batch(frame, epoch, operators);
    let artifacts = WitnessPublicationArtifacts {
        head: frame.head.clone(),
        anchor_payload: frame.anchor.clone(),
        dependent_payload: frame.dependent.clone(),
        exchange: batch.clone(),
    };
    let outcome = {
        let mut service = rotation_service(fs);
        service
            .publish_with_operators(epoch, &artifacts, verifiers(&Notes))
            .expect("operated witness publication")
    };
    (outcome, batch)
}

fn complete_hosted(
    fs: &mut SimFs,
    id: &[u8],
    report: &pqvcs_server_core::witness_quorum::WitnessQuorumReport,
    epoch: &VerifiedRosterEpoch,
    chain_links: &[WitnessChainLink],
) -> HostedWitnessOutcome {
    let request = witness_request(id, report, epoch);
    let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
        fs,
        coordinator_paths(),
        hosted_scope(),
        epoch_policy(epoch),
        roster_pin(epoch),
        epoch,
        &v2_pins(),
        verifiers(&Notes),
    )
    .expect("verified coordinator");
    assert!(matches!(
        coordinator.open_request(&request).expect("open request"),
        HostedWitnessOutcome::AcceptedPending { .. }
    ));
    coordinator
        .complete_request(&HostedWitnessCompletion {
            request: &request,
            report,
            chain_links,
        })
        .expect("complete request")
}

fn hosted_retry(
    fs: &mut SimFs,
    id: &[u8],
    report: &pqvcs_server_core::witness_quorum::WitnessQuorumReport,
    epoch: &VerifiedRosterEpoch,
) -> HostedWitnessOutcome {
    let request = witness_request(id, report, epoch);
    let mut coordinator = HostedWitnessCoordinator::new_verified_v2(
        fs,
        coordinator_paths(),
        hosted_scope(),
        epoch_policy(epoch),
        roster_pin(epoch),
        epoch,
        &v2_pins(),
        verifiers(&Notes),
    )
    .expect("verified coordinator");
    coordinator.open_request(&request).expect("hosted retry")
}

#[test]
fn m8_operators_rotate_zero_one_two_and_recover_exact_old_receipt() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    {
        let mut service = rotation_service(&mut fs);
        service.initialize_genesis(&epoch0).expect("genesis floor");
    }

    let frame1 = publish_frame(&mut fs, 1, 0);
    let (outcome0, batch0) = publish_operated(&frame1, &epoch0, &[1, 2, 3], &mut fs);
    let WitnessQuorumV2Outcome::Published(report0) = &outcome0 else {
        panic!("epoch-zero publication must be fresh")
    };
    assert_eq!(
        report0.quorum.operators,
        BTreeSet::from([[1; 16], [2; 16], [3; 16]])
    );
    assert!(batch0.components.iter().all(|component| {
        component.signatures.len() == 2 && !component.strict_items.is_empty()
    }));
    for component in &batch0.components {
        let component_path = operator_component_paths()
            .component_path(0, frame1.head.tree_size, component.operator)
            .expect("component path");
        assert_eq!(
            fs.durable_bytes(&component_path),
            Some(component.encode_vec().expect("component bytes"))
        );
    }
    let report0q = report0.quorum.clone();
    let receipt0 = published_receipt(outcome0);
    let hosted0 = complete_hosted(&mut fs, b"m8-e0", &report0q, &epoch0, &[]);
    let HostedWitnessOutcome::AcceptedReceipt(hosted_receipt0) = hosted0 else {
        panic!("epoch-zero hosted receipt")
    };
    let hosted_receipt0_bytes = hosted_receipt0.encode_vec().expect("receipt bytes");

    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame1.head,
        &receipt0,
    );
    let cut1 = {
        let mut service = rotation_service(&mut fs);
        service
            .activate_successor(&epoch1, &package1, &receipt0)
            .expect("epoch-one activation")
    };
    assert_eq!(cut1.epoch, 1);

    let frame2 = publish_frame(&mut fs, 2, 2);
    let (outcome1, _) = publish_operated(&frame2, &epoch1, &[1, 2, 4], &mut fs);
    let WitnessQuorumV2Outcome::Published(report1) = &outcome1 else {
        panic!("epoch-one publication must be fresh")
    };
    let report1q = report1.quorum.clone();
    let receipt1 = published_receipt(outcome1);
    let chain1 = WitnessChainLink {
        previous_tree_size: report0q.tree_size,
        previous_tree_root: report0q.tree_root.clone(),
        previous_operators: report0q.operators.clone(),
        evidence: hosted_receipt0_bytes.clone(),
    };
    let hosted1 = complete_hosted(&mut fs, b"m8-e1", &report1q, &epoch1, &[chain1]);
    let HostedWitnessOutcome::AcceptedReceipt(hosted_receipt1) = hosted1 else {
        panic!("epoch-one hosted receipt")
    };
    let hosted_receipt1_bytes = hosted_receipt1.encode_vec().expect("receipt bytes");

    let (epoch2, package2) = transition_for(
        &epoch1,
        2,
        policy(41, 8),
        policy(42, 9),
        &frame2.head,
        &receipt1,
    );
    let cut2 = {
        let mut service = rotation_service(&mut fs);
        service
            .activate_successor(&epoch2, &package2, &receipt1)
            .expect("epoch-two activation")
    };
    assert_eq!(cut2.epoch, 2);
    let frame3 = publish_frame(&mut fs, 3, 4);
    let (outcome2, _) = publish_operated(&frame3, &epoch2, &[1, 3, 4], &mut fs);
    let WitnessQuorumV2Outcome::Published(report2) = &outcome2 else {
        panic!("epoch-two publication must be fresh")
    };
    assert_eq!(
        report2.quorum.operators,
        BTreeSet::from([[1; 16], [3; 16], [4; 16]])
    );
    assert_eq!(report2.quorum.strict_heads.len(), 2);
    assert_eq!(
        report0q.operators.intersection(&report1q.operators).count(),
        2
    );
    assert_eq!(
        report1q
            .operators
            .intersection(&report2.quorum.operators)
            .count(),
        2
    );

    let retry = hosted_retry(&mut fs, b"m8-e0", &report0q, &epoch0);
    let HostedWitnessOutcome::InertRetry(old_receipt) = retry else {
        panic!("exact epoch-zero retry must recover original receipt")
    };
    assert_eq!(
        old_receipt.encode_vec().expect("old receipt bytes"),
        hosted_receipt0_bytes
    );
    assert_ne!(hosted_receipt0_bytes, hosted_receipt1_bytes);

    let paths = v2_paths();
    assert_eq!(
        fs.durable_bytes(&paths.transition_package_path(1).expect("package path")),
        Some(package1.clone())
    );
    assert!(fs
        .durable_bytes(
            &paths
                .transition_predecessor_path(1)
                .expect("predecessor path")
        )
        .is_some());
    assert_eq!(
        fs.durable_bytes(&paths.transition_package_path(2).expect("package path")),
        Some(package2.clone())
    );
    let floor = {
        let mut service = rotation_service(&mut fs);
        service
            .read_global_floor()
            .expect("floor")
            .expect("floor exists")
    };
    assert_eq!(floor.epoch, 2);
    assert_eq!(floor.size, frame3.head.tree_size);
    let paths = v2_paths();
    assert_eq!(
        fs.durable_bytes(&paths.receipt_path(0, frame1.head.tree_size).expect("path")),
        Some(receipt0.clone())
    );
    assert_eq!(
        fs.durable_bytes(&paths.receipt_path(2, frame3.head.tree_size).expect("path")),
        Some(published_receipt(outcome2))
    );
}

#[test]
fn m8_operators_refuse_fork_mixed_epoch_stale_time_replicas_and_naked_successor() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    {
        let mut service = rotation_service(&mut fs);
        service.initialize_genesis(&epoch0).expect("genesis floor");
    }
    let frame1 = publish_frame(&mut fs, 1, 0);
    let (outcome0, _) = publish_operated(&frame1, &epoch0, &[1, 2, 3], &mut fs);
    let receipt0 = published_receipt(outcome0);

    let mut mixed = operated_batch(&frame1, &epoch0, &[1, 2, 3]);
    mixed.components[0].roster_epoch = 1;
    let artifacts = WitnessPublicationArtifacts {
        head: frame1.head.clone(),
        anchor_payload: frame1.anchor.clone(),
        dependent_payload: frame1.dependent.clone(),
        exchange: mixed,
    };
    let error = {
        let mut service = rotation_service(&mut fs);
        service
            .publish_with_operators(&epoch0, &artifacts, verifiers(&Notes))
            .expect_err("mixed epoch must be refused")
    };
    assert_eq!(error, OperatorExchangeError::MixedEpoch);

    let mut stale = operated_batch(&frame1, &epoch0, &[1, 2, 3]);
    stale.components[0].observed = TimeIntervalMs::new(0, 1).expect("old interval");
    stale.max_component_age_ms = 500;
    let artifacts = WitnessPublicationArtifacts {
        head: frame1.head.clone(),
        anchor_payload: frame1.anchor.clone(),
        dependent_payload: frame1.dependent.clone(),
        exchange: stale,
    };
    let error = {
        let mut service = rotation_service(&mut fs);
        service
            .publish_with_operators(&epoch0, &artifacts, verifiers(&Notes))
            .expect_err("stale component must be refused")
    };
    assert_eq!(error, OperatorExchangeError::StaleTime);

    let mut replicated = operated_batch(&frame1, &epoch0, &[1, 2, 3]);
    replicated.components.push(replicated.components[0].clone());
    replicated
        .components
        .sort_by_key(|component| component.operator);
    let artifacts = WitnessPublicationArtifacts {
        head: frame1.head.clone(),
        anchor_payload: frame1.anchor.clone(),
        dependent_payload: frame1.dependent.clone(),
        exchange: replicated,
    };
    let error = {
        let mut service = rotation_service(&mut fs);
        service
            .publish_with_operators(&epoch0, &artifacts, verifiers(&Notes))
            .expect_err("replica cannot count as another operator")
    };
    assert!(matches!(error, OperatorExchangeError::DuplicateOperator(_)));

    let mut fork_frame = Frame {
        head: frame1.head.clone(),
        anchor: frame1.anchor.clone(),
        dependent: frame1.dependent.clone(),
    };
    fork_frame.head.tree_root = vec![8; 32];
    let fork_artifacts = WitnessPublicationArtifacts {
        head: fork_frame.head.clone(),
        anchor_payload: fork_frame.anchor.clone(),
        dependent_payload: fork_frame.dependent.clone(),
        exchange: operated_batch(&fork_frame, &epoch0, &[1, 2, 3]),
    };
    let fork_error = {
        let mut service = rotation_service(&mut fs);
        service
            .publish_with_operators(&epoch0, &fork_artifacts, verifiers(&Notes))
            .expect_err("same-size fork must freeze rather than adapt")
    };
    assert!(matches!(
        fork_error,
        OperatorExchangeError::ComponentConflict("storedComponent")
            | OperatorExchangeError::Publisher(_)
    ));

    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame1.head,
        &receipt0,
    );
    let naked_error = {
        let mut service = rotation_service(&mut fs);
        service
            .activate_successor(&epoch1, &package1, b"naked-successor")
            .expect_err("naked successor without the exact predecessor receipt")
    };
    assert!(matches!(naked_error, OperatorExchangeError::Publisher(_)));
}

#[test]
fn m8_operators_cutover_crash_before_or_after_cas_recovers_without_double_activation() {
    let mut seed = SimFs::new();
    let epoch0 = genesis_epoch();
    {
        let mut service = rotation_service(&mut seed);
        service.initialize_genesis(&epoch0).expect("genesis");
    }
    let frame = publish_frame(&mut seed, 1, 0);
    let (outcome, _) = publish_operated(&frame, &epoch0, &[1, 2, 3], &mut seed);
    let receipt0 = published_receipt(outcome);
    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame.head,
        &receipt0,
    );
    let package_for_closure = package1.clone();
    let receipt_for_closure = receipt0.clone();
    let epoch_for_closure = epoch1.clone();
    let runs = seed
        .enumerate_crashes(move |fs| {
            let mut service = rotation_service(fs);
            let _ = service.activate_successor(
                &epoch_for_closure,
                &package_for_closure,
                &receipt_for_closure,
            );
        })
        .expect("cutover crash enumeration");
    assert!(runs.len() >= 2);
    let mut fresh = 0usize;
    let mut inert = 0usize;
    for run in runs {
        let mut fs = run.into_fs();
        let report = {
            let mut service = rotation_service(&mut fs);
            service.activate_successor(&epoch1, &package1, &receipt0)
        };
        match report {
            Ok(report) if report.inert => {
                inert = inert.saturating_add(1);
                assert_eq!(report.epoch, 1);
                assert_eq!(report.size, frame.head.tree_size);
            }
            Ok(report) => {
                fresh = fresh.saturating_add(1);
                assert_eq!(report.epoch, 1);
                assert_eq!(report.size, frame.head.tree_size);
            }
            Err(_) => {}
        }
        let floor = {
            let mut service = rotation_service(&mut fs);
            service.read_global_floor().expect("floor read")
        };
        if let Some(floor) = floor {
            if floor.epoch == 1 {
                assert_eq!(floor.size, frame.head.tree_size);
                assert_eq!(floor.receipt_digest, sha384_array(&receipt0));
            } else {
                assert_eq!(floor.epoch, 0);
            }
        }
    }
    assert!(fresh > 0, "pre-CAS cutover crash must retry exactly");
    assert!(inert > 0, "post-CAS cutover crash must recover inertly");
}

#[test]
fn m8_operators_canonical_exchange_roundtrip_and_independence_refusals() {
    let epoch0 = genesis_epoch();
    let time = TimeIntervalMs::new(100, 110).expect("time");
    let component = OperatorNoteComponent {
        operator: [1; 16],
        roster_epoch: 0,
        roster_digest: epoch0.roster_digest(),
        observed: time,
        signatures: vec![
            OperatorNoteSignature {
                signer_label: b"op1a".to_vec(),
                signature: vec![1; 32],
            },
            OperatorNoteSignature {
                signer_label: b"op1b".to_vec(),
                signature: vec![2; 32],
            },
        ],
        strict_items: vec![vec![9; 64]],
    };
    let bytes = component.encode_vec().expect("component encode");
    assert_eq!(
        OperatorNoteComponent::decode_vec(&bytes).expect("component decode"),
        component
    );
    let challenge = OperatorWitnessChallenge {
        request_digest: [8; 48],
        roster_epoch: 0,
        roster_digest: epoch0.roster_digest(),
        note_text: b"origin\n1\ncm9vdA==\n".to_vec(),
        strict_head_count: 2,
        service_time: time,
    };
    let challenge_bytes = challenge.encode_vec().expect("challenge encode");
    assert_eq!(
        OperatorWitnessChallenge::decode_vec(&challenge_bytes).expect("challenge decode"),
        challenge
    );

    let shared = independent_bindings();
    let mut bindings = vec![
        IndependentOperatorBinding {
            operator: [1; 16],
            process_identity: b"one".to_vec(),
            key_custody: [0x31; 16],
            failure_domain: [0x61; 16],
        },
        IndependentOperatorBinding {
            operator: [2; 16],
            process_identity: b"two".to_vec(),
            key_custody: [0x31; 16],
            failure_domain: [0x62; 16],
        },
    ];
    assert!(matches!(
        IndependentOperatorBindings::new(bindings.clone()),
        Err(OperatorExchangeError::InvalidConfig("independence"))
    ));
    bindings[1].key_custody = [0x32; 16];
    assert!(IndependentOperatorBindings::new(bindings).is_ok());
    assert!(shared.get(&[1; 16]).is_some());
}

struct StaticOperator {
    component: OperatorNoteComponent,
}
impl pqvcs_hosted_net::OperatorTransport for StaticOperator {
    fn exchange_operator(
        &self,
        request: pqvcs_hosted_net::HostedRequest,
        _deadline: Deadline,
        _cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        assert_eq!(request.operation, "witness-submit");
        let challenge = OperatorWitnessChallenge::decode_vec(&request.payload).expect("challenge");
        assert_eq!(challenge.roster_epoch, self.component.roster_epoch);
        assert_eq!(challenge.roster_digest, self.component.roster_digest);
        HostedResponse::accepted(
            request.request_id,
            self.component.encode_vec().expect("component"),
        )
    }
}

#[test]
fn m8_operators_transport_exchange_binds_exact_component_to_challenge() {
    let epoch0 = genesis_epoch();
    let time = TimeIntervalMs::new(100, 110).expect("time");
    let component = OperatorNoteComponent {
        operator: [2; 16],
        roster_epoch: 0,
        roster_digest: epoch0.roster_digest(),
        observed: time,
        signatures: vec![
            OperatorNoteSignature {
                signer_label: b"op2a".to_vec(),
                signature: vec![3; 32],
            },
            OperatorNoteSignature {
                signer_label: b"op2b".to_vec(),
                signature: vec![4; 32],
            },
        ],
        strict_items: vec![vec![7; 32]],
    };
    let challenge = OperatorWitnessChallenge {
        request_digest: [9; 48],
        roster_epoch: 0,
        roster_digest: epoch0.roster_digest(),
        note_text: b"origin\n1\ncm9vdA==\n".to_vec(),
        strict_head_count: 2,
        service_time: time,
    };
    let transport = StaticOperator {
        component: component.clone(),
    };
    let wire_scope =
        WireHostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").expect("wire scope");
    let returned = exchange_operator_component(
        &transport,
        [2; 16],
        wire_scope.clone(),
        b"operator-exchange".to_vec(),
        &challenge,
        Deadline::after(Duration::from_secs(1)),
        &CancellationToken::new(),
    )
    .expect("operator exchange");
    assert_eq!(returned, component);

    let mut component1 = component.clone();
    component1.operator = [1; 16];
    let mut component3 = component.clone();
    component3.operator = [3; 16];
    let endpoint1 = StaticOperator {
        component: component1.clone(),
    };
    let endpoint2 = StaticOperator {
        component: component.clone(),
    };
    let endpoint3 = StaticOperator {
        component: component3.clone(),
    };
    let collected = collect_operator_components(
        &[
            OperatorEndpoint {
                transport: &endpoint2,
                operator: [2; 16],
                request_id: b"op2".to_vec(),
            },
            OperatorEndpoint {
                transport: &endpoint3,
                operator: [3; 16],
                request_id: b"op3".to_vec(),
            },
            OperatorEndpoint {
                transport: &endpoint1,
                operator: [1; 16],
                request_id: b"op1".to_vec(),
            },
        ],
        wire_scope,
        &challenge,
        Deadline::after(Duration::from_secs(1)),
        &CancellationToken::new(),
    )
    .expect("independent endpoint collection");
    assert_eq!(
        collected
            .iter()
            .map(|component| component.operator)
            .collect::<Vec<_>>(),
        vec![[1; 16], [2; 16], [3; 16]]
    );
}

fn reconciliation_paths() -> ReconciliationPaths {
    ReconciliationPaths::new(path("pub/witness-v2/reconciliation/state.bin")).expect("recon paths")
}

fn reconciliation_pin(epoch: &VerifiedRosterEpoch) -> WitnessIntakeReconciliationPin {
    WitnessIntakeReconciliationPin {
        domain: DOMAIN,
        account: [0xa0; 16],
        origin: ORIGIN.to_vec(),
        roster_hash: epoch.roster_digest(),
        roster_epoch: epoch.roster().epoch,
        roster_operators: epoch
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
        quorum_q: epoch.roster().q,
        fault_f: epoch.roster().f,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    }
}

#[test]
fn m8_operators_rotation_preserves_obligations_and_requires_fresh_live_checks() {
    let mut fs = SimFs::new();
    let epoch0 = genesis_epoch();
    let frame1 = publish_frame(&mut fs, 1, 0);
    let (epoch1, _) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame1.head,
        b"final-old-receipt",
    );
    let pin0 = reconciliation_pin(&epoch0);
    let obligation = IntakeObligation {
        domain: DOMAIN,
        account: [0xa0; 16],
        lineage: [0xbb; 16],
        serial: 3,
        stop_payload: typed(0x51),
        issue_j_head: typed(0x52),
        policy: typed(0x53),
        first_observation: TimeIntervalMs::new(950, 960).expect("observation"),
        coverage_deadline_ms: 2_000,
    };
    {
        let mut reconciliation =
            WitnessIntakeReconciliation::bootstrap(&mut fs, reconciliation_paths(), pin0.clone())
                .expect("reconciliation bootstrap");
        assert_eq!(
            reconciliation
                .observe_obligation(&obligation)
                .expect("obligation"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(reconciliation.uncovered_obligation_count(), 1);
        assert_eq!(
            reconciliation
                .rotate_witness_roster(&epoch1)
                .expect("verified roster rotation"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(reconciliation.uncovered_obligation_count(), 1);
        assert!(reconciliation.check_clock().is_none());
    }
    let mut pin1 = pin0;
    pin1.roster_hash = epoch1.roster_digest();
    pin1.roster_epoch = 1;
    let reconciliation = WitnessIntakeReconciliation::open(&mut fs, reconciliation_paths(), pin1)
        .expect("reconciliation reopen");
    assert_eq!(reconciliation.uncovered_obligation_count(), 1);
    assert!(reconciliation.check_clock().is_none());
    let protected = reconciliation
        .evaluate_protected_write(TimeIntervalMs::new(970, 980).expect("protected-write time"));
    assert!(!protected.write_allowed());
    assert!(protected
        .refusals
        .contains(&ProtectedWriteRefusal::UncoveredObligations));
    assert!(protected
        .refusals
        .contains(&ProtectedWriteRefusal::CheckClockUnknown));
}
