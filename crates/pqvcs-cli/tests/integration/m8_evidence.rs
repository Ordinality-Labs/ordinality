//! Native Rust M8 protected-proof evidence fixture helper (test-only).
//!
//! Produces synthetic, locally signed `witnessevidence/v1` descriptors,
//! `witness-intake-reconciliation/v1` states, `witness-trust-anchors/v1` files,
//! and `change-proof/v2` envelopes using `aws-lc-rs` and `pqvcs-wire` codecs.
//! Keypairs, epoch rosters, and encoded witness trust anchors are cached once
//! per test binary in a process-wide `OnceLock`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pqvcs_wire::config::{Profile, ProfileSet};
use pqvcs_wire::hosted_witness::{
    HostedWitnessReceipt, HostedWitnessRequest, WitnessPolicyPin, WitnessPublicationPin,
    WitnessRosterPin,
};
use pqvcs_wire::rec_codec::{put_b, put_n, put_u64, Ctx, HashAlg, SignedHeader, TypedId};
use pqvcs_wire::roster_transition::{RosterTransition, GENESIS_TRANSITION_ID};
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire::wire::ALG_STRICT;
use pqvcs_wire_proofs::change_proof::{
    self, canonical_digest_preimage, canonical_policy_digest, domain_digest,
    projected_envelope_digest, DigestDomain, PccValue, ProofEnvelope, ProofVersion, RecordKind,
};
use pqvcs_wire_proofs::protected_proof::{
    parse_publication_note, EvidenceEntry, EvidenceKind, PinnedNoteKey, PinnedSigningKey,
    WitnessEvidenceDescriptor, WitnessTrustAnchors, STRICT_WITNESS_TAG, WITNESS_EVIDENCE_TAG,
};
use pqvcs_wire_proofs::witness_intake_reconciliation::TAG as RECONCILIATION_TAG;

const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";
const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;

const ZERO: [u8; 48] = [0u8; 48];
const DOMAIN: [u8; 16] = [0xD0; 16];
const JOURNAL: [u8; 16] = [0x33; 16];
const REPOSITORY: [u8; 16] = [0x44; 16];
const TEAM: [u8; 16] = [0x55; 16];
const ACCOUNT: [u8; 16] = [0xA0; 16];
const TARGET: &[u8] = b"refs/heads/main";
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const ORIGIN: &str = "m7-protected-journey/publication-log";
const POLICY_ID: [u8; 48] = [31; 48];
const POLICY_BYTES: &[u8] = b"m7 protected journey policy: witness evidence required\n";
const ANCHOR_BYTES: &[u8] = b"pqvcs/m7-journey-anchor/v1\0pinned";
const PUBLISHER_NOTE_KEY_NAME: &str = "m7-journey-publisher";

/// Options for building a synthetic M8 witness evidence artifact directory.
pub struct BuildOptions<'a> {
    pub v1_proof: &'a Path,
    pub git_evidence: &'a Path,
    pub object_source: Option<&'a Path>,
    pub output_dir: &'a Path,
    pub epoch: u64,
    pub tree_size: u64,
    pub evaluation_time: u64,
    pub self_contained: bool,
    pub cut_sizes: &'a [u64],
    pub prior_receipts: &'a [&'a Path],
}

/// Options for substituting donor request/receipt evidence into a base proof.
pub struct SubstituteOptions<'a> {
    pub v1_proof: &'a Path,
    pub base_descriptor: &'a Path,
    pub base_reconciliation: &'a Path,
    pub donor_request: &'a Path,
    pub donor_receipt: &'a Path,
    pub source_objects: &'a Path,
    pub output_dir: &'a Path,
    pub evaluation_time: u64,
}

struct OperatorKeyVersion {
    strict_key: PqdsaKeyPair,
    monitor_pk: Vec<u8>,
    note_key: Ed25519KeyPair,
    note_name: String,
}

struct CachedKeys {
    policy_key: PqdsaKeyPair,
    policy_key_ids: Vec<[u8; 48]>,
    publisher_note_key: Ed25519KeyPair,
    /// Four operators (indices 0..4 correspond to operator 1..=4), two versions each.
    operators: [[OperatorKeyVersion; 2]; 4],
    /// Pre-encoded canonical rosters for epochs 0, 1, and 2.
    rosters: [Vec<u8>; 3],
    roster_digests: [[u8; 48]; 3],
    /// Pre-encoded `pqvcs/witness-trust-anchors/v1\0` bytes.
    trust_anchors_bytes: Vec<u8>,
}

static CACHED_KEYS: OnceLock<CachedKeys> = OnceLock::new();

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

fn seed32(label: &str) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"pqvcs/m7-journey-key-seed/v1\0");
    ctx.update(label.as_bytes());
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn component_key_id(alg: &[u8], pk: &[u8]) -> [u8; 48] {
    let mut input = Vec::new();
    put_b(&mut input, alg).expect("alg");
    put_b(&mut input, pk).expect("pk");
    sha384(&input)
}

fn encode_typed_pk_strict(pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, ALG_STRICT).expect("alg");
    put_b(&mut out, pk).expect("pk");
    out
}

fn sign_mldsa(pair: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
    pair.sign(payload, &mut sig).expect("mldsa sign");
    sig
}

fn operator_id(index_1_based: u8) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[0] = 0xA0 + index_1_based;
    id
}

fn operator_ids() -> [[u8; 16]; 4] {
    [
        operator_id(1),
        operator_id(2),
        operator_id(3),
        operator_id(4),
    ]
}

fn operator_version(index_1_based: usize, epoch: u64) -> usize {
    // Rotate operator 4 at epoch 1 and operator 2 at epoch 2.
    if index_1_based == 4 && epoch >= 1 {
        return 1;
    }
    if index_1_based == 2 && epoch >= 2 {
        return 1;
    }
    0
}

fn cached_keys() -> &'static CachedKeys {
    CACHED_KEYS.get_or_init(|| {
        let policy_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("policy key");
        let policy_pk = policy_key.public_key().as_ref().to_vec();
        let policy_pinned =
            PinnedSigningKey::new(ALG_STRICT.to_vec(), policy_pk).expect("pinned policy key");
        let policy_key_ids = policy_pinned.component_key_ids.clone();

        let publisher_note_key =
            Ed25519KeyPair::from_seed_unchecked(&seed32("publisher-note")).expect("publisher note");

        let mut note_keys = BTreeMap::new();
        note_keys.insert(
            PUBLISHER_NOTE_KEY_NAME.as_bytes().to_vec(),
            PinnedNoteKey::ed25519(publisher_note_key.public_key().as_ref().to_vec())
                .expect("pinned publisher note"),
        );

        let operators: [[OperatorKeyVersion; 2]; 4] = std::array::from_fn(|op_idx| {
            let index = op_idx + 1;
            std::array::from_fn(|version| {
                let strict_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op strict key");
                let monitor_key =
                    PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op monitor key");
                let monitor_pk = monitor_key.public_key().as_ref().to_vec();
                let note_seed = seed32(&format!("op{index}-note-v{version}"));
                let note_key =
                    Ed25519KeyPair::from_seed_unchecked(&note_seed).expect("op note key");
                let note_name = format!("note-op{index}-v{version}");
                note_keys.insert(
                    note_name.as_bytes().to_vec(),
                    PinnedNoteKey::ed25519(note_key.public_key().as_ref().to_vec())
                        .expect("pinned op note"),
                );
                OperatorKeyVersion {
                    strict_key,
                    monitor_pk,
                    note_key,
                    note_name,
                }
            })
        });

        let rosters: [Vec<u8>; 3] = std::array::from_fn(|epoch| {
            let mut roster_ops: Vec<Operator> = (1..=4)
                .map(|index| {
                    let version = operator_version(index, epoch as u64);
                    let keys = &operators[index - 1][version];
                    Operator {
                        id: operator_id(index as u8),
                        note_keys: vec![keys.note_name.as_bytes().to_vec()],
                        strict_pk: Some(encode_typed_pk_strict(
                            keys.strict_key.public_key().as_ref(),
                        )),
                        monitor_pk: encode_typed_pk_strict(&keys.monitor_pk),
                    }
                })
                .collect();
            roster_ops.sort_by_key(|o| o.id);
            Roster {
                log: PUBLICATION_LOG,
                origin: ORIGIN.as_bytes().to_vec(),
                epoch: epoch as u64,
                f: 1,
                q: 3,
                operators: roster_ops,
            }
            .encode()
            .expect("encode roster")
        });

        let roster_digests: [[u8; 48]; 3] = std::array::from_fn(|epoch| sha384(&rosters[epoch]));

        let anchors = WitnessTrustAnchors {
            genesis_roster_digest: roster_digests[0],
            anchor_digest: sha384(ANCHOR_BYTES),
            profiles: ProfileSet::singleton(Profile::Strict),
            policy_publisher_keys: vec![policy_pinned],
            witness_publisher_note_key: PUBLISHER_NOTE_KEY_NAME.as_bytes().to_vec(),
            note_keys,
        };
        let trust_anchors_bytes = anchors.encode().expect("encode witness trust anchors");

        CachedKeys {
            policy_key,
            policy_key_ids,
            publisher_note_key,
            operators,
            rosters,
            roster_digests,
            trust_anchors_bytes,
        }
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn c2sp_key_hash_ed25519(name: &str, pk: &[u8]) -> [u8; 4] {
    let mut h = digest::Context::new(&digest::SHA256);
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(&[0x01]);
    h.update(pk);
    let d = h.finish();
    let mut out = [0u8; 4];
    out.copy_from_slice(&d.as_ref()[..4]);
    out
}

fn sign_c2sp_note(
    origin: &str,
    tree_size: u64,
    tree_root: &[u8; 32],
    signers: &[(&str, &Ed25519KeyPair)],
) -> Vec<u8> {
    let body = format!("{origin}\n{tree_size}\n{}\n", base64_encode(tree_root));
    let mut note = String::new();
    note.push_str(&body);
    note.push('\n');
    for (name, key) in signers {
        let key_hash = c2sp_key_hash_ed25519(name, key.public_key().as_ref());
        let sig = key.sign(body.as_bytes());
        let mut payload = Vec::with_capacity(4 + sig.as_ref().len());
        payload.extend_from_slice(&key_hash);
        payload.extend_from_slice(sig.as_ref());
        note.push_str(&format!("\u{2014} {name} {}\n", base64_encode(&payload)));
    }
    note.into_bytes()
}

fn encode_strict_item(
    operator_id: &[u8; 16],
    strict_key: &PqdsaKeyPair,
    roster_epoch: u64,
    tree_size: u64,
    strict_head: &[u8; 48],
    note_text: &[u8],
) -> Vec<u8> {
    let pub_bytes = strict_key.public_key().as_ref();
    let key_id = component_key_id(ALG_STRICT, pub_bytes);
    let header = SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: vec![key_id],
        profile_offset: 0,
    };
    let note_digest = sha384(note_text);
    let mut payload = Vec::from(STRICT_WITNESS_TAG);
    header.encode(&mut payload).expect("header");
    put_b(&mut payload, operator_id).expect("operator");
    put_u64(&mut payload, roster_epoch);
    put_b(&mut payload, &DOMAIN).expect("domain");
    put_b(&mut payload, &PUBLICATION_LOG).expect("log");
    put_u64(&mut payload, 1);
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, HashAlg::Sha384.name()).expect("native root alg");
    put_b(&mut payload, strict_head).expect("native root digest");
    put_u64(&mut payload, 0);
    put_b(&mut payload, HashAlg::Sha384.name()).expect("cut root alg");
    put_b(&mut payload, &ZERO).expect("cut root digest");
    put_b(&mut payload, HashAlg::Sha384.name()).expect("head alg");
    put_b(&mut payload, strict_head).expect("head digest");
    put_b(&mut payload, ORIGIN.as_bytes()).expect("origin");
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, &note_digest).expect("note digest");

    let sig = sign_mldsa(strict_key, &payload);
    let mut pkg = Vec::new();
    put_b(&mut pkg, &payload).expect("payload");
    put_b(&mut pkg, ALG_STRICT).expect("alg");
    put_b(&mut pkg, &sig).expect("sig");
    pkg
}

fn encode_signed_transition_package(
    payload: &[u8],
    sig: &[u8],
    authority_evidence: &[u8],
    policy_commit_evidence: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, payload).expect("payload");
    put_b(&mut out, ALG_STRICT).expect("alg");
    put_b(&mut out, sig).expect("sig");
    put_b(&mut out, authority_evidence).expect("authority");
    put_b(&mut out, policy_commit_evidence).expect("policy commit");
    out
}

fn encode_policy_release(
    keys: &CachedKeys,
    policy_epoch: u64,
    predecessor: [u8; 48],
    roster_digest: [u8; 48],
    transition_id: [u8; 48],
    effective_cut: u64,
) -> Vec<u8> {
    let policy_digest = canonical_policy_digest(POLICY_BYTES);
    let header = SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: keys.policy_key_ids.clone(),
        profile_offset: 0,
    };
    let mut payload = Vec::from(POLICY_RELEASE_TAG);
    header.encode(&mut payload).expect("header");
    put_b(&mut payload, &DOMAIN).expect("domain");
    put_b(&mut payload, &JOURNAL).expect("journal");
    put_b(&mut payload, &REPOSITORY).expect("repo");
    put_b(&mut payload, &PUBLICATION_LOG).expect("target_log");
    put_u64(&mut payload, policy_epoch);
    put_b(&mut payload, &TEAM).expect("team");
    put_b(&mut payload, TARGET).expect("target");
    put_b(&mut payload, &POLICY_ID).expect("policy_id");
    put_b(&mut payload, &policy_digest).expect("policy_digest");
    put_u64(&mut payload, policy_epoch);
    put_u64(&mut payload, policy_epoch + 1);
    put_b(&mut payload, &predecessor).expect("predecessor");
    put_b(&mut payload, POLICY_BYTES).expect("policy_bytes");
    put_b(&mut payload, &transition_id).expect("transition_id");
    put_b(&mut payload, &roster_digest).expect("roster_digest");
    put_u64(&mut payload, effective_cut);

    let sig = sign_mldsa(&keys.policy_key, &payload);
    let mut pkg = Vec::new();
    put_b(&mut pkg, &payload).expect("payload");
    put_b(&mut pkg, ALG_STRICT).expect("alg");
    put_b(&mut pkg, &sig).expect("sig");
    pkg
}

fn encode_descriptor(desc: &WitnessEvidenceDescriptor) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(WITNESS_EVIDENCE_TAG);
    out.extend_from_slice(&desc.epoch.to_be_bytes());
    for pin in [
        desc.roster_digest,
        desc.transition_id,
        desc.policy_digest,
        desc.request_digest,
        desc.receipt_digest,
    ] {
        out.extend_from_slice(&(48u32).to_be_bytes());
        out.extend_from_slice(&pin);
    }
    out.extend_from_slice(&(desc.entries.len() as u32).to_be_bytes());
    for entry in &desc.entries {
        out.extend_from_slice(&entry.kind.as_u64().to_be_bytes());
        out.extend_from_slice(&entry.index.to_be_bytes());
        out.extend_from_slice(&(48u32).to_be_bytes());
        out.extend_from_slice(&entry.content_id);
        out.extend_from_slice(&(entry.inline.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.inline);
    }
    out
}

fn put_typed_id384(out: &mut Vec<u8>, digest: &[u8; 48]) {
    put_b(out, b"sha384").expect("alg");
    put_b(out, digest).expect("digest");
}

fn sha384_concat(parts: &[&[u8]]) -> [u8; 48] {
    let mut ctx = digest::Context::new(&digest::SHA384);
    for part in parts {
        ctx.update(part);
    }
    let d = ctx.finish();
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn encode_reconciliation_state(
    roster_digest: &[u8; 48],
    roster_epoch: u64,
    operators: &[[u8; 16]; 4],
    git_evidence: &[u8],
    tree_size: u64,
    evaluation_time: u64,
) -> Vec<u8> {
    let quorum_operators = &operators[..3];
    let publication_root = sha256(git_evidence);
    let note_digest32 = sha256_concat(&[b"journey note ", git_evidence]);
    let native_root = sha384_concat(&[b"journey native root ", git_evidence]);
    let head_id = sha384_concat(&[b"journey reconciliation head ", git_evidence, roster_digest]);
    let anchor_payload = sha384_concat(&[b"journey anchor payload ", git_evidence]);
    let dependent_payload = sha384_concat(&[b"journey dependent payload ", git_evidence]);
    let checkpoint_ms = evaluation_time;
    let covered_through_ms = evaluation_time - 10;
    let native_size = tree_size.max(3);

    let mut out = Vec::from(RECONCILIATION_TAG);
    put_b(&mut out, &DOMAIN).expect("domain");
    put_b(&mut out, &ACCOUNT).expect("account");
    put_b(&mut out, ORIGIN.as_bytes()).expect("origin");
    put_b(&mut out, roster_digest).expect("roster_digest");
    put_u64(&mut out, roster_epoch);
    put_n(&mut out, operators.len()).expect("op count");
    for op in operators {
        put_b(&mut out, op).expect("op");
    }
    put_u64(&mut out, 3); // quorum_q
    put_u64(&mut out, 1); // fault_f
    put_b(&mut out, b"sha384").expect("native_hash");
    put_u64(&mut out, 1_000); // pair_max_age_ms
    put_u64(&mut out, 1_000); // check_max_age_ms

    // One witnessed complete adjacent pair head with a three-operator quorum.
    put_n(&mut out, 1).expect("heads count");
    put_typed_id384(&mut out, &head_id);
    put_u64(&mut out, 1); // heartbeat serial
    put_u64(&mut out, 3); // publication size after positions 1 and 2
    put_b(&mut out, &publication_root).expect("pub root");
    put_b(&mut out, &note_digest32).expect("note digest");
    put_u64(&mut out, native_size);
    put_typed_id384(&mut out, &native_root);
    put_u64(&mut out, 1); // anchor position
    put_typed_id384(&mut out, &anchor_payload);
    put_u64(&mut out, 2); // dependent position
    put_typed_id384(&mut out, &dependent_payload);
    put_u64(&mut out, checkpoint_ms);
    put_u64(&mut out, covered_through_ms);
    put_n(&mut out, quorum_operators.len()).expect("quorum count");
    for op in quorum_operators {
        put_b(&mut out, op).expect("quorum op");
    }
    let mut evidence_entries: Vec<([u8; 48], [u8; 16])> = quorum_operators
        .iter()
        .enumerate()
        .map(|(index, op)| {
            let idx = [index as u8];
            let evidence_id = sha384_concat(&[b"journey gossip ", &idx, &head_id]);
            (evidence_id, *op)
        })
        .collect();
    evidence_entries.sort_by_key(|(id, _)| *id);
    put_n(&mut out, evidence_entries.len()).expect("evidence count");
    for (evidence_id, op) in evidence_entries {
        put_typed_id384(&mut out, &evidence_id);
        put_b(&mut out, &op).expect("evidence op");
    }

    // Complete-pair clock matching the retained head.
    put_u64(&mut out, 1);
    put_typed_id384(&mut out, &head_id);
    put_u64(&mut out, 3);
    put_b(&mut out, &publication_root).expect("clock pub root");
    put_u64(&mut out, covered_through_ms);
    put_u64(&mut out, checkpoint_ms);
    put_u64(&mut out, 1);
    put_u64(&mut out, evaluation_time + 59_000);

    // One ticketed obligation already covered by the same witnessed head.
    put_n(&mut out, 1).expect("obligations count");
    put_b(&mut out, &ACCOUNT).expect("obligation account");
    put_b(&mut out, &[0xBB; 16]).expect("ticket id");
    put_u64(&mut out, 3);
    put_typed_id384(&mut out, &sha384(b"journey stop payload"));
    put_typed_id384(&mut out, &sha384(b"journey issue head"));
    put_typed_id384(&mut out, &sha384(b"journey policy"));
    put_u64(&mut out, evaluation_time - 50);
    put_u64(&mut out, evaluation_time - 40);
    put_u64(&mut out, evaluation_time + 1_000);
    put_u64(&mut out, 1);
    put_b(&mut out, &ACCOUNT).expect("coverage account");
    put_u64(&mut out, 3);
    put_typed_id384(&mut out, &head_id);
    put_u64(&mut out, covered_through_ms);

    // Obligation clock watermark and covering head.
    put_u64(&mut out, 1);
    put_u64(&mut out, covered_through_ms);
    put_typed_id384(&mut out, &head_id);

    // Fresh monitor-check quorum intersecting the witness quorum in f+1 operators.
    put_u64(&mut out, 1);
    put_b(&mut out, &note_digest32).expect("check note digest");
    put_typed_id384(&mut out, &sha384(b"journey journal head"));
    put_u64(&mut out, native_size);
    put_typed_id384(&mut out, &native_root);
    put_typed_id384(&mut out, &sha384(b"journey policy"));
    put_u64(&mut out, evaluation_time - 20);
    put_u64(&mut out, evaluation_time - 10);
    put_n(&mut out, quorum_operators.len()).expect("check quorum count");
    for op in quorum_operators {
        put_b(&mut out, op).expect("check quorum op");
    }

    out
}

fn replace_field(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: PccValue) {
    let record = envelope
        .records
        .iter_mut()
        .find(|r| r.kind == kind)
        .expect("record");
    let field = record
        .fields
        .iter_mut()
        .find(|f| f.id == id)
        .expect("field");
    field.value = value;
}

fn make_protected_v2(
    v1_bytes: &[u8],
    descriptor: &[u8],
    reconciliation: &[u8],
) -> (Vec<u8>, [u8; 48], [u8; 48]) {
    let mut envelope = change_proof::decode(v1_bytes).expect("decode v1 proof");
    assert_eq!(envelope.version, ProofVersion::V1);
    replace_field(
        &mut envelope,
        RecordKind::Header,
        1,
        PccValue::Bytes(b"pqvcs/change-proof/v2".to_vec()),
    );
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        11,
        PccValue::Bool(true),
    );
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        12,
        PccValue::Bool(true),
    );
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        13,
        PccValue::Bytes(descriptor.to_vec()),
    );
    if !reconciliation.is_empty() {
        replace_field(
            &mut envelope,
            RecordKind::Publication,
            15,
            PccValue::Bytes(reconciliation.to_vec()),
        );
    }
    envelope.version = ProofVersion::V2;

    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication record");
    let pub_preimage = canonical_digest_preimage(publication, 14).expect("publication preimage");
    let publication_digest = domain_digest(DigestDomain::PublicationV2, &pub_preimage);
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        14,
        PccValue::Bytes(publication_digest.to_vec()),
    );
    replace_field(
        &mut envelope,
        RecordKind::Result,
        13,
        PccValue::Bytes(publication_digest.to_vec()),
    );
    let envelope_digest = projected_envelope_digest(&envelope).expect("envelope digest");
    replace_field(
        &mut envelope,
        RecordKind::Result,
        6,
        PccValue::Bytes(envelope_digest.to_vec()),
    );
    let encoded = change_proof::encode(&envelope).expect("encode v2 proof");
    (encoded, publication_digest, envelope_digest)
}

fn put_obj(root: &Path, data: &[u8]) {
    let name = hex::encode(sha384(data));
    let path = root.join(name);
    if !path.exists() {
        fs::write(&path, data).expect("write object");
    } else {
        assert_eq!(fs::read(&path).expect("read object"), data);
    }
}

/// Builds a synthetic M8 witness evidence artifact directory matching
/// `docs/m7/protected_journey_evidence.py` using native `aws-lc-rs` crypto.
pub fn build_evidence(opts: &BuildOptions<'_>) {
    assert!(opts.epoch <= 2, "helper supports epochs 0, 1, and 2");
    assert_eq!(
        opts.prior_receipts.len(),
        opts.epoch as usize,
        "exactly one final prior receipt is required per prior epoch"
    );

    let keys = cached_keys();
    let v1_proof = fs::read(opts.v1_proof).expect("read v1 proof");
    let git_evidence = fs::read(opts.git_evidence).expect("read git evidence");
    let prior_receipts: Vec<Vec<u8>> = opts
        .prior_receipts
        .iter()
        .map(|p| fs::read(p).expect("read prior receipt"))
        .collect();

    let objects_dir = opts.output_dir.join("objects");
    fs::create_dir_all(&objects_dir).expect("create objects dir");
    if let Some(source) = opts.object_source {
        for fanout in fs::read_dir(source).expect("read object source") {
            let fanout_path = fanout.expect("fanout entry").path();
            if !fanout_path.is_dir() {
                continue;
            }
            let fanout_name = fanout_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            for leaf in fs::read_dir(&fanout_path).expect("read fanout dir") {
                let leaf_path = leaf.expect("leaf entry").path();
                if !leaf_path.is_file() {
                    continue;
                }
                let leaf_name = leaf_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let object_id = format!("{fanout_name}{leaf_name}");
                let data = fs::read(&leaf_path).expect("read source object");
                assert_eq!(object_id.len(), 96);
                assert_eq!(hex::encode(sha384(&data)), object_id);
                put_obj(&objects_dir, &data);
            }
        }
    }

    let epoch_usize = opts.epoch as usize;
    let rosters = &keys.rosters[..=epoch_usize];
    let roster_digests = &keys.roster_digests[..=epoch_usize];
    let policy_digest = canonical_policy_digest(POLICY_BYTES);

    let mut transition_payloads: Vec<Vec<u8>> = Vec::new();
    let mut transition_ids: Vec<[u8; 48]> = vec![GENESIS_TRANSITION_ID];
    let mut previous_transition = GENESIS_TRANSITION_ID;
    for to_epoch in 1..=epoch_usize {
        let final_receipt = &prior_receipts[to_epoch - 1];
        let final_receipt_digest = sha384(final_receipt);
        let cut_size = opts.cut_sizes.get(to_epoch - 1).copied().unwrap_or(0);
        let transition = RosterTransition {
            header: SignedHeader {
                profile: Profile::Strict,
                algorithm: ALG_STRICT.to_vec(),
                key_ids: keys.policy_key_ids.clone(),
                profile_offset: 0,
            },
            ctx: Ctx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: Some(REPOSITORY),
                target_log: PUBLICATION_LOG,
                policy_epoch: to_epoch as u64,
            },
            team: TEAM,
            target: TARGET.to_vec(),
            publication_log: PUBLICATION_LOG,
            origin: ORIGIN.as_bytes().to_vec(),
            prior_policy_digest: policy_digest,
            from_epoch: (to_epoch - 1) as u64,
            from_roster: roster_digests[to_epoch - 1],
            previous_transition,
            to_epoch: to_epoch as u64,
            to_roster: roster_digests[to_epoch],
            next_roster_bytes: rosters[to_epoch].clone(),
            last_old_size: cut_size,
            last_old_root: TypedId {
                alg: HashAlg::Sha384,
                digest: final_receipt_digest.to_vec(),
            },
            last_old_receipt: final_receipt_digest,
        };
        let payload = transition.encode().expect("encode transition");
        let tid = RosterTransition::transition_id(&payload);
        transition_payloads.push(payload);
        previous_transition = tid;
        transition_ids.push(tid);
    }

    let mut policy_releases: Vec<Vec<u8>> = Vec::with_capacity(epoch_usize + 1);
    let mut predecessor = ZERO;
    for policy_epoch in 0..=epoch_usize {
        let effective_cut = if policy_epoch == 0 {
            0
        } else {
            opts.cut_sizes.get(policy_epoch - 1).copied().unwrap_or(0)
        };
        let release = encode_policy_release(
            keys,
            policy_epoch as u64,
            predecessor,
            roster_digests[policy_epoch],
            transition_ids[policy_epoch],
            effective_cut,
        );
        policy_releases.push(release);
        predecessor = policy_digest;
    }

    let mut transitions: Vec<Vec<u8>> = Vec::with_capacity(epoch_usize);
    for to_epoch in 1..=epoch_usize {
        let payload = &transition_payloads[to_epoch - 1];
        let sig = sign_mldsa(&keys.policy_key, payload);
        transitions.push(encode_signed_transition_package(
            payload,
            &sig,
            &prior_receipts[to_epoch - 1],
            &policy_releases[to_epoch],
        ));
    }

    let ids = operator_ids();
    let policy_pin = WitnessPolicyPin {
        policy_id: POLICY_ID,
        digest: policy_digest,
        epoch: opts.epoch,
        version: opts.epoch + 1,
    };
    let roster_pin = WitnessRosterPin {
        digest: roster_digests[epoch_usize],
        epoch: opts.epoch,
        q: 3,
        f: 1,
        operators: BTreeSet::from(ids),
    };
    let strict_head = sha384_concat(&[b"strict-head-", &git_evidence]);
    let tree_root = sha256(&git_evidence);
    let publication_pin = WitnessPublicationPin {
        origin: ORIGIN.as_bytes().to_vec(),
        tree_size: opts.tree_size,
        tree_root: tree_root.to_vec(),
        strict_heads: vec![TypedId {
            alg: HashAlg::Sha384,
            digest: strict_head.to_vec(),
        }],
    };
    let request = HostedWitnessRequest {
        request_id: format!("m7-journey-e{}-s{}", opts.epoch, opts.tree_size).into_bytes(),
        policy: policy_pin.clone(),
        roster: roster_pin.clone(),
        publication: publication_pin.clone(),
    };
    let request_bytes = request.encode_vec().expect("encode request");
    let request_digest = sha384(&request_bytes);

    let mut note_signers: Vec<(&str, &Ed25519KeyPair)> =
        vec![(PUBLISHER_NOTE_KEY_NAME, &keys.publisher_note_key)];
    for index in 1..=3 {
        let version = operator_version(index, opts.epoch);
        let op = &keys.operators[index - 1][version];
        note_signers.push((op.note_name.as_str(), &op.note_key));
    }
    let signed_note = sign_c2sp_note(ORIGIN, opts.tree_size, &tree_root, &note_signers);
    let parsed_note = parse_publication_note(&signed_note).expect("parse signed note");

    let mut strict_items: Vec<Vec<u8>> = Vec::with_capacity(3);
    for index in 1..=3 {
        let version = operator_version(index, opts.epoch);
        let op = &keys.operators[index - 1][version];
        strict_items.push(encode_strict_item(
            &ids[index - 1],
            &op.strict_key,
            opts.epoch,
            opts.tree_size,
            &strict_head,
            &parsed_note.note_text,
        ));
    }

    let chain_links: Vec<Vec<u8>> = if opts.epoch > 0 {
        vec![prior_receipts.last().expect("prior receipt").clone()]
    } else {
        Vec::new()
    };
    let receipt = HostedWitnessReceipt {
        request_digest,
        policy: policy_pin,
        roster: roster_pin,
        publication: publication_pin,
        signed_note: signed_note.clone(),
        operators: ids[..3].iter().copied().collect::<BTreeSet<_>>(),
        strict_items: strict_items.clone(),
        chain_link_evidence: chain_links,
        receipt_digest: ZERO,
    }
    .seal()
    .expect("seal receipt");
    let receipt_bytes = receipt.encode_vec().expect("encode receipt");
    let receipt_digest = sha384(&receipt_bytes);

    let make_external = |kind: EvidenceKind, index: u64, data: &[u8]| -> EvidenceEntry {
        if opts.self_contained {
            EvidenceEntry {
                kind,
                index,
                content_id: sha384(data),
                inline: data.to_vec(),
            }
        } else {
            put_obj(&objects_dir, data);
            EvidenceEntry {
                kind,
                index,
                content_id: sha384(data),
                inline: Vec::new(),
            }
        }
    };
    let make_inline = |kind: EvidenceKind, index: u64, data: &[u8]| -> EvidenceEntry {
        EvidenceEntry {
            kind,
            index,
            content_id: sha384(data),
            inline: data.to_vec(),
        }
    };

    let mut live_check = b"journey live check ".to_vec();
    live_check.extend_from_slice(&git_evidence);

    let mut entries = vec![
        make_inline(EvidenceKind::Anchor, 0, ANCHOR_BYTES),
        make_inline(EvidenceKind::Checkpoint, 0, &signed_note),
        make_inline(EvidenceKind::GitMapping, 0, &git_evidence),
        make_inline(EvidenceKind::LiveCheck, 0, &live_check),
        make_external(EvidenceKind::Request, 0, &request_bytes),
        make_external(EvidenceKind::Receipt, 0, &receipt_bytes),
    ];
    for (index, item) in strict_items.iter().enumerate() {
        entries.push(make_inline(EvidenceKind::StrictItem, index as u64, item));
    }
    for (index, data) in policy_releases.iter().enumerate() {
        entries.push(make_external(EvidenceKind::PolicyChain, index as u64, data));
    }
    for (index, data) in rosters.iter().enumerate() {
        entries.push(make_external(EvidenceKind::Roster, index as u64, data));
    }
    for (index, data) in transitions.iter().enumerate() {
        entries.push(make_external(EvidenceKind::Transition, index as u64, data));
    }
    for (index, data) in prior_receipts.iter().enumerate() {
        entries.push(make_external(EvidenceKind::ChainLink, index as u64, data));
    }
    entries.sort_by_key(|e| (e.kind.as_u64(), e.index));

    let descriptor = WitnessEvidenceDescriptor {
        epoch: opts.epoch,
        roster_digest: roster_digests[epoch_usize],
        transition_id: transition_ids[epoch_usize],
        policy_digest,
        request_digest,
        receipt_digest,
        entries,
    };
    let descriptor_bytes = encode_descriptor(&descriptor);
    let reconciliation_bytes = encode_reconciliation_state(
        &roster_digests[epoch_usize],
        opts.epoch,
        &ids,
        &git_evidence,
        opts.tree_size,
        opts.evaluation_time,
    );
    let (proof_bytes, publication_digest, envelope_digest) =
        make_protected_v2(&v1_proof, &descriptor_bytes, &reconciliation_bytes);

    fs::write(opts.output_dir.join("proof.ocp"), &proof_bytes).expect("write proof");
    fs::write(opts.output_dir.join("descriptor.bin"), &descriptor_bytes).expect("write descriptor");
    fs::write(
        opts.output_dir.join("reconciliation.bin"),
        &reconciliation_bytes,
    )
    .expect("write reconciliation");
    fs::write(opts.output_dir.join("request.bin"), &request_bytes).expect("write request");
    fs::write(opts.output_dir.join("receipt.bin"), &receipt_bytes).expect("write receipt");
    fs::write(
        opts.output_dir.join("trust-anchors.bin"),
        &keys.trust_anchors_bytes,
    )
    .expect("write trust anchors");

    let object_count = fs::read_dir(&objects_dir)
        .expect("read objects dir")
        .count();
    let metadata = format!(
        "{{\n  \"envelopeDigest\": \"{}\",\n  \"epoch\": {},\n  \"evaluationTimeMs\": {},\n  \"gitEvidenceDigest\": \"{}\",\n  \"objectCount\": {},\n  \"publicationDigest\": \"{}\",\n  \"receiptDigest\": \"{}\",\n  \"requestDigest\": \"{}\",\n  \"treeSize\": {},\n  \"trustAnchorsDigest\": \"{}\"\n}}\n",
        hex::encode(envelope_digest),
        opts.epoch,
        opts.evaluation_time,
        hex::encode(sha384(&git_evidence)),
        object_count,
        hex::encode(publication_digest),
        hex::encode(receipt_digest),
        hex::encode(request_digest),
        opts.tree_size,
        hex::encode(sha384(&keys.trust_anchors_bytes)),
    );
    fs::write(opts.output_dir.join("metadata.json"), metadata).expect("write metadata");
}

/// Binds donor request/receipt evidence into a base proof with coherent outer
/// pins so `ord proof verify` exercises exact witness mismatch refusal.
pub fn build_substituted(opts: &SubstituteOptions<'_>) {
    let v1_proof = fs::read(opts.v1_proof).expect("read v1 proof");
    let base_descriptor_bytes = fs::read(opts.base_descriptor).expect("read base descriptor");
    let donor_request = fs::read(opts.donor_request).expect("read donor request");
    let donor_receipt = fs::read(opts.donor_receipt).expect("read donor receipt");
    let donor_request_digest = sha384(&donor_request);
    let donor_receipt_digest = sha384(&donor_receipt);

    let mut desc =
        WitnessEvidenceDescriptor::decode(&base_descriptor_bytes).expect("decode base descriptor");
    for entry in &mut desc.entries {
        if entry.kind == EvidenceKind::Request && entry.index == 0 {
            entry.content_id = donor_request_digest;
            entry.inline.clear();
        }
        if entry.kind == EvidenceKind::Receipt && entry.index == 0 {
            entry.content_id = donor_receipt_digest;
            entry.inline.clear();
        }
    }
    desc.request_digest = donor_request_digest;
    desc.receipt_digest = donor_receipt_digest;
    let descriptor_bytes = encode_descriptor(&desc);

    let reconciliation = fs::read(opts.base_reconciliation).expect("read base reconciliation");
    let (proof_bytes, publication_digest, envelope_digest) =
        make_protected_v2(&v1_proof, &descriptor_bytes, &reconciliation);

    let objects_dir = opts.output_dir.join("objects");
    fs::create_dir_all(&objects_dir).expect("create substituted objects dir");
    for entry in fs::read_dir(opts.source_objects).expect("read source objects") {
        let path = entry.expect("source object entry").path();
        if path.is_file() {
            let data = fs::read(&path).expect("read source object");
            let file_name = path.file_name().unwrap().to_string_lossy();
            assert_eq!(file_name.as_ref(), hex::encode(sha384(&data)));
            put_obj(&objects_dir, &data);
        }
    }
    put_obj(&objects_dir, &donor_request);
    put_obj(&objects_dir, &donor_receipt);

    fs::write(opts.output_dir.join("proof.ocp"), &proof_bytes).expect("write substituted proof");
    fs::write(opts.output_dir.join("descriptor.bin"), &descriptor_bytes)
        .expect("write substituted descriptor");
    let base_trust_anchors = opts
        .base_descriptor
        .parent()
        .expect("base descriptor parent")
        .join("trust-anchors.bin");
    if base_trust_anchors.is_file() {
        fs::copy(
            &base_trust_anchors,
            opts.output_dir.join("trust-anchors.bin"),
        )
        .expect("copy trust anchors");
    }

    let metadata = format!(
        "{{\n  \"envelopeDigest\": \"{}\",\n  \"evaluationTimeMs\": {},\n  \"publicationDigest\": \"{}\",\n  \"receiptDigest\": \"{}\",\n  \"requestDigest\": \"{}\",\n  \"substituted\": true\n}}\n",
        hex::encode(envelope_digest),
        opts.evaluation_time,
        hex::encode(publication_digest),
        hex::encode(donor_receipt_digest),
        hex::encode(donor_request_digest),
    );
    fs::write(opts.output_dir.join("metadata.json"), metadata).expect("write substituted metadata");
}
