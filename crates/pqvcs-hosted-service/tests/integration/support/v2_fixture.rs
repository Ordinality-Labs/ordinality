//! In-memory V2 protected proof fixture builder for hosted-archive integration tests.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pqvcs_server_hosted_runtime::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs_change::change_proof::{
    canonical_digest_preimage, canonical_policy_digest, decode, domain_digest, encode,
    projected_envelope_digest, sha384, DigestDomain, PccValue, ProofEnvelope, ProofTrustAnchors,
    ProofVersion, RecordKind,
};
use pqvcs_server_proofs_witness::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
use pqvcs_wire::base64::encode_standard;
use pqvcs_wire::config::{Profile, ProfileSet};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};
use pqvcs_wire::hosted_witness::{WitnessPolicyPin, WitnessPublicationPin, WitnessRosterPin};
use pqvcs_wire::rec_codec::{put_b, put_u64, HashAlg, SignedHeader, TypedId};
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire::time::TimeIntervalMs;
use pqvcs_wire::wire::ALG_STRICT;
use pqvcs_wire_proofs::protected_proof::{
    parse_publication_note, EvidenceEntry, EvidenceKind, PinnedNoteKey, PinnedSigningKey,
    WitnessEvidenceDescriptor, WitnessTrustAnchors, STRICT_WITNESS_TAG, WITNESS_EVIDENCE_TAG,
};
use pqvcs_wire_proofs::witness_intake_reconciliation::{
    CheckClock, DurableState, HeadEvidence, MonitorCheckQuorum, PairClock,
    WitnessIntakeReconciliationPin, WitnessedPairHead,
};

use crate::support::test_store::{produced, proof_scope};

const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";

fn sign_mldsa(pair: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
    pair.sign(payload, &mut sig).expect("mldsa sign");
    sig
}

fn encode_typed_pk_strict(pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, ALG_STRICT).expect("alg");
    put_b(&mut out, pk).expect("pk");
    out
}

fn c2sp_key_hash_ed25519(name: &str, pk: &[u8]) -> [u8; 4] {
    let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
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
    publisher_name: &str,
    publisher_key: &Ed25519KeyPair,
    witnesses: &[(&str, &Ed25519KeyPair)],
) -> Vec<u8> {
    let body = format!("{origin}\n{tree_size}\n{}\n", encode_standard(tree_root));
    let mut note = String::new();
    note.push_str(&body);
    note.push('\n');

    let pub_hash = c2sp_key_hash_ed25519(publisher_name, publisher_key.public_key().as_ref());
    let pub_sig = publisher_key.sign(body.as_bytes());
    let mut pub_payload = Vec::with_capacity(4 + pub_sig.as_ref().len());
    pub_payload.extend_from_slice(&pub_hash);
    pub_payload.extend_from_slice(pub_sig.as_ref());
    note.push_str(&format!(
        "\u{2014} {publisher_name} {}\n",
        encode_standard(&pub_payload)
    ));

    for (w_name, w_key) in witnesses {
        let w_hash = c2sp_key_hash_ed25519(w_name, w_key.public_key().as_ref());
        let w_sig = w_key.sign(body.as_bytes());
        let mut w_payload = Vec::with_capacity(4 + w_sig.as_ref().len());
        w_payload.extend_from_slice(&w_hash);
        w_payload.extend_from_slice(w_sig.as_ref());
        note.push_str(&format!(
            "\u{2014} {w_name} {}\n",
            encode_standard(&w_payload)
        ));
    }
    note.into_bytes()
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

fn replace_field(env: &mut ProofEnvelope, kind: RecordKind, id: u64, value: PccValue) {
    let rec = env
        .records
        .iter_mut()
        .find(|r| r.kind == kind)
        .expect("record exists");
    for field in &mut rec.fields {
        if field.id == id {
            field.value = value;
            return;
        }
    }
    rec.fields
        .push(pqvcs_server_proofs_change::change_proof::PccField { id, value });
    rec.fields.sort_by_key(|f| f.id);
}

pub(crate) struct V2ProofFixture {
    pub(crate) scope: HostedScope,
    pub(crate) proof_bytes: Vec<u8>,
    pub(crate) objects: Vec<ArchiveObjectInput>,
    pub(crate) trust_anchors: ProofTrustAnchors,
    pub(crate) policy_object_id: [u8; 48],
    pub(crate) fresh_now_ms: u64,
    pub(crate) fresh_caller_ms: u64,
    pub(crate) stale_caller_ms: u64,
}

pub(crate) fn build_v2_proof_fixture(team_id: [u8; 16]) -> V2ProofFixture {
    let base = produced();
    let scope = proof_scope(team_id);
    let mut env = decode(&base.proof_bytes).expect("decode base v1 proof");

    let observed_ms = 10_000_u64;
    let fresh_now_ms = 10_020_u64;
    let fresh_caller_ms = 10_040_u64;
    let stale_caller_ms = 10_120_u64;

    let policy_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("policy key");
    let policy_pinned = PinnedSigningKey::new(
        ALG_STRICT.to_vec(),
        policy_key.public_key().as_ref().to_vec(),
    )
    .expect("pinned policy key");

    let publisher_note_key =
        Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).expect("publisher note key");
    let publisher_note_name = "log.v2-test.example".to_owned();
    let mut note_keys = BTreeMap::new();
    note_keys.insert(
        publisher_note_name.as_bytes().to_vec(),
        PinnedNoteKey::ed25519(publisher_note_key.public_key().as_ref().to_vec())
            .expect("pinned pub note key"),
    );

    let mut op_ids = Vec::new();
    let mut op_note_names = Vec::new();
    let mut op_note_keys = Vec::new();
    let mut op_strict_keys = Vec::new();
    let mut roster_ops = Vec::new();
    for idx in 0..3u8 {
        let mut id = [0u8; 16];
        id[0] = idx + 1;
        id[15] = 0xb0 + idx;
        let note_key = Ed25519KeyPair::from_seed_unchecked(&[0x40 + idx; 32]).expect("op note key");
        let strict_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op strict key");
        let monitor_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op monitor key");
        let note_name = format!("witness-{idx}.v2-test.example");
        note_keys.insert(
            note_name.as_bytes().to_vec(),
            PinnedNoteKey::ed25519(note_key.public_key().as_ref().to_vec())
                .expect("pinned op note key"),
        );
        roster_ops.push(Operator {
            id,
            note_keys: vec![note_name.as_bytes().to_vec()],
            strict_pk: Some(encode_typed_pk_strict(strict_key.public_key().as_ref())),
            monitor_pk: encode_typed_pk_strict(monitor_key.public_key().as_ref()),
        });
        op_ids.push(id);
        op_note_names.push(note_name);
        op_note_keys.push(note_key);
        op_strict_keys.push(strict_key);
    }

    let domain = [0x11; 16];
    let journal = [0x22; 16];
    let repo = [0x33; 16];
    let target_log = [0x44; 16];
    let publication_log = target_log;
    let team = [0x66; 16];
    let policy_id = sha384(b"v2-test-policy-id");
    let origin = "v2-test.example/pub/v1";

    roster_ops.sort_by_key(|o| o.id);
    let roster = Roster {
        log: publication_log,
        origin: origin.as_bytes().to_vec(),
        epoch: 0,
        f: 0,
        q: 2,
        operators: roster_ops,
    };
    let roster_bytes = roster.encode().expect("encode roster");
    let roster_digest = sha384(&roster_bytes);

    let policy_body = b"policy-body-v2-test".to_vec();
    let policy_digest = canonical_policy_digest(&policy_body);
    let policy_header = SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: policy_pinned.component_key_ids.clone(),
        profile_offset: 0,
    };
    let mut pol_payload = Vec::from(POLICY_RELEASE_TAG);
    policy_header.encode(&mut pol_payload).expect("header");
    put_b(&mut pol_payload, &domain).expect("domain");
    put_b(&mut pol_payload, &journal).expect("journal");
    put_b(&mut pol_payload, &repo).expect("repo");
    put_b(&mut pol_payload, &target_log).expect("target_log");
    put_u64(&mut pol_payload, 0);
    put_b(&mut pol_payload, &team).expect("team");
    put_b(&mut pol_payload, b"refs/heads/main").expect("target");
    put_b(&mut pol_payload, &policy_id).expect("policy_id");
    put_b(&mut pol_payload, &policy_digest).expect("policy_digest");
    put_u64(&mut pol_payload, 0);
    put_u64(&mut pol_payload, 1);
    put_b(&mut pol_payload, &[0u8; 48]).expect("prev_policy");
    put_b(&mut pol_payload, &policy_body).expect("policy_bytes");
    put_b(&mut pol_payload, &[0u8; 48]).expect("transition_id");
    put_b(&mut pol_payload, &roster_digest).expect("roster_digest");
    put_u64(&mut pol_payload, 0);
    let pol_sig = sign_mldsa(&policy_key, &pol_payload);
    let mut policy_pkg = Vec::new();
    put_b(&mut policy_pkg, &pol_payload).expect("payload");
    put_b(&mut policy_pkg, ALG_STRICT).expect("alg");
    put_b(&mut policy_pkg, &pol_sig).expect("sig");
    let policy_object_id = sha384(&policy_pkg);

    let anchor_bytes = b"pqvcs/test-anchor/v1\0v2-test-anchor".to_vec();
    let anchor_digest = sha384(&anchor_bytes);
    let git_mapping_bytes = b"pqvcs/test-git-mapping/v1\0main".to_vec();
    let git_mapping_digest = sha384(&git_mapping_bytes);
    let live_check_bytes = b"pqvcs/test-live-check/v1\0ok".to_vec();
    let live_check_digest = sha384(&live_check_bytes);

    let tree_size = 10u64;
    let tree_root_full = sha384(b"v2-test-tree-root-epoch-0");
    let mut tree_root = [0u8; 32];
    tree_root.copy_from_slice(&tree_root_full[..32]);
    let strict_head = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(b"v2-test-strict-head-epoch-0").to_vec(),
    };

    let signed_note = sign_c2sp_note(
        origin,
        tree_size,
        &tree_root,
        &publisher_note_name,
        &publisher_note_key,
        &[
            (op_note_names[0].as_str(), &op_note_keys[0]),
            (op_note_names[1].as_str(), &op_note_keys[1]),
        ],
    );
    let parsed_note = parse_publication_note(&signed_note).expect("parse note");
    let note_digest = sha384(&parsed_note.note_text);

    let mut strict_items = Vec::new();
    for idx in 0..2usize {
        let pub_bytes = op_strict_keys[idx].public_key().as_ref();
        let key_id = PinnedSigningKey::new(ALG_STRICT.to_vec(), pub_bytes.to_vec())
            .expect("strict pinned key")
            .component_key_ids[0];
        let header = SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![key_id],
            profile_offset: 0,
        };
        let mut payload = Vec::from(STRICT_WITNESS_TAG);
        header.encode(&mut payload).expect("header");
        put_b(&mut payload, &op_ids[idx]).expect("op");
        put_u64(&mut payload, 0);
        put_b(&mut payload, &domain).expect("domain");
        put_b(&mut payload, &publication_log).expect("log");
        put_u64(&mut payload, 1);
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, strict_head.alg.name()).expect("alg");
        put_b(&mut payload, &strict_head.digest).expect("digest");
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, strict_head.alg.name()).expect("alg");
        put_b(&mut payload, &strict_head.digest).expect("digest");
        put_b(&mut payload, strict_head.alg.name()).expect("alg");
        put_b(&mut payload, &strict_head.digest).expect("digest");
        put_b(&mut payload, origin.as_bytes()).expect("origin");
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, &note_digest).expect("note digest");
        let sig = sign_mldsa(&op_strict_keys[idx], &payload);
        let mut pkg = Vec::new();
        put_b(&mut pkg, &payload).expect("payload");
        put_b(&mut pkg, ALG_STRICT).expect("alg");
        put_b(&mut pkg, &sig).expect("sig");
        strict_items.push(pkg);
    }

    let checkpoint_digest = sha384(&signed_note);
    let request = HostedWitnessRequest {
        request_id: b"req-v2-test-0".to_vec(),
        policy: WitnessPolicyPin {
            policy_id,
            digest: policy_digest,
            epoch: 0,
            version: 1,
        },
        roster: WitnessRosterPin {
            digest: roster_digest,
            epoch: 0,
            q: roster.q,
            f: roster.f,
            operators: roster.operators.iter().map(|o| o.id).collect(),
        },
        publication: WitnessPublicationPin {
            origin: origin.as_bytes().to_vec(),
            tree_size,
            tree_root: tree_root.to_vec(),
            strict_heads: vec![strict_head.clone()],
        },
    };
    let request_bytes = request.encode_vec().expect("encode request");
    let request_digest = sha384(&request_bytes);

    let receipt = HostedWitnessReceipt {
        request_digest,
        policy: request.policy.clone(),
        roster: request.roster.clone(),
        publication: request.publication.clone(),
        signed_note: signed_note.clone(),
        operators: BTreeSet::from([op_ids[0], op_ids[1]]),
        strict_items: strict_items.clone(),
        chain_link_evidence: Vec::new(),
        receipt_digest: [0u8; 48],
    }
    .seal()
    .expect("seal receipt");
    let receipt_bytes = receipt.encode_vec().expect("encode receipt");
    let receipt_digest = sha384(&receipt_bytes);

    let mut entries = vec![
        EvidenceEntry {
            kind: EvidenceKind::Anchor,
            index: 0,
            content_id: anchor_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::PolicyChain,
            index: 0,
            content_id: policy_object_id,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::Roster,
            index: 0,
            content_id: roster_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::Request,
            index: 0,
            content_id: request_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::Receipt,
            index: 0,
            content_id: receipt_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::Checkpoint,
            index: 0,
            content_id: checkpoint_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::StrictItem,
            index: 0,
            content_id: sha384(&strict_items[0]),
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::StrictItem,
            index: 1,
            content_id: sha384(&strict_items[1]),
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::GitMapping,
            index: 0,
            content_id: git_mapping_digest,
            inline: Vec::new(),
        },
        EvidenceEntry {
            kind: EvidenceKind::LiveCheck,
            index: 0,
            content_id: live_check_digest,
            inline: Vec::new(),
        },
    ];
    entries.sort_by_key(|e| (e.kind.as_u64(), e.index));

    let descriptor = WitnessEvidenceDescriptor {
        epoch: 0,
        roster_digest,
        transition_id: [0u8; 48],
        policy_digest,
        request_digest,
        receipt_digest,
        entries,
    };
    let descriptor_bytes = encode_descriptor(&descriptor);

    // Build canonical WitnessIntakeReconciliation DurableState fresh at observed_ms + 40,
    // stale at observed_ms + 110 (max_age_ms = 50).
    let head_id = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(b"v2-test-head-id").to_vec(),
    };
    let native_root = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(b"v2-test-native-root").to_vec(),
    };
    let anchor_payload = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(b"v2-test-anchor-payload").to_vec(),
    };
    let dependent_payload = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(b"v2-test-dependent-payload").to_vec(),
    };
    let note_digest32 = [0xAB; 32];
    let witnessed_head = WitnessedPairHead {
        head: head_id.clone(),
        heartbeat_serial: 1,
        publication_size: 2,
        publication_root: tree_root,
        publication_note_digest32: note_digest32,
        native_size: tree_size,
        native_root: native_root.clone(),
        anchor_position: 0,
        anchor_payload,
        dependent_position: 1,
        dependent_payload,
        checkpoint_ms: observed_ms,
        covered_through_ms: observed_ms,
    };
    let mut sorted_ops = op_ids.clone();
    sorted_ops.sort();
    let quorum_ops = BTreeSet::from([sorted_ops[0], sorted_ops[1]]);
    let mut evidence_map = BTreeMap::new();
    evidence_map.insert(
        TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(b"gossip-ev-0").to_vec(),
        },
        sorted_ops[0],
    );
    evidence_map.insert(
        TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(b"gossip-ev-1").to_vec(),
        },
        sorted_ops[1],
    );
    let reconciliation_state = DurableState {
        pin: WitnessIntakeReconciliationPin {
            domain,
            account: [0x88; 16],
            origin: origin.as_bytes().to_vec(),
            roster_hash: roster_digest,
            roster_epoch: 0,
            roster_operators: sorted_ops,
            quorum_q: 2,
            fault_f: 0,
            native_hash: HashAlg::Sha384,
            pair_max_age_ms: 50,
            check_max_age_ms: 50,
        },
        heads: vec![HeadEvidence {
            head: witnessed_head,
            operators: quorum_ops.clone(),
            evidence: evidence_map,
        }],
        pair_clock: Some(PairClock {
            head: head_id.clone(),
            complete_tree_size: 2,
            complete_tree_root: tree_root,
            covered_through_ms: observed_ms,
            checkpoint_ms: observed_ms,
            heartbeat_serial: 1,
            next_idle_tick_ms: observed_ms + 1_000,
        }),
        obligations: BTreeMap::new(),
        obligation_clock: None,
        check_clock: Some(CheckClock {
            quorum: MonitorCheckQuorum {
                domain,
                account: [0x88; 16],
                origin: origin.as_bytes().to_vec(),
                roster_hash: roster_digest,
                roster_epoch: 0,
                note_digest32,
                j_head: head_id,
                cut_size: tree_size,
                cut_root: native_root,
                policy: TypedId {
                    alg: HashAlg::Sha384,
                    digest: policy_digest.to_vec(),
                },
                interval: TimeIntervalMs::new(observed_ms, observed_ms).expect("interval"),
                operators: quorum_ops,
            },
        }),
    };
    let reconciliation_bytes = reconciliation_state
        .encode()
        .expect("encode reconciliation");

    // Upgrade V1 ProofEnvelope to V2.
    replace_field(
        &mut env,
        RecordKind::Header,
        1,
        PccValue::Bytes(b"pqvcs/change-proof/v2".to_vec()),
    );
    replace_field(&mut env, RecordKind::Publication, 11, PccValue::Bool(true));
    replace_field(&mut env, RecordKind::Publication, 12, PccValue::Bool(true));
    replace_field(
        &mut env,
        RecordKind::Publication,
        13,
        PccValue::Bytes(descriptor_bytes),
    );
    replace_field(
        &mut env,
        RecordKind::Publication,
        15,
        PccValue::Bytes(reconciliation_bytes),
    );
    env.version = ProofVersion::V2;

    let publication = env.record(RecordKind::Publication).expect("pub");
    let pub_preimage = canonical_digest_preimage(publication, 14).expect("pub preimage");
    let pub_digest = domain_digest(DigestDomain::PublicationV2, &pub_preimage);
    replace_field(
        &mut env,
        RecordKind::Publication,
        14,
        PccValue::Bytes(pub_digest.to_vec()),
    );
    replace_field(
        &mut env,
        RecordKind::Result,
        13,
        PccValue::Bytes(pub_digest.to_vec()),
    );
    let env_digest = projected_envelope_digest(&env).expect("v2 envelope digest");
    replace_field(
        &mut env,
        RecordKind::Result,
        6,
        PccValue::Bytes(env_digest.to_vec()),
    );
    let proof_bytes = encode(&env).expect("encode v2 proof");

    let witness_anchors = WitnessTrustAnchors {
        genesis_roster_digest: roster_digest,
        anchor_digest,
        profiles: ProfileSet::singleton(Profile::Strict),
        policy_publisher_keys: vec![policy_pinned],
        witness_publisher_note_key: publisher_note_name.as_bytes().to_vec(),
        note_keys,
    };
    let trust_anchors = base
        .trust_anchors
        .clone()
        .with_witness_anchors(witness_anchors);

    let mut objects: Vec<ArchiveObjectInput> = base.objects.clone();
    let witness_blobs: [(&str, Vec<u8>); 10] = [
        ("aa-witness/anchor.bin", anchor_bytes),
        ("aa-witness/policy.bin", policy_pkg),
        ("aa-witness/roster.bin", roster_bytes),
        ("aa-witness/request.bin", request_bytes),
        ("aa-witness/receipt.bin", receipt_bytes),
        ("zz-witness/checkpoint.bin", signed_note),
        ("zz-witness/strict-0.bin", strict_items[0].clone()),
        ("zz-witness/strict-1.bin", strict_items[1].clone()),
        ("zz-witness/git-mapping.bin", git_mapping_bytes),
        ("zz-witness/live-check.bin", live_check_bytes),
    ];
    for (name, bytes) in witness_blobs {
        objects.push(ArchiveObjectInput {
            name: name.to_owned(),
            kind: ArchiveObjectKind::WitnessEvidence,
            class: EvidenceClass::WitnessEvidence,
            object_id: sha384(&bytes),
            bytes,
            in_declared_closure: true,
        });
    }
    objects.sort_by(|a, b| a.name.cmp(&b.name));

    V2ProofFixture {
        scope,
        proof_bytes,
        objects,
        trust_anchors,
        policy_object_id,
        fresh_now_ms,
        fresh_caller_ms,
        stale_caller_ms,
    }
}
