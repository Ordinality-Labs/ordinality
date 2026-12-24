use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use serde_json::Value;

use super::*;
use crate::change_proof::{
    canonical_policy_digest, decode as decode_pcc, encode as encode_pcc, evaluate_at_with_objects,
    evaluate_at_with_objects_and_witness, projected_envelope_digest, ProofVerdict, ProofVersion,
    RefusalCode,
};
use pqvcs_wire::hosted_witness::{WitnessPolicyPin, WitnessPublicationPin, WitnessRosterPin};
use pqvcs_wire::rec_codec::{put_b, put_u64, Ctx, HashAlg, SignedHeader, TypedId};
use pqvcs_wire::roster_transition::{RosterTransition, SignedTransitionPackage};
use pqvcs_wire::signer_roster::{Operator, Roster};

fn from_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "even hex length");
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap())
        .collect()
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
    let body = format!("{origin}\n{tree_size}\n{}\n", base64_encode(tree_root));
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
        base64_encode(&pub_payload)
    ));

    for (w_name, w_key) in witnesses {
        let w_hash = c2sp_key_hash_ed25519(w_name, w_key.public_key().as_ref());
        let w_sig = w_key.sign(body.as_bytes());
        let mut w_payload = Vec::with_capacity(4 + w_sig.as_ref().len());
        w_payload.extend_from_slice(&w_hash);
        w_payload.extend_from_slice(w_sig.as_ref());
        note.push_str(&format!(
            "\u{2014} {w_name} {}\n",
            base64_encode(&w_payload)
        ));
    }
    note.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_strict_item(
    origin: &str,
    domain: &[u8; 16],
    publication_log: &[u8; 16],
    tree_size: u64,
    strict_head: &TypedId,
    note_text: &[u8],
    operator_id: &[u8; 16],
    op_strict_pair: &PqdsaKeyPair,
    epoch: u64,
) -> Vec<u8> {
    let pub_bytes = op_strict_pair.public_key().as_ref();
    let key_id = component_key_id(ALG_STRICT, pub_bytes).expect("strict key id");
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
    put_u64(&mut payload, epoch);
    put_b(&mut payload, domain).expect("domain");
    put_b(&mut payload, publication_log).expect("log");
    put_u64(&mut payload, 1);
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, strict_head.alg.name()).expect("native root alg");
    put_b(&mut payload, &strict_head.digest).expect("native root digest");
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, strict_head.alg.name()).expect("cut root alg");
    put_b(&mut payload, &strict_head.digest).expect("cut root digest");
    put_b(&mut payload, strict_head.alg.name()).expect("head alg");
    put_b(&mut payload, &strict_head.digest).expect("head digest");
    put_b(&mut payload, origin.as_bytes()).expect("origin");
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, &note_digest).expect("note digest");

    let sig = sign_mldsa(op_strict_pair, &payload);
    let mut pkg = Vec::new();
    put_b(&mut pkg, &payload).expect("payload");
    put_b(&mut pkg, ALG_STRICT).expect("alg");
    put_b(&mut pkg, &sig).expect("sig");
    pkg
}

fn encode_signed_transition_package(
    payload: &[u8],
    sig_alg: &[u8],
    sig: &[u8],
    authority_evidence: &[u8],
    policy_commit_evidence: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, payload).expect("payload");
    put_b(&mut out, sig_alg).expect("alg");
    put_b(&mut out, sig).expect("sig");
    put_b(&mut out, authority_evidence).expect("authority");
    put_b(&mut out, policy_commit_evidence).expect("policy commit");
    out
}

struct OperatorKeys {
    id: [u8; 16],
    note_name: String,
    note_key: Ed25519KeyPair,
    strict_key: PqdsaKeyPair,
    monitor_key: PqdsaKeyPair,
}

struct SignedEpochFixture {
    anchors: WitnessTrustAnchors,
    descriptors: Vec<WitnessEvidenceDescriptor>,
    objects: BTreeMap<Vec<u8>, Vec<u8>>,
    publisher_note_name: String,
    publisher_note_key: Ed25519KeyPair,
    operators: Vec<OperatorKeys>,
}

fn build_signed_fixture(strict_profile: bool) -> SignedEpochFixture {
    let policy_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("policy key");
    let policy_pk = policy_key.public_key().as_ref().to_vec();
    let policy_pinned =
        PinnedSigningKey::new(ALG_STRICT.to_vec(), policy_pk).expect("pinned policy key");
    let policy_key_ids = policy_pinned.component_key_ids.clone();

    let publisher_note_key =
        Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).expect("publisher note key");
    let publisher_note_name = "log.example.test".to_string();
    let mut note_keys = BTreeMap::new();
    note_keys.insert(
        publisher_note_name.as_bytes().to_vec(),
        PinnedNoteKey::ed25519(publisher_note_key.public_key().as_ref().to_vec())
            .expect("pinned publisher note key"),
    );

    let mut epoch_operators: Vec<Vec<OperatorKeys>> = Vec::new();
    for epoch in 0..3u8 {
        let mut ops = Vec::new();
        for idx in 0..3u8 {
            let mut id = [0u8; 16];
            id[0] = idx + 1;
            id[15] = 0xa0 + idx;
            let seed_byte = 0x20 + epoch * 16 + idx;
            let note_key =
                Ed25519KeyPair::from_seed_unchecked(&[seed_byte; 32]).expect("op note key");
            let strict_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op strict key");
            let monitor_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op monitor key");
            let note_name = format!("witness-{idx}-e{epoch}.example.test");
            note_keys.insert(
                note_name.as_bytes().to_vec(),
                PinnedNoteKey::ed25519(note_key.public_key().as_ref().to_vec())
                    .expect("pinned op note key"),
            );
            ops.push(OperatorKeys {
                id,
                note_name,
                note_key,
                strict_key,
                monitor_key,
            });
        }
        epoch_operators.push(ops);
    }

    let domain = [0x01u8; 16];
    let journal = [0x02u8; 16];
    let repo = [0x03u8; 16];
    let target_log = [0x04u8; 16];
    let team = [0x05u8; 16];
    let target = b"refs/heads/main".to_vec();
    let publication_log = target_log;
    let origin = "example.test/log";
    let policy_id = sha384(b"test-policy-id");

    let make_roster = |epoch: u64, ops: &[&OperatorKeys]| -> Roster {
        let mut roster_ops: Vec<Operator> = ops
            .iter()
            .map(|op| Operator {
                id: op.id,
                note_keys: vec![op.note_name.as_bytes().to_vec()],
                strict_pk: Some(encode_typed_pk_strict(op.strict_key.public_key().as_ref())),
                monitor_pk: encode_typed_pk_strict(op.monitor_key.public_key().as_ref()),
            })
            .collect();
        roster_ops.sort_by_key(|o| o.id);
        Roster {
            log: publication_log,
            origin: origin.as_bytes().to_vec(),
            epoch,
            f: 0,
            q: 2,
            operators: roster_ops,
        }
    };

    let make_policy_release = |epoch: u64,
                               prev_policy: [u8; 48],
                               roster_digest: [u8; 48],
                               transition_id: [u8; 48],
                               cut_tree_size: u64|
     -> (Vec<u8>, [u8; 48]) {
        let policy_bytes = format!("policy-body-epoch-{epoch}").into_bytes();
        let policy_digest = canonical_policy_digest(&policy_bytes);
        let header = SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: policy_key_ids.clone(),
            profile_offset: 0,
        };
        let mut payload = Vec::from(POLICY_RELEASE_TAG);
        header.encode(&mut payload).expect("header");
        put_b(&mut payload, &domain).expect("domain");
        put_b(&mut payload, &journal).expect("journal");
        put_b(&mut payload, &repo).expect("repo");
        put_b(&mut payload, &target_log).expect("target_log");
        put_u64(&mut payload, epoch);
        put_b(&mut payload, &team).expect("team");
        put_b(&mut payload, &target).expect("target");
        put_b(&mut payload, &policy_id).expect("policy_id");
        put_b(&mut payload, &policy_digest).expect("policy_digest");
        put_u64(&mut payload, epoch);
        put_u64(&mut payload, epoch + 1);
        put_b(&mut payload, &prev_policy).expect("prev_policy");
        put_b(&mut payload, &policy_bytes).expect("policy_bytes");
        put_b(&mut payload, &transition_id).expect("transition_id");
        put_b(&mut payload, &roster_digest).expect("roster_digest");
        put_u64(&mut payload, cut_tree_size);

        let sig = sign_mldsa(&policy_key, &payload);
        let mut pkg = Vec::new();
        put_b(&mut pkg, &payload).expect("payload");
        put_b(&mut pkg, ALG_STRICT).expect("alg");
        put_b(&mut pkg, &sig).expect("sig");
        (pkg, policy_digest)
    };

    let anchor_bytes = b"pqvcs/test-anchor/v1\0pinned-root".to_vec();
    let anchor_digest = sha384(&anchor_bytes);
    let git_mapping_bytes = b"pqvcs/test-git-mapping/v1\0main".to_vec();
    let git_mapping_digest = sha384(&git_mapping_bytes);
    let live_check_bytes = b"pqvcs/test-live-check/v1\0ok".to_vec();
    let live_check_digest = sha384(&live_check_bytes);

    let mut objects = BTreeMap::new();
    objects.insert(anchor_digest.to_vec(), anchor_bytes);
    objects.insert(git_mapping_digest.to_vec(), git_mapping_bytes);
    objects.insert(live_check_digest.to_vec(), live_check_bytes);

    let mut rosters_bytes: Vec<Vec<u8>> = Vec::new();
    let mut policies_bytes: Vec<Vec<u8>> = Vec::new();
    let mut policy_digests: Vec<[u8; 48]> = Vec::new();
    let mut transition_ids: Vec<[u8; 48]> = Vec::new();
    let mut transitions_bytes: Vec<Vec<u8>> = Vec::new();
    let mut receipts_bytes: Vec<Vec<u8>> = Vec::new();
    let mut tree_roots: Vec<[u8; 32]> = Vec::new();
    let mut descriptors = Vec::new();

    for epoch in 0..3u64 {
        let ops: Vec<&OperatorKeys> = epoch_operators[epoch as usize].iter().collect();
        let roster = make_roster(epoch, &ops);
        let roster_bytes = roster.encode().expect("encode roster");
        let roster_digest = sha384(&roster_bytes);
        objects.insert(roster_digest.to_vec(), roster_bytes.clone());

        let (policy_bytes, policy_digest, transition_id) = if epoch == 0 {
            let (pol, pol_digest) = make_policy_release(0, [0u8; 48], roster_digest, [0u8; 48], 0);
            (pol, pol_digest, [0u8; 48])
        } else {
            let prev_idx = (epoch - 1) as usize;
            let prev_roster_digest = sha384(&rosters_bytes[prev_idx]);
            let prev_receipt_bytes = &receipts_bytes[prev_idx];
            let prev_receipt_digest = sha384(prev_receipt_bytes);
            let prev_policy_digest = policy_digests[prev_idx];
            let prev_transition_id = transition_ids[prev_idx];
            let cut_size = epoch * 10;
            let last_old_root = TypedId {
                alg: HashAlg::Sha384,
                digest: sha384(&tree_roots[prev_idx]).to_vec(),
            };
            let transition = RosterTransition {
                header: SignedHeader {
                    profile: Profile::Strict,
                    algorithm: ALG_STRICT.to_vec(),
                    key_ids: policy_key_ids.clone(),
                    profile_offset: 0,
                },
                ctx: Ctx {
                    domain,
                    journal,
                    repo: Some(repo),
                    target_log,
                    policy_epoch: epoch,
                },
                team,
                target: target.clone(),
                publication_log,
                origin: origin.as_bytes().to_vec(),
                prior_policy_digest: prev_policy_digest,
                from_epoch: epoch - 1,
                from_roster: prev_roster_digest,
                previous_transition: prev_transition_id,
                to_epoch: epoch,
                to_roster: roster_digest,
                next_roster_bytes: roster_bytes.clone(),
                last_old_size: cut_size,
                last_old_root,
                last_old_receipt: prev_receipt_digest,
            };
            let payload = transition.encode().expect("encode transition");
            let tid = RosterTransition::transition_id(&payload);
            let (next_pol_bytes, next_pol_digest) =
                make_policy_release(epoch, prev_policy_digest, roster_digest, tid, cut_size);
            let sig = sign_mldsa(&policy_key, &payload);
            let signed_bytes = encode_signed_transition_package(
                &payload,
                ALG_STRICT,
                &sig,
                prev_receipt_bytes,
                &next_pol_bytes,
            );
            objects.insert(sha384(&signed_bytes).to_vec(), signed_bytes.clone());
            transitions_bytes.push(signed_bytes);
            (next_pol_bytes, next_pol_digest, tid)
        };

        let policy_pkg_digest = sha384(&policy_bytes);
        objects.insert(policy_pkg_digest.to_vec(), policy_bytes.clone());

        let tree_size = (epoch + 1) * 10;
        let tree_root_full = sha384(format!("tree-root-epoch-{epoch}").as_bytes());
        let mut tree_root = [0u8; 32];
        tree_root.copy_from_slice(&tree_root_full[..32]);
        tree_roots.push(tree_root);

        let strict_head = TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(format!("strict-head-epoch-{epoch}").as_bytes()).to_vec(),
        };

        let witness_signers: Vec<(&str, &Ed25519KeyPair)> = ops
            .iter()
            .take(2)
            .map(|op| (op.note_name.as_str(), &op.note_key))
            .collect();
        let signed_note = sign_c2sp_note(
            origin,
            tree_size,
            &tree_root,
            &publisher_note_name,
            &publisher_note_key,
            &witness_signers,
        );
        let parsed_note = parse_publication_note(&signed_note).expect("parse signed note");
        let strict_items: Vec<Vec<u8>> = if strict_profile {
            ops.iter()
                .take(2)
                .map(|op| {
                    build_strict_item(
                        origin,
                        &domain,
                        &publication_log,
                        tree_size,
                        &strict_head,
                        &parsed_note.note_text,
                        &op.id,
                        &op.strict_key,
                        epoch,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        for item in &strict_items {
            objects.insert(sha384(item).to_vec(), item.clone());
        }
        let checkpoint_bytes = signed_note.clone();
        let checkpoint_digest = sha384(&checkpoint_bytes);
        objects.insert(checkpoint_digest.to_vec(), checkpoint_bytes);

        let request = HostedWitnessRequest {
            request_id: format!("req-epoch-{epoch}").into_bytes(),
            policy: WitnessPolicyPin {
                policy_id,
                digest: policy_digest,
                epoch,
                version: epoch + 1,
            },
            roster: WitnessRosterPin {
                digest: roster_digest,
                epoch,
                q: roster.q,
                f: roster.f,
                operators: roster.operators.iter().map(|o| o.id).collect(),
            },
            publication: WitnessPublicationPin {
                origin: origin.as_bytes().to_vec(),
                tree_size,
                tree_root: tree_root.to_vec(),
                strict_heads: if strict_profile {
                    vec![strict_head]
                } else {
                    Vec::new()
                },
            },
        };
        let request_bytes = request.encode_vec().expect("encode request");
        let request_digest = sha384(&request_bytes);
        objects.insert(request_digest.to_vec(), request_bytes);

        let receipt = HostedWitnessReceipt {
            request_digest,
            policy: request.policy.clone(),
            roster: request.roster.clone(),
            publication: request.publication.clone(),
            signed_note,
            operators: ops.iter().take(2).map(|op| op.id).collect::<BTreeSet<_>>(),
            strict_items: strict_items.clone(),
            chain_link_evidence: receipts_bytes.clone(),
            receipt_digest: [0u8; 48],
        }
        .seal()
        .expect("seal receipt");
        let receipt_bytes = receipt.encode_vec().expect("encode receipt");
        let receipt_digest = sha384(&receipt_bytes);
        objects.insert(receipt_digest.to_vec(), receipt_bytes.clone());

        rosters_bytes.push(roster_bytes);
        policies_bytes.push(policy_bytes);
        policy_digests.push(policy_digest);
        transition_ids.push(transition_id);
        receipts_bytes.push(receipt_bytes);

        let mut entries = Vec::new();
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Anchor,
            index: 0,
            content_id: anchor_digest,
            inline: Vec::new(),
        });
        for (i, pol) in policies_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::PolicyChain,
                index: i as u64,
                content_id: sha384(pol),
                inline: Vec::new(),
            });
        }
        for (i, r) in rosters_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Roster,
                index: i as u64,
                content_id: sha384(r),
                inline: Vec::new(),
            });
        }
        for (i, t) in transitions_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Transition,
                index: i as u64,
                content_id: sha384(t),
                inline: Vec::new(),
            });
        }
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Request,
            index: 0,
            content_id: request_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Receipt,
            index: 0,
            content_id: receipt_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Checkpoint,
            index: 0,
            content_id: checkpoint_digest,
            inline: Vec::new(),
        });
        for (i, item) in strict_items.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::StrictItem,
                index: i as u64,
                content_id: sha384(item),
                inline: Vec::new(),
            });
        }
        entries.push(EvidenceEntry {
            kind: EvidenceKind::GitMapping,
            index: 0,
            content_id: git_mapping_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::LiveCheck,
            index: 0,
            content_id: live_check_digest,
            inline: Vec::new(),
        });
        for (i, link) in receipts_bytes.iter().take(epoch as usize).enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::ChainLink,
                index: i as u64,
                content_id: sha384(link),
                inline: Vec::new(),
            });
        }
        entries.sort_by_key(|e| (e.kind.as_u64(), e.index));

        descriptors.push(WitnessEvidenceDescriptor {
            epoch,
            roster_digest,
            transition_id,
            policy_digest,
            request_digest,
            receipt_digest,
            entries,
        });
    }

    let genesis_roster_digest = sha384(&rosters_bytes[0]);
    let anchors = WitnessTrustAnchors {
        genesis_roster_digest,
        anchor_digest,
        profiles: if strict_profile {
            ProfileSet::singleton(Profile::Strict)
        } else {
            ProfileSet::all()
        },
        policy_publisher_keys: vec![policy_pinned],
        witness_publisher_note_key: publisher_note_name.as_bytes().to_vec(),
        note_keys,
    };

    SignedEpochFixture {
        anchors,
        descriptors,
        objects,
        publisher_note_name,
        publisher_note_key,
        operators: epoch_operators.remove(0),
    }
}

type Corpus = (BTreeMap<String, Vec<u8>>, BTreeMap<Vec<u8>, Vec<u8>>);

fn load_corpus() -> Corpus {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/m7/wire-vectors/manifest.json");
    let text = std::fs::read_to_string(&path).expect("read wire vector manifest");
    let parsed: Value = serde_json::from_str(&text).expect("parse manifest json");
    let raw_objects = parsed
        .get("objects")
        .and_then(Value::as_object)
        .expect("objects map");
    let mut by_name = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    for (name, entry) in raw_objects {
        let hex = entry
            .get("bytesHex")
            .and_then(Value::as_str)
            .expect("bytesHex string");
        let bytes = from_hex(hex);
        by_id.insert(sha384(&bytes).to_vec(), bytes.clone());
        by_name.insert(name.clone(), bytes);
    }
    (by_name, by_id)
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

#[test]
fn witness_trust_anchors_encode_decode_roundtrip() {
    let fixture = build_signed_fixture(true);
    let encoded = fixture.anchors.encode().expect("encode trust anchors");
    let decoded = WitnessTrustAnchors::decode(&encoded).expect("decode trust anchors");
    assert_eq!(decoded, fixture.anchors);
    assert_eq!(decoded.encode().expect("reencode"), encoded);
}

#[test]
fn v2_signed_external_and_inline_replay_epochs_0_to_2() {
    for strict in [false, true] {
        let fixture = build_signed_fixture(strict);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        for (epoch, desc) in fixture.descriptors.iter().enumerate() {
            let replayed = replay_witness_evidence(desc, &fixture.objects, strict, &context)
                .expect("signed external replay");
            assert_eq!(replayed.epoch, epoch as u64);
            assert_eq!(replayed.counted_operators, 2);

            let mut inline_desc = desc.clone();
            for entry in &mut inline_desc.entries {
                entry.inline = fixture
                    .objects
                    .get(entry.content_id.as_slice())
                    .expect("object")
                    .clone();
            }
            assert!(inline_desc.required_external_objects().is_empty());
            let encoded = encode_descriptor(&inline_desc);
            let empty = BTreeMap::new();
            let inline_replayed = verify_witness_evidence(&encoded, &empty, strict, &context)
                .expect("signed inline replay");
            assert_eq!(inline_replayed, replayed);
        }
    }
}

#[test]
fn v2_missing_witness_trust_anchors_refuses_closed() {
    let (by_name, by_id) = load_corpus();
    for profile in ["strict", "composite"] {
        for epoch in 0..=2u64 {
            let name = format!("{profile}/change-proof-v2/epoch{epoch}");
            let bytes = by_name.get(&name).expect("corpus proof");
            let env = decode_pcc(bytes).expect("decode v2");
            assert_eq!(env.version, ProofVersion::V2);
            assert_eq!(encode_pcc(&env).expect("reencode v2"), *bytes);

            let verdict = evaluate_at_with_objects_and_witness(bytes, None, &by_id, None);
            match verdict {
                ProofVerdict::Refused(error) => {
                    assert_eq!(error.code, RefusalCode::PccWitnessMismatch, "{name}");
                    assert_eq!(
                        error.field, "publication.evidenceDescriptor.trustAnchors",
                        "{name}"
                    );
                }
                other => panic!("{name} expected PccWitnessMismatch refusal, got {other:?}"),
            }
        }
    }
}

#[test]
fn v2_corrupted_policy_signature_refuses() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let mut desc = fixture.descriptors[0].clone();
    let mut objects = fixture.objects.clone();

    let pol_entry = desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::PolicyChain && e.index == 0)
        .unwrap();
    let pol_bytes = objects
        .get(pol_entry.content_id.as_slice())
        .unwrap()
        .clone();
    let mut tampered = pol_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    let tampered_id = sha384(&tampered);
    objects.insert(tampered_id.to_vec(), tampered);
    for entry in &mut desc.entries {
        if entry.kind == EvidenceKind::PolicyChain && entry.index == 0 {
            entry.content_id = tampered_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc, &objects, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );
}

#[test]
fn v2_corrupted_transition_signature_authority_and_policy_commit_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[1].clone();

    let trans_entry = base_desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::Transition && e.index == 0)
        .unwrap();
    let signed = SignedTransitionPackage::decode(
        fixture
            .objects
            .get(trans_entry.content_id.as_slice())
            .unwrap(),
    )
    .unwrap();

    // 1. Corrupt transition outer signature.
    let mut bad_sig = signed.signature.clone();
    bad_sig[0] ^= 0xff;
    let bad_sig_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &bad_sig,
        &signed.authority_evidence,
        &signed.policy_commit_evidence,
    );
    let bad_sig_id = sha384(&bad_sig_bytes);
    let mut objects1 = fixture.objects.clone();
    objects1.insert(bad_sig_id.to_vec(), bad_sig_bytes);
    let mut desc1 = base_desc.clone();
    for e in &mut desc1.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_sig_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc1, &objects1, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );

    // 2. Valid signature over transition, but bogus authority_evidence.
    let bad_auth_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &signed.signature,
        b"forged-authority-evidence",
        &signed.policy_commit_evidence,
    );
    let bad_auth_id = sha384(&bad_auth_bytes);
    let mut objects2 = fixture.objects.clone();
    objects2.insert(bad_auth_id.to_vec(), bad_auth_bytes);
    let mut desc2 = base_desc.clone();
    for e in &mut desc2.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_auth_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc2, &objects2, true, &context),
        Err(ProtectedEvidenceError::TransitionMismatch)
    );

    // 3. Valid signature over transition, but bogus policy_commit_evidence.
    let bad_pol_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &signed.signature,
        &signed.authority_evidence,
        b"forged-policy-commit",
    );
    let bad_pol_id = sha384(&bad_pol_bytes);
    let mut objects3 = fixture.objects.clone();
    objects3.insert(bad_pol_id.to_vec(), bad_pol_bytes);
    let mut desc3 = base_desc;
    for e in &mut desc3.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_pol_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc3, &objects3, true, &context),
        Err(ProtectedEvidenceError::TransitionMismatch)
    );
}

#[test]
fn v2_unsigned_corrupted_and_under_quorum_signed_notes_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[0].clone();

    // 1. Unsigned / dummy signed_note on active receipt.
    let mut rcpt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    rcpt.signed_note = b"FORGED-UNSIGNED-NOTE".to_vec();
    let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);
    let mut objects1 = fixture.objects.clone();
    objects1.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
    let mut desc1 = base_desc.clone();
    desc1.receipt_digest = bad_rcpt_id;
    for e in &mut desc1.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc1, &objects1, true, &context),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );

    // 2. Under-quorum signed_note (only 1 witness signature when q=2).
    let mut rcpt2 = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    let origin_str = std::str::from_utf8(&rcpt2.publication.origin).unwrap();
    let root_arr: [u8; 32] = rcpt2.publication.tree_root.as_slice().try_into().unwrap();
    rcpt2.signed_note = sign_c2sp_note(
        origin_str,
        rcpt2.publication.tree_size,
        &root_arr,
        &fixture.publisher_note_name,
        &fixture.publisher_note_key,
        &[(
            fixture.operators[0].note_name.as_str(),
            &fixture.operators[0].note_key,
        )],
    );
    let bad_rcpt2_bytes = rcpt2.encode_vec().unwrap();
    let bad_rcpt2_id = sha384(&bad_rcpt2_bytes);
    let mut objects2 = fixture.objects.clone();
    objects2.insert(bad_rcpt2_id.to_vec(), bad_rcpt2_bytes);
    let mut desc2 = base_desc.clone();
    desc2.receipt_digest = bad_rcpt2_id;
    for e in &mut desc2.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt2_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc2, &objects2, true, &context),
        Err(ProtectedEvidenceError::QuorumMismatch)
    );

    // 3. Corrupted Checkpoint object.
    let mut objects3 = fixture.objects.clone();
    let bad_cp = b"corrupted-checkpoint".to_vec();
    let bad_cp_id = sha384(&bad_cp);
    objects3.insert(bad_cp_id.to_vec(), bad_cp);
    let mut desc3 = base_desc;
    for e in &mut desc3.entries {
        if e.kind == EvidenceKind::Checkpoint {
            e.content_id = bad_cp_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc3, &objects3, true, &context),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );
}

#[test]
fn v2_untrusted_genesis_roster_and_anchor_refuse() {
    let fixture = build_signed_fixture(true);
    let desc = &fixture.descriptors[0];

    let mut wrong_anchor = fixture.anchors.clone();
    wrong_anchor.anchor_digest[0] ^= 0xff;
    let verifier1 = AwsLcWitnessVerifiers::new(&wrong_anchor);
    assert_eq!(
        replay_witness_evidence(desc, &fixture.objects, true, &verifier1.context()),
        Err(ProtectedEvidenceError::UntrustedAnchor)
    );

    let mut wrong_genesis = fixture.anchors.clone();
    wrong_genesis.genesis_roster_digest[0] ^= 0xff;
    let verifier2 = AwsLcWitnessVerifiers::new(&wrong_genesis);
    assert_eq!(
        replay_witness_evidence(desc, &fixture.objects, true, &verifier2.context()),
        Err(ProtectedEvidenceError::UntrustedAnchor)
    );
}

#[test]
fn v2_corrupted_strict_item_refuses() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[0].clone();

    let mut rcpt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    let mut bad_item = rcpt.strict_items[0].clone();
    let last = bad_item.len() - 1;
    bad_item[last] ^= 0xff;
    let bad_item_id = sha384(&bad_item);
    rcpt.strict_items[0] = bad_item.clone();
    let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);

    let mut objects = fixture.objects.clone();
    objects.insert(bad_item_id.to_vec(), bad_item);
    objects.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);

    let mut desc = base_desc;
    desc.receipt_digest = bad_rcpt_id;
    for e in &mut desc.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt_id;
        }
        if e.kind == EvidenceKind::StrictItem && e.index == 0 {
            e.content_id = bad_item_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc, &objects, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );
}

#[test]
fn v2_missing_external_object_is_incomplete() {
    let (by_name, _) = load_corpus();
    let bytes = by_name
        .get("strict/change-proof-v2/epoch1")
        .expect("strict epoch1");
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let empty = BTreeMap::new();
    let verdict = evaluate_at_with_objects_and_witness(bytes, None, &empty, Some(&context));
    match verdict {
        ProofVerdict::Incomplete(incomplete) => {
            assert!(!incomplete.missing.is_empty());
        }
        other => panic!("expected Incomplete, got {other:?}"),
    }
}

#[test]
fn v2_negative_pcc_cases_refuse_cleanly() {
    let (by_name, by_id) = load_corpus();
    let cases = [
        "negative-object/pcc/publication-field13-list-shape",
        "negative-object/pcc/publication-v1-digest-domain",
        "negative-object/pcc/required-evidence-missing",
        "negative-object/pcc/stripped-required-flag",
    ];
    for name in cases {
        let bytes = by_name.get(name).expect(name);
        let verdict = evaluate_at_with_objects(bytes, None, &by_id);
        assert!(
            matches!(verdict, ProofVerdict::Refused(_)),
            "{name} expected Refused, got {verdict:?}"
        );
    }
    let stripped = by_name
        .get("negative-object/pcc/stripped-required-flag")
        .expect("stripped flag");
    match evaluate_at_with_objects(stripped, None, &by_id) {
        ProofVerdict::Refused(err) => {
            assert_eq!(err.code, RefusalCode::PccWitnessMismatch);
            assert_eq!(err.field, "publication.witnessRequirement.required");
        }
        other => panic!("expected PccWitnessMismatch, got {other:?}"),
    }
}

#[test]
fn v2_well_framed_mismatches_and_malformed_evidence_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[1].clone();

    let mut bad_policy = base_desc.clone();
    bad_policy.policy_digest[0] ^= 0xff;
    assert_eq!(
        replay_witness_evidence(&bad_policy, &fixture.objects, true, &context),
        Err(ProtectedEvidenceError::PolicyChainMismatch)
    );

    let mut bad_objects = fixture.objects.clone();
    let first_ext = base_desc
        .required_external_objects()
        .into_iter()
        .next()
        .expect("external object");
    let entry = bad_objects.get_mut(&first_ext).expect("present");
    entry[0] ^= 0x01;
    assert_eq!(
        replay_witness_evidence(&base_desc, &bad_objects, true, &context),
        Err(ProtectedEvidenceError::ObjectDigestMismatch)
    );

    let mut conflict = base_desc.clone();
    conflict.entries[0].inline = fixture
        .objects
        .get(conflict.entries[0].content_id.as_slice())
        .unwrap()
        .clone();
    conflict.entries[0].inline[0] ^= 0x01;
    assert_eq!(
        WitnessEvidenceDescriptor::decode(&encode_descriptor(&conflict)),
        Err(ProtectedEvidenceError::MalformedDescriptor)
    );

    assert_eq!(
        WitnessEvidenceDescriptor::decode(&encode_descriptor(&base_desc)[..10]),
        Err(ProtectedEvidenceError::MalformedDescriptor)
    );

    let mut no_strict = base_desc.clone();
    no_strict
        .entries
        .retain(|e| e.kind != EvidenceKind::StrictItem);
    assert_eq!(
        replay_witness_evidence(&no_strict, &fixture.objects, true, &context),
        Err(ProtectedEvidenceError::MissingEvidence)
    );
    assert!(replay_witness_evidence(&no_strict, &fixture.objects, false, &context).is_ok());

    // Missing pqvcs/ prefix on request/receipt/policy tags must be refused.
    let (by_name, _) = load_corpus();
    let req_bytes = by_name
        .get("strict/witness-request/epoch0")
        .expect("request epoch0");
    assert!(HostedWitnessRequest::decode_vec(&req_bytes[6..]).is_err());
    let rcpt_bytes = by_name
        .get("strict/witness-receipt/epoch0")
        .expect("receipt epoch0");
    assert!(HostedWitnessReceipt::decode_vec(&rcpt_bytes[6..]).is_err());
    let pol_bytes = by_name
        .get("strict/policy-release/epoch0")
        .expect("policy epoch0");
    let mut r = Reader::new(pol_bytes);
    let payload = r.b().unwrap().bytes.to_vec();
    let alg = r.b().unwrap().bytes.to_vec();
    let sig = r.b().unwrap().bytes.to_vec();
    let stripped_payload = &payload[6..];
    let mut stripped_pol = Vec::new();
    stripped_pol.extend_from_slice(&(stripped_payload.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(stripped_payload);
    stripped_pol.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(&alg);
    stripped_pol.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(&sig);
    assert_eq!(
        decode_policy_release_facts(&stripped_pol),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );

    // Epoch 2 receipt with wrong chain link list must refuse with WitnessMismatch.
    let mut epoch2_desc = fixture.descriptors[2].clone();
    let r0_entry = epoch2_desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::ChainLink && e.index == 0)
        .unwrap();
    let r0 = fixture
        .objects
        .get(r0_entry.content_id.as_slice())
        .unwrap()
        .clone();
    let mut bad_chain_receipt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(epoch2_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    bad_chain_receipt.chain_link_evidence = vec![r0];
    let bad_rcpt_bytes = bad_chain_receipt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);
    let mut bad_objects2 = fixture.objects.clone();
    bad_objects2.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
    epoch2_desc.receipt_digest = bad_rcpt_id;
    for entry in &mut epoch2_desc.entries {
        if entry.kind == EvidenceKind::Receipt {
            entry.content_id = bad_rcpt_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&epoch2_desc, &bad_objects2, true, &context),
        Err(ProtectedEvidenceError::WitnessMismatch)
    );
}

#[test]
fn v1_byte_stability_and_mixed_version_refusal() {
    let (by_name, _) = load_corpus();
    let v1_bytes = by_name.get("legacy/change-proof-v1").expect("legacy v1");
    let v1_env = decode_pcc(v1_bytes).expect("decode v1");
    assert_eq!(v1_env.version, ProofVersion::V1);
    assert_eq!(encode_pcc(&v1_env).expect("reencode v1"), *v1_bytes);
    assert_eq!(
        projected_envelope_digest(&v1_env).expect("v1 projected digest"),
        v1_env.transport_digest
    );

    let mut v1_as_v2 = b"pqvcs/change-proof/v2\0".to_vec();
    v1_as_v2.extend_from_slice(&v1_bytes[b"pqvcs/change-proof/v1\0".len()..]);
    assert!(decode_pcc(&v1_as_v2).is_err());

    let v2_bytes = by_name
        .get("strict/change-proof-v2/epoch1")
        .expect("strict epoch1");
    let mut v2_as_v1 = b"pqvcs/change-proof/v1\0".to_vec();
    v2_as_v1.extend_from_slice(&v2_bytes[b"pqvcs/change-proof/v2\0".len()..]);
    assert!(decode_pcc(&v2_as_v1).is_err());
}
