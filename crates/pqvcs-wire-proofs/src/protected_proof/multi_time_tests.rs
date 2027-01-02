use std::collections::{BTreeMap, BTreeSet};

use super::tests::{build_signed_fixture, encode_descriptor, load_corpus};
use super::{replay_witness_evidence, replay_witness_evidence_with_lookup, AwsLcWitnessVerifiers};
use crate::change_proof::{
    change_proof_envelope_decode_count, compute_evidence_digest, decode as decode_pcc,
    encode as encode_pcc, evaluate_decoded, evaluate_decoded_with_witness, missing_dependencies,
    missing_dependencies_with_capsule_index, projected_envelope_digest,
    projected_envelope_digest_count, ObjectLookup, PccValue, ProofVerdict, RecordKind, PUB_DIGEST,
    W_NOT_BEFORE,
};
use crate::offline_bundle::{read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes};
use crate::witness_intake_reconciliation::{
    CheckClock, DurableState, HeadEvidence, MonitorCheckQuorum, PairClock,
    WitnessIntakeReconciliationPin, WitnessedPairHead,
};
use pqvcs_wire::rec_codec::{HashAlg, TypedId};
use pqvcs_wire::time::TimeIntervalMs;

fn build_fresh_reconciliation_state(
    roster_hash: [u8; 48],
    roster_epoch: u64,
    eval_time: u64,
) -> Vec<u8> {
    let id = |fill: u8| TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    };
    let pin = WitnessIntakeReconciliationPin {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        origin: b"authority.example/private-c2sp".to_vec(),
        roster_hash,
        roster_epoch,
        roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    };
    let covered = eval_time.saturating_sub(10);
    let head = WitnessedPairHead {
        head: id(0x31),
        heartbeat_serial: 1,
        publication_size: 2,
        publication_root: [0x31; 32],
        publication_note_digest32: [0x31u8.wrapping_add(9); 32],
        native_size: 10,
        native_root: id(0x32),
        anchor_position: 0,
        anchor_payload: id(0x33),
        dependent_position: 1,
        dependent_payload: id(0x34),
        checkpoint_ms: eval_time,
        covered_through_ms: covered,
    };
    let operators: BTreeSet<[u8; 16]> = pin.roster_operators.iter().copied().take(3).collect();
    let mut evidence_objects = BTreeMap::new();
    for operator in &operators {
        evidence_objects.insert(id(operator[0].wrapping_add(0x20)), *operator);
    }
    let state = DurableState {
        pin,
        heads: vec![HeadEvidence {
            head: head.clone(),
            operators: operators.clone(),
            evidence: evidence_objects,
        }],
        pair_clock: Some(PairClock {
            head: head.head.clone(),
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root,
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: head.checkpoint_ms,
            heartbeat_serial: head.heartbeat_serial,
            next_idle_tick_ms: eval_time.saturating_add(60_000),
        }),
        obligations: BTreeMap::new(),
        obligation_clock: None,
        check_clock: Some(CheckClock {
            quorum: MonitorCheckQuorum {
                domain: [0xd0; 16],
                account: [0xa0; 16],
                origin: b"authority.example/private-c2sp".to_vec(),
                roster_hash,
                roster_epoch,
                note_digest32: head.publication_note_digest32,
                j_head: id(0x70),
                cut_size: head.native_size,
                cut_root: head.native_root.clone(),
                policy: id(0x71),
                interval: TimeIntervalMs::new(eval_time.saturating_sub(20), covered)
                    .expect("interval"),
                operators,
            },
        }),
    };
    state.encode().expect("encode reconciliation state")
}

#[test]
fn v1_and_v2_evaluation_and_capsule_index_dependencies_avoid_duplicate_decodes() {
    let (by_name, _) = load_corpus();

    // 1. V1 bundle: read_change_proof_bundle + missing_dependencies_with_capsule_index + evaluate_decoded
    let v1_bytes = by_name.get("legacy/change-proof-v1").expect("legacy v1");
    let mut source = SliceBundleBytes::new(v1_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .expect("read v1 bundle");

    let empty = BTreeSet::new();
    let cap_before = pqvcs_wire::capsule::capsule_decode_count();
    let indexed_missing =
        missing_dependencies_with_capsule_index(&bundle.envelope, &bundle.capsule, &empty);
    assert_eq!(
        pqvcs_wire::capsule::capsule_decode_count() - cap_before,
        0,
        "missing_dependencies_with_capsule_index must not decode capsule bytes"
    );

    let cap_before = pqvcs_wire::capsule::capsule_decode_count();
    let legacy_missing = missing_dependencies(&bundle.envelope, &empty);
    assert_eq!(pqvcs_wire::capsule::capsule_decode_count() - cap_before, 1);
    assert_eq!(indexed_missing, legacy_missing);

    let env_before = change_proof_envelope_decode_count();
    let cap_before = pqvcs_wire::capsule::capsule_decode_count();
    let proj_before = projected_envelope_digest_count();
    let verdict = evaluate_decoded(&bundle.envelope, None, None);
    assert!(matches!(verdict, ProofVerdict::Accepted(_)), "{verdict:?}");
    assert_eq!(change_proof_envelope_decode_count() - env_before, 0);
    assert_eq!(pqvcs_wire::capsule::capsule_decode_count() - cap_before, 1);
    assert_eq!(projected_envelope_digest_count() - proj_before, 1);

    // 2. V2 bundle: evaluate_decoded_with_witness decodes capsule once and computes
    // projected_envelope_digest once.
    let v2_template_bytes = by_name
        .get("strict/change-proof-v2/epoch0")
        .expect("strict epoch0");
    let mut v2_env = decode_pcc(v2_template_bytes).expect("decode v2 template");
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let desc = &fixture.descriptors[0];
    let desc_bytes = encode_descriptor(desc);

    let eval_time = v2_env
        .record(RecordKind::Warrant)
        .and_then(|rec| rec.uint(W_NOT_BEFORE))
        .expect("warrant not_before");
    let recon_bytes = build_fresh_reconciliation_state(desc.roster_digest, desc.epoch, eval_time);

    {
        let pub_rec = v2_env
            .records
            .iter_mut()
            .find(|rec| rec.kind == RecordKind::Publication)
            .expect("publication record");
        for field in &mut pub_rec.fields {
            if field.id == 13 {
                field.value = PccValue::Bytes(desc_bytes.clone());
            } else if field.id == 15 {
                field.value = PccValue::Bytes(recon_bytes.clone());
            }
        }
    }
    let pub_digest = compute_evidence_digest(&v2_env, RecordKind::Publication).expect("pub digest");
    {
        let pub_rec = v2_env
            .records
            .iter_mut()
            .find(|rec| rec.kind == RecordKind::Publication)
            .expect("publication record");
        for field in &mut pub_rec.fields {
            if field.id == PUB_DIGEST {
                field.value = PccValue::Bytes(pub_digest.to_vec());
            }
        }
    }
    let proj_digest = projected_envelope_digest(&v2_env).expect("v2 projected digest");
    {
        let res_rec = v2_env
            .records
            .iter_mut()
            .find(|rec| rec.kind == RecordKind::Result)
            .expect("result record");
        for field in &mut res_rec.fields {
            if field.id == 6 {
                field.value = PccValue::Bytes(proj_digest.to_vec());
            } else if field.id == 13 {
                field.value = PccValue::Bytes(pub_digest.to_vec());
            }
        }
    }
    let v2_bytes = encode_pcc(&v2_env).expect("encode v2");
    let v2_decoded = decode_pcc(&v2_bytes).expect("decode v2");

    let env_before = change_proof_envelope_decode_count();
    let cap_before = pqvcs_wire::capsule::capsule_decode_count();
    let proj_before = projected_envelope_digest_count();
    let verdict = evaluate_decoded_with_witness(
        &v2_decoded,
        Some(eval_time),
        Some(&fixture.objects),
        Some(&context),
    );
    assert!(matches!(verdict, ProofVerdict::Accepted(_)), "{verdict:?}");
    assert_eq!(change_proof_envelope_decode_count() - env_before, 0);
    assert_eq!(pqvcs_wire::capsule::capsule_decode_count() - cap_before, 1);
    assert_eq!(
        projected_envelope_digest_count() - proj_before,
        1,
        "v2 evaluation must compute projected_envelope_digest exactly once"
    );
}

#[test]
fn borrowed_object_lookup_matches_owned_witness_replay() {
    for strict in [false, true] {
        let fixture = build_signed_fixture(strict);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();

        let borrowed_fixed: BTreeMap<[u8; 48], &[u8]> = fixture
            .objects
            .iter()
            .map(|(k, v)| {
                let id: [u8; 48] = k.as_slice().try_into().expect("48-byte digest");
                (id, v.as_slice())
            })
            .collect();
        let borrowed_slices: BTreeMap<&[u8], &[u8]> = fixture
            .objects
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        for desc in &fixture.descriptors {
            let owned = replay_witness_evidence(desc, &fixture.objects, strict, &context)
                .expect("owned witness replay");
            let from_fixed = replay_witness_evidence_with_lookup(
                desc,
                &borrowed_fixed as &dyn ObjectLookup,
                strict,
                &context,
            )
            .expect("borrowed [u8; 48] witness replay");
            let from_slices = replay_witness_evidence_with_lookup(
                desc,
                &borrowed_slices as &dyn ObjectLookup,
                strict,
                &context,
            )
            .expect("borrowed &[u8] witness replay");

            assert_eq!(from_fixed, owned);
            assert_eq!(from_slices, owned);
        }
    }
}
