use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{put_b, put_id, put_u64, SignedHeader};
use pqvcs_server_proofs::change_proof::{decode, encode, ProofTrustAnchors, TrustedProofKey};
use pqvcs_wire::change_proof::{
    authorization_digest, durability_digest, proposal_digest, sha384, use_key, warrant_digest,
    PccValue, ProofRecord, RecordKind, A_AGENT_RUN_ID, A_DELEGATION_BYTES, A_DELEGATION_ID,
    A_DIGEST, D_DIGEST, POLICY_DIGEST, POLICY_EPOCH, P_AGENT_RUN_ID, P_DELEGATION_ID, P_DIGEST,
    P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS, R_PREVIOUS_REVISION, R_PREVIOUS_TREE,
    R_REPOSITORY_ID, W_DELEGATION_ID, W_DIGEST, W_PROPOSAL_DIGEST, W_USE_KEY,
};
use pqvcs_wire::rec_codec::{HashAlg, TypedId};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn set_record_field(rec: &mut ProofRecord, id: u64, value: PccValue) {
    if let Some(field) = rec.fields.iter_mut().find(|f| f.id == id) {
        field.value = value;
    } else {
        panic!("missing field {id} in {:?}", rec.kind);
    }
}

fn put_n(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
}

fn sign_mldsa87(kp: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
    let mut sig = vec![0u8; kp.algorithm().signature_len()];
    let len = kp.sign(payload, &mut sig).expect("sign ML-DSA-87");
    sig.truncate(len);
    sig
}

fn key_id_for_mldsa87(public_key: &[u8]) -> [u8; 48] {
    let mut input = Vec::new();
    put_b(&mut input, b"ML-DSA-87").unwrap();
    put_b(&mut input, public_key).unwrap();
    sha384(&input)
}

fn strict_header(key_id: [u8; 48]) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key_id],
        profile_offset: 0,
    }
}

fn typed_sha384(digest: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: digest.to_vec(),
    }
}

pub(crate) fn signed_agent_proof_fixture() -> (Vec<u8>, ProofTrustAnchors) {
    let device_kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate device keypair");
    let agent_kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate agent keypair");
    let device_pk = device_kp.public_key().as_ref().to_vec();
    let agent_pk = agent_kp.public_key().as_ref().to_vec();
    let device_key_id = key_id_for_mldsa87(&device_pk);
    let agent_key_id = key_id_for_mldsa87(&agent_pk);

    let mut env = decode(POSITIVE_PROOF).expect("positive fixture decodes");
    let repository = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_REPOSITORY_ID)
        .unwrap()
        .to_vec();
    let previous_revision = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_PREVIOUS_REVISION)
        .unwrap()
        .to_vec();
    let previous_tree = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_PREVIOUS_TREE)
        .unwrap()
        .to_vec();
    let run_id = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes(P_AGENT_RUN_ID)
        .unwrap()
        .to_vec();
    let paths = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_PATHS)
        .unwrap()
        .to_vec();
    let input_objects = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_INPUT_OBJECTS)
        .unwrap()
        .to_vec();
    let output_objects = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_OUTPUT_OBJECTS)
        .unwrap()
        .to_vec();
    let policy_digest = env
        .record(RecordKind::Policy)
        .unwrap()
        .bytes(POLICY_DIGEST)
        .unwrap()
        .to_vec();
    let policy_epoch = env
        .record(RecordKind::Policy)
        .unwrap()
        .uint(POLICY_EPOCH)
        .unwrap();

    let mut delegation_payload = b"pqvcs/delegation/v1\0".to_vec();
    strict_header(device_key_id)
        .encode(&mut delegation_payload)
        .unwrap();
    put_b(&mut delegation_payload, &device_key_id).unwrap();
    put_b(&mut delegation_payload, b"ML-DSA-87").unwrap();
    put_b(&mut delegation_payload, &agent_pk).unwrap();
    put_b(&mut delegation_payload, b"m5-test-workload").unwrap();
    put_b(&mut delegation_payload, &run_id).unwrap();
    put_n(&mut delegation_payload, 1);
    put_b(&mut delegation_payload, &repository).unwrap();
    put_n(&mut delegation_payload, paths.len());
    for path in &paths {
        put_b(&mut delegation_payload, path).unwrap();
    }
    put_n(&mut delegation_payload, 1);
    put_u64(&mut delegation_payload, 1);
    put_u64(&mut delegation_payload, 100);
    put_u64(&mut delegation_payload, 200);
    let delegation_sig = sign_mldsa87(&device_kp, &delegation_payload);
    let delegation_id = sha384(&delegation_payload).to_vec();
    let mut delegation_bytes = b"pqvcs/storedrecord/v1\0".to_vec();
    put_b(&mut delegation_bytes, &delegation_payload).unwrap();
    put_b(&mut delegation_bytes, b"ML-DSA-87").unwrap();
    put_b(&mut delegation_bytes, &delegation_sig).unwrap();

    {
        let proposal = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Proposal)
            .unwrap();
        set_record_field(
            proposal,
            P_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        let d = proposal_digest(proposal).unwrap().to_vec();
        set_record_field(proposal, P_DIGEST, PccValue::Bytes(d));
    }
    let proposal_digest_bytes = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes(P_DIGEST)
        .unwrap()
        .to_vec();

    let warrant_id = env
        .record(RecordKind::Warrant)
        .unwrap()
        .bytes(3)
        .unwrap()
        .to_vec();
    let nonce = env
        .record(RecordKind::Warrant)
        .unwrap()
        .bytes(4)
        .unwrap()
        .to_vec();
    let computed_use_key = use_key(&repository, &warrant_id, &proposal_digest_bytes);

    let mut signed_acw_bytes = b"pqvcs/agent-change-warrant/v1\0".to_vec();
    strict_header(device_key_id)
        .encode(&mut signed_acw_bytes)
        .unwrap();
    put_b(&mut signed_acw_bytes, &warrant_id).unwrap();
    put_b(&mut signed_acw_bytes, &nonce).unwrap();
    put_b(&mut signed_acw_bytes, &repository).unwrap();
    put_b(&mut signed_acw_bytes, b"refs/heads/main").unwrap();
    put_b(&mut signed_acw_bytes, &run_id).unwrap();
    put_b(&mut signed_acw_bytes, &delegation_id).unwrap();
    put_b(&mut signed_acw_bytes, &agent_key_id).unwrap();
    put_b(&mut signed_acw_bytes, &device_key_id).unwrap();
    put_u64(&mut signed_acw_bytes, 1);
    put_n(&mut signed_acw_bytes, paths.len());
    for path in &paths {
        put_b(&mut signed_acw_bytes, path).unwrap();
    }
    put_id(&mut signed_acw_bytes, &typed_sha384(&previous_revision)).unwrap();
    put_id(&mut signed_acw_bytes, &typed_sha384(&previous_tree)).unwrap();
    put_id(&mut signed_acw_bytes, &typed_sha384(&proposal_digest_bytes)).unwrap();
    put_id(&mut signed_acw_bytes, &typed_sha384(&policy_digest)).unwrap();
    put_u64(&mut signed_acw_bytes, policy_epoch);
    put_u64(&mut signed_acw_bytes, 100);
    put_u64(&mut signed_acw_bytes, 200);
    put_u64(&mut signed_acw_bytes, 300);
    put_id(&mut signed_acw_bytes, &typed_sha384(&computed_use_key)).unwrap();
    let warrant_sig_bytes = sign_mldsa87(&device_kp, &signed_acw_bytes);

    let mut signed_action_bytes = b"pqvcs/action/v1\0".to_vec();
    strict_header(agent_key_id)
        .encode(&mut signed_action_bytes)
        .unwrap();
    put_u64(&mut signed_action_bytes, 1);
    put_b(&mut signed_action_bytes, &agent_key_id).unwrap();
    put_b(&mut signed_action_bytes, b"m5-test-workload").unwrap();
    put_b(&mut signed_action_bytes, &delegation_id).unwrap();
    put_b(&mut signed_action_bytes, &run_id).unwrap();
    put_b(&mut signed_action_bytes, &repository).unwrap();
    put_n(&mut signed_action_bytes, paths.len());
    for path in &paths {
        put_b(&mut signed_action_bytes, path).unwrap();
    }
    put_u64(&mut signed_action_bytes, 0);
    put_b(&mut signed_action_bytes, b"").unwrap();
    put_n(&mut signed_action_bytes, input_objects.len());
    for d in &input_objects {
        put_id(&mut signed_action_bytes, &typed_sha384(d)).unwrap();
    }
    put_n(&mut signed_action_bytes, output_objects.len());
    for d in &output_objects {
        put_id(&mut signed_action_bytes, &typed_sha384(d)).unwrap();
    }
    put_b(&mut signed_action_bytes, b"").unwrap();
    put_u64(&mut signed_action_bytes, 150);
    let action_sig_bytes = sign_mldsa87(&agent_kp, &signed_action_bytes);

    {
        let warrant = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Warrant)
            .unwrap();
        set_record_field(
            warrant,
            W_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        set_record_field(warrant, 9, PccValue::Bytes(agent_key_id.to_vec()));
        set_record_field(warrant, 10, PccValue::Bytes(device_key_id.to_vec()));
        set_record_field(
            warrant,
            W_PROPOSAL_DIGEST,
            PccValue::Bytes(proposal_digest_bytes.clone()),
        );
        set_record_field(
            warrant,
            W_USE_KEY,
            PccValue::Bytes(computed_use_key.to_vec()),
        );
        set_record_field(warrant, 23, PccValue::Bytes(signed_acw_bytes));
        set_record_field(warrant, 24, PccValue::Bytes(warrant_sig_bytes));
        let d = warrant_digest(warrant).unwrap().to_vec();
        set_record_field(warrant, W_DIGEST, PccValue::Bytes(d));
    }
    {
        let auth = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_record_field(auth, 1, PccValue::Bytes(signed_action_bytes));
        set_record_field(auth, 4, PccValue::Bytes(agent_key_id.to_vec()));
        set_record_field(auth, A_AGENT_RUN_ID, PccValue::Bytes(run_id));
        set_record_field(auth, A_DELEGATION_ID, PccValue::Bytes(delegation_id));
        set_record_field(auth, 10, PccValue::Bytes(agent_key_id.to_vec()));
        set_record_field(auth, 11, PccValue::Bytes(b"ML-DSA-87".to_vec()));
        set_record_field(auth, 12, PccValue::Bytes(action_sig_bytes));
        set_record_field(auth, A_DELEGATION_BYTES, PccValue::Bytes(delegation_bytes));
        let d = authorization_digest(auth).unwrap().to_vec();
        set_record_field(auth, A_DIGEST, PccValue::Bytes(d));
    }
    {
        let durability = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Durability)
            .unwrap();
        set_record_field(durability, 14, PccValue::Bytes(computed_use_key.to_vec()));
        let d = durability_digest(durability).unwrap().to_vec();
        set_record_field(durability, D_DIGEST, PccValue::Bytes(d));
    }

    let provisional = encode(&env).expect("encode provisional signed agent proof");
    let envelope_digest = decode(&provisional)
        .expect("decode provisional signed agent proof")
        .transport_digest;
    if let Some(result) = env
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        set_record_field(result, 6, PccValue::Bytes(envelope_digest.to_vec()));
    }

    let proof_bytes = encode(&env).expect("encode signed agent proof");
    let anchors =
        ProofTrustAnchors::new(vec![
            TrustedProofKey::new(b"ML-DSA-87".to_vec(), device_pk).expect("trusted proof key")
        ])
        .expect("trust anchors");
    (proof_bytes, anchors)
}
