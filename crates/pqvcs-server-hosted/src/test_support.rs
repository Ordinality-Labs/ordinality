use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::action::{ActionRecord, ActionScope, ActionType};
use pqvcs_kernel::record::agent_change_warrant::{
    compute_use_key, sign_warrant, AgentChangeWarrant,
};
use pqvcs_kernel::record::delegation::{DelegationRecord, DelegationScope};
use pqvcs_kernel::record::{SignedRecord, StoredRecord};
use pqvcs_server_proofs::change_proof::{decode, encode, ProofTrustAnchors, TrustedProofKey};
use pqvcs_wire::change_proof::{
    authorization_digest, durability_digest, proposal_digest, warrant_digest, PccValue,
    ProofRecord, RecordKind, A_AGENT_RUN_ID, A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST,
    D_DIGEST, POLICY_DIGEST, POLICY_EPOCH, P_AGENT_RUN_ID, P_DELEGATION_ID, P_DIGEST,
    P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS, R_PREVIOUS_REVISION, R_PREVIOUS_TREE,
    R_REPOSITORY_ID, W_DELEGATION_ID, W_DIGEST, W_PROPOSAL_DIGEST, W_USE_KEY,
};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn set_record_field(rec: &mut ProofRecord, id: u64, value: PccValue) {
    if let Some(field) = rec.fields.iter_mut().find(|f| f.id == id) {
        field.value = value;
    } else {
        panic!("missing field {id} in {:?}", rec.kind);
    }
}

pub(crate) fn signed_agent_proof_fixture() -> (Vec<u8>, ProofTrustAnchors) {
    let device_kp = KeyPair::generate(Profile::Strict).expect("generate device keypair");
    let agent_kp = KeyPair::generate(Profile::Strict).expect("generate agent keypair");
    let device_pk = device_kp.public();
    let agent_pk = agent_kp.public();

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

    let delegation_record = DelegationRecord {
        delegator: device_kp.key_id(),
        agent_public_key: agent_pk.clone(),
        workload: b"m5-test-workload".to_vec(),
        agent_run: run_id.clone(),
        scopes: vec![DelegationScope {
            repository: repository.clone(),
            patterns: paths.clone(),
            actions: vec![ActionType::Land],
        }],
        not_before: 100,
        expiry: 200,
    };
    let signed_delegation = SignedRecord::sign(&delegation_record, &device_kp, Profile::Strict)
        .expect("sign delegation");
    let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
        .encode()
        .expect("encode stored delegation");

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
    let proposal_oid =
        ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
    let use_key = compute_use_key(
        HashAlgorithm::Sha384,
        &repository,
        &warrant_id,
        &proposal_oid,
    )
    .unwrap();

    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce: nonce.clone(),
        repository: repository.clone(),
        branch_or_target: b"refs/heads/main".to_vec(),
        run: run_id.clone(),
        delegation: delegation_id.clone(),
        agent_key: agent_kp.key_id(),
        delegator_key: device_kp.key_id(),
        action: ActionType::Land,
        paths: paths.clone(),
        previous_revision: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_revision)
            .unwrap(),
        previous_tree: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_tree).unwrap(),
        proposal: proposal_oid,
        policy_digest: ObjectId::from_digest(HashAlgorithm::Sha384, &policy_digest).unwrap(),
        policy_epoch,
        not_before: 100,
        expiry: 200,
        maximum_one_use_window: 300,
        use_key: use_key.clone(),
    };
    let signed_warrant =
        sign_warrant(&warrant_record, &device_kp, Profile::Strict).expect("sign warrant");
    let signed_acw_bytes = signed_warrant.payload.clone();
    let warrant_sig_bytes = signed_warrant.signature.bytes().to_vec();

    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_kp.key_id(),
        device: b"m5-test-workload".to_vec(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run_id.clone()),
        scope: ActionScope {
            repository: repository.clone(),
            paths: paths.clone(),
        },
        base: None,
        inputs: input_objects
            .iter()
            .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
            .collect(),
        outputs: output_objects
            .iter()
            .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
            .collect(),
        intent: None,
        client_time: 150,
    };
    let signed_action =
        SignedRecord::sign(&action_record, &agent_kp, Profile::Strict).expect("sign action");
    let signed_action_bytes = signed_action.payload.clone();
    let action_sig_bytes = signed_action.signature.bytes().to_vec();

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
        set_record_field(
            warrant,
            9,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_record_field(
            warrant,
            10,
            PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
        );
        set_record_field(
            warrant,
            W_PROPOSAL_DIGEST,
            PccValue::Bytes(proposal_digest_bytes.clone()),
        );
        set_record_field(
            warrant,
            W_USE_KEY,
            PccValue::Bytes(use_key.digest().to_vec()),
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
        set_record_field(
            auth,
            4,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_record_field(auth, A_AGENT_RUN_ID, PccValue::Bytes(run_id));
        set_record_field(auth, A_DELEGATION_ID, PccValue::Bytes(delegation_id));
        set_record_field(
            auth,
            10,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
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
        set_record_field(durability, 14, PccValue::Bytes(use_key.digest().to_vec()));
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
    let anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
        device_pk.alg().id().to_vec(),
        device_pk.encode(),
    )
    .expect("trusted proof key")])
    .expect("trust anchors");
    (proof_bytes, anchors)
}
