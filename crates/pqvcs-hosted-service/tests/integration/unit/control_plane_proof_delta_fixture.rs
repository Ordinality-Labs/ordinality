use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use pqvcs_hosted_net::{HostedRequest, PeerRole, ServiceHandler};
use pqvcs_hosted_service::{payload, ControlPlaneService, Plane};
use pqvcs_hosted_store_test_support::{InMemoryHostedStateStore, InMemoryStoreConfig};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::action::{ActionRecord, ActionScope, ActionType};
use pqvcs_kernel::record::agent_change_warrant::{
    compute_use_key, sign_warrant, AgentChangeWarrant,
};
use pqvcs_kernel::record::delegation::{DelegationRecord, DelegationScope};
use pqvcs_kernel::record::{SignedRecord, StoredRecord};
use pqvcs_server_proofs_change::change_proof::{
    authorization_digest, decode as proof_decode, durability_digest, encode as proof_encode,
    proposal_digest, warrant_digest, PccValue, ProofRecord, RecordKind, A_AGENT_RUN_ID,
    A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST, D_DIGEST, POLICY_DIGEST, POLICY_EPOCH,
    P_AGENT_RUN_ID, P_DELEGATION_ID, P_DIGEST, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS,
    R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID, W_DELEGATION_ID, W_DIGEST, W_EXPIRY,
    W_ID, W_NOT_BEFORE, W_PROPOSAL_DIGEST, W_USE_KEY,
};

use crate::support::control_plane_harness::{preview, scope_for_proof, wire};

const PROOF: &[u8] =
    include_bytes!("../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

pub(super) fn set_field(record: &mut ProofRecord, id: u64, value: PccValue) {
    let field = record
        .fields
        .iter_mut()
        .find(|f| f.id == id)
        .expect("proof field exists");
    field.value = value;
}

pub(super) type ProofFixture = (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

pub(super) fn signed_proof_fixture(
    device_kp: &KeyPair,
    agent_kp: &KeyPair,
    not_before: u64,
    expiry: u64,
    warrant_seed: u8,
) -> ProofFixture {
    let device_pk = device_kp.public();
    let agent_pk = agent_kp.public();

    let mut env = proof_decode(PROOF).unwrap();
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
        workload: b"m7-agent-workload".to_vec(),
        agent_run: run_id.clone(),
        scopes: vec![DelegationScope {
            repository: repository.clone(),
            patterns: paths.clone(),
            actions: vec![ActionType::Land],
        }],
        not_before,
        expiry,
    };
    let signed_delegation =
        SignedRecord::sign(&delegation_record, device_kp, Profile::Strict).unwrap();
    let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
        .encode()
        .unwrap();

    {
        let proposal = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Proposal)
            .unwrap();
        set_field(
            proposal,
            P_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        let digest = proposal_digest(proposal).unwrap().to_vec();
        set_field(proposal, P_DIGEST, PccValue::Bytes(digest));
    }
    let proposal_digest_bytes = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes(P_DIGEST)
        .unwrap()
        .to_vec();

    let warrant_id = vec![warrant_seed; 48];
    let nonce = vec![warrant_seed.wrapping_add(1); 24];
    let proposal_oid =
        ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
    let use_key = compute_use_key(
        HashAlgorithm::Sha384,
        &repository,
        &warrant_id,
        &proposal_oid,
    )
    .unwrap();
    let max_window = expiry.saturating_sub(not_before).max(300);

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
        not_before,
        expiry,
        maximum_one_use_window: max_window,
        use_key: use_key.clone(),
    };
    let signed_warrant = sign_warrant(&warrant_record, device_kp, Profile::Strict).unwrap();
    let signed_acw_bytes = signed_warrant.payload.clone();
    let warrant_sig_bytes = signed_warrant.signature.bytes().to_vec();

    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_kp.key_id(),
        device: b"m7-agent-workload".to_vec(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run_id.clone()),
        scope: ActionScope {
            repository: repository.clone(),
            paths,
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
        client_time: not_before.saturating_add(1),
    };
    let signed_action = SignedRecord::sign(&action_record, agent_kp, Profile::Strict).unwrap();
    let signed_action_bytes = signed_action.payload.clone();
    let action_sig_bytes = signed_action.signature.bytes().to_vec();

    {
        let warrant = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Warrant)
            .unwrap();
        set_field(warrant, W_ID, PccValue::Bytes(warrant_id));
        set_field(warrant, 4, PccValue::Bytes(nonce));
        set_field(
            warrant,
            W_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        set_field(
            warrant,
            9,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            warrant,
            10,
            PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            warrant,
            W_PROPOSAL_DIGEST,
            PccValue::Bytes(proposal_digest_bytes),
        );
        set_field(warrant, W_NOT_BEFORE, PccValue::Uint(not_before));
        set_field(warrant, W_EXPIRY, PccValue::Uint(expiry));
        set_field(warrant, 21, PccValue::Uint(max_window));
        set_field(
            warrant,
            W_USE_KEY,
            PccValue::Bytes(use_key.digest().to_vec()),
        );
        set_field(warrant, 23, PccValue::Bytes(signed_acw_bytes));
        set_field(warrant, 24, PccValue::Bytes(warrant_sig_bytes));
        let digest = warrant_digest(warrant).unwrap().to_vec();
        set_field(warrant, W_DIGEST, PccValue::Bytes(digest));
    }
    {
        let auth = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_field(auth, 1, PccValue::Bytes(signed_action_bytes));
        set_field(
            auth,
            4,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, A_AGENT_RUN_ID, PccValue::Bytes(run_id));
        set_field(auth, A_DELEGATION_ID, PccValue::Bytes(delegation_id));
        set_field(
            auth,
            10,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, 11, PccValue::Bytes(b"ML-DSA-87".to_vec()));
        set_field(auth, 12, PccValue::Bytes(action_sig_bytes));
        set_field(auth, A_DELEGATION_BYTES, PccValue::Bytes(delegation_bytes));
        let digest = authorization_digest(auth).unwrap().to_vec();
        set_field(auth, A_DIGEST, PccValue::Bytes(digest));
    }
    {
        let durability = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Durability)
            .unwrap();
        set_field(durability, 14, PccValue::Bytes(use_key.digest().to_vec()));
        let digest = durability_digest(durability).unwrap().to_vec();
        set_field(durability, D_DIGEST, PccValue::Bytes(digest));
    }

    let provisional = proof_encode(&env).unwrap();
    let envelope_digest = proof_decode(&provisional).unwrap().transport_digest;
    if let Some(result) = env
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        set_field(result, 6, PccValue::Bytes(envelope_digest.to_vec()));
    }

    let proof_bytes = proof_encode(&env).unwrap();
    let trust_keys = vec![(device_pk.alg().id().to_vec(), device_pk.encode())];
    (proof_bytes, trust_keys)
}

fn percentile_us(sorted_us: &[u128], pct: usize) -> u128 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = (sorted_us.len() - 1) * pct / 100;
    sorted_us[idx]
}

#[test]
fn benchmark_control_plane_r_proof_ingest_and_concurrent_reads() {
    let device_kp = KeyPair::generate(Profile::Strict).unwrap();
    let agent_kp = KeyPair::generate(Profile::Strict).unwrap();
    let enroll_kp = KeyPair::generate(Profile::Strict).unwrap();

    let count = 20usize;
    let fixtures: Vec<ProofFixture> = (0..count)
        .map(|i| signed_proof_fixture(&device_kp, &agent_kp, 100, 200, 0x10 + i as u8))
        .collect();
    let scope = scope_for_proof(&fixtures[0].0);
    let wire_scope = wire(&scope);
    let preview_bytes = preview(&enroll_kp, &scope).encode_vec().unwrap();
    let trust_refs: Vec<(&[u8], &[u8])> = fixtures[0]
        .1
        .iter()
        .map(|(a, k)| (a.as_slice(), k.as_slice()))
        .collect();

    // 1. Measure Plane-only R_PROOF ingest (writer path without read_state.write() sync).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let live_fixtures: Vec<ProofFixture> = (0..count)
        .map(|i| {
            signed_proof_fixture(
                &device_kp,
                &agent_kp,
                now_ms.saturating_sub(60_000),
                now_ms.saturating_add(60_000),
                0x40 + i as u8,
            )
        })
        .collect();

    let plane_store = InMemoryHostedStateStore::with_config(
        InMemoryStoreConfig::default().with_single_subject(true),
    );
    let mut plane = Plane::open(plane_store).unwrap();
    let enroll_resp = plane
        .enroll_bootstrap(
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "enroll".to_owned(),
                request_id: b"enroll-plane".to_vec(),
                expected_revision: 0,
                payload: payload::enroll(&preview_bytes, &["alice", "bob"]),
            },
        )
        .unwrap();
    assert_eq!(enroll_resp.outcome, "host-accepted");
    let anchors_resp = plane
        .handle(
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"anchors-plane".to_vec(),
                expected_revision: 0,
                payload: payload::trust_anchors(&wire_scope, &trust_refs),
            },
        )
        .unwrap();
    assert_eq!(anchors_resp.outcome, "host-accepted");

    let mut plane_us = Vec::with_capacity(count);
    for (i, (proof_bytes, _)) in live_fixtures.iter().enumerate() {
        let req = HostedRequest {
            scope: wire_scope.clone(),
            operation: "review".to_owned(),
            request_id: format!("plane-proof-{i}").into_bytes(),
            expected_revision: 0,
            payload: payload::proof(
                &wire_scope,
                format!("att-p-{i}").as_bytes(),
                proof_bytes,
                now_ms,
            ),
        };
        let t0 = Instant::now();
        let resp = plane.handle("alice", req).unwrap();
        let elapsed = t0.elapsed().as_micros();
        assert_eq!(resp.outcome, "host-accepted");
        plane_us.push(elapsed);
    }

    // 2. Measure ControlPlaneService R_PROOF ingest + concurrent R_GET / R_LIST readers.
    let svc_store = InMemoryHostedStateStore::with_config(
        InMemoryStoreConfig::default().with_single_subject(true),
    );
    let service = Arc::new(ControlPlaneService::open_with_clock(svc_store, || Ok(150)).unwrap());
    let enroll_resp = service
        .enroll_bootstrap(
            "alice",
            b"enroll-svc".to_vec(),
            &preview_bytes,
            &["alice", "bob"],
        )
        .unwrap();
    assert_eq!(enroll_resp.outcome, "host-accepted");
    let anchors_resp = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"anchors-svc".to_vec(),
                expected_revision: 0,
                payload: payload::trust_anchors(&wire_scope, &trust_refs),
            },
        )
        .unwrap();
    assert_eq!(anchors_resp.outcome, "host-accepted");

    // Seed one proof so R_GET has a valid subject_id.
    let seed_resp = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"seed-proof".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-seed", &fixtures[0].0, 150),
            },
        )
        .unwrap();
    assert_eq!(seed_resp.outcome, "host-accepted");
    let (_, seed_subject_id, _, _) = payload::ingest_result(&seed_resp.result).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let reader_svc = Arc::clone(&service);
    let reader_stop = Arc::clone(&stop);
    let reader_wire = wire_scope.clone();
    let reader_handle = thread::spawn(move || {
        let mut get_latencies_us = Vec::new();
        let mut i = 0u64;
        while !reader_stop.load(Ordering::Relaxed) {
            let req = HostedRequest {
                scope: reader_wire.clone(),
                operation: "review".to_owned(),
                request_id: format!("rget-{i}").into_bytes(),
                expected_revision: 0,
                payload: payload::get(&reader_wire, seed_subject_id),
            };
            let t0 = Instant::now();
            let resp = reader_svc
                .handle_authenticated(PeerRole::Client, "bob", req)
                .unwrap();
            let elapsed = t0.elapsed().as_micros();
            assert_eq!(resp.outcome, "host-accepted");
            get_latencies_us.push(elapsed);
            i += 1;
        }
        get_latencies_us
    });

    let mut svc_us = Vec::with_capacity(count - 1);
    for (i, (proof_bytes, _)) in fixtures.iter().enumerate().skip(1) {
        let req = HostedRequest {
            scope: wire_scope.clone(),
            operation: "review".to_owned(),
            request_id: format!("svc-proof-{i}").into_bytes(),
            expected_revision: 0,
            payload: payload::proof(
                &wire_scope,
                format!("att-s-{i}").as_bytes(),
                proof_bytes,
                150,
            ),
        };
        let t0 = Instant::now();
        let resp = service
            .handle_authenticated(PeerRole::Client, "alice", req)
            .unwrap();
        let elapsed = t0.elapsed().as_micros();
        assert_eq!(resp.outcome, "host-accepted");
        svc_us.push(elapsed);
    }

    stop.store(true, Ordering::Relaxed);
    let mut get_us = reader_handle.join().unwrap();

    plane_us.sort_unstable();
    svc_us.sort_unstable();
    get_us.sort_unstable();

    let plane_med = percentile_us(&plane_us, 50);
    let svc_med = percentile_us(&svc_us, 50);
    let svc_p95 = percentile_us(&svc_us, 95);
    let est_sync_lock_hold_med = svc_med.saturating_sub(plane_med);
    let get_p50 = percentile_us(&get_us, 50);
    let get_p95 = percentile_us(&get_us, 95);
    let get_max = *get_us.last().unwrap_or(&0);

    eprintln!(
        "BENCHMARK R_PROOF: plane_median={}us svc_median={}us svc_p95={}us est_sync_write_lock_hold={}us | concurrent R_GET (n={}): p50={}us p95={}us max={}us",
        plane_med,
        svc_med,
        svc_p95,
        est_sync_lock_hold_med,
        get_us.len(),
        get_p50,
        get_p95,
        get_max
    );
}
