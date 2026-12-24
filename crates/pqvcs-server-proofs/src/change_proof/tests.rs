use super::*;
use pqvcs_server_foundation::rec_codec::Ctx;
use pqvcs_server_ops::merge::{
    merge_base_set, BaseSnapshot, MergeInput, MergeLimits, MergeOutcome, MergedTree, TreeEntry,
    TreeObjectMode, TreeSnapshot,
};

struct TestIntegrationTreeHash;

impl IntegrationTreeHash for TestIntegrationTreeHash {
    fn input_tree_digest(&self, tree: &TreeSnapshot) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, entry) in tree.entries() {
            out.extend_from_slice(path);
            out.extend_from_slice(&entry.bytes);
        }
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &out)
            .as_ref()
            .to_vec()
    }

    fn merged_tree_digest(&self, tree: &MergedTree) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, entry) in tree.entries() {
            out.extend_from_slice(path);
            out.extend_from_slice(&entry.bytes);
        }
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &out)
            .as_ref()
            .to_vec()
    }
}

fn integration_envelope(
    engine_id: Vec<u8>,
    maximal_bases: Vec<Vec<u8>>,
    conflict_set: Vec<Vec<u8>>,
) -> ProofEnvelope {
    ProofEnvelope {
        version: ProofVersion::V1,
        transport_digest: [0; 48],
        records: vec![ProofRecord {
            kind: RecordKind::Integration,
            fields: vec![
                PccField {
                    id: 1,
                    value: PccValue::Bytes(engine_id),
                },
                PccField {
                    id: 2,
                    value: PccValue::Uint(u64::from(MERGE_ENGINE_VERSION)),
                },
                PccField {
                    id: 3,
                    value: PccValue::BytesList(maximal_bases),
                },
                PccField {
                    id: I_BASE_TREE,
                    value: PccValue::Bytes(vec![0x11; 48]),
                },
                PccField {
                    id: 5,
                    value: PccValue::Bytes(vec![0x12; 48]),
                },
                PccField {
                    id: 6,
                    value: PccValue::Bytes(vec![0x13; 48]),
                },
                PccField {
                    id: 7,
                    value: PccValue::BytesList(conflict_set),
                },
                PccField {
                    id: I_INTEGRATED_TREE,
                    value: PccValue::Bytes(vec![0x14; 48]),
                },
                PccField {
                    id: I_INTEGRATED_RESULT_ID,
                    value: PccValue::Bytes(vec![0x15; 48]),
                },
            ],
        }],
    }
}

#[test]
fn integration_facts_distinguish_true_and_mutated_conflict_evidence() {
    let policy = pqvcs_wire::policy::Policy {
        domain: [9; 16],
        repo: Some([8; 16]),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: Vec::new(),
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![pqvcs_wire::policy::Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    };
    let blob = |seed: u8, bytes: &[u8]| {
        TreeEntry::new(TreeObjectMode::Blob, vec![seed; 48], bytes.to_vec()).unwrap()
    };
    let snap = |entry: TreeEntry| TreeSnapshot::new(vec![(b"a.txt".to_vec(), entry)]).unwrap();
    let base_id = vec![0x73; 48];
    let bases = vec![BaseSnapshot {
        entry_id: base_id.clone(),
        tree: snap(blob(1, b"base\n")),
    }];
    let main_tree = snap(blob(2, b"main\n"));
    let source_tree = snap(blob(3, b"source\n"));
    let recomputed = vec![base_id.clone()];
    let result_id = vec![0x74; 48];
    let hasher = TestIntegrationTreeHash;
    let input = IntegrationCaptureInput {
        merge: MergeInput {
            bases: &bases,
            main: &main_tree,
            source: &source_tree,
            policy: &policy,
            engine_version: MERGE_ENGINE_VERSION,
            limits: MergeLimits::interface_default(),
        },
        recomputed_bases: &recomputed,
        integrated_result_id: &result_id,
        tree_hash: &hasher,
        conflict_context: IntegrationConflictContext {
            ctx: Ctx {
                domain: [9; 16],
                journal: [10; 16],
                repo: Some([8; 16]),
                target_log: [11; 16],
                policy_epoch: policy.epoch,
            },
            main_entry: vec![0x71; 48],
            source_entry: vec![0x72; 48],
        },
    };
    let capture_error = capture_integration(input.clone()).unwrap_err();
    let outcome = merge_base_set(input.merge).unwrap();
    assert!(matches!(outcome, MergeOutcome::Conflict(_)));

    let mut_env = integration_envelope(
        MERGE_ENGINE_ID.to_vec(),
        vec![base_id.clone()],
        vec![b"mutated-conflict".to_vec()],
    );
    let facts = PccIntegrationEvaluation {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![base_id.clone()],
        base_tree: vec![0x11; 48],
        main_tree: vec![0x12; 48],
        source_tree: vec![0x13; 48],
        conflict_set: capture_error.conflict_set.clone(),
        integrated_tree: vec![0x14; 48],
        integrated_result_id: vec![0x15; 48],
        outcome: &outcome,
    };
    let error = check_integration_facts(&mut_env, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccIntegrationMismatch);
    assert_eq!(error.field, "integration.conflictSet");

    let exact_env = integration_envelope(
        MERGE_ENGINE_ID.to_vec(),
        vec![base_id],
        capture_error.conflict_set.clone(),
    );
    let error = check_integration_facts(&exact_env, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeConflict);
    assert_eq!(error.field, "integration.conflictSet");
}

#[test]
fn integration_facts_reject_a_colluding_wrong_engine_identity() {
    let env = integration_envelope(b"wrong-engine".to_vec(), vec![vec![0x73; 48]], Vec::new());
    let outcome = MergeOutcome::Merged(MergedTree::new(Default::default()).unwrap());
    let facts = PccIntegrationEvaluation {
        engine_id: b"wrong-engine".to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![vec![0x73; 48]],
        base_tree: vec![0x11; 48],
        main_tree: vec![0x12; 48],
        source_tree: vec![0x13; 48],
        conflict_set: Vec::new(),
        integrated_tree: vec![0x14; 48],
        integrated_result_id: vec![0x15; 48],
        outcome: &outcome,
    };
    let error = check_integration_facts(&env, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeEngineMismatch);
}

#[test]
fn integration_facts_classify_stale_base_evidence_as_ambiguous() {
    let env = integration_envelope(MERGE_ENGINE_ID.to_vec(), vec![vec![0x73; 48]], Vec::new());
    let outcome = MergeOutcome::Merged(MergedTree::new(Default::default()).unwrap());
    let facts = PccIntegrationEvaluation {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![vec![0x70; 48]],
        base_tree: vec![0x11; 48],
        main_tree: vec![0x12; 48],
        source_tree: vec![0x13; 48],
        conflict_set: Vec::new(),
        integrated_tree: vec![0x14; 48],
        integrated_result_id: vec![0x15; 48],
        outcome: &outcome,
    };
    let error = check_integration_facts(&env, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeBaseAmbiguous);
}
