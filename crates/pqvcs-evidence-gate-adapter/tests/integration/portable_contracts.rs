//! Contract tests for the M6 portable adapter boundary.

use pqvcs_evidence_gate_adapter::portable::{
    parse_inventory_contract, parse_policy_contract, parse_review_contract, parse_witness_contract,
    validate_portable_object_bytes, validate_proof_artifact, PortableInventoryExpectation,
    PortableInventoryPurpose, PortableObjectKind, PortablePolicyExpectation, PortablePolicyPin,
    PortablePublicationPin, PortableReviewExpectation, PortableRosterPin, PortableScope,
    PortableWitnessExpectation, INVENTORY_CONTRACT_SCHEMA, MAX_ARCHIVE_OBJECTS_PER_PROOF,
    MAX_CONTROL_MESSAGE_BYTES, MAX_EXPORT_OBJECTS, POLICY_CONTRACT_SCHEMA, REVIEW_CONTRACT_SCHEMA,
    WITNESS_CONTRACT_SCHEMA,
};
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_proofs::change_proof::{decode as decode_proof, sha384};
use serde_json::{json, Value};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn hex48(byte: u8) -> String {
    hex::encode([byte; 48])
}

fn hex32(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn hex16(byte: u8) -> String {
    hex::encode([byte; 16])
}

fn scope_json() -> Value {
    json!({
        "teamIdHex": hex16(0x01),
        "repositoryIdHex": hex16(0x02),
        "repositoryFormat": 1,
        "hashAlgorithm": "sha384",
        "signatureProfile": "pqvcs-profile-strict-v1",
        "authorityJournalIdHex": hex16(0x03),
        "targetLogIdHex": hex16(0x04),
        "targetHex": hex::encode(b"refs/heads/main"),
    })
}

fn scope() -> PortableScope {
    PortableScope {
        team_id: [0x01; 16].to_vec(),
        repository_id: [0x02; 16],
        authority_journal_id: [0x03; 16],
        target_log_id: [0x04; 16],
        target: b"refs/heads/main".to_vec(),
    }
}

fn policy_json() -> Value {
    json!({
        "idHex": hex48(0x11),
        "epoch": 7,
        "version": 3,
        "digestHex": hex48(0x12),
    })
}

fn policy_pin() -> PortablePolicyPin {
    PortablePolicyPin {
        policy_id: [0x11; 48],
        epoch: 7,
        version: 3,
        digest: [0x12; 48],
    }
}

fn outcome_json() -> Value {
    json!({
        "token": "host-accepted",
        "requestIdHex": "aabbcc",
        "missingCondition": "",
        "nextAction": ""
    })
}

fn descriptor(name: &str, kind: &str, byte: u8, len: u64) -> Value {
    json!({
        "name": name,
        "kind": kind,
        "byteLength": len,
        "sha384Hex": hex48(byte),
    })
}

fn policy_message() -> Value {
    json!({
        "schema": POLICY_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "policy": policy_json(),
        "predecessorPolicyDigestHex": hex48(0x13),
        "release": descriptor("policy/release.bin", "policy-release", 0x14, 512),
        "decisions": [descriptor("policy/decisions/00.bin", "policy-decision", 0x15, 256)],
    })
}

fn policy_expectation<'a>(
    scope: &'a PortableScope,
    policy: &'a PortablePolicyPin,
    predecessor: &'a [u8],
) -> PortablePolicyExpectation<'a> {
    PortablePolicyExpectation {
        scope,
        policy,
        predecessor_policy_digest: predecessor,
    }
}

fn expect_shape(result: Result<impl core::fmt::Debug, AdapterError>, needle: &str) {
    match result {
        Err(AdapterError::Shape(detail)) => {
            assert!(
                detail.contains(needle),
                "shape detail {detail:?} does not contain {needle:?}"
            )
        }
        other => panic!("expected shape error containing {needle:?}, got {other:?}"),
    }
}

#[test]
fn portable_policy_contract_accepts_versioned_bounded_message() {
    let scope = scope();
    let policy = policy_pin();
    let predecessor = [0x13; 48];
    let parsed = parse_policy_contract(
        serde_json::to_vec(&policy_message()).unwrap().as_slice(),
        &policy_expectation(&scope, &policy, &predecessor),
    )
    .expect("valid portable policy contract");
    assert_eq!(parsed.scope, scope);
    assert_eq!(parsed.policy, policy);
    assert_eq!(parsed.release.kind, PortableObjectKind::PolicyRelease);
    assert_eq!(parsed.decisions.len(), 1);
}

#[test]
fn portable_policy_contract_rejects_unknown_and_duplicate_fields() {
    let scope = scope();
    let policy = policy_pin();
    let predecessor = [0x13; 48];
    let mut unknown = policy_message();
    unknown["unexpected"] = json!(true);
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&unknown).unwrap().as_slice(),
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "object keys differ",
    );

    let mut raw = serde_json::to_string(&policy_message()).unwrap();
    let insertion = raw.find("\"scope\"").expect("scope key");
    raw.insert_str(
        insertion,
        "\"schema\":\"pqvcs/portable-policy-contract/v1\",",
    );
    expect_shape(
        parse_policy_contract(
            raw.as_bytes(),
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "duplicate object key",
    );
}

#[test]
fn portable_policy_contract_rejects_wrong_version_pins_and_limits() {
    let scope = scope();
    let policy = policy_pin();
    let predecessor = [0x13; 48];
    let mut wrong_schema = policy_message();
    wrong_schema["schema"] = json!("pqvcs/portable-policy-contract/v2");
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&wrong_schema).unwrap().as_slice(),
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "unsupported portable policy contract schema",
    );

    let mut wrong_expected_scope = scope.clone();
    wrong_expected_scope.repository_id[0] ^= 1;
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&policy_message()).unwrap().as_slice(),
            &policy_expectation(&wrong_expected_scope, &policy, &predecessor),
        ),
        "scope does not match",
    );

    let mut wrong_policy = policy;
    wrong_policy.epoch = 8;
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&policy_message()).unwrap().as_slice(),
            &policy_expectation(&scope, &wrong_policy, &predecessor),
        ),
        "policy pin mismatch",
    );

    let oversized = vec![b' '; MAX_CONTROL_MESSAGE_BYTES + 1];
    expect_shape(
        parse_policy_contract(
            &oversized,
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "byte budget",
    );
}

fn roster() -> PortableRosterPin {
    PortableRosterPin {
        digest: [0x21; 48],
        epoch: 4,
    }
}

fn publication() -> PortablePublicationPin {
    PortablePublicationPin {
        head: [0x22; 48],
        tree_size: 9,
        root: [0x23; 32],
        origin: b"authority.example/private-c2sp".to_vec(),
    }
}

fn witness_message() -> Value {
    json!({
        "schema": WITNESS_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "state": "complete",
        "policy": policy_json(),
        "roster": {"digestHex": hex48(0x21), "epoch": 4},
        "publication": {
            "headHex": hex48(0x22),
            "treeSize": 9,
            "rootHex": hex32(0x23),
            "originHex": hex::encode(b"authority.example/private-c2sp"),
        },
        "strictHeadsHex": [hex48(0x31), hex48(0x32)],
        "evidence": [
            descriptor("witness/evidence/strict-00.bin", "witness-strict-evidence", 0x33, 128),
            descriptor("witness/notes/publication.txt", "signed-publication-note", 0x34, 512),
            descriptor("witness/roster.bin", "witness-roster", 0x35, 1024),
        ]
    })
}

#[test]
fn portable_witness_contract_accepts_complete_receipt_and_rejects_wrong_pins() {
    let scope = scope();
    let policy = policy_pin();
    let roster = roster();
    let publication = publication();
    let expected = PortableWitnessExpectation {
        scope: &scope,
        policy: &policy,
        roster: &roster,
        publication: &publication,
    };
    let parsed = parse_witness_contract(
        serde_json::to_vec(&witness_message()).unwrap().as_slice(),
        &expected,
    )
    .expect("valid witness contract");
    assert_eq!(parsed.strict_heads.len(), 2);
    assert_eq!(parsed.evidence.len(), 3);

    let mut wrong_publication = publication.clone();
    wrong_publication.tree_size += 1;
    expect_shape(
        parse_witness_contract(
            serde_json::to_vec(&witness_message()).unwrap().as_slice(),
            &PortableWitnessExpectation {
                publication: &wrong_publication,
                ..expected
            },
        ),
        "publication pin mismatch",
    );

    let mut bad = witness_message();
    bad["evidence"] = json!([descriptor(
        "witness/notes/publication.txt",
        "witness-note",
        0x34,
        512
    )]);
    expect_shape(
        parse_witness_contract(serde_json::to_vec(&bad).unwrap().as_slice(), &expected),
        "exactly one signed publication note",
    );
}

fn inventory_message(purpose: &str, entries: Vec<Value>) -> Value {
    json!({
        "schema": INVENTORY_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "purpose": purpose,
        "inventoryRevision": 12,
        "proofs": [{
            "proofIdHex": hex48(0x41),
            "proofDigestHex": hex48(0x42),
            "byteLength": 128,
            "objectName": "proofs/change.ocp",
            "objects": entries,
        }],
        "reports": [],
        "verificationInputs": {
            "evaluationTimeMs": null,
            "objectRoots": ["objects"],
        },
    })
}

fn inventory_entries() -> Vec<Value> {
    vec![
        descriptor("objects/evidence.bin", "dependency", 0x43, 64),
        descriptor("proofs/change.ocp", "proof", 0x41, 128),
    ]
}

fn export_proof_entry(id_byte: u8, index: usize, object_count: usize) -> Value {
    let mut objects = Vec::new();
    for dependency in 0..object_count.saturating_sub(1) {
        objects.push(descriptor(
            &format!("objects/{index:02}/{dependency:04}.bin"),
            "dependency",
            0x44,
            1,
        ));
    }
    let object_name = format!("proofs/{index:02}/change.ocp");
    objects.push(descriptor(&object_name, "proof", id_byte, 128));
    json!({
        "proofIdHex": hex48(id_byte),
        "proofDigestHex": hex48(id_byte + 1),
        "byteLength": 128,
        "objectName": object_name,
        "objects": objects,
    })
}

#[test]
fn portable_inventory_contract_accepts_export_closure() {
    let scope = scope();
    let proof_ids = [[0x41; 48]];
    let parsed = parse_inventory_contract(
        serde_json::to_vec(&inventory_message("export", inventory_entries()))
            .unwrap()
            .as_slice(),
        &PortableInventoryExpectation {
            scope: &scope,
            purpose: PortableInventoryPurpose::Export,
            inventory_revision: 12,
            proof_ids: &proof_ids,
        },
    )
    .expect("valid inventory contract");
    assert_eq!(parsed.proofs[0].objects.len(), 2);
    assert_eq!(parsed.proofs.len(), 1);
}

#[test]
fn portable_inventory_contract_rejects_escaping_duplicate_and_overlimit_entries() {
    let scope = scope();
    let proof_ids = [[0x41; 48]];
    let expected = PortableInventoryExpectation {
        scope: &scope,
        purpose: PortableInventoryPurpose::Export,
        inventory_revision: 12,
        proof_ids: &proof_ids,
    };

    let mut escaping = inventory_entries();
    escaping[0]["name"] = json!("../escape.bin");
    expect_shape(
        parse_inventory_contract(
            serde_json::to_vec(&inventory_message("export", escaping))
                .unwrap()
                .as_slice(),
            &expected,
        ),
        "safe bounded relative path",
    );

    let duplicate = vec![
        descriptor("objects/evidence.bin", "dependency", 0x43, 64),
        descriptor("objects/evidence.bin", "dependency", 0x43, 64),
    ];
    expect_shape(
        parse_inventory_contract(
            serde_json::to_vec(&inventory_message("export", duplicate))
                .unwrap()
                .as_slice(),
            &expected,
        ),
        "strictly ordered by unique name",
    );

    let full_proofs = MAX_EXPORT_OBJECTS / MAX_ARCHIVE_OBJECTS_PER_PROOF;
    let remainder = (MAX_EXPORT_OBJECTS % MAX_ARCHIVE_OBJECTS_PER_PROOF) + 1;
    let proof_entries: Vec<Value> = (0..full_proofs)
        .map(|_| MAX_ARCHIVE_OBJECTS_PER_PROOF)
        .chain(std::iter::once(remainder))
        .enumerate()
        .map(|(index, count)| export_proof_entry(0x41 + index as u8, index, count))
        .collect();
    let mut multi = inventory_message("export", Vec::new());
    multi["proofs"] = json!(proof_entries);
    let multi_ids: Vec<[u8; 48]> = (0..proof_entries.len())
        .map(|index| [0x41 + index as u8; 48])
        .collect();
    expect_shape(
        parse_inventory_contract(
            serde_json::to_vec(&multi).unwrap().as_slice(),
            &PortableInventoryExpectation {
                scope: &scope,
                purpose: PortableInventoryPurpose::Export,
                inventory_revision: 12,
                proof_ids: &multi_ids,
            },
        ),
        "export inventory exceeds fixture budget",
    );

    let mut non_array_objects = inventory_message("export", Vec::new());
    non_array_objects["proofs"][0]["objects"] = json!("not-an-array");
    expect_shape(
        parse_inventory_contract(
            serde_json::to_vec(&non_array_objects).unwrap().as_slice(),
            &expected,
        ),
        "missing array field objects",
    );
}

fn review_message() -> Value {
    json!({
        "schema": REVIEW_CONTRACT_SCHEMA,
        "scope": scope_json(),
        "outcome": outcome_json(),
        "subject": {
            "subjectIdHex": "a1b2",
            "kind": "accepted-proof",
            "proofDigestHex": hex48(0x51),
            "reportDigestHex": null,
            "publicationHeadHex": hex48(0x52),
            "policy": policy_json(),
            "gitMapping": {
                "refHex": hex::encode(b"refs/heads/main"),
                "commitHex": hex::encode([0x53; 20]),
                "treeHex": hex::encode([0x54; 20]),
                "mappingDigestHex": hex48(0x55),
            },
            "state": "reviewed",
            "reviewRevision": 2,
            "assigneeHex": null,
            "firstException": null,
        },
        "events": [
            {
                "action": "claim",
                "actorHex": "aa",
                "assigneeHex": "bb",
                "revision": 1,
                "serviceTimeMs": 100,
            },
            {
                "action": "reviewed",
                "actorHex": "bb",
                "assigneeHex": null,
                "revision": 2,
                "serviceTimeMs": 200,
            }
        ],
    })
}

#[test]
fn portable_review_contract_accepts_attributed_event_history() {
    let scope = scope();
    let policy = policy_pin();
    let parsed = parse_review_contract(
        serde_json::to_vec(&review_message()).unwrap().as_slice(),
        &PortableReviewExpectation {
            scope: &scope,
            subject_id: &[0xa1, 0xb2],
            policy: &policy,
        },
    )
    .expect("valid review contract");
    assert_eq!(parsed.events.len(), 2);
    assert_eq!(parsed.subject.review_revision, 2);
}

#[test]
fn portable_review_contract_rejects_success_shaped_refusal_and_revision_reorder() {
    let scope = scope();
    let policy = policy_pin();
    let expected = PortableReviewExpectation {
        scope: &scope,
        subject_id: &[0xa1, 0xb2],
        policy: &policy,
    };

    let mut refusal = review_message();
    refusal["subject"]["kind"] = json!("refusal-report");
    refusal["subject"]["reportDigestHex"] = json!(hex48(0x56));
    expect_shape(
        parse_review_contract(serde_json::to_vec(&refusal).unwrap().as_slice(), &expected),
        "success-shaped proof digest",
    );

    let mut reordered = review_message();
    reordered["events"].as_array_mut().unwrap().swap(0, 1);
    expect_shape(
        parse_review_contract(
            serde_json::to_vec(&reordered).unwrap().as_slice(),
            &expected,
        ),
        "not strictly increasing",
    );
}

#[test]
fn portable_contracts_reject_unknown_outcomes_and_unlabeled_reports() {
    let scope = scope();
    let policy = policy_pin();
    let predecessor = [0x13; 48];
    let mut bad_token = policy_message();
    bad_token["outcome"]["token"] = json!("local-accepted");
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&bad_token).unwrap().as_slice(),
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "unsupported hosted outcome token",
    );

    let mut bad_success = policy_message();
    bad_success["outcome"]["nextAction"] = json!("reconcile");
    expect_shape(
        parse_policy_contract(
            serde_json::to_vec(&bad_success).unwrap().as_slice(),
            &policy_expectation(&scope, &policy, &predecessor),
        ),
        "success-shaped hosted outcome",
    );

    let proof_ids = [[0x41; 48]];
    let mut inventory = inventory_message("export", inventory_entries());
    inventory["reports"] = json!([descriptor("reports/refusal.json", "proof", 0x57, 96,)]);
    expect_shape(
        parse_inventory_contract(
            serde_json::to_vec(&inventory).unwrap().as_slice(),
            &PortableInventoryExpectation {
                scope: &scope,
                purpose: PortableInventoryPurpose::Export,
                inventory_revision: 12,
                proof_ids: &proof_ids,
            },
        ),
        "report object has wrong kind",
    );
}

#[test]
fn portable_inventory_object_bytes_must_match_length_digest_and_proof_format() {
    let descriptor = parse_inventory_contract(
        serde_json::to_vec(&inventory_message("export", inventory_entries()))
            .unwrap()
            .as_slice(),
        &PortableInventoryExpectation {
            scope: &scope(),
            purpose: PortableInventoryPurpose::Export,
            inventory_revision: 12,
            proof_ids: &[[0x41; 48]],
        },
    )
    .expect("inventory")
    .proofs
    .remove(0)
    .objects
    .remove(0);
    let dependency_bytes = [0x43; 64];
    // The fixture descriptor uses a repeated-byte digest placeholder. Construct
    // a matching descriptor for validation rather than treating that synthetic
    // digest as real evidence.
    let mut exact = descriptor.clone();
    exact.sha384 = sha384(&dependency_bytes);
    validate_portable_object_bytes(&dependency_bytes, &exact).expect("exact dependency object");
    expect_shape(
        validate_portable_object_bytes(&dependency_bytes[..63], &exact),
        "byte length does not match",
    );
    let mut wrong = exact.clone();
    wrong.sha384[0] ^= 1;
    expect_shape(
        validate_portable_object_bytes(&dependency_bytes, &wrong),
        "digest does not match",
    );

    let proof_id = sha384(POSITIVE_PROOF);
    let mut proof_descriptor = exact;
    proof_descriptor.kind = PortableObjectKind::Proof;
    proof_descriptor.byte_length = POSITIVE_PROOF.len() as u64;
    proof_descriptor.sha384 = proof_id;
    validate_portable_object_bytes(POSITIVE_PROOF, &proof_descriptor)
        .expect("canonical proof object");
    expect_shape(
        validate_portable_object_bytes(br#"{"schema":"not-proof"}"#, &proof_descriptor),
        "byte length does not match",
    );
}

#[test]
fn proof_artifact_validation_accepts_canonical_fixture_and_rejects_json_and_wrong_pins() {
    let proof_id = sha384(POSITIVE_PROOF);
    let proof_digest = decode_proof(POSITIVE_PROOF)
        .expect("fixture decodes")
        .transport_digest;
    let artifact = validate_proof_artifact(POSITIVE_PROOF, &proof_id, &proof_digest)
        .expect("canonical proof artifact validates structurally");
    assert_eq!(artifact.byte_length, POSITIVE_PROOF.len() as u64);

    expect_shape(
        validate_proof_artifact(
            br#"{"schema":"pqvcs/proof-create-result/v1"}"#,
            &proof_id,
            &proof_digest,
        ),
        "JSON projection presented as canonical proof bytes",
    );

    let mut wrong_id = proof_id;
    wrong_id[0] ^= 1;
    expect_shape(
        validate_proof_artifact(POSITIVE_PROOF, &wrong_id, &proof_digest),
        "proof content ID pin mismatch",
    );

    let mut wrong_digest = proof_digest;
    wrong_digest[0] ^= 1;
    expect_shape(
        validate_proof_artifact(POSITIVE_PROOF, &proof_id, &wrong_digest),
        "proof transport digest pin mismatch",
    );
}
