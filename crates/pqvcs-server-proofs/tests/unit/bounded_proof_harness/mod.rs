use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_proofs::proof_preimage::NativeHasher;

use aws_lc_rs::digest;
use pqvcs_server_proofs::bounded_proof_harness::{
    allocation_ceiling, check_accepted_canonical, check_allocator_observation,
    check_consistency_candidate, check_generated_canonical, check_inclusion_candidate,
    compile_harness_publication, consistency_oracle, full_tile_bytes, inclusion_oracle,
    merkle_root_oracle, try_check_accepted_canonical, try_check_generated_canonical,
    validate_full_tile, verify_consistency_oracle, verify_inclusion_oracle, AllocatorObservation,
    ArtifactRef, ConsistencyCandidate, ConsistencyProofInput, CounterexampleWitness,
    HarnessErrorKind, HarnessLimits, InclusionCandidate, InclusionProofInput, OracleCaseResult,
    OracleKind, OracleOutcome, RandomizedRunOutcome, RandomizedRunSummary, ToolLimit, ToolPin,
    HARNESS_SCHEMA_VERSION, MAX_RFC9162_PROOF_NODES, MERKLE_TILE_HASHES, SHA384_FULL_TILE_BYTES,
};
use std::cell::Cell;

// Feature: m4-server-core, Property AT-13: bounded canonical/allocator and Merkle proof oracles

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

fn limits() -> HarnessLimits {
    HarnessLimits {
        max_input_bytes: 4096,
        max_tree_leaves: 1024,
        max_proof_nodes: MAX_RFC9162_PROOF_NODES,
        max_cases: 128,
        max_artifact_bytes: 8192,
    }
}

fn toy_encode(value: &(u8, u8)) -> Vec<u8> {
    vec![value.0, value.1]
}

fn toy_decode(bytes: &[u8]) -> Result<(u8, u8), ()> {
    if bytes.len() == 2 && bytes[1] == bytes[0].wrapping_add(1) {
        Ok((bytes[0], bytes[1]))
    } else {
        Err(())
    }
}

fn hx(text: &str) -> Vec<u8> {
    fn nib(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("test hex"),
        }
    }
    text.bytes()
        .collect::<Vec<_>>()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (nib(pair[0]) << 4) | nib(pair[1]))
        .collect()
}

fn rfc_leaves() -> Vec<Vec<u8>> {
    [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
    .map(hx)
    .to_vec()
}

const SHA384_ROOTS: [&str; 9] = [
    "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
    "bec021b4f368e3069134e012c2b4307083d3a9bdd206e24e5f0d86e13d6636655933ec2b413465966817a9c208a11717",
    "5bb2dee9ef43a04695b39c303c106cc141565429a097c1793525825b82cdef9ff4f3cb67da868ddcc20411a85e5525d7",
    "6a69cc480a1d4f96600393b8d3ba0e503cb488435965a32b0133d11c465eec1d5bbad445fd6915b3ac1b8c23fd9e1c33",
    "51f9757afca003d6be8454b50d7d9e44209a0773fa022d7379c7bd798b1e58dae5168ede626e12a83f0b5484e5c746ce",
    "a97ac554f2d839c05566be7d293503dfe1bb12a47c2378b03dfb8495a95425ea437bf38ffe5b42d507c7c40199b34d66",
    "df1b234d4105514bde376a294611508313ef22d666afa6cd9b6bc79f0604044d030f62deabd7b40a0824c9f2398b5436",
    "8c3f9fd7308fd8a7648b5da0dba10b94de407420cfe6ff90f8ac2a59d3c9ee889ae151c658e31d2d1ccc48aadfd2fdc3",
    "1fc2b412be4add13f7de40d0c93669aa599a1175598af58e6b19b176ea1786939216fb5db99df5a084cf2c9ac60c5f5f",
];

fn leaf_hash_for_test(leaf: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(1 + leaf.len());
    input.push(0x00);
    input.extend_from_slice(leaf);
    TestHasher.hash(HashAlg::Sha384, &input).unwrap()
}

fn tool() -> ToolPin {
    ToolPin {
        id: "oracle-tool".to_string(),
        implementation: "pqvcs-server-core/test-harness".to_string(),
        version: "1.0.0".to_string(),
        implementation_pin: "a".repeat(64),
    }
}

fn tool_limit() -> ToolLimit {
    ToolLimit {
        tool_id: "oracle-tool".to_string(),
        oracle: OracleKind::CanonicalInjectivity,
        limits: limits(),
    }
}

fn positive_case() -> OracleCaseResult {
    OracleCaseResult {
        case_id: "canonical-positive".to_string(),
        tool_id: "oracle-tool".to_string(),
        oracle: OracleKind::CanonicalInjectivity,
        outcome: OracleOutcome::PositivePass,
        expected_error: None,
    }
}

fn witness() -> CounterexampleWitness {
    CounterexampleWitness {
        witness_id: "cex-1".to_string(),
        oracle: OracleKind::CanonicalInjectivity,
        artifact: ArtifactRef {
            artifact: "witnesses/canonical-cex.bin".to_string(),
            sha256: "b".repeat(64),
            bytes: 32,
        },
        minimized: true,
        expected_error: HarnessErrorKind::ReencodeMismatch,
    }
}

fn failed_run() -> RandomizedRunSummary {
    RandomizedRunSummary {
        run_id: "run-1".to_string(),
        tool_id: "oracle-tool".to_string(),
        oracle: OracleKind::CanonicalInjectivity,
        seed: 42,
        cases: 100,
        completed_cases: 17,
        outcome: RandomizedRunOutcome::CounterexampleFound,
        counterexample: Some("cex-1".to_string()),
    }
}

mod part1;
