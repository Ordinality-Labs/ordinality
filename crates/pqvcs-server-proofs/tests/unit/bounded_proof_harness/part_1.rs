use super::*;

#[test]
fn at13_canonical_injectivity_oracle_accepts_generated_and_accepted_positive_cases() {
    let report =
        check_generated_canonical(&(7, 8), &limits(), toy_encode, toy_encode, toy_decode).unwrap();
    assert_eq!(report.input_bytes, 2);
    let accepted =
        check_accepted_canonical(&[7, 8], &limits(), toy_decode, toy_encode, toy_encode).unwrap();
    assert_eq!(accepted.input_bytes, 2);
}

#[test]
fn at13_canonical_injectivity_oracle_rejects_production_reference_mismatch() {
    let bad_reference = |value: &(u8, u8)| {
        let mut out = toy_encode(value);
        out.push(0);
        out
    };
    let error =
        check_generated_canonical(&(7, 8), &limits(), toy_encode, bad_reference, toy_decode)
            .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ProductionReferenceMismatch);
    assert_eq!(error.oracle, Some(OracleKind::CanonicalInjectivity));
}

#[test]
fn at13_fallible_canonical_encoders_report_each_failure_stage() {
    let production_error = try_check_generated_canonical(
        &(7, 8),
        &limits(),
        |_value| Err::<Vec<u8>, _>("production"),
        |value| Ok::<_, &str>(toy_encode(value)),
        toy_decode,
    )
    .unwrap_err();
    assert_eq!(production_error.kind, HarnessErrorKind::EncoderFailed);
    assert_eq!(production_error.field, "production.encode");

    let reference_error = try_check_generated_canonical(
        &(7, 8),
        &limits(),
        |value| Ok::<_, &str>(toy_encode(value)),
        |_value| Err::<Vec<u8>, _>("reference"),
        toy_decode,
    )
    .unwrap_err();
    assert_eq!(reference_error.kind, HarnessErrorKind::EncoderFailed);
    assert_eq!(reference_error.field, "reference.encode");

    let calls = Cell::new(0);
    let reencode_error = try_check_generated_canonical(
        &(7, 8),
        &limits(),
        |value| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok::<_, &str>(toy_encode(value))
            } else {
                Err("reencode")
            }
        },
        |value| Ok::<_, &str>(toy_encode(value)),
        toy_decode,
    )
    .unwrap_err();
    assert_eq!(reencode_error.kind, HarnessErrorKind::EncoderFailed);
    assert_eq!(reencode_error.field, "encode(decode)");

    let accepted_error = try_check_accepted_canonical(
        &[7, 8],
        &limits(),
        toy_decode,
        |_value| Err::<Vec<u8>, _>("production"),
        |value| Ok::<_, &str>(toy_encode(value)),
    )
    .unwrap_err();
    assert_eq!(accepted_error.kind, HarnessErrorKind::EncoderFailed);
}

#[test]
fn at13_canonical_injectivity_oracle_rejects_decode_and_reencode_mutants() {
    let wrong_decode = |_bytes: &[u8]| -> Result<(u8, u8), ()> { Ok((8, 9)) };
    let error = check_generated_canonical(&(7, 8), &limits(), toy_encode, toy_encode, wrong_decode)
        .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::DecodeRecordMismatch);

    let calls = Cell::new(0);
    let mutating_encode = |value: &(u8, u8)| {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            toy_encode(value)
        } else {
            vec![value.0, value.1, 0]
        }
    };
    let error =
        check_generated_canonical(&(7, 8), &limits(), mutating_encode, toy_encode, toy_decode)
            .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ReencodeMismatch);

    let accepted_error =
        check_accepted_canonical(&[7, 7], &limits(), toy_decode, toy_encode, toy_encode)
            .unwrap_err();
    assert_eq!(accepted_error.kind, HarnessErrorKind::DecodeFailed);
}

#[test]
fn at13_accepted_bytes_must_reencode_byte_exactly() {
    let noncanonical_encode = |value: &(u8, u8)| {
        let mut out = toy_encode(value);
        out.push(0);
        out
    };
    let error = check_accepted_canonical(
        &[7, 8],
        &limits(),
        toy_decode,
        noncanonical_encode,
        noncanonical_encode,
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ReencodeMismatch);
}

#[test]
fn at13_allocator_oracle_enforces_eight_times_input_bound() {
    let ok = AllocatorObservation {
        input_bytes: 8,
        peak_allocated_bytes: 64,
        panicked: false,
    };
    check_allocator_observation(&ok, &limits()).unwrap();
    let over = AllocatorObservation {
        peak_allocated_bytes: 65,
        ..ok
    };
    let error = check_allocator_observation(&over, &limits()).unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::AllocationLimitExceeded);
    let zero = AllocatorObservation {
        input_bytes: 0,
        peak_allocated_bytes: 0,
        panicked: false,
    };
    check_allocator_observation(&zero, &limits()).unwrap();
    let zero_over = AllocatorObservation {
        peak_allocated_bytes: 1,
        ..zero
    };
    assert_eq!(
        check_allocator_observation(&zero_over, &limits())
            .unwrap_err()
            .kind,
        HarnessErrorKind::AllocationLimitExceeded
    );
}

#[test]
fn at13_allocator_oracle_reports_panics_and_tool_limits() {
    let panic = AllocatorObservation {
        input_bytes: 8,
        peak_allocated_bytes: 0,
        panicked: true,
    };
    assert_eq!(
        check_allocator_observation(&panic, &limits())
            .unwrap_err()
            .kind,
        HarnessErrorKind::PanicObserved
    );
    let too_large = AllocatorObservation {
        input_bytes: 4097,
        peak_allocated_bytes: 0,
        panicked: false,
    };
    assert_eq!(
        check_allocator_observation(&too_large, &limits())
            .unwrap_err()
            .kind,
        HarnessErrorKind::ToolLimitExceeded
    );
    assert_eq!(allocation_ceiling(u64::MAX), None);
}

#[test]
fn at13_merkle_oracle_roots_match_independent_sha384_vectors() {
    let leaves = rfc_leaves();
    for (size, root) in SHA384_ROOTS.iter().enumerate() {
        assert_eq!(
            merkle_root_oracle(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                size as u64,
                &limits()
            )
            .unwrap(),
            hx(root),
            "size {size}"
        );
    }
}

#[test]
fn at13_merkle_inventory_bounds_cover_unused_suffix_leaves() {
    let mut leaves = rfc_leaves();
    leaves.push(vec![0; 4097]);
    let error =
        merkle_root_oracle(&TestHasher, HashAlg::Sha384, &leaves, 1, &limits()).unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
    assert_eq!(error.field, "leaf");
}

#[test]
fn at13_merkle_inclusion_oracle_generates_and_verifies_paths() {
    let leaves = rfc_leaves();
    for size in 1..=8u64 {
        for index in 0..size {
            let oracle = inclusion_oracle(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                index,
                size,
                &limits(),
            )
            .unwrap();
            let leaf_index = usize::try_from(index).unwrap();
            let leaf_hash = leaf_hash_for_test(&leaves[leaf_index]);
            verify_inclusion_oracle(
                &TestHasher,
                HashAlg::Sha384,
                InclusionProofInput {
                    leaf_hash: &leaf_hash,
                    index,
                    size,
                    proof: &oracle.proof,
                    root: &oracle.root,
                },
                &limits(),
            )
            .unwrap();
            check_inclusion_candidate(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                index,
                size,
                InclusionCandidate {
                    proof: &oracle.proof,
                    root: &oracle.root,
                },
                &limits(),
            )
            .unwrap();
        }
    }
}

#[test]
fn at13_merkle_consistency_oracle_generates_and_verifies_paths() {
    let leaves = rfc_leaves();
    for new_size in 1..=8u64 {
        for old_size in 1..=new_size {
            let oracle = consistency_oracle(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                old_size,
                new_size,
                &limits(),
            )
            .unwrap();
            verify_consistency_oracle(
                &TestHasher,
                HashAlg::Sha384,
                ConsistencyProofInput {
                    old_size,
                    new_size,
                    old_root: &oracle.old_root,
                    new_root: &oracle.new_root,
                    proof: &oracle.proof,
                },
                &limits(),
            )
            .unwrap();
            if new_size > 1 {
                let mut narrow = limits();
                narrow.max_tree_leaves = new_size - 1;
                assert_eq!(
                    verify_consistency_oracle(
                        &TestHasher,
                        HashAlg::Sha384,
                        ConsistencyProofInput {
                            old_size,
                            new_size,
                            old_root: &oracle.old_root,
                            new_root: &oracle.new_root,
                            proof: &oracle.proof,
                        },
                        &narrow,
                    )
                    .unwrap_err()
                    .kind,
                    HarnessErrorKind::ToolLimitExceeded
                );
            }
            check_consistency_candidate(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                old_size,
                new_size,
                ConsistencyCandidate {
                    proof: &oracle.proof,
                    old_root: &oracle.old_root,
                    new_root: &oracle.new_root,
                },
                &limits(),
            )
            .unwrap();
        }
    }
}

#[test]
fn at13_merkle_oracle_rejects_wrong_index_root_and_path_length() {
    let leaves = rfc_leaves();
    let oracle = inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 3, 7, &limits()).unwrap();
    let leaf_hash = leaf_hash_for_test(&leaves[3]);
    let input = InclusionProofInput {
        leaf_hash: &leaf_hash,
        index: 3,
        size: 7,
        proof: &oracle.proof,
        root: &oracle.root,
    };
    verify_inclusion_oracle(&TestHasher, HashAlg::Sha384, input, &limits()).unwrap();
    let mut narrow = limits();
    narrow.max_tree_leaves = 6;
    assert_eq!(
        verify_inclusion_oracle(&TestHasher, HashAlg::Sha384, input, &narrow)
            .unwrap_err()
            .kind,
        HarnessErrorKind::ToolLimitExceeded
    );
    assert_eq!(
        verify_inclusion_oracle(
            &TestHasher,
            HashAlg::Sha384,
            InclusionProofInput { index: 7, ..input },
            &limits(),
        )
        .unwrap_err()
        .kind,
        HarnessErrorKind::IndexOutOfRange
    );
    assert_eq!(
        verify_inclusion_oracle(
            &TestHasher,
            HashAlg::Sha384,
            InclusionProofInput {
                proof: &oracle.proof[..1],
                ..input
            },
            &limits(),
        )
        .unwrap_err()
        .kind,
        HarnessErrorKind::WrongProofLength
    );
    let mut wrong_root = oracle.root.clone();
    wrong_root[0] ^= 1;
    assert_eq!(
        verify_inclusion_oracle(
            &TestHasher,
            HashAlg::Sha384,
            InclusionProofInput {
                root: &wrong_root,
                ..input
            },
            &limits(),
        )
        .unwrap_err()
        .kind,
        HarnessErrorKind::RootMismatch
    );
    assert_eq!(
        inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 7, 7, &limits())
            .unwrap_err()
            .kind,
        HarnessErrorKind::IndexOutOfRange
    );
}

#[test]
fn at13_merkle_candidate_mismatch_is_reported_separately() {
    let leaves = rfc_leaves();
    let oracle = inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 2, 5, &limits()).unwrap();
    let mut wrong_path = oracle.proof.clone();
    wrong_path.reverse();
    assert_eq!(
        check_inclusion_candidate(
            &TestHasher,
            HashAlg::Sha384,
            &leaves,
            2,
            5,
            InclusionCandidate {
                proof: &wrong_path,
                root: &oracle.root,
            },
            &limits(),
        )
        .unwrap_err()
        .kind,
        HarnessErrorKind::PathMismatch
    );
}

#[test]
fn at13_merkle_tile_geometry_binds_256_hash_sha384_tile() {
    assert_eq!(full_tile_bytes(HashAlg::Sha384), SHA384_FULL_TILE_BYTES);
    validate_full_tile(HashAlg::Sha384, MERKLE_TILE_HASHES, SHA384_FULL_TILE_BYTES).unwrap();
    assert_eq!(
        validate_full_tile(
            HashAlg::Sha384,
            MERKLE_TILE_HASHES,
            SHA384_FULL_TILE_BYTES - 48
        )
        .unwrap_err()
        .kind,
        HarnessErrorKind::Malformed
    );
    assert_eq!(
        validate_full_tile(HashAlg::Sha384, 255, SHA384_FULL_TILE_BYTES)
            .unwrap_err()
            .kind,
        HarnessErrorKind::InvalidValue
    );
}

#[test]
fn at13_publication_separates_limits_counterexamples_and_randomized_runs() {
    let publication = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[witness()],
        &[failed_run()],
    )
    .unwrap();
    assert_eq!(publication.schema_version(), HARNESS_SCHEMA_VERSION);
    assert_eq!(publication.tool_count(), 1);
    assert_eq!(publication.limit_count(), 1);
    assert_eq!(publication.oracle_case_count(), 1);
    assert_eq!(publication.counterexample_count(), 1);
    assert_eq!(publication.tool("oracle-tool"), Some(&tool()));
    assert_eq!(
        publication.limit("oracle-tool", OracleKind::CanonicalInjectivity),
        Some(&limits())
    );
    assert_eq!(publication.tools().count(), 1);
    assert_eq!(publication.limits().count(), 1);
    assert_eq!(publication.oracle_cases().count(), 1);
    assert_eq!(publication.counterexamples().count(), 1);
    assert_eq!(publication.randomized_runs().count(), 1);
    assert_eq!(publication.randomized_run_count(), 1);
    assert!(publication.counterexample("cex-1").unwrap().minimized);
    assert_eq!(
        publication
            .randomized_run("run-1")
            .unwrap()
            .counterexample
            .as_deref(),
        Some("cex-1")
    );
}

#[test]
fn at13_publication_requires_matching_tool_limits() {
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[],
        &[positive_case()],
        &[],
        &[],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::Incomplete);
    assert_eq!(error.field, "case.toolLimit");
}

#[test]
fn at13_publication_validates_expected_refusals_and_counterexample_domains() {
    let allocation_limit = ToolLimit {
        oracle: OracleKind::BoundedAllocation,
        ..tool_limit()
    };
    let mut negative = OracleCaseResult {
        case_id: "allocator-negative".into(),
        oracle: OracleKind::BoundedAllocation,
        outcome: OracleOutcome::ExpectedRefusal,
        expected_error: Some(HarnessErrorKind::PathMismatch),
        ..positive_case()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit(), allocation_limit.clone()],
        &[positive_case(), negative.clone()],
        &[],
        &[],
    )
    .unwrap_err();
    assert_eq!(error.field, "case.expectedErrorOracle");

    negative.expected_error = Some(HarnessErrorKind::ToolLimitExceeded);
    compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit(), allocation_limit],
        &[positive_case(), negative],
        &[],
        &[],
    )
    .unwrap();

    let exhausted = CounterexampleWitness {
        expected_error: HarnessErrorKind::ToolLimitExceeded,
        ..witness()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[exhausted],
        &[failed_run()],
    )
    .unwrap_err();
    assert_eq!(error.field, "witness.expectedErrorOracle");
}

#[test]
fn at13_failed_randomized_run_needs_separate_counterexample() {
    let missing = RandomizedRunSummary {
        counterexample: None,
        ..failed_run()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[witness()],
        &[missing],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::Incomplete);
    assert_eq!(error.field, "run.counterexample");

    let passing_with_witness = RandomizedRunSummary {
        outcome: RandomizedRunOutcome::CompletedPass,
        completed_cases: 100,
        ..failed_run()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[witness()],
        &[passing_with_witness],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::InvalidValue);
}

#[test]
fn at13_publication_rejects_duplicates_or_orphans_and_wrong_schema() {
    assert_eq!(
        compile_harness_publication(
            "m4-bounded-proof-harness/v0",
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[],
            &[],
        )
        .unwrap_err()
        .field,
        "schemaVersion"
    );
    assert_eq!(
        compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool(), tool()],
            &[tool_limit()],
            &[positive_case()],
            &[],
            &[],
        )
        .unwrap_err()
        .field,
        "tool.duplicate"
    );
    let orphan_limit = ToolLimit {
        tool_id: "missing-tool".to_string(),
        ..tool_limit()
    };
    assert_eq!(
        compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[orphan_limit],
            &[positive_case()],
            &[],
            &[],
        )
        .unwrap_err()
        .field,
        "toolLimit.orphanTool"
    );
}

#[test]
fn at13_publication_enforces_case_and_artifact_limits() {
    let mut narrow = tool_limit();
    narrow.limits.max_cases = 1;
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[narrow],
        &[positive_case(), positive_case()],
        &[],
        &[],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);

    let mut mixed_limit = tool_limit();
    mixed_limit.limits.max_cases = 100;
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[mixed_limit.clone()],
        &[positive_case()],
        &[witness()],
        &[failed_run()],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
    mixed_limit.limits.max_cases = 101;
    compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[mixed_limit],
        &[positive_case()],
        &[witness()],
        &[failed_run()],
    )
    .unwrap();

    let mut narrow = tool_limit();
    narrow.limits.max_cases = 101;
    let two_runs = [
        RandomizedRunSummary {
            run_id: "run-a".into(),
            outcome: RandomizedRunOutcome::CompletedPass,
            completed_cases: 60,
            cases: 60,
            counterexample: None,
            ..failed_run()
        },
        RandomizedRunSummary {
            run_id: "run-b".into(),
            outcome: RandomizedRunOutcome::CompletedPass,
            completed_cases: 60,
            cases: 60,
            counterexample: None,
            ..failed_run()
        },
    ];
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[narrow],
        &[positive_case()],
        &[],
        &two_runs,
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);

    let orphan = CounterexampleWitness {
        artifact: ArtifactRef {
            artifact: "witnesses/orphan.bin".into(),
            sha256: "c".repeat(64),
            bytes: 9000,
        },
        witness_id: "orphan".into(),
        ..witness()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[orphan],
        &[],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::UnusedInput);
    assert_eq!(error.field, "witness.unreferenced");

    let impossible = CounterexampleWitness {
        oracle: OracleKind::BoundedAllocation,
        expected_error: HarnessErrorKind::PathMismatch,
        ..witness()
    };
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit()],
        &[positive_case()],
        &[impossible],
        &[],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::InvalidValue);

    let empty_artifact = CounterexampleWitness {
        artifact: ArtifactRef {
            artifact: "witnesses/empty.bin".into(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            bytes: 0,
        },
        oracle: OracleKind::BoundedAllocation,
        expected_error: HarnessErrorKind::PanicObserved,
        ..witness()
    };
    let allocation_limit = ToolLimit {
        oracle: OracleKind::BoundedAllocation,
        ..tool_limit()
    };
    let alloc_case = OracleCaseResult {
        case_id: "alloc-pass".into(),
        tool_id: "oracle-tool".into(),
        oracle: OracleKind::BoundedAllocation,
        outcome: OracleOutcome::PositivePass,
        expected_error: None,
    };
    let alloc_run = RandomizedRunSummary {
        run_id: "alloc-run".into(),
        tool_id: "oracle-tool".into(),
        oracle: OracleKind::BoundedAllocation,
        cases: 2,
        completed_cases: 1,
        outcome: RandomizedRunOutcome::CounterexampleFound,
        counterexample: Some("empty-cex".into()),
        ..failed_run()
    };
    let empty_witness = CounterexampleWitness {
        witness_id: "empty-cex".into(),
        ..empty_artifact
    };
    compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[tool_limit(), allocation_limit],
        &[positive_case(), alloc_case],
        &[empty_witness],
        &[alloc_run],
    )
    .unwrap();

    let mut small_artifact = tool_limit();
    small_artifact.limits.max_artifact_bytes = 16;
    let error = compile_harness_publication(
        HARNESS_SCHEMA_VERSION,
        &[tool()],
        &[small_artifact],
        &[positive_case()],
        &[witness()],
        &[failed_run()],
    )
    .unwrap_err();
    assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
}
