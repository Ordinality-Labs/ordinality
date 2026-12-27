use super::*;

#[test]
fn composed_pcc_binds_exact_retry_warrant_to_exact_retry_durability() {
    let (envelope, policy) = positive_typed_envelope();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome = MergeOutcome::Merged(
        pqvcs_server_ops_core::merge::MergedTree::new(Default::default()).unwrap(),
    );
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    if let Some(durability) = input.durability.as_mut() {
        durability.outcome = PccDurabilityOutcome::ExactRetry;
    }
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(error) = evaluation.verdict else {
        panic!("expected refusal");
    };
    assert_eq!(error.code, RefusalCode::PccDurabilityMismatch);

    let retry_warrant = PccWarrantDecision::ExactRetry {
        receipt: b"original-receipt".to_vec(),
    };
    input.warrant = Some(&retry_warrant);
    let evaluation = evaluate_pcc(&input);
    assert!(
        matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
        "{:?}",
        evaluation.verdict
    );
}

#[test]
fn positive_fixture_shape_round_trips_byte_exactly_and_accepts() {
    let bytes = positive_bytes();
    let decoded = decode(&bytes).unwrap();
    assert_eq!(encode(&decoded).unwrap(), bytes);
    match evaluate(&bytes) {
        ProofVerdict::Accepted(accepted) => {
            assert_eq!(
                accepted.digests.change_proof_envelope,
                decoded.transport_digest
            );
            assert_ne!(accepted.digests.proposal, [0; 48]);
            assert_ne!(accepted.digests.capsule, [0; 48]);
        }
        other => panic!("expected acceptance, got {other:?}"),
    }
}

#[test]
fn wave0_one_field_mutants_map_to_stable_refusals() {
    let cases = [
        (
            mutated_bytes(RecordKind::Repository, R_REPOSITORY_ID, patterned(0x71, 16)),
            RefusalCode::PccRepositoryMismatch,
            "repository.repositoryId",
            None,
        ),
        (
            mutated_bytes(RecordKind::Repository, R_PREVIOUS_REVISION, id48(0x72)),
            RefusalCode::PccStalePrevious,
            "repository.previous.revision",
            None,
        ),
        (
            mutated_bytes(RecordKind::Policy, POLICY_BYTES, b"policy:mutated".to_vec()),
            RefusalCode::PccPolicyMismatch,
            "policy.bytes",
            None,
        ),
        (
            {
                let mut envelope = positive_envelope();
                replace_list(
                    &mut envelope,
                    RecordKind::Warrant,
                    W_PATHS,
                    vec![b"docs/agent-note.md".to_vec(), b"src/other.rs".to_vec()],
                );
                encode(&envelope).unwrap()
            },
            RefusalCode::AcwScope,
            "warrant.paths",
            Some(b"src/main.rs".to_vec()),
        ),
        (
            mutated_bytes(RecordKind::Authorization, A_ACTION_TYPE, b"Review".to_vec()),
            RefusalCode::AcwActionMismatch,
            "authorization.action.actionType",
            None,
        ),
        (
            mutated_bytes(RecordKind::Integration, I_INTEGRATED_TREE, id48(0x73)),
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedTree",
            None,
        ),
        (
            mutated_bytes(RecordKind::Durability, D_APPEND_OPERATION_ID, id48(0x74)),
            RefusalCode::PccDurabilityMismatch,
            "durability.appendReceipt.operationId",
            None,
        ),
        (
            mutated_bytes(RecordKind::Publication, PUB_MAPPING_RECORD, id48(0x75)),
            RefusalCode::PccPublicationMismatch,
            "publication.mappingRecord",
            None,
        ),
        (
            {
                let mut capsule = record_bytes(&positive_envelope(), RecordKind::Capsule, C_BYTES);
                let last = capsule.len() - 1;
                capsule[last] ^= 1;
                mutated_bytes(RecordKind::Capsule, C_BYTES, capsule)
            },
            RefusalCode::PccCapsuleMismatch,
            "capsule.bytes",
            None,
        ),
    ];
    for (bytes, code, field, path) in cases {
        let error = refusal(&bytes);
        assert_eq!(error.code, code, "{}", code.as_str());
        assert_eq!(error.field, field);
        assert_eq!(error.path, path);
        assert_eq!(error.next_action(), code.next_action());
    }
}

#[test]
fn unknown_fields_refuse_before_semantics() {
    for (kind, expected) in [
        (RecordKind::Header, RefusalCode::PccUnknownField),
        (RecordKind::Proposal, RefusalCode::PccUnknownField),
        (RecordKind::Warrant, RefusalCode::AcwUnknownField),
    ] {
        let mut envelope = positive_envelope();
        let record = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == kind)
            .unwrap();
        record.fields.push(bytes(99, b"unexpected"));
        let error = refusal(&encode_unvalidated(&envelope.records));
        assert_eq!(error.code, expected);
    }
}

#[test]
fn noncanonical_field_and_path_order_refuse_before_semantics() {
    for (kind, expected) in [
        (RecordKind::Header, RefusalCode::PccNoncanonical),
        (RecordKind::Warrant, RefusalCode::AcwNoncanonical),
    ] {
        let mut envelope = positive_envelope();
        let record = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == kind)
            .unwrap();
        record.fields.swap(0, 1);
        let error = refusal(&encode_unvalidated(&envelope.records));
        assert_eq!(error.code, expected);
    }

    let mut envelope = positive_envelope();
    replace_list(
        &mut envelope,
        RecordKind::Proposal,
        P_PATHS,
        vec![b"src/main.rs".to_vec(), b"docs/agent-note.md".to_vec()],
    );
    let error = refusal(&encode_unvalidated(&envelope.records));
    assert_eq!(error.code, RefusalCode::PccNoncanonical);
}

#[test]
fn malformed_envelope_shapes_have_stable_structural_codes() {
    let positive = positive_bytes();

    let mut wrong_schema = positive.clone();
    wrong_schema[0] = b'{';
    assert_eq!(
        refusal(&wrong_schema).code,
        RefusalCode::PccSchemaUnsupported
    );

    let mut truncated = positive.clone();
    truncated.pop();
    assert_eq!(refusal(&truncated).code, RefusalCode::PccTruncated);

    let mut trailing = positive.clone();
    trailing.push(0);
    assert_eq!(refusal(&trailing).code, RefusalCode::PccTrailingBytes);

    let mut bad_digest = positive;
    let last = bad_digest.len() - 1;
    bad_digest[last] ^= 1;
    let error = refusal(&bad_digest);
    assert_eq!(error.code, RefusalCode::PccDigestMismatch);
    assert_eq!(error.field, "header.transportDigest");
}

#[test]
fn offline_bundle_reader_preserves_canonical_refusal_corpus() {
    use pqvcs_server_proofs_change::offline_bundle::{
        read_change_proof_bundle, OfflineBundleBudget, OfflineBundleError, SliceBundleBytes,
    };
    let mut cases = Vec::new();
    let mut reordered_records = positive_envelope();
    reordered_records.records.swap(1, 2);
    cases.push((
        reordered_records,
        RefusalCode::PccNoncanonical,
        "envelope.recordOrder",
    ));
    let mut duplicate_record = positive_envelope();
    duplicate_record.records[2] = duplicate_record.records[1].clone();
    cases.push((
        duplicate_record,
        RefusalCode::PccNoncanonical,
        "envelope.recordOrder",
    ));
    let mut unknown_field = positive_envelope();
    unknown_field.records[0].fields.push(bytes(99, b"unknown"));
    cases.push((unknown_field, RefusalCode::PccUnknownField, "header"));
    let mut reordered_fields = positive_envelope();
    reordered_fields.records[0].fields.swap(0, 1);
    cases.push((reordered_fields, RefusalCode::PccNoncanonical, "header"));
    let mut duplicate_field = positive_envelope();
    duplicate_field.records[0].fields[1] = duplicate_field.records[0].fields[0].clone();
    cases.push((duplicate_field, RefusalCode::PccNoncanonical, "header"));
    for paths in [
        vec![b"src/z.rs".to_vec(), b"src/a.rs".to_vec()],
        vec![b"src/a.rs".to_vec(), b"src/a.rs".to_vec()],
        vec![b"../escape".to_vec()],
        vec![br"src\host.rs".to_vec()],
    ] {
        let mut envelope = positive_envelope();
        replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, paths);
        cases.push((envelope, RefusalCode::PccNoncanonical, "proposal.paths"));
    }
    for (envelope, code, field) in cases {
        let encoded = encode_unvalidated(&envelope.records);
        let mut source = SliceBundleBytes::new(&encoded);
        let error = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
            .expect_err(field);
        assert!(matches!(error, OfflineBundleError::Proof(refusal)
            if refusal.code == code && refusal.field == field));
    }
}

#[test]
fn offline_bundle_reader_does_not_trust_or_evaluate_producer_acceptance() {
    use pqvcs_server_proofs_change::offline_bundle::{
        read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
    };
    let mut envelope = positive_envelope();
    replace_bool(&mut envelope, RecordKind::Result, 1, false);
    let bytes = encode(&envelope).unwrap();
    let mut source = SliceBundleBytes::new(&bytes);
    let index = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .expect("canonical evidence remains readable without store or policy lookup");
    assert_eq!(index.envelope, decode(&bytes).unwrap());
    assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
}

#[test]
fn resource_limits_are_enforced_before_allocation() {
    let mut envelope = positive_envelope();
    let exact_paths = (0..PCC_MAX_PATHS)
        .map(|index| format!("p/{index:04x}").into_bytes())
        .collect::<Vec<_>>();
    replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, exact_paths);
    assert!(encode(&envelope).is_ok());
    let paths = (0..=PCC_MAX_PATHS)
        .map(|index| format!("p/{index:04x}").into_bytes())
        .collect::<Vec<_>>();
    replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, paths);
    assert_eq!(
        encode(&envelope).unwrap_err().code,
        RefusalCode::PccResourceLimit
    );

    let mut envelope = positive_envelope();
    let exact_objects = (0..PCC_MAX_OBJECTS)
        .map(|index| {
            let mut object = vec![0; 48];
            object[..8].copy_from_slice(&(index as u64).to_be_bytes());
            object
        })
        .collect::<Vec<_>>();
    replace_list(
        &mut envelope,
        RecordKind::Proposal,
        P_INPUT_OBJECTS,
        exact_objects,
    );
    assert!(encode(&envelope).is_ok());
    let objects = (0..=PCC_MAX_OBJECTS)
        .map(|index| {
            let mut object = vec![0; 48];
            object[..8].copy_from_slice(&(index as u64).to_be_bytes());
            object
        })
        .collect::<Vec<_>>();
    replace_list(
        &mut envelope,
        RecordKind::Proposal,
        P_INPUT_OBJECTS,
        objects,
    );
    assert_eq!(
        encode(&envelope).unwrap_err().code,
        RefusalCode::PccResourceLimit
    );
}

#[test]
fn missing_capsule_evidence_is_incomplete_never_accepted() {
    let positive = positive_envelope();
    let domain = record_bytes(&positive, RecordKind::Repository, 1);
    let repository = record_bytes(&positive, RecordKind::Repository, R_REPOSITORY_ID);
    let change = record_bytes(&positive, RecordKind::Proposal, P_CHANGE_ID);
    let tree = record_bytes(&positive, RecordKind::Integration, I_INTEGRATED_TREE);
    let (capsule, _, _) = capsule_parts(&domain, &repository, &change, &tree, Some(8));
    let mut envelope = positive_envelope();
    replace_bytes(&mut envelope, RecordKind::Capsule, C_BYTES, capsule.clone());
    replace_bytes(
        &mut envelope,
        RecordKind::Capsule,
        C_CAPSULE_DIGEST,
        sha384(&capsule).to_vec(),
    );
    let encoded = encode(&envelope).unwrap();
    match evaluate(&encoded) {
        ProofVerdict::Incomplete(incomplete) => {
            assert!(incomplete
                .missing
                .contains(&MissingDependency::CapsuleSection(8)));
        }
        other => panic!("expected incomplete proof, got {other:?}"),
    }
}

#[test]
fn result_record_cannot_upgrade_a_refusal() {
    let bytes = mutated_bytes(RecordKind::Integration, I_INTEGRATED_TREE, id48(0x76));
    let error = refusal(&bytes);
    assert_eq!(error.code, RefusalCode::PccIntegrationMismatch);
    let decoded = decode(&bytes).unwrap();
    assert_eq!(
        record_field(&decoded, RecordKind::Result).unwrap().bool(1),
        Some(true)
    );
    assert_eq!(
        record_field(&decoded, RecordKind::Result).unwrap().bytes(2),
        Some(b"OK".as_slice())
    );
}

#[test]
fn warrant_time_window_uses_caller_supplied_time() {
    let bytes = positive_bytes();
    assert!(matches!(
        evaluate_at(&bytes, Some(100)),
        ProofVerdict::Accepted(_)
    ));
    assert!(matches!(
        evaluate_at(&bytes, Some(200)),
        ProofVerdict::Accepted(_)
    ));
    assert_eq!(
        match evaluate_at(&bytes, Some(99)) {
            ProofVerdict::Refused(error) => error.code,
            other => panic!("expected refusal, got {other:?}"),
        },
        RefusalCode::AcwNotYetValid
    );
    assert_eq!(
        match evaluate_at(&bytes, Some(201)) {
            ProofVerdict::Refused(error) => error.code,
            other => panic!("expected refusal, got {other:?}"),
        },
        RefusalCode::AcwExpired
    );
}

#[test]
fn unavailable_objects_are_typed_missing_dependencies() {
    let envelope = positive_envelope();
    let input = record_field(&envelope, RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_INPUT_OBJECTS)
        .unwrap()
        .to_vec();
    let output = record_field(&envelope, RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_OUTPUT_OBJECTS)
        .unwrap()
        .to_vec();
    assert!(!input.is_empty() && !output.is_empty());
    assert!(input.iter().all(|object| object.len() == 48));
    let missing = missing_dependencies(&envelope, &BTreeSet::new());
    assert!(missing.iter().any(|dependency| matches!(
        dependency,
        MissingDependency::Object {
            field: "proposal.inputObjectIds",
            ..
        }
    )));
    assert!(missing.iter().any(|dependency| matches!(
        dependency,
        MissingDependency::Object {
            field: "proposal.outputObjectIds",
            ..
        }
    )));

    let available = input
        .iter()
        .chain(&output)
        .cloned()
        .collect::<BTreeSet<_>>();
    assert!(missing_dependencies(&envelope, &available).is_empty());
}

#[test]
fn refusal_inventory_has_stable_spellings_and_actions() {
    assert_eq!(RefusalCode::ALL.len(), 61);
    let mut seen = BTreeSet::new();
    for code in RefusalCode::ALL {
        assert!(seen.insert(code.as_str()), "duplicate {}", code.as_str());
        assert!(code.as_str().starts_with("ERR_PCC_") || code.as_str().starts_with("ERR_ACW_"));
        assert!(!code.next_action().is_empty());
    }
    assert_eq!(
        RefusalCode::PccUnknownField.as_str(),
        "ERR_PCC_UNKNOWN_FIELD"
    );
    assert_eq!(
        RefusalCode::PccUnknownField.next_action(),
        "remove-unknown-field"
    );
    assert_eq!(RefusalCode::AcwScope.as_str(), "ERR_ACW_SCOPE");
    assert_eq!(
        RefusalCode::AcwScope.next_action(),
        "narrow-change-or-reissue"
    );
    assert_eq!(
        RefusalCode::PccCapsuleMismatch.next_action(),
        "rebind-capsule"
    );
}

#[test]
fn sha512_capsule_objects_are_refused_by_verifier_and_archive_closure() {
    let mut envelope = positive_envelope();
    let domain = record_bytes(&envelope, RecordKind::Repository, 1);
    let repo = record_bytes(&envelope, RecordKind::Repository, R_REPOSITORY_ID);
    let sha512_id = |fill: u8| TypedId {
        alg: HashAlg::Sha512,
        digest: patterned(fill, 64),
    };

    // 1. Mixed sha384 subject/result with a sha512 manifest object fails capsule decoding.
    let mut mixed_manifest = Vec::new();
    put_u64(&mut mixed_manifest, 1);
    put_b(&mut mixed_manifest, &domain).unwrap();
    put_b(&mut mixed_manifest, &repo).unwrap();
    put_id(
        &mut mixed_manifest,
        &typed_id(record_bytes(&envelope, RecordKind::Proposal, P_CHANGE_ID)),
    )
    .unwrap();
    put_id(
        &mut mixed_manifest,
        &typed_id(record_bytes(
            &envelope,
            RecordKind::Integration,
            I_INTEGRATED_TREE,
        )),
    )
    .unwrap();
    put_u64(&mut mixed_manifest, 41);
    put_u64(&mut mixed_manifest, 6);
    put_n(&mut mixed_manifest, 1).unwrap();
    put_id(&mut mixed_manifest, &sha512_id(0x71)).unwrap();
    put_n(&mut mixed_manifest, 1).unwrap();
    put_id(&mut mixed_manifest, &typed_id(id48(0x62))).unwrap();
    let mixed_hash = sha384(&mixed_manifest);
    let mut mixed_capsule = Vec::new();
    mixed_capsule.extend_from_slice(pqvcs_wire::capsule::TAG);
    put_u64(
        &mut mixed_capsule,
        pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT,
    );
    put_b(&mut mixed_capsule, &mixed_manifest).unwrap();
    put_b(&mut mixed_capsule, &mixed_hash).unwrap();
    put_n(&mut mixed_capsule, pqvcs_wire::capsule::SECTION_COUNT).unwrap();
    for section in 1..=pqvcs_wire::capsule::SECTION_COUNT {
        put_u64(&mut mixed_capsule, u64::try_from(section).unwrap());
        let mut body = Vec::new();
        put_n(&mut body, 1).unwrap();
        put_b(&mut body, &patterned(section as u8, 24)).unwrap();
        put_b(&mut mixed_capsule, &body).unwrap();
    }
    let mut mixed_env = positive_envelope();
    replace_bytes(&mut mixed_env, RecordKind::Capsule, 2, mixed_manifest);
    replace_bytes(&mut mixed_env, RecordKind::Capsule, 3, mixed_hash.to_vec());
    replace_bytes(&mut mixed_env, RecordKind::Capsule, C_BYTES, mixed_capsule);
    refresh_fixture_digests(&mut mixed_env);
    let mixed_bytes = encode(&mixed_env).unwrap();
    assert!(matches!(
        evaluate_at(&mixed_bytes, Some(150)),
        ProofVerdict::Refused(refusal)
            if refusal.code == RefusalCode::PccCapsuleMalformed
                && refusal.field == "capsule.bytes"
    ));

    // 2. Valid pure sha512 capsule declaring a sha512 object is still refused by evaluate_at.
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1);
    put_b(&mut manifest, &domain).unwrap();
    put_b(&mut manifest, &repo).unwrap();
    put_id(&mut manifest, &sha512_id(0x31)).unwrap();
    put_id(&mut manifest, &sha512_id(0x32)).unwrap();
    put_u64(&mut manifest, 41);
    put_u64(&mut manifest, 6);
    put_n(&mut manifest, 1).unwrap();
    put_id(&mut manifest, &sha512_id(0x61)).unwrap();
    put_n(&mut manifest, 1).unwrap();
    put_id(&mut manifest, &sha512_id(0x62)).unwrap();
    let manifest_hash = sha384(&manifest);
    let mut capsule = Vec::new();
    capsule.extend_from_slice(pqvcs_wire::capsule::TAG);
    put_u64(&mut capsule, pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut capsule, &manifest).unwrap();
    put_b(&mut capsule, &manifest_hash).unwrap();
    put_n(&mut capsule, pqvcs_wire::capsule::SECTION_COUNT).unwrap();
    for section in 1..=pqvcs_wire::capsule::SECTION_COUNT {
        put_u64(&mut capsule, u64::try_from(section).unwrap());
        let mut body = Vec::new();
        put_n(&mut body, 1).unwrap();
        put_b(&mut body, &patterned(section as u8, 24)).unwrap();
        put_b(&mut capsule, &body).unwrap();
    }
    assert!(pqvcs_wire::capsule::decode(&capsule).is_ok());

    replace_bytes(&mut envelope, RecordKind::Capsule, 2, manifest);
    replace_bytes(
        &mut envelope,
        RecordKind::Capsule,
        3,
        manifest_hash.to_vec(),
    );
    replace_bytes(&mut envelope, RecordKind::Capsule, C_BYTES, capsule);
    refresh_fixture_digests(&mut envelope);
    let proof_bytes = encode(&envelope).unwrap();

    assert!(matches!(
        evaluate_at(&proof_bytes, Some(150)),
        ProofVerdict::Refused(refusal)
            if refusal.code == RefusalCode::PccIntegrationMismatch
                && refusal.field == "integration.integratedTree"
    ));
}

#[test]
fn digest_domains_have_fixture_names_and_distinct_preimages() {
    assert_eq!(
        DigestDomain::ChangeProofEnvelope.as_str(),
        "changeProofEnvelopeDigest"
    );
    assert_eq!(DigestDomain::Proposal.as_str(), "proposalDigest");
    assert_eq!(DigestDomain::Policy.as_str(), "policyDigest");
    assert_eq!(DigestDomain::Warrant.as_str(), "warrantDigest");
    assert_eq!(DigestDomain::Authorization.as_str(), "authorizationDigest");
    assert_eq!(DigestDomain::Integration.as_str(), "integrationDigest");
    assert_eq!(DigestDomain::Durability.as_str(), "durabilityDigest");
    assert_eq!(DigestDomain::Publication.as_str(), "publicationDigest");
    assert_eq!(DigestDomain::Capsule.as_str(), "capsuleDigest");
    let preimage = b"same-evidence";
    let digests = DigestDomain::EVIDENCE
        .into_iter()
        .filter(|domain| *domain != DigestDomain::Capsule)
        .map(|domain| domain_digest(domain, preimage))
        .collect::<BTreeSet<_>>();
    assert_eq!(digests.len(), DigestDomain::EVIDENCE.len() - 1);
}

#[test]
fn warrant_path_coverage_refusal_precedence_and_unsorted_fallback() {
    // Extra warrant path when all proposal paths are covered -> AcwPathSetMismatch.
    let mut extra_warrant = positive_envelope();
    replace_list(
        &mut extra_warrant,
        RecordKind::Warrant,
        W_PATHS,
        vec![
            b"docs/agent-note.md".to_vec(),
            b"src/extra.rs".to_vec(),
            b"src/main.rs".to_vec(),
        ],
    );
    let ProofVerdict::Refused(err) = evaluate_decoded(&extra_warrant, None, None) else {
        panic!("expected refusal for extra warrant path");
    };
    assert_eq!(err.code, RefusalCode::AcwPathSetMismatch);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, None);

    // Missing path + extra warrant path -> AcwScope takes precedence over AcwPathSetMismatch.
    let mut missing_and_extra = positive_envelope();
    replace_list(
        &mut missing_and_extra,
        RecordKind::Warrant,
        W_PATHS,
        vec![
            b"docs/agent-note.md".to_vec(),
            b"src/extra.rs".to_vec(),
            b"src/zeta.rs".to_vec(),
        ],
    );
    let ProofVerdict::Refused(err) = evaluate_decoded(&missing_and_extra, None, None) else {
        panic!("expected refusal for missing path with extra warrant paths");
    };
    assert_eq!(err.code, RefusalCode::AcwScope);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, Some(b"src/main.rs".to_vec()));

    // Unsorted in-memory envelope via evaluate_pcc falls back to HashSet and returns
    // the lexicographically smallest uncovered path.
    let (mut unsorted, policy) = positive_typed_envelope();
    replace_list(
        &mut unsorted,
        RecordKind::Proposal,
        P_PATHS,
        vec![
            b"src/z.rs".to_vec(),
            b"docs/agent-note.md".to_vec(),
            b"src/a.rs".to_vec(),
        ],
    );
    replace_list(
        &mut unsorted,
        RecordKind::Warrant,
        W_PATHS,
        vec![b"src/extra.rs".to_vec(), b"docs/agent-note.md".to_vec()],
    );
    refresh_record_digest(
        &mut unsorted,
        RecordKind::Proposal,
        P_DIGEST,
        DigestDomain::Proposal,
    );
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&unsorted);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome = MergeOutcome::Merged(
        pqvcs_server_ops_core::merge::MergedTree::new(Default::default()).unwrap(),
    );
    let input = positive_evaluation(
        &unsorted,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(err) = evaluation.verdict else {
        panic!("expected refusal for unsorted uncovered paths");
    };
    assert_eq!(err.code, RefusalCode::AcwScope);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, Some(b"src/a.rs".to_vec()));
}

#[test]
fn durability_closure_missing_object_and_unsorted_fallback() {
    // Missing output object in sorted durable_objects -> PccDurabilityMismatch.
    let mut missing = positive_envelope();
    replace_list(&mut missing, RecordKind::Durability, 3, vec![id48(0x99)]);
    let ProofVerdict::Refused(err) = evaluate_decoded(&missing, None, None) else {
        panic!("expected durability mismatch refusal");
    };
    assert_eq!(err.code, RefusalCode::PccDurabilityMismatch);
    assert_eq!(err.field, "durability.objectIds");

    // Unsorted in-memory envelope via evaluate_pcc: dropping one output object ->
    // PccDurabilityMismatch on durability.objectIds.
    let (mut unsorted, policy) = positive_typed_envelope();
    let mut output_ids = list_field(
        &unsorted,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
    )
    .unwrap()
    .to_vec();
    output_ids.push(id48(0x01));
    output_ids.reverse();
    replace_list(
        &mut unsorted,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        output_ids.clone(),
    );
    replace_list(
        &mut unsorted,
        RecordKind::Authorization,
        9,
        output_ids.clone(),
    );
    let mut durable_missing = output_ids;
    durable_missing.pop();
    durable_missing.reverse();
    replace_list(&mut unsorted, RecordKind::Durability, 3, durable_missing);
    refresh_record_digest(
        &mut unsorted,
        RecordKind::Proposal,
        P_DIGEST,
        DigestDomain::Proposal,
    );
    let repository = record_bytes(&unsorted, RecordKind::Header, H_REPOSITORY_ID);
    let warrant_id = record_bytes(&unsorted, RecordKind::Warrant, W_ID);
    let proposal_digest = record_bytes(&unsorted, RecordKind::Proposal, P_DIGEST);
    let refreshed_use_key = use_key(&repository, &warrant_id, &proposal_digest);
    replace_bytes(
        &mut unsorted,
        RecordKind::Warrant,
        W_USE_KEY,
        refreshed_use_key.to_vec(),
    );
    replace_bytes(
        &mut unsorted,
        RecordKind::Warrant,
        W_PROPOSAL_DIGEST,
        proposal_digest,
    );
    refresh_record_digest(
        &mut unsorted,
        RecordKind::Warrant,
        W_DIGEST,
        DigestDomain::Warrant,
    );
    refresh_record_digest(
        &mut unsorted,
        RecordKind::Authorization,
        A_DIGEST,
        DigestDomain::Authorization,
    );
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&unsorted);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome = MergeOutcome::Merged(
        pqvcs_server_ops_core::merge::MergedTree::new(Default::default()).unwrap(),
    );
    let input = positive_evaluation(
        &unsorted,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(err) = evaluation.verdict else {
        panic!("expected durability mismatch refusal on unsorted envelope");
    };
    assert_eq!(err.code, RefusalCode::PccDurabilityMismatch);
    assert_eq!(err.field, "durability.objectIds");
}

#[test]
fn warrant_coverage_and_durability_closure_linear_scaling_regression() {
    fn make_envelope(n: usize) -> ProofEnvelope {
        let mut envelope = positive_envelope();
        let paths: Vec<Vec<u8>> = (0..n)
            .map(|i| format!("src/mod_{:04}/file_{:06}.rs", i / 64, i).into_bytes())
            .collect();
        let integrated_tree = record_bytes(&envelope, RecordKind::Integration, I_INTEGRATED_TREE);
        let mut objects: Vec<Vec<u8>> = (0..n.saturating_sub(1))
            .map(|i| {
                let mut id = [0u8; 48];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                id.to_vec()
            })
            .collect();
        objects.push(integrated_tree);
        objects.sort();
        objects.dedup();

        replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, paths.clone());
        replace_list(&mut envelope, RecordKind::Warrant, W_PATHS, paths.clone());
        replace_list(&mut envelope, RecordKind::Authorization, 7, paths);
        replace_list(
            &mut envelope,
            RecordKind::Proposal,
            P_OUTPUT_OBJECTS,
            objects.clone(),
        );
        replace_list(&mut envelope, RecordKind::Authorization, 9, objects.clone());
        replace_list(&mut envelope, RecordKind::Durability, 3, objects);
        refresh_fixture_digests(&mut envelope);
        envelope
    }

    fn min_eval_ns(envelope: &ProofEnvelope, runs: usize) -> u128 {
        assert!(matches!(
            evaluate_decoded(envelope, None, None),
            ProofVerdict::Accepted(_)
        ));
        (0..runs)
            .map(|_| {
                let start = std::time::Instant::now();
                assert!(matches!(
                    evaluate_decoded(envelope, None, None),
                    ProofVerdict::Accepted(_)
                ));
                start.elapsed().as_nanos()
            })
            .min()
            .unwrap()
    }

    let small = make_envelope(256);
    let large = make_envelope(PCC_MAX_PATHS);
    let small_ns = min_eval_ns(&small, 3).max(100_000);
    let large_ns = min_eval_ns(&large, 3);
    // 16x input growth (256 -> 4096): linear scales <= ~16x; quadratic scales ~256x.
    assert!(
        large_ns < small_ns.saturating_mul(64),
        "evaluate_decoded scaling regression: 256 items={small_ns}ns, {PCC_MAX_PATHS} items={large_ns}ns (ratio={:.2}x)",
        large_ns as f64 / small_ns as f64
    );
}
