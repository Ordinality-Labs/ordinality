use super::*;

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
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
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
