use super::*;

#[test]
fn v_red_01_native_signed_marker_with_witnessed_evidence_verifies() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();

    assert_eq!(verified.marker.original, fixture.original);
    assert_eq!(verified.authorization_payload, fixture.authorization_id);
    assert!(verified.proof_facts.original_commitment_witnessed);
    assert_eq!(verified.proof_facts.original_jseq, ORIGINAL_JSEQ);
    assert_eq!(verified.proof_facts.auth_jseq, AUTH_JSEQ);
    assert_eq!(verified.proof_facts.last_status_jseq, LAST_STATUS_JSEQ);
    assert_eq!(verified.proof_facts.signer_key_ids, vec![[0x4e; 48]]);
}

#[test]
fn v_red_02_missing_input_is_incomplete_not_redacted_proof() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    for (clear, field) in [
        (0u8, "originalEvidence"),
        (1u8, "redactionEvidence"),
        (2u8, "statusEvidence"),
    ] {
        let mut input = fixture.input(&profiles);
        match clear {
            0 => input.evidence.original = None,
            1 => input.evidence.authorization = None,
            _ => input.evidence.latest_status = None,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::Incomplete,
            field,
        );
    }

    let mut missing_header = fixture.input(&profiles);
    if let Some(original) = missing_header.evidence.original.as_mut() {
        original.original_header_preimage = None;
    }
    refusal(
        verify_marker_evidence(&missing_header),
        MarkerVerifierErrorKind::Incomplete,
        "originalHeader",
    );

    let mut short_cut = fixture.input(&profiles);
    short_cut.pins.journal_cut_size = LAST_STATUS_JSEQ;
    refusal(
        verify_marker_evidence(&short_cut),
        MarkerVerifierErrorKind::Incomplete,
        "journalCut",
    );
}

#[test]
fn v_red_03_native_signature_profile_and_usage_are_required() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let mut wrong_algorithm = fixture.input(&profiles);
    wrong_algorithm.signature_algorithm = b"ML-DSA-44";
    refusal(
        verify_marker_evidence(&wrong_algorithm),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sigAlg",
    );

    let mut bad_signature = fixture.input(&profiles);
    bad_signature.signature = b"not-the-valid-signature";
    refusal(
        verify_marker_evidence(&bad_signature),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sig",
    );

    let mut rejecting = fixture.input(&profiles);
    rejecting.marker_signatures = &REJECT;
    refusal(
        verify_marker_evidence(&rejecting),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sig",
    );

    for (mutate, field) in [
        (0u8, "signerCertificate"),
        (1u8, "markerUsage"),
        (2u8, "distinctHumanAuthorization"),
    ] {
        let mut input = fixture.input(&profiles);
        match mutate {
            0 => input.external_facts.signer_certificate_valid = false,
            1 => input.external_facts.marker_usage_enrolled = false,
            _ => input.external_facts.distinct_human_authorization = false,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::ScopeMismatch,
            field,
        );
    }

    let strict_only = ProfileSet::singleton(Profile::Default);
    refusal(
        verify_marker_evidence(&fixture.input(&strict_only)),
        MarkerVerifierErrorKind::NotEnabled,
        "marker.profile",
    );
}

#[test]
fn v_red_04_original_evidence_mutants_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let mut wrong_type = fixture.input(&profiles);
    if let Some(original) = wrong_type.evidence.original.as_mut() {
        original.witnessed.journal_event = &fixture.authorization_event;
    }
    refusal(
        verify_marker_evidence(&wrong_type),
        MarkerVerifierErrorKind::InvalidValue,
        "originalEvidence.event",
    );

    let wrong_seq_event = projection_event(
        EventType::RepoAccepted,
        ORIGINAL_JSEQ + 1,
        &fixture.action_payload,
    );
    let mut wrong_seq = fixture.input(&profiles);
    wrong_seq.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &wrong_seq_event,
            subject_payload: &fixture.action_payload,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_seq),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.seq",
    );

    let mut changed_action = fixture.action_payload.clone();
    let last = changed_action.len() - 1;
    changed_action[last] ^= 1;
    let mut wrong_candidate = fixture.input(&profiles);
    wrong_candidate.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &fixture.original_event,
            subject_payload: &changed_action,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_candidate),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.candidate",
    );

    let foreign_output = typed_id(b"not the original object");
    let foreign_action = action_payload(&foreign_output);
    let foreign_event = projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &foreign_action);
    let mut wrong_output = fixture.input(&profiles);
    wrong_output.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &foreign_event,
            subject_payload: &foreign_action,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_output),
        MarkerVerifierErrorKind::ScopeMismatch,
        "originalCommitment",
    );

    let mut wrong_header = fixture.input(&profiles);
    wrong_header.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &fixture.original_event,
            subject_payload: &fixture.action_payload,
        },
        original_header_preimage: Some(b"different header preimage"),
    });
    refusal(
        verify_marker_evidence(&wrong_header),
        MarkerVerifierErrorKind::ScopeMismatch,
        "originalHeader",
    );
}

#[test]
fn v_red_05_redaction_authorization_mutants_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let wrong_generation_payload = redaction_payload_with_generation(
        &fixture.original,
        GENERATION + 1,
        1,
        REASON,
        REGION,
        Vec::new(),
        Vec::new(),
    );
    let wrong_generation_event = projection_event(
        EventType::RedactionCommitted,
        AUTH_JSEQ,
        &wrong_generation_payload,
    );
    let mut wrong_generation = fixture.input(&profiles);
    wrong_generation.evidence.authorization = Some(WitnessedPayload {
        journal_event: &wrong_generation_event,
        subject_payload: &wrong_generation_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_generation),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redaction.generation",
    );

    let phase2 = redaction_payload(
        &fixture.original,
        2,
        REASON,
        REGION,
        vec![0x61; 48],
        vec![0x62; 48],
    );
    let phase2_event = projection_event(EventType::RedactionCommitted, AUTH_JSEQ, &phase2);
    let phase2_id = typed_id(&phase2);
    let phase2_marker_payload =
        marker_payload(&fixture.original, &fixture.original_header, &phase2_id);
    let mut wrong_phase = fixture.input(&profiles);
    wrong_phase.marker = &phase2_marker_payload;
    wrong_phase.evidence.authorization = Some(WitnessedPayload {
        journal_event: &phase2_event,
        subject_payload: &phase2,
    });
    refusal(
        verify_marker_evidence(&wrong_phase),
        MarkerVerifierErrorKind::InvalidValue,
        "authorization.phase",
    );

    let wrong_seq_event = projection_event(
        EventType::RedactionCommitted,
        AUTH_JSEQ + 1,
        &fixture.authorization_payload,
    );
    let mut wrong_seq = fixture.input(&profiles);
    wrong_seq.evidence.authorization = Some(WitnessedPayload {
        journal_event: &wrong_seq_event,
        subject_payload: &fixture.authorization_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_seq),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.seq",
    );

    let unrelated_authorization = typed_id(b"unrelated authorization payload");
    let wrong_marker_payload = marker_payload(
        &fixture.original,
        &fixture.original_header,
        &unrelated_authorization,
    );
    let mut wrong_marker = fixture.input(&profiles);
    wrong_marker.marker = &wrong_marker_payload;
    refusal(
        verify_marker_evidence(&wrong_marker),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redactionAuthorization",
    );
}

#[test]
fn v_red_06_status_region_scope_and_owner_facts_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let auth_digest = native_hash(HashAlg::Sha384, &fixture.authorization_payload);

    let wrong_region_payload = redaction_payload(
        &fixture.original,
        3,
        REASON,
        b"us-east-1",
        auth_digest.clone(),
        auth_digest.clone(),
    );
    let wrong_region_event = projection_event(
        EventType::RedactionCommitted,
        LAST_STATUS_JSEQ,
        &wrong_region_payload,
    );
    let mut wrong_region = fixture.input(&profiles);
    wrong_region.evidence.latest_status = Some(WitnessedPayload {
        journal_event: &wrong_region_event,
        subject_payload: &wrong_region_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_region),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redaction.region",
    );

    let wrong_reason_payload = redaction_payload(
        &fixture.original,
        3,
        REASON + 1,
        REGION,
        auth_digest.clone(),
        auth_digest,
    );
    let wrong_reason_event = projection_event(
        EventType::RedactionCommitted,
        LAST_STATUS_JSEQ,
        &wrong_reason_payload,
    );
    let mut wrong_reason = fixture.input(&profiles);
    wrong_reason.evidence.latest_status = Some(WitnessedPayload {
        journal_event: &wrong_reason_event,
        subject_payload: &wrong_reason_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_reason),
        MarkerVerifierErrorKind::ScopeMismatch,
        "statusEvidence.reason",
    );

    for (mutate, field) in [
        (0u8, "policy"),
        (1u8, "legalhold"),
        (2u8, "purgeReplay"),
        (3u8, "purposeAcl"),
    ] {
        let mut input = fixture.input(&profiles);
        match mutate {
            0 => input.external_facts.policy_permits_redaction = false,
            1 => input.external_facts.legalhold_permits_status = false,
            2 => input.external_facts.purge_events_replayed = false,
            _ => input.external_facts.purpose_acl_permitted = false,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::ScopeMismatch,
            field,
        );
    }

    let mut wrong_order = fixture.input(&profiles);
    wrong_order.auth_jseq = LAST_STATUS_JSEQ + 1;
    wrong_order.last_status_jseq = LAST_STATUS_JSEQ;
    refusal(
        verify_marker_evidence(&wrong_order),
        MarkerVerifierErrorKind::MonotonicityViolation,
        "evidenceOrder",
    );

    let mut no_hash = fixture.input(&profiles);
    no_hash.hasher = &NO_HASHER;
    refusal(
        verify_marker_evidence(&no_hash),
        MarkerVerifierErrorKind::NotEnabled,
        "originalEvidence.payload",
    );
}

#[test]
fn v_red_07_at_c03_exact_facts_are_required_for_closure_composition() {
    use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleVariant};
    use pqvcs_server_proofs::native_role_paths::{HistoricalInclusionNeed, HistoricalPathNeed};
    use pqvcs_server_proofs::object_role_closure::{
        verify_object_role_closure, ObjectClosureErrorKind, ObjectClosureInput, ObjectClosurePins,
        VerifiedObjectRole,
    };
    use pqvcs_wire::capsule::{Capsule, Manifest, Section, SubjectKind};

    fn closure_error(
        result: Result<
            pqvcs_server_proofs::object_role_closure::VerifiedObjectClosure,
            pqvcs_server_proofs::object_role_closure::ObjectClosureError,
        >,
        kind: ObjectClosureErrorKind,
        field: &'static str,
    ) {
        let error = result.expect_err("closure must refuse");
        assert_eq!(error.kind, kind);
        assert_eq!(error.field, field);
    }

    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();
    let facts = vec![verified.proof_facts.clone()];

    let item = CapsuleItem {
        original: fixture.original.clone(),
        variant: CapsuleVariant::Marker {
            marker: fixture.marker_payload.clone(),
            sig_alg: SIG_ALG.to_vec(),
            sig: VALID_SIG.to_vec(),
            original_jseq: ORIGINAL_JSEQ,
            auth_jseq: AUTH_JSEQ,
            last_status_jseq: LAST_STATUS_JSEQ,
        },
    };
    let encoded_item = item.encode().unwrap();
    let section_items = [encoded_item];
    let manifest = Manifest {
        subject_kind: SubjectKind::Land,
        domain: DOMAIN,
        repo: REPO,
        subject: (b"sha384".to_vec(), vec![0x51; 48]),
        result: (b"sha384".to_vec(), vec![0x52; 48]),
        seq: 42,
        index: 7,
        objects: vec![(b"sha384".to_vec(), fixture.original.digest.clone())],
        statements: Vec::new(),
    };
    let capsule = Capsule {
        manifest_bytes: b"manifest",
        manifest,
        manifest_hash: [0; 48],
        manifest_hash_at: 0,
        sections: vec![Section {
            kind: pqvcs_server_proofs::object_role_closure::OBJECT_SECTION,
            items: section_items.iter().map(Vec::as_slice).collect(),
        }],
    };
    let checkpoint = typed_id(b"journal checkpoint");
    let closure_pins = ObjectClosurePins {
        native_hash: HashAlg::Sha384,
        journal_log: JOURNAL_LOG,
        target_log: TARGET_LOG,
        region: REGION,
        regional_markers_enabled: true,
        journal_cut_size: JOURNAL_CUT,
        journal_checkpoint: checkpoint.clone(),
    };
    fn inclusion<'x>(checkpoint: &TypedId, index: u64, bytes: &'x [u8]) -> HistoricalPathNeed<'x> {
        HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
            log: JOURNAL_LOG,
            head_payload: checkpoint.clone(),
            index,
            size: JOURNAL_CUT,
            leaf: bytes,
        })
    }

    fn make_closure_input<'x>(
        capsule: &'x Capsule<'x>,
        profiles: &'x ProfileSet,
        pins: ObjectClosurePins<'x>,
        facts: &'x [MarkerProofFacts],
        paths: &'x [HistoricalPathNeed<'x>],
    ) -> ObjectClosureInput<'x> {
        ObjectClosureInput {
            capsule,
            profiles,
            pins,
            export_permitted: true,
            hasher: &HASHER,
            marker_signatures: &ACCEPT,
            marker_facts: facts,
            historical_paths: paths,
        }
    }

    let paths = vec![
        inclusion(&checkpoint, ORIGINAL_JSEQ, &fixture.original_event),
        inclusion(&checkpoint, AUTH_JSEQ, &fixture.authorization_event),
        inclusion(&checkpoint, LAST_STATUS_JSEQ, &fixture.status_event),
    ];
    let closure_input =
        make_closure_input(&capsule, &profiles, closure_pins.clone(), &facts, &paths);
    let closure = verify_object_role_closure(&closure_input).unwrap();
    assert_eq!(closure.raw_count, 0);
    assert_eq!(closure.redacted_count, 1);
    assert_eq!(closure.objects.len(), 1);
    assert_eq!(
        closure.objects[0].role,
        VerifiedObjectRole::RedactedCommitment
    );
    assert_eq!(closure.objects[0].redaction_status, Some(STATUS));

    let mut wrong_generation = facts.clone();
    wrong_generation[0].tombstone_generation = GENERATION + 1;
    let bad_input = make_closure_input(
        &capsule,
        &profiles,
        closure_pins.clone(),
        &wrong_generation,
        &paths,
    );
    closure_error(
        verify_object_role_closure(&bad_input),
        ObjectClosureErrorKind::ScopeMismatch,
        "markerFacts.tombstoneGeneration",
    );

    let no_facts_input = make_closure_input(&capsule, &profiles, closure_pins.clone(), &[], &paths);
    closure_error(
        verify_object_role_closure(&no_facts_input),
        ObjectClosureErrorKind::Incomplete,
        "markerFacts",
    );

    let missing_status_witness = Vec::from(&paths[0..2]);
    let no_witness_input = make_closure_input(
        &capsule,
        &profiles,
        closure_pins.clone(),
        &facts,
        &missing_status_witness,
    );
    closure_error(
        verify_object_role_closure(&no_witness_input),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );
}
