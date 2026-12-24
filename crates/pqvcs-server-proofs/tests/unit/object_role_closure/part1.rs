use super::*;

#[test]
fn positive_raw_and_marker_roles_close_the_exact_manifest_set() {
    let raw = raw_item(b"raw-object-bytes");
    let fixture = marker_fixture();
    let items = vec![raw.clone(), fixture.item.clone()];
    let raw_items = encode_items(&items);
    let manifest = manifest_for(&items);
    let capsule = capsule_for(manifest, &raw_items);
    let paths = witnesses(&fixture.leaves);

    let verified = verify(&capsule, &fixture.facts, &paths).unwrap();
    assert_eq!(verified.objects.len(), 2);
    assert_eq!(verified.raw_count, 1);
    assert_eq!(verified.redacted_count, 1);
    let raw_verified = verified
        .objects
        .iter()
        .find(|object| object.original == raw.original)
        .unwrap();
    assert_eq!(raw_verified.role, VerifiedObjectRole::RawContent);
    assert_eq!(raw_verified.redaction_status, None);
    let marker_verified = verified
        .objects
        .iter()
        .find(|object| object.original == fixture.item.original)
        .unwrap();
    assert_eq!(marker_verified.role, VerifiedObjectRole::RedactedCommitment);
    assert_eq!(marker_verified.redaction_status, Some(STATUS));
    assert_eq!(marker_verified.tombstone_generation, Some(GENERATION));
}

#[test]
fn manifest_id_set_is_exact_missing_is_incomplete_and_extra_is_unused() {
    let raw = raw_item(b"only-section-object");
    let extra = fill_id(0x71);
    let items = vec![raw.clone()];
    let raw_items = encode_items(&items);
    let mut manifest = manifest_for(&items);
    manifest.objects.push(capsule_id(&extra));
    manifest
        .objects
        .sort_by_key(|(alg, digest)| [e::b(alg), e::b(digest)].concat());
    let capsule = capsule_for(manifest, &raw_items);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::Incomplete,
        "manifest.object",
    );

    let other = raw_item(b"extra-section-object");
    let items = vec![raw.clone(), other];
    let raw_items = encode_items(&items);
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::UnusedInput,
        "section12.object",
    );
}

#[test]
fn section12_must_be_present() {
    let raw = raw_item(b"raw");
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_without_section(manifest);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::Incomplete,
        "section12",
    );
}

#[test]
fn raw_content_must_hash_exactly_to_the_manifest_object_id() {
    let wrong = CapsuleItem {
        original: fill_id(9),
        variant: CapsuleVariant::CasBytes(b"not-the-preimage".to_vec()),
    };
    let raw = encode_items(std::slice::from_ref(&wrong));
    let manifest = manifest_for(std::slice::from_ref(&wrong));
    let capsule = capsule_for(manifest, &raw);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::ScopeMismatch,
        "object",
    );
}

#[test]
fn missing_hash_capability_refuses_raw_closure() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let no_hasher = NoHasher;
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.hasher = &no_hasher;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "hash",
    );
}

#[test]
fn native_hash_pin_must_match_the_manifest_algorithm() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.pins.native_hash = HashAlg::Sha512;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "nativeHash",
    );
}

#[test]
fn export_refusal_applies_to_both_raw_and_marker_roles() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.export_permitted = false;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "export",
    );
}

#[test]
fn regional_marker_capability_and_region_pin_are_enforced() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.pins.regional_markers_enabled = false;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "regionalMarker",
    );

    let original = fill_id(0x42);
    let wrong_region_payload = marker_payload_with(
        &original,
        e::ctx(POLICY_EPOCH),
        GENERATION,
        STATUS,
        REASON,
        b"us-east-1",
    );
    let item = marker_item_with(
        &original,
        wrong_region_payload,
        SIG_ALG,
        VALID_SIG,
        ORIGINAL_JSEQ,
        AUTH_JSEQ,
        LAST_STATUS_JSEQ,
    );
    expect_error(
        marker_verify_result(item),
        ObjectClosureErrorKind::ScopeMismatch,
        "region",
    );
}

#[test]
fn marker_scope_is_bound_to_manifest_journal_and_target() {
    let original = fill_id(0x42);
    let cases = [
        ([9; 16], JOURNAL_LOG, REPO, TARGET_LOG, "marker.domain"),
        (DOMAIN, [9; 16], REPO, TARGET_LOG, "marker.journal"),
        (DOMAIN, JOURNAL_LOG, [9; 16], TARGET_LOG, "marker.repo"),
        (DOMAIN, JOURNAL_LOG, REPO, [9; 16], "marker.targetLog"),
    ];
    for (domain, journal, repo, target, field) in cases {
        let ctx = ctx_bytes(domain, journal, repo, target, POLICY_EPOCH);
        let payload = marker_payload_with(&original, ctx, GENERATION, STATUS, REASON, REGION);
        let item = marker_item_with(
            &original,
            payload,
            SIG_ALG,
            VALID_SIG,
            ORIGINAL_JSEQ,
            AUTH_JSEQ,
            LAST_STATUS_JSEQ,
        );
        expect_error(
            marker_verify_result(item),
            ObjectClosureErrorKind::ScopeMismatch,
            field,
        );
    }
}

#[test]
fn inactive_marker_profile_is_not_enabled() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Default);
    expect_error(
        verify_with_profile(&capsule, &profiles, &fixture.facts, &paths),
        ObjectClosureErrorKind::NotEnabled,
        "marker.profile",
    );
}

#[test]
fn signature_algorithm_detached_algorithm_and_signature_are_authenticated() {
    let original = fill_id(0x42);
    let wrong_outer_alg = marker_item_with(
        &original,
        marker_payload(&original),
        b"unsupported-outer-alg",
        VALID_SIG,
        ORIGINAL_JSEQ,
        AUTH_JSEQ,
        LAST_STATUS_JSEQ,
    );
    expect_error(
        marker_verify_result(wrong_outer_alg),
        ObjectClosureErrorKind::ScopeMismatch,
        "sigAlg",
    );

    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Strict);

    let reject = RejectSignatures;
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.marker_signatures = &reject;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "sig",
    );

    let unsupported = UnsupportedSignatures;
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.marker_signatures = &unsupported;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "sigAlg",
    );
}

#[test]
fn missing_duplicate_and_extra_marker_facts_are_refused() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    expect_error(
        verify(&capsule, &[], &paths),
        ObjectClosureErrorKind::Incomplete,
        "markerFacts",
    );

    let duplicate = vec![fixture.facts[0].clone(), fixture.facts[0].clone()];
    expect_error(
        verify(&capsule, &duplicate, &paths),
        ObjectClosureErrorKind::InvalidValue,
        "markerFacts.duplicate",
    );

    let mut extra = fixture.facts.clone();
    extra.push(facts_for(&fill_id(0x99)));
    expect_error(
        verify(&capsule, &extra, &paths),
        ObjectClosureErrorKind::UnusedInput,
        "markerFacts",
    );
}

#[test]
fn marker_facts_must_match_the_exact_marker_and_sequence_links() {
    let error = expect_fact_failure(
        |fact| fact.policy_epoch = POLICY_EPOCH + 1,
        "markerFacts.policyEpoch",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.tombstone_generation = GENERATION + 1,
        "markerFacts.tombstoneGeneration",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.original_header = fill_id(0x77),
        "markerFacts.originalHeader",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.signer_key_ids = vec![[0x77; 48]],
        "markerFacts.signerKeyIds",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.last_status_jseq = LAST_STATUS_JSEQ + 1,
        "markerFacts.lastStatusJseq",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
}

#[test]
fn marker_certificate_authorization_policy_hold_purge_and_acl_facts_are_required() {
    for (field, mutate) in [
        (
            "signerCertificate",
            (|fact: &mut MarkerProofFacts| fact.signer_certificate_valid = false)
                as fn(&mut MarkerProofFacts),
        ),
        ("markerUsage", |fact| fact.marker_usage_enrolled = false),
        ("originalCommitment", |fact| {
            fact.original_commitment_witnessed = false
        }),
        ("distinctHumanAuthorization", |fact| {
            fact.distinct_human_authorization = false
        }),
        ("policy", |fact| fact.policy_permits_redaction = false),
        ("legalhold", |fact| fact.legalhold_permits_status = false),
        ("purgeReplay", |fact| fact.purge_events_replayed = false),
        ("purposeAcl", |fact| fact.purpose_acl_permitted = false),
    ] {
        let error = expect_fact_failure(mutate, field);
        assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
        assert_eq!(error.field, field);
    }
}

#[test]
fn marker_witnesses_must_cover_original_authorization_and_latest_status() {
    for removed in [0usize, 1, 2] {
        let fixture = marker_fixture();
        let raw = encode_items(std::slice::from_ref(&fixture.item));
        let manifest = manifest_for(std::slice::from_ref(&fixture.item));
        let capsule = capsule_for(manifest, &raw);
        let mut paths = witnesses(&fixture.leaves);
        paths.remove(removed);
        expect_error(
            verify(&capsule, &fixture.facts, &paths),
            ObjectClosureErrorKind::Incomplete,
            "witness",
        );
    }
}

#[test]
fn witness_paths_must_be_inclusions_inside_the_covering_journal_cut() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.size = JOURNAL_CUT + 1;
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );

    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.log = TARGET_LOG;
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );

    let profiles = ProfileSet::singleton(Profile::Strict);
    let paths = witnesses(&fixture.leaves);
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.pins.journal_cut_size = LAST_STATUS_JSEQ;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::Incomplete,
        "journalCut",
    );
}

#[test]
fn marker_witness_under_another_signed_checkpoint_does_not_cover_the_cut() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.head_payload = fill_id(0x91);
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );
}

#[test]
fn debug_summary_does_not_render_capsule_bytes_or_historical_leaves() {
    let raw = raw_item(b"secret raw object payload");
    let encoded = encode_items(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest_for(std::slice::from_ref(&raw)), &encoded);
    let paths = [inclusion(0, b"secret historical journal leaf")];
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = make_input(&capsule, &profiles, &[], &paths);

    let debug = format!("{input:?}");
    assert!(!debug.contains("secret raw object payload"));
    assert!(!debug.contains("secret historical journal leaf"));
}

#[test]
fn section12_items_must_be_in_canonical_object_id_order() {
    let low = CapsuleItem {
        original: fill_id(0x10),
        variant: CapsuleVariant::CasBytes(b"low".to_vec()),
    };
    let high = CapsuleItem {
        original: fill_id(0x20),
        variant: CapsuleVariant::CasBytes(b"high".to_vec()),
    };
    let reversed = vec![high.encode().unwrap(), low.encode().unwrap()];
    let manifest = manifest_for(&[low, high]);
    let capsule = capsule_for(manifest, &reversed);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::InvalidValue,
        "section12",
    );
}

#[test]
fn malformed_marker_fact_id_width_is_refused() {
    let error = expect_fact_failure(
        |fact| fact.original.digest.truncate(47),
        "markerFacts.original",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::Malformed);
}

#[test]
fn malformed_section12_item_is_a_codec_refusal() {
    let raw = vec![vec![0x01, 0x02, 0x03]];
    let any_item = raw_item(b"raw");
    let manifest = manifest_for(std::slice::from_ref(&any_item));
    let capsule = capsule_for(manifest, &raw);
    let error = verify(&capsule, &[], &[]).unwrap_err();
    assert!(matches!(
        error.kind,
        ObjectClosureErrorKind::Truncated
            | ObjectClosureErrorKind::Malformed
            | ObjectClosureErrorKind::InvalidValue
            | ObjectClosureErrorKind::UnknownRecord
    ));
    assert_eq!(error.field, "section12");
}
