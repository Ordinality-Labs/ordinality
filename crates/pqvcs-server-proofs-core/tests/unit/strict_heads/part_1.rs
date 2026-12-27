use super::*;

#[test]
fn at07_at18_strict_target_and_journal_heads_verify_with_independent_operators() {
    let fixture = fixture();
    let items = positive_items(&fixture);
    let needs = required(&fixture);
    let verified = verify_items(&fixture, &items, &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Verified);
    assert!(verified.unsatisfied.is_empty());
    assert_eq!(verified.heads.len(), 2);
    for head in &verified.heads {
        assert!(head.quorum_met());
        assert_eq!(head.operators.len(), 2);
        assert_eq!(head.witnesses.len(), 2);
        assert!(head.operators.contains(&[1; 16]));
        assert!(head.operators.contains(&[2; 16]));
    }
    assert_eq!(verified.heads[0].role, NativeHeadRole::TargetCover);
    assert_eq!(verified.heads[1].role, NativeHeadRole::JournalCover);
    let capsule = capsule_for(&items);
    assert_eq!(
        verified.capsule_binding,
        Some(capsule_binding_for(&capsule))
    );
}

#[test]
fn at18_missing_target_witness_gives_no_strict_assurance() {
    let fixture = fixture();
    let items = canonical(vec![
        witness_item(&fixture, &fixture.heads.journal_cover, 1, b"ok"),
        witness_item(&fixture, &fixture.heads.journal_cover, 2, b"ok"),
    ]);
    let needs = required(&fixture);
    let verified = verify_items(&fixture, &items, &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Missing);
    assert_eq!(verified.unsatisfied, vec![needs[0].clone()]);
    assert!(verified.heads[0].witnesses.is_empty());
    assert!(verified.heads[1].quorum_met());
}

#[test]
fn at18_exact_valid_statement_for_another_role_cannot_cover_target() {
    let fixture = fixture();
    let items = canonical(vec![
        witness_item(&fixture, &fixture.heads.journal_cover, 1, b"ok-journal-a"),
        witness_item(&fixture, &fixture.heads.journal_cover, 2, b"ok-journal-b"),
    ]);
    let needs = required(&fixture);
    let verified = verify_items(&fixture, &items, &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Missing);
    assert_eq!(verified.unsatisfied, vec![needs[0].clone()]);
    assert_eq!(verified.heads[1].operators.len(), 2);
}

#[test]
fn at18_payload_substitution_is_refused_at_the_exact_head_binding() {
    let fixture = fixture();
    let mut fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
    fields.head_payload = (
        b"sha384".to_vec(),
        fixture.heads.journal_cover.payload_id.digest.clone(),
    );
    let items = vec![sign_payload(&encode_witness(&fields), b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "log");
}

#[test]
fn quorum_below_roster_q_is_failed_not_verified() {
    let fixture = fixture();
    let items = canonical(vec![
        witness_item(&fixture, &fixture.heads.target_cover, 1, b"ok"),
        witness_item(&fixture, &fixture.heads.journal_cover, 1, b"ok"),
        witness_item(&fixture, &fixture.heads.journal_cover, 2, b"ok"),
    ]);
    let needs = required(&fixture);
    let verified = verify_items(&fixture, &items, &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Failed);
    assert_eq!(verified.unsatisfied, vec![needs[0].clone()]);
    assert_eq!(verified.heads[0].operators.len(), 1);
}

#[test]
fn one_operator_cannot_supply_two_independent_strict_witnesses() {
    let fixture = fixture();
    let items = canonical(vec![
        witness_item(&fixture, &fixture.heads.target_cover, 1, b"ok-a"),
        witness_item(&fixture, &fixture.heads.target_cover, 1, b"ok-b"),
        witness_item(&fixture, &fixture.heads.journal_cover, 1, b"ok"),
        witness_item(&fixture, &fixture.heads.journal_cover, 2, b"ok"),
    ]);
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::InvalidValue);
    assert_eq!(error.field, "duplicateOperator");
}

#[test]
fn exact_checkpoint_and_publication_fields_are_enforced() {
    for (mutate, field) in [
        (0usize, "size"),
        (1, "nativeRoot"),
        (2, "cut"),
        (3, "origin"),
        (4, "publicationPosition"),
        (5, "noteBodyDigest"),
    ] {
        let fixture = fixture();
        let mut fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
        match mutate {
            0 => fields.size = fields.size.saturating_add(1),
            1 => fields.native_root.1[0] ^= 1,
            2 => fields.cut_size = fields.cut_size.saturating_add(1),
            3 => fields.origin = b"other-origin".to_vec(),
            4 => fields.publication_position = fields.publication_position.saturating_add(1),
            _ => fields.note_digest[0] ^= 1,
        }
        let items = vec![sign_payload(&encode_witness(&fields), b"ok")];
        let needs = required(&fixture);
        let error = verify_items(&fixture, &items, &needs).unwrap_err();
        assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch, "{field}");
        assert_eq!(error.field, field);
    }
}

#[test]
fn note_digest_is_over_the_unsigned_covering_note_body() {
    let fixture = fixture();
    let wrong_digest = sha384(b"signed note bytes rather than the unsigned body");
    let mut fields = fields_for(&fixture.heads.target_cover, 1, &wrong_digest);
    fields.note_digest = wrong_digest;
    let items = vec![sign_payload(&encode_witness(&fields), b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "noteBodyDigest");
}

#[test]
fn invalid_or_unavailable_strict_signatures_are_refused() {
    let fixture = fixture();
    let needs = required(&fixture);
    for (signature, kind, field) in [
        (&b"bad"[..], StrictHeadErrorKind::ScopeMismatch, "sig"),
        (&b"ok"[..], StrictHeadErrorKind::ScopeMismatch, "sigAlg"),
    ] {
        let payload = encode_witness(&fields_for(
            &fixture.heads.target_cover,
            1,
            &fixture.note_digest,
        ));
        let item = if field == "sigAlg" {
            [
                e::b(&payload),
                e::b(b"not-a-strict-algorithm"),
                e::b(signature),
            ]
            .concat()
        } else {
            sign_payload(&payload, signature)
        };
        let error = verify_items(&fixture, &[item], &needs).unwrap_err();
        assert_eq!(error.kind, kind);
        assert_eq!(error.field, field);
    }
}

#[test]
fn disabled_signature_algorithm_is_not_enabled() {
    let mut fixture = fixture();
    fixture.signatures.enabled = false;
    let items = vec![witness_item(
        &fixture,
        &fixture.heads.target_cover,
        1,
        b"ok",
    )];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::NotEnabled);
    assert_eq!(error.field, "sigAlg");
}

#[test]
fn section_items_must_be_in_canonical_length_then_byte_order() {
    let fixture = fixture();
    let mut items = positive_items(&fixture);
    items.reverse();
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::InvalidValue);
    assert_eq!(error.field, "section11.order");
}

#[test]
fn valid_witness_for_an_unrequired_head_is_unused_evidence() {
    let fixture = fixture();
    let mut items = positive_items(&fixture);
    items.push(witness_item(
        &fixture,
        &fixture.heads.target_anchor,
        3,
        b"ok-extra",
    ));
    let items = canonical(items);
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::UnusedInput);
    assert_eq!(error.field, "unusedStrictWitness");
}

#[test]
fn inactive_strict_profile_is_not_enabled() {
    let fixture = fixture();
    let items = positive_items(&fixture);
    let needs = required(&fixture);
    let default_only = ProfileSet::singleton(Profile::Default);
    let error = verify_with_profiles(&fixture, &items, &needs, &default_only).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::NotEnabled);
}

#[test]
fn malformed_signed_envelope_is_refused_with_exact_shape() {
    let fixture = fixture();
    let payload = encode_witness(&fields_for(
        &fixture.heads.target_cover,
        1,
        &fixture.note_digest,
    ));
    let needs = required(&fixture);

    let trailing = [sign_payload(&payload, b"ok"), vec![0]].concat();
    let error = verify_items(&fixture, &[trailing], &needs).unwrap_err();
    assert_eq!(error.kind, StrictHeadErrorKind::TrailingBytes);

    let empty_sig = [e::b(&payload), e::b(ALG_STRICT), e::b(b"")].concat();
    let error = verify_items(&fixture, &[empty_sig], &needs).unwrap_err();
    assert_eq!(error.kind, StrictHeadErrorKind::InvalidValue);
    assert_eq!(error.field, "sig");
}

#[test]
fn unknown_head_payload_cannot_be_anchored_to_verified_native_heads() {
    let fixture = fixture();
    let mut fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
    fields.head_payload = (b"sha384".to_vec(), vec![0x99; 48]);
    let items = vec![sign_payload(&encode_witness(&fields), b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "nativeHeadPayload");
}

#[test]
fn at07_composite_header_is_never_downgraded_to_a_strict_witness() {
    let fixture = fixture();
    let fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
    let payload = encode_witness_with_header(&fields, &e::sh_composite(1));
    let items = vec![sign_payload(&payload, b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "sh.profile");
}

#[test]
fn at07_operator_field_must_use_that_operators_strict_key() {
    let fixture = fixture();
    let fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
    let payload = encode_witness_with_header(&fields, &sh_strict_key(operator_key(2)));
    let items = vec![sign_payload(&payload, b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "sh.keyId");
}

#[test]
fn foreign_log_scope_is_refused_before_a_statement_can_count() {
    let fixture = fixture();
    let mut fields = fields_for(&fixture.heads.target_cover, 1, &fixture.note_digest);
    fields.log = [0x77; 16];
    let items = vec![sign_payload(&encode_witness(&fields), b"ok")];
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "log");
}

#[test]
fn roster_without_strict_typed_keys_is_not_enabled() {
    let mut fixture = fixture();
    fixture.note_time.roster.operators[0].strict_pk = None;
    let items = positive_items(&fixture);
    let needs = required(&fixture);
    let error = verify_items(&fixture, &items, &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::NotEnabled);
    assert_eq!(error.field, "strictTypedPK");
}

#[test]
fn zero_roster_quorum_never_makes_missing_evidence_strict() {
    let mut fixture = fixture();
    fixture.note_time.roster.q = 0;
    let needs = required(&fixture);
    let error = verify_items(&fixture, &[], &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::InvalidValue);
    assert_eq!(error.field, "rosterQuorum");
}

#[test]
fn empty_section_is_missing_strict_assurance_not_success() {
    let fixture = fixture();
    let needs = required(&fixture);
    let verified = verify_items(&fixture, &[], &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Missing);
    assert_eq!(verified.unsatisfied.len(), 2);
}

#[test]
fn ordinary_capsule_with_no_strict_requirement_or_evidence_is_not_required() {
    let mut fixture = fixture();
    for operator in &mut fixture.note_time.roster.operators {
        operator.strict_pk = None;
    }

    let verified = verify_items(&fixture, &[], &[]).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::NotRequired);
    assert!(verified.heads.is_empty());
    assert!(verified.unsatisfied.is_empty());
    assert_eq!(verified.capsule_binding, None);
}

#[test]
fn nonempty_strict_section_with_no_required_heads_is_refused() {
    let fixture = fixture();
    let items = vec![witness_item(
        &fixture,
        &fixture.heads.target_cover,
        1,
        b"ok",
    )];

    let error = verify_items(&fixture, &items, &[]).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::UnusedInput);
    assert_eq!(error.field, "unusedStrictWitness");
}

#[test]
fn stage_outputs_from_another_same_domain_capsule_are_refused() {
    let fixture = fixture();
    let items = positive_items(&fixture);
    let needs = required(&fixture);
    let original_capsule = capsule_for(&items);
    let original_binding = capsule_binding_for(&original_capsule);
    let mut changed_capsule = capsule_for(&items);
    changed_capsule.sections[2]
        .items
        .push(b"different section-3 evidence");

    let mut heads = fixture.heads.clone();
    let mut note_time = fixture.note_time.clone();
    heads.capsule_binding = original_binding.clone();
    note_time.capsule_binding = original_binding;
    let input = StrictHeadsInput {
        capsule: &changed_capsule,
        profiles: &fixture.profiles,
        heads: &heads,
        note_time: &note_time,
        keys: &fixture.keys,
        native: &fixture.native,
        signatures: &fixture.signatures,
        required: &needs,
    };
    let error = verify_strict_heads(&input).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::ScopeMismatch);
    assert_eq!(error.field, "capsuleBinding");
}

#[test]
fn exact_payload_index_reaches_late_historical_head() {
    let mut fixture = fixture();
    for index in 0..48u8 {
        let fill = 0x80u8.wrapping_add(index);
        fixture.heads.historical_heads.push(head(
            NativeHeadRole::Historical,
            checkpoint(
                0x40u8.wrapping_add(index),
                CheckpointKind::Artifact,
                u64::from(index) + 20,
                6,
                30,
                fill,
            ),
            fill,
        ));
    }
    let target = fixture.heads.historical_heads.last().unwrap().clone();
    let items = canonical(vec![
        witness_item(&fixture, &target, 1, b"ok"),
        witness_item(&fixture, &target, 2, b"ok"),
    ]);
    let needs = vec![StrictHeadNeed::exact(&target)];

    let verified = verify_items(&fixture, &items, &needs).unwrap();

    assert_eq!(verified.status, StrictWitnessStatus::Verified);
    assert!(verified.unsatisfied.is_empty());
    assert_eq!(verified.heads.len(), 1);
    assert_eq!(verified.heads[0].operators.len(), 2);
}

#[test]
fn trailing_bytes_inside_non_first_log_witness_payload_are_structural() {
    let fixture = fixture();
    let mut payload = encode_witness(&fields_for(
        &fixture.heads.journal_cover,
        1,
        &fixture.note_digest,
    ));
    payload.push(0);
    let item = sign_payload(&payload, b"ok");
    let needs = required(&fixture);

    let error = verify_items(&fixture, &[item], &needs).unwrap_err();

    assert_eq!(error.kind, StrictHeadErrorKind::TrailingBytes);
    assert_eq!(error.field, "trailing");
}
