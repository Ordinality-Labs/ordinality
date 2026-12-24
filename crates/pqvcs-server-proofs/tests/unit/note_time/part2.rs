use super::*;

#[test]
fn duplicate_wire_signature_identities_are_rejected_but_distinct_key_ids_may_share_names() {
    let note = signed_note(ORIGIN, 12);
    let mut duplicate = note.clone();
    let needle = b"\n\xE2\x80\x94 op2 ";
    let at = duplicate
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    duplicate[at + 5..at + 8].copy_from_slice(b"op1");
    assert!(parse_publication_note(&duplicate, 0).is_err());

    // Same display name with a distinct four-byte key identity is a distinct signer identity.
    let mut distinct = note;
    let sig_pos = distinct
        .windows(SIG_B64.len())
        .rposition(|w| w == SIG_B64.as_bytes())
        .unwrap();
    distinct[sig_pos..sig_pos + 4].copy_from_slice(b"NTIz"); // base64 for "523" prefix, distinct key bytes after decode
    distinct[at + 5..at + 8].copy_from_slice(b"op1");
    assert!(parse_publication_note(&distinct, 0).is_ok());
}

#[test]
fn consistency_proof_decoder_accepts_the_rfc_seed_boundary() {
    let fixture = Fixture::new();
    let parsed = parse_publication_note(&fixture.covering_note, 0).unwrap();
    let ticket = ticket_fixture(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
    );
    let response = intake_response(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
        fixture.freshness.nonce,
        ticket.intake_root.clone(),
        parsed.digest32,
        fixture.policy.clone(),
        b"ok",
    );
    let nodes: Vec<Vec<u8>> = (0..MAX_CONSISTENCY_PROOF_NODES)
        .map(|i| e::b(&[i as u8; 48]))
        .collect();
    let body = [
        e::b(&response),
        e::u(1),
        e::b(&ticket.intake_root),
        e::list(&[e::b(&ticket_item_bytes(&ticket.evidence))]),
        e::list(&nodes),
    ]
    .concat();
    assert!(decode_item(&item(VARIANT_INTAKE_EVIDENCE, &body)).is_ok());
}
