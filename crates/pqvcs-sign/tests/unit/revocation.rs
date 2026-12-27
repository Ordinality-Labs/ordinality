use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_sign::revocation::{
    parse_and_verify_manifest, sign_entry, EntryKind, RevocationEntry, RevocationManifest,
};

#[test]
fn signed_manifest_round_trip_and_tamper_detection() {
    let old = KeyPair::generate(Profile::Default).unwrap();
    let new = KeyPair::generate(Profile::Strict).unwrap();
    let entry = sign_entry(
        &old,
        EntryKind::Rotate,
        old.key_id(),
        Some(new.key_id()),
        "superseded".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered, &[]).unwrap();
    assert!(parsed.check_not_revoked(&old.key_id()).is_err());
    assert!(parsed.check_not_revoked(&new.key_id()).is_ok());

    let tampered = rendered.replace("superseded", "tampered!!");
    assert!(parse_and_verify_manifest(&tampered, &[]).is_err());
}

#[test]
fn self_revocation_is_accepted_without_pinned_authorities() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let entry = sign_entry(
        &key,
        EntryKind::Revoke,
        key.key_id(),
        None,
        "key_compromise".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered, &[]).unwrap();
    assert!(parsed.check_not_revoked(&key.key_id()).is_err());
}

#[test]
fn unauthorized_third_party_revocation_is_rejected_until_authority_is_pinned() {
    let victim = KeyPair::generate(Profile::Default).unwrap();
    let attacker = KeyPair::generate(Profile::Default).unwrap();
    let other_authority = KeyPair::generate(Profile::Default).unwrap();
    let entry = sign_entry(
        &attacker,
        EntryKind::Revoke,
        victim.key_id(),
        Some(attacker.key_id()),
        "forged_revocation".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    // Rejected when no authorities are pinned.
    let err = parse_and_verify_manifest(&rendered, &[]).unwrap_err();
    assert!(err.contains("unauthorized revocation signer"), "err={err}");

    // Rejected when a different authority is pinned.
    let wrong_err = parse_and_verify_manifest(&rendered, &[other_authority.key_id()]).unwrap_err();
    assert!(
        wrong_err.contains("unauthorized revocation signer"),
        "err={wrong_err}"
    );

    // Accepted only when the entry signer is explicitly pinned as an authority.
    let parsed = parse_and_verify_manifest(&rendered, &[attacker.key_id()]).unwrap();
    assert!(parsed.check_not_revoked(&victim.key_id()).is_err());
}

#[test]
fn mixed_manifest_rejects_entire_manifest_if_any_entry_is_unauthorized() {
    let self_key = KeyPair::generate(Profile::Default).unwrap();
    let victim = KeyPair::generate(Profile::Default).unwrap();
    let admin = KeyPair::generate(Profile::Default).unwrap();

    let self_entry = sign_entry(
        &self_key,
        EntryKind::Revoke,
        self_key.key_id(),
        None,
        "self_revoked".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let admin_entry = sign_entry(
        &admin,
        EntryKind::Revoke,
        victim.key_id(),
        None,
        "admin_revoked".to_owned(),
        1_750_000_000_001,
    )
    .unwrap();

    let mut manifest = RevocationManifest::default();
    manifest.push_verified(self_entry);
    manifest.push_verified(admin_entry);
    let rendered = manifest.to_json().render();

    let err = parse_and_verify_manifest(&rendered, &[]).unwrap_err();
    assert!(err.contains("entry 1"), "err={err}");
    assert!(err.contains("unauthorized revocation signer"), "err={err}");

    let parsed = parse_and_verify_manifest(&rendered, &[admin.key_id()]).unwrap();
    assert!(parsed.check_not_revoked(&self_key.key_id()).is_err());
    assert!(parsed.check_not_revoked(&victim.key_id()).is_err());
}

fn make_revoke(signer: &KeyPair, revoked: KeyId, reason: &str, ts: u64) -> RevocationEntry {
    sign_entry(
        signer,
        EntryKind::Revoke,
        revoked,
        None,
        reason.to_owned(),
        ts,
    )
    .unwrap()
}

#[test]
fn empty_manifest_is_accepted() {
    let rendered = RevocationManifest::default().to_json().render();
    let parsed = parse_and_verify_manifest(&rendered, &[]).unwrap();
    assert!(parsed.entries.is_empty());
}

#[test]
fn multi_entry_manifest_with_repeated_signer_verifies_in_batch() {
    let authority = KeyPair::generate(Profile::Default).unwrap();
    let mut manifest = RevocationManifest::default();
    let mut revoked_ids = Vec::new();
    for i in 0..6u64 {
        let victim = KeyPair::generate(Profile::Default).unwrap();
        let reason = format!("batch_revoke_{i}");
        manifest.push_verified(make_revoke(
            &authority,
            victim.key_id(),
            &reason,
            1_750_000_000_000 + i,
        ));
        revoked_ids.push(victim.key_id());
    }
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered, &[authority.key_id()]).unwrap();
    assert_eq!(parsed.entries.len(), 6);
    for (idx, id) in revoked_ids.iter().enumerate() {
        assert_eq!(parsed.entries[idx].revoked_key_id, *id);
        assert!(parsed.check_not_revoked(id).is_err());
    }
}

#[test]
fn multi_entry_manifest_with_mixed_signers_verifies_in_batch() {
    let default_key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let authority = KeyPair::generate(Profile::Default).unwrap();
    let delegated = KeyPair::generate(Profile::Strict).unwrap();

    let mut manifest = RevocationManifest::default();
    manifest.push_verified(make_revoke(
        &default_key,
        default_key.key_id(),
        "default_self",
        1_750_000_000_010,
    ));
    manifest.push_verified(
        sign_entry(
            &strict_key,
            EntryKind::Rotate,
            strict_key.key_id(),
            Some(delegated.key_id()),
            "strict_self".to_owned(),
            1_750_000_000_011,
        )
        .unwrap(),
    );
    manifest.push_verified(make_revoke(
        &authority,
        delegated.key_id(),
        "authority_revoke",
        1_750_000_000_012,
    ));
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered, &[authority.key_id()]).unwrap();
    assert_eq!(parsed.entries.len(), 3);
    assert!(parsed.check_not_revoked(&default_key.key_id()).is_err());
    assert!(parsed.check_not_revoked(&strict_key.key_id()).is_err());
    assert!(parsed.check_not_revoked(&delegated.key_id()).is_err());
}

#[test]
fn cached_signer_key_id_mismatch_is_rejected() {
    let authority = KeyPair::generate(Profile::Default).unwrap();
    let other = KeyPair::generate(Profile::Default).unwrap();
    let victim1 = KeyPair::generate(Profile::Default).unwrap();
    let victim2 = KeyPair::generate(Profile::Default).unwrap();

    let entry0 = make_revoke(&authority, victim1.key_id(), "first", 1_750_000_000_020);
    let mut entry1 = make_revoke(&authority, victim2.key_id(), "second", 1_750_000_000_021);
    // Reuse authority's cached public key bytes with a forged signer_key_id.
    entry1.signer_key_id = other.key_id();

    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry0);
    manifest.push_verified(entry1);
    let rendered = manifest.to_json().render();

    let err =
        parse_and_verify_manifest(&rendered, &[authority.key_id(), other.key_id()]).unwrap_err();
    assert_eq!(
        err,
        "entry 1: signer_key_id does not match signer_public_key"
    );
}

#[test]
fn multiple_invalid_signatures_report_lowest_manifest_index() {
    let authority = KeyPair::generate(Profile::Default).unwrap();
    let mut manifest = RevocationManifest::default();
    for i in 0..4u64 {
        let victim = KeyPair::generate(Profile::Default).unwrap();
        let reason = format!("entry_{i}");
        let mut entry = make_revoke(&authority, victim.key_id(), &reason, 1_750_000_000_030 + i);
        if i == 1 || i == 3 {
            entry.signature[0] ^= 0xff;
        }
        manifest.push_verified(entry);
    }
    let rendered = manifest.to_json().render();

    let err = parse_and_verify_manifest(&rendered, &[authority.key_id()]).unwrap_err();
    assert!(
        err.starts_with("entry 1: revocation entry signature invalid:"),
        "err={err}"
    );
}
