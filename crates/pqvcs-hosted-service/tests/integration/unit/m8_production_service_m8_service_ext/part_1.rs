use super::*;

#[test]
fn extractor_reads_policy_scope() {
    let scope =
        WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire scope");
    let mut key = Vec::new();
    for bytes in [
        &scope.team[..],
        &scope.repository[..],
        &scope.authority_journal[..],
        &scope.target_log[..],
        scope.target.as_bytes(),
    ] {
        let _ = put_b(&mut key, bytes);
    }
    let mut payload = Vec::new();
    let _ = put_b(&mut payload, &key);
    assert_eq!(
        ControlPlaneScopeExtractor
            .extract_scope("policy-publish", &payload)
            .expect("extract"),
        Some(scope)
    );
}

#[test]
fn extractor_rejects_malformed_scope() {
    assert_eq!(
        ControlPlaneScopeExtractor.extract_scope("review", &[1, 2, 3]),
        Err(PayloadScopeError::Malformed)
    );
}

#[test]
fn recovery_scope_key_mismatch_fails_closed() {
    assert!(validate_recovery_scope_key([1; 48], [1; 48]).is_ok());
    assert!(validate_recovery_scope_key([1; 48], [2; 48]).is_err());
}

#[test]
fn hex_parser_requires_exact_width() {
    let value = json!({"x":"0102"});
    assert!(fixed_hex::<2>(&value, "x").is_ok());
    assert!(fixed_hex::<3>(&value, "x").is_err());
}

#[test]
fn scoped_recovery_key_round_trips_and_fails_closed_for_wrong_scope() {
    let scope = [7u8; 48];
    let keys = ScopedRecoveryKeyCustody::new(scope, 1, &[3u8; 32]).expect("key custody");
    let ciphertext = keys
        .encrypt(&scope, 1, b"test-aad", b"sealed-journal")
        .expect("encrypt");
    assert_ne!(ciphertext, b"sealed-journal");
    assert_eq!(
        keys.decrypt(&scope, 1, b"test-aad", &ciphertext)
            .expect("decrypt"),
        b"sealed-journal"
    );
    assert!(!keys.key_available(&[8u8; 48], 1));
    assert!(keys
        .decrypt(&[8u8; 48], 1, b"test-aad", &ciphertext)
        .is_err());
}

#[test]
fn backup_bootstrap_seeds_key_and_hmac_signed_floors() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-bootstrap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let service = Arc::new(BackupCustodyService::new(
        BackupCustodyDaemon::new(dir.clone(), &[9u8; 32]).expect("daemon"),
    ));
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let floor_auth = HmacFloorAuth::new(&[5u8; 32]).expect("floor auth");
    seed_backup_custody(&service, &wire, [7u8; 48], 1, &[3u8; 32], &floor_auth, 1)
        .expect("seed backup custody");
    // Re-seeding the exact same disposable fixture is inert and must not
    // prevent a service restart.
    seed_backup_custody(&service, &wire, [7u8; 48], 1, &[3u8; 32], &floor_auth, 1)
        .expect("idempotent reseed");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn digest_array_accepts_string_entries_and_fails_closed() {
    let valid = json!([
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ]);
    let values = valid.as_array().expect("array");
    let digests = fixed_hex_array::<48>(values, "serviceLeafDigestsHex[]")
        .expect("valid string digest array");
    assert_eq!(digests.len(), 2);
    assert!(digests.contains(&[0; 48]));
    assert!(digests.contains(&[0xff; 48]));

    for invalid in [
        json!(["00"]),
        json!(["00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000g"]),
        json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]),
        json!([0]),
        json!([{"serviceLeafDigestsHex[]": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}]),
    ] {
        let values = invalid.as_array().expect("array");
        assert!(
            fixed_hex_array::<48>(values, "serviceLeafDigestsHex[]").is_err(),
            "invalid digest array accepted: {invalid}"
        );
    }
}
#[test]
fn scope_parser_preserves_wire_and_repository_identity() {
    let value = json!({
        "teamHex": "01010101010101010101010101010101",
        "repositoryHex": "02020202020202020202020202020202",
        "authorityJournalHex": "03030303030303030303030303030303",
        "targetLogHex": "04040404040404040404040404040404",
        "target": "refs/heads/main",
        "repositoryFormat": 1,
        "repositoryHashAlgorithm": "sha384",
        "repositorySignatureProfile": "pqvcs-profile-strict-v1"
    });
    let (wire, core) = parse_scope_pair(&value).expect("scope pair");
    assert_eq!(wire.team, [1; 16]);
    assert_eq!(core.repository.repository_id, [2; 16]);
    assert_eq!(core.authority_journal_id, [3; 16]);
    assert_eq!(core.target, b"refs/heads/main");
}
