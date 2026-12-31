use super::{
    local_store_path, parse_key_id, validate_label, KeyId, Repo, ResolvedTrust, ScopeStore,
    TrustScope, TrustStore, MAX_LABEL_LEN,
};
use std::path::Path;

fn key_id(byte: u8) -> KeyId {
    KeyId([byte; 48])
}

#[test]
fn round_trip_preserves_labels_with_control_chars_and_trust_states() {
    let mut store = ScopeStore::default();
    let a = key_id(0xaa);
    let b = key_id(0xbb);
    let c = key_id(0xcc);

    store
        .set_trusted(a, Some("laptop\x1b[31m\nwith spaces".to_owned()))
        .unwrap();
    store.set_label(b, "untrusted-collab".to_owned()).unwrap();
    store.clear_trust(c, true);

    let rendered = store.render();
    let parsed = ScopeStore::parse(rendered.as_bytes(), Path::new("key-trust")).unwrap();
    assert_eq!(parsed, store);
}

#[test]
fn merge_prefers_local_overrides_per_field_over_global() {
    let a = key_id(0x11);
    let b = key_id(0x22);
    let c = key_id(0x33);

    let mut global = ScopeStore::default();
    global.set_trusted(a, Some("global-a".to_owned())).unwrap();
    global.set_trusted(b, Some("global-b".to_owned())).unwrap();

    let mut local = ScopeStore::default();
    // Local overrides only the label for `a`: trust remains true from global.
    local.set_label(a, "local-a".to_owned()).unwrap();
    // Local explicitly untrusts `b`: label remains from global, trust becomes false.
    local.clear_trust(b, true);
    // Local-only entry `c`.
    local.set_trusted(c, Some("local-c".to_owned())).unwrap();

    let merged = TrustStore::merge(&global, &local);
    assert_eq!(
        merged.get(&a),
        Some(&ResolvedTrust {
            label: Some("local-a".to_owned()),
            trusted: true,
            revoked: false,
            revocation_reason: None,
            scope: TrustScope::Local,
        })
    );
    assert_eq!(
        merged.get(&b),
        Some(&ResolvedTrust {
            label: Some("global-b".to_owned()),
            trusted: false,
            revoked: false,
            revocation_reason: None,
            scope: TrustScope::Local,
        })
    );
    assert_eq!(
        merged.get(&c),
        Some(&ResolvedTrust {
            label: Some("local-c".to_owned()),
            trusted: true,
            revoked: false,
            revocation_reason: None,
            scope: TrustScope::Local,
        })
    );
}

#[test]
fn revocation_round_trips_and_merges_with_backward_compatible_format_1() {
    let a = key_id(0x11);
    let b = key_id(0x22);
    let c = key_id(0x33);

    let mut global = ScopeStore::default();
    global.set_trusted(a, Some("alice".to_owned())).unwrap();
    global
        .set_revoked(
            b,
            Some("lost laptop".to_owned()),
            Some("bob-old".to_owned()),
        )
        .unwrap();
    global
        .set_revoked(c, Some("compromised key".to_owned()), None)
        .unwrap();

    let rendered = global.render();
    assert!(rendered.starts_with("format = 1\n"), "{rendered}");
    let parsed = ScopeStore::parse(rendered.as_bytes(), Path::new("key-trust")).unwrap();
    assert_eq!(parsed, global);

    // Local label-only override preserves global revocation; local revocation overrides global trust.
    let mut local = ScopeStore::default();
    local.set_label(b, "bob-renamed".to_owned()).unwrap();
    local
        .set_revoked(a, Some("rotated".to_owned()), None)
        .unwrap();

    let merged = TrustStore::merge(&global, &local);
    assert!(merged.is_revoked(&a));
    assert!(!merged.is_trusted(&a));
    assert_eq!(merged.label(&a), Some("alice"));
    assert_eq!(merged.revocation_reason(&a), Some("rotated"));

    assert!(merged.is_revoked(&b));
    assert!(!merged.is_trusted(&b));
    assert_eq!(merged.label(&b), Some("bob-renamed"));
    assert_eq!(merged.revocation_reason(&b), Some("lost laptop"));

    assert!(merged.is_revoked(&c));
    assert_eq!(merged.label(&c), None);
    assert_eq!(merged.revocation_reason(&c), Some("compromised key"));
}

#[test]
fn parse_rejects_bad_header_duplicate_key_and_invalid_hex() {
    assert!(ScopeStore::parse(b"format = 2\n", Path::new("t")).is_err());
    assert!(ScopeStore::parse(b"", Path::new("t")).is_err());
    let hex_a = hex::encode([0xaa; 48]);
    let dup = format!("format = 1\n{hex_a} trusted\n{hex_a} untrusted\n");
    assert!(ScopeStore::parse(dup.as_bytes(), Path::new("t")).is_err());
    let bad_label = format!("format = 1\n{hex_a} trusted zzzz\n");
    assert!(ScopeStore::parse(bad_label.as_bytes(), Path::new("t")).is_err());
}

#[test]
fn parse_key_id_accepts_96_hex_and_rejects_other_lengths() {
    let hex_upper = hex::encode([0xab; 48]).to_uppercase();
    assert_eq!(parse_key_id(&hex_upper).unwrap(), key_id(0xab));
    assert!(parse_key_id("abcd").is_err());
    assert!(parse_key_id(&"g".repeat(96)).is_err());
}

#[test]
fn validate_label_rejects_empty_and_overlong() {
    assert!(validate_label("").is_err());
    assert!(validate_label(&"a".repeat(MAX_LABEL_LEN + 1)).is_err());
    assert!(validate_label(&"a".repeat(MAX_LABEL_LEN)).is_ok());
}

#[test]
fn load_merged_or_warn_reports_global_keystore_error_and_keeps_local_entries() {
    let dir = crate::ops::test_support::TestDir::new();
    let repo = Repo::init(
        &dir.0,
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::Profile::Default,
    )
    .unwrap();
    let local_key = key_id(0x44);
    let mut local = ScopeStore::default();
    local
        .set_trusted(local_key, Some("repo-signer".to_owned()))
        .unwrap();
    local.save(&local_store_path(&repo), false).unwrap();

    let mut stderr_buf = Vec::new();
    let merged = TrustStore::load_merged_or_warn_with(
        &repo,
        Err(pqvcs_keystore::KeyStoreError::NoLocation),
        &mut stderr_buf,
    );
    let warning = String::from_utf8(stderr_buf).unwrap();
    assert!(
        warning.contains("ord: warning:"),
        "expected warning prefix: {warning}"
    );
    assert!(
        warning.contains("PQVCS_KEY_DIR") || warning.contains("key store"),
        "expected keystore error details: {warning}"
    );
    assert_eq!(merged.label(&local_key), Some("repo-signer"));
    assert!(merged.is_trusted(&local_key));
}
