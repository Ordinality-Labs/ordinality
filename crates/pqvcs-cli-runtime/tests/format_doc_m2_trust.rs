//! Golden vector and `docs/m2/format.md` Section 10 conformance tests for
//! `key-trust` (`ScopeStore`, `TrustStore::merge`) and `format = 1` team signer
//! manifests (`TrustManifest`).

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_runtime::trust::{
    parse_key_id, ScopeStore, TrustEntry, TrustScope, TrustStore, MAX_LABEL_LEN,
    MAX_TRUST_STORE_LEN,
};
use pqvcs_cli_runtime::trust_manifest::{
    ManifestEntry, ManifestPublicKey, ManifestStatus, TrustManifest, MAX_MANIFEST_LEN,
    MAX_MANIFEST_PUBLIC_KEY_LEN,
};
use pqvcs_kernel::crypto::KeyId;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

fn key_id(byte: u8) -> KeyId {
    KeyId([byte; 48])
}

#[cfg(unix)]
fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ord-trust-conformance-{}-{}-{n}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn extract_section<'a>(doc: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let start = doc
        .find(start_marker)
        .unwrap_or_else(|| panic!("docs/m2/format.md missing `{start_marker}`"));
    let tail = &doc[start..];
    let end = tail.find(end_marker).unwrap_or_else(|| {
        panic!("docs/m2/format.md missing `{end_marker}` after `{start_marker}`")
    });
    &tail[..end]
}

fn extract_text_block_after(section: &str, heading: &str) -> String {
    let idx = section
        .find(heading)
        .unwrap_or_else(|| panic!("section missing `{heading}`"));
    let mut lines = section[idx..].lines();
    for line in lines.by_ref() {
        if line == "```text" {
            let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
            return format!("{}\n", body.join("\n"));
        }
    }
    panic!("no ```text block found after `{heading}`");
}

#[test]
fn golden_key_trust_vector_round_trips_all_states_and_revoked_forms() {
    let path = vectors_dir().join("key-trust.txt");
    let raw = fs::read_to_string(&path).unwrap();
    let parsed = ScopeStore::parse(raw.as_bytes(), &path).unwrap();

    assert_eq!(parsed.entries().len(), 7);
    assert_eq!(
        parsed.entries().get(&key_id(0x11)),
        Some(&TrustEntry {
            label: Some("alice-laptop".to_owned()),
            trusted: Some(true),
            revoked: false,
            revocation_reason: None,
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x22)),
        Some(&TrustEntry {
            label: None,
            trusted: Some(false),
            revoked: false,
            revocation_reason: None,
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x33)),
        Some(&TrustEntry {
            label: Some("external-reviewer".to_owned()),
            trusted: None,
            revoked: false,
            revocation_reason: None,
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x44)),
        Some(&TrustEntry {
            label: None,
            trusted: Some(false),
            revoked: true,
            revocation_reason: None,
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x55)),
        Some(&TrustEntry {
            label: Some("old-ci-bot".to_owned()),
            trusted: Some(false),
            revoked: true,
            revocation_reason: None,
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x66)),
        Some(&TrustEntry {
            label: None,
            trusted: Some(false),
            revoked: true,
            revocation_reason: Some("compromised key".to_owned()),
        })
    );
    assert_eq!(
        parsed.entries().get(&key_id(0x77)),
        Some(&TrustEntry {
            label: Some("bob-old".to_owned()),
            trusted: Some(false),
            revoked: true,
            revocation_reason: Some("lost laptop".to_owned()),
        })
    );

    assert_eq!(parsed.render(), raw);
}

#[test]
fn key_trust_rejects_invalid_dash_placeholder_reasons_and_malformed_lines() {
    let k = hex::encode([0xaa; 48]);
    let ok_hex = hex::encode(b"ok");
    let too_long_hex = hex::encode(vec![b'a'; MAX_LABEL_LEN + 1]);

    let invalid_cases = [
        // `-` placeholder is rejected whenever trust is not `revoked` or 4th reason field is absent.
        format!("format = 1\n{k} trusted -\n"),
        format!("format = 1\n{k} untrusted -\n"),
        format!("format = 1\n{k} unset -\n"),
        format!("format = 1\n{k} revoked -\n"),
        format!("format = 1\n{k} trusted - {ok_hex}\n"),
        format!("format = 1\n{k} untrusted - {ok_hex}\n"),
        format!("format = 1\n{k} unset - {ok_hex}\n"),
        // 4th reason field is rejected when trust is not `revoked`.
        format!("format = 1\n{k} trusted {ok_hex} {ok_hex}\n"),
        format!("format = 1\n{k} untrusted {ok_hex} {ok_hex}\n"),
        format!("format = 1\n{k} unset {ok_hex} {ok_hex}\n"),
        // 5+ fields are rejected.
        format!("format = 1\n{k} revoked {ok_hex} {ok_hex} {ok_hex}\n"),
        // Empty / overlong / invalid hex / invalid UTF-8 reason or label.
        format!("format = 1\n{k} revoked - \n"),
        format!("format = 1\n{k} revoked - {too_long_hex}\n"),
        format!("format = 1\n{k} revoked - zzzz\n"),
        format!("format = 1\n{k} revoked - ff\n"),
        format!("format = 1\n{k} trusted {too_long_hex}\n"),
        format!("format = 1\n{k} trusted ff\n"),
        // Invalid trust state, header, or duplicate Key_ID.
        format!("format = 1\n{k} active {ok_hex}\n"),
        format!("format = 1\n{k} revoked\n{k} trusted\n"),
        "format = 2\n".to_owned(),
        String::new(),
    ];

    for case in &invalid_cases {
        assert!(
            ScopeStore::parse(case.as_bytes(), Path::new("key-trust")).is_err(),
            "expected key-trust parse error for: {case:?}"
        );
    }
}

#[test]
fn trust_store_merge_matches_documented_revocation_and_override_precedence() {
    let inherit_revoked = key_id(0x11);
    let local_revoke_inherits_label = key_id(0x22);
    let local_revoke_inherits_reason = key_id(0x33);
    let local_trust_overrides_revoked = key_id(0x44);
    let local_untrust_overrides_revoked = key_id(0x55);

    let mut global = ScopeStore::default();
    global
        .set_revoked(
            inherit_revoked,
            Some("global-reason".to_owned()),
            Some("g-label".to_owned()),
        )
        .unwrap();
    global
        .set_trusted(local_revoke_inherits_label, Some("alice".to_owned()))
        .unwrap();
    global
        .set_revoked(
            local_revoke_inherits_reason,
            Some("original-reason".to_owned()),
            Some("bob".to_owned()),
        )
        .unwrap();
    global
        .set_revoked(
            local_trust_overrides_revoked,
            Some("global-revoked".to_owned()),
            Some("carol".to_owned()),
        )
        .unwrap();
    global
        .set_revoked(
            local_untrust_overrides_revoked,
            Some("global-revoked".to_owned()),
            Some("dave".to_owned()),
        )
        .unwrap();

    let mut local = ScopeStore::default();
    local
        .set_label(inherit_revoked, "local-label".to_owned())
        .unwrap();
    local
        .set_revoked(
            local_revoke_inherits_label,
            Some("rotated".to_owned()),
            None,
        )
        .unwrap();
    local
        .set_revoked(local_revoke_inherits_reason, None, None)
        .unwrap();
    local
        .set_trusted(local_trust_overrides_revoked, None)
        .unwrap();
    local.clear_trust(local_untrust_overrides_revoked, true);

    let merged = TrustStore::merge(&global, &local);

    assert!(merged.is_revoked(&inherit_revoked));
    assert!(!merged.is_trusted(&inherit_revoked));
    assert!(merged.is_excluded_signer(&inherit_revoked));
    assert_eq!(merged.label(&inherit_revoked), Some("local-label"));
    assert_eq!(
        merged.revocation_reason(&inherit_revoked),
        Some("global-reason")
    );
    assert_eq!(merged.entries()[&inherit_revoked].scope, TrustScope::Local);

    assert!(merged.is_revoked(&local_revoke_inherits_label));
    assert!(!merged.is_trusted(&local_revoke_inherits_label));
    assert_eq!(merged.label(&local_revoke_inherits_label), Some("alice"));
    assert_eq!(
        merged.revocation_reason(&local_revoke_inherits_label),
        Some("rotated")
    );

    assert!(merged.is_revoked(&local_revoke_inherits_reason));
    assert_eq!(
        merged.revocation_reason(&local_revoke_inherits_reason),
        Some("original-reason")
    );

    assert!(merged.is_trusted(&local_trust_overrides_revoked));
    assert!(!merged.is_revoked(&local_trust_overrides_revoked));
    assert!(!merged.is_excluded_signer(&local_trust_overrides_revoked));
    assert_eq!(
        merged.revocation_reason(&local_trust_overrides_revoked),
        None
    );
    assert_eq!(merged.label(&local_trust_overrides_revoked), Some("carol"));

    assert!(!merged.is_trusted(&local_untrust_overrides_revoked));
    assert!(!merged.is_revoked(&local_untrust_overrides_revoked));
    assert!(merged.is_excluded_signer(&local_untrust_overrides_revoked));
    assert_eq!(
        merged.revocation_reason(&local_untrust_overrides_revoked),
        None
    );
}

#[test]
fn golden_team_manifest_vector_round_trips_and_resolves_public_keys() {
    let manifest_path = vectors_dir().join("team-manifest.manifest");
    let raw = fs::read_to_string(&manifest_path).unwrap();

    let parsed = TrustManifest::load(&manifest_path).unwrap();
    assert_eq!(parsed.render(), raw);
    assert_eq!(parsed.entries().len(), 3);

    let comp_id = parse_key_id(
        "102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6",
    )
    .unwrap();
    let strict_id = parse_key_id(
        "4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394",
    )
    .unwrap();
    let revoked_id = key_id(0xcc);

    let comp_entry = &parsed.entries()[&comp_id];
    assert_eq!(comp_entry.label, "alice-laptop");
    assert_eq!(comp_entry.status, ManifestStatus::Active);
    assert!(matches!(
        comp_entry.public_key,
        Some(ManifestPublicKey::Inline(_))
    ));
    let comp_pk = TrustManifest::resolve_public_key(comp_entry, &vectors_dir())
        .unwrap()
        .unwrap();
    assert_eq!(comp_pk.key_id(), comp_id);

    let strict_entry = &parsed.entries()[&strict_id];
    assert_eq!(strict_entry.label, "carol-release");
    assert_eq!(strict_entry.status, ManifestStatus::Active);
    assert_eq!(
        strict_entry.public_key,
        Some(ManifestPublicKey::Path("keys/strict-signer.pub".to_owned()))
    );
    let strict_pk = TrustManifest::resolve_public_key(strict_entry, &vectors_dir())
        .unwrap()
        .unwrap();
    assert_eq!(strict_pk.key_id(), strict_id);

    let revoked_entry = &parsed.entries()[&revoked_id];
    assert_eq!(revoked_entry.label, "bob-old");
    assert_eq!(revoked_entry.status, ManifestStatus::Revoked);
    assert_eq!(revoked_entry.reason.as_deref(), Some("lost laptop"));
    assert_eq!(
        TrustManifest::resolve_public_key(revoked_entry, &vectors_dir()).unwrap(),
        None
    );
}

#[test]
fn team_manifest_rejects_invalid_inputs_and_sanitizes_control_characters() {
    let k = hex::encode([0xaa; 48]);
    let oversized_hex = "aa".repeat((MAX_MANIFEST_PUBLIC_KEY_LEN as usize) + 1);

    let invalid_cases = [
        // Secret-key markers anywhere (including comments).
        format!("format = 1\n# pqvcs-secret-key-v1:deadbeef\n[signer]\nkey_id = {k}\nlabel = a\n"),
        format!("format = 1\n# pqvcs/secretkey/v1\n[signer]\nkey_id = {k}\nlabel = a\n"),
        // Path traversal, absolute path, empty path, NUL byte.
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key_path = ../outside.pub\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key_path = keys/../outside.pub\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key_path = /etc/passwd\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key_path = \n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key_path = keys/a\0b.pub\n"),
        // Mutually exclusive public_key and public_key_path.
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key = deadbeef\npublic_key_path = keys/a.pub\n"),
        // Oversized inline public_key (> 16 KiB).
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\npublic_key = {oversized_hex}\n"),
        // Reason on active (explicit or defaulted).
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\nreason = nope\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\nstatus = active\nreason = nope\n"),
        // Missing required fields, unknown field, bad status, duplicate key_id, bad header.
        "format = 1\n[signer]\nlabel = missing-id\n".to_owned(),
        format!("format = 1\n[signer]\nkey_id = {k}\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\nunknown = 1\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\nstatus = pending\n"),
        format!("format = 1\n[signer]\nkey_id = {k}\nlabel = a\n[signer]\nkey_id = {k}\nlabel = b\n"),
        format!("format = 2\n[signer]\nkey_id = {k}\nlabel = a\n"),
        "# comment only\n".to_owned(),
    ];

    for case in &invalid_cases {
        assert!(
            TrustManifest::parse(case.as_bytes(), Path::new("team.manifest")).is_err(),
            "expected manifest parse error for: {case:?}"
        );
    }

    // Mismatched Key_ID when resolving public_key_path must fail.
    let wrong_id_manifest = format!(
        "format = 1\n\n[signer]\nkey_id = {k}\nlabel = mismatch\npublic_key_path = keys/strict-signer.pub\n"
    );
    let parsed_mismatch =
        TrustManifest::parse(wrong_id_manifest.as_bytes(), Path::new("m")).unwrap();
    assert!(TrustManifest::resolve_public_key(
        &parsed_mismatch.entries()[&key_id(0xaa)],
        &vectors_dir()
    )
    .is_err());

    // Control-character sanitization in `sanitize_manifest_line` prevents line injection on render.
    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: key_id(0xab),
            label: "alice\n[signer]\nkey_id = dead\x1b[31m".to_owned(),
            status: ManifestStatus::Revoked,
            reason: Some("bad\r\nreason\x7f".to_owned()),
            public_key: None,
        })
        .unwrap();
    let rendered = manifest.render();
    assert_eq!(
        rendered.lines().filter(|l| l.trim() == "[signer]").count(),
        1,
        "{rendered}"
    );
    let reparsed = TrustManifest::parse(rendered.as_bytes(), Path::new("sanitized")).unwrap();
    assert_eq!(reparsed.entries().len(), 1);
    let entry = &reparsed.entries()[&key_id(0xab)];
    assert!(!entry.label.contains('\n') && !entry.label.contains('\x1b'));
    assert!(!entry.reason.as_deref().unwrap().contains('\n'));
    assert!(!entry.reason.as_deref().unwrap().contains('\x7f'));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("symlink");
        let real_manifest = dir.join("real.manifest");
        fs::write(&real_manifest, "format = 1\n").unwrap();
        let sym_manifest = dir.join("link.manifest");
        symlink(&real_manifest, &sym_manifest).unwrap();
        assert!(TrustManifest::load(&sym_manifest).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn docs_m2_format_section_10_matches_key_trust_and_team_manifest_spec() {
    let doc = fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec10 = extract_section(&doc, "## 10. ", "## 11. ");
    let key_trust_sec = extract_section(
        sec10,
        "### Local label and trust store (`key-trust`, draft)",
        "### Team signer manifest (`format = 1`, draft)",
    );
    let manifest_sec = extract_section(
        sec10,
        "### Team signer manifest (`format = 1`, draft)",
        "### Packfiles and indexes",
    );

    // Constants and tokens documented in key-trust section.
    assert_eq!(MAX_TRUST_STORE_LEN, 1_048_576);
    assert_eq!(MAX_LABEL_LEN, 256);
    for token in [
        "`1,048,576`",
        "`MAX_TRUST_STORE_LEN`",
        "`256`",
        "`MAX_LABEL_LEN`",
        "`MAX_REASON_LEN`",
        "`format = 1`",
        "`trusted`",
        "`untrusted`",
        "`unset`",
        "`revoked`",
        "`-`",
        "`<reason hex>`",
        "`TrustStore::merge`",
        "`is_excluded_signer`",
    ] {
        assert!(
            key_trust_sec.contains(token),
            "docs/m2/format.md Section 10 key-trust subsection missing {token}"
        );
    }

    // Worked key-trust example matches golden vector byte-for-byte and parses cleanly.
    let doc_key_trust = extract_text_block_after(key_trust_sec, "#### Worked example: `key-trust`");
    let golden_key_trust = fs::read_to_string(vectors_dir().join("key-trust.txt")).unwrap();
    assert_eq!(doc_key_trust, golden_key_trust);
    let parsed_doc_kt =
        ScopeStore::parse(doc_key_trust.as_bytes(), Path::new("docs/m2/format.md")).unwrap();
    assert_eq!(parsed_doc_kt.render(), golden_key_trust);

    // Constants, fields, and guards documented in team signer manifest section.
    assert_eq!(MAX_MANIFEST_LEN, 4_194_304);
    assert_eq!(MAX_MANIFEST_PUBLIC_KEY_LEN, 16_384);
    for token in [
        "`4,194,304`",
        "`MAX_MANIFEST_LEN`",
        "`16,384`",
        "`MAX_MANIFEST_PUBLIC_KEY_LEN`",
        "`format = 1`",
        "`[signer]`",
        "`key_id`",
        "`label`",
        "`status`",
        "`active`",
        "`revoked`",
        "`reason`",
        "`public_key`",
        "`public_key_path`",
        "`pqvcs-secret-key-v1:`",
        "`pqvcs/secretkey`",
        "`..`",
        "`sanitize_manifest_line`",
        "`PublicKeyFile::decode`",
    ] {
        assert!(
            manifest_sec.contains(token),
            "docs/m2/format.md Section 10 team manifest subsection missing {token}"
        );
    }

    // Worked manifest example expands to the exact golden vector and parses cleanly.
    let doc_manifest_template =
        extract_text_block_after(manifest_sec, "#### Worked example: team signer manifest");
    let golden_manifest = fs::read_to_string(vectors_dir().join("team-manifest.manifest")).unwrap();
    let inline_hex = golden_manifest
        .lines()
        .find_map(|l| l.strip_prefix("public_key = "))
        .expect("golden manifest must have an inline public_key line");
    let expanded_doc_manifest = doc_manifest_template.replace("{composite-rfc-bound}", inline_hex);
    assert_eq!(expanded_doc_manifest, golden_manifest);
    let parsed_doc_manifest = TrustManifest::parse(
        expanded_doc_manifest.as_bytes(),
        Path::new("docs/m2/format.md"),
    )
    .unwrap();
    assert_eq!(parsed_doc_manifest.render(), golden_manifest);
}
