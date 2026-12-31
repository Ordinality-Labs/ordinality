//! Unit tests for `TrustManifest`, `TrustStore::is_excluded_signer`, and `trust_anchors`.

use std::fs;
use std::path::Path;

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::PublicKeyFile;

use crate::repo::Repo;
use crate::trust::{local_store_path, ScopeStore, TrustStore};
use crate::trust_anchors::{
    load_repo_signers, load_trust_anchor_path, TrustAnchorLoadError, MAX_TRUST_ANCHOR_FILE_BYTES,
};
use crate::trust_manifest::{
    ManifestEntry, ManifestPublicKey, ManifestStatus, TrustManifest, MAX_MANIFEST_PUBLIC_KEY_LEN,
};

fn key_id(byte: u8) -> KeyId {
    KeyId([byte; 48])
}

#[test]
fn trust_store_is_excluded_signer_honors_revocation_and_explicit_untrust() {
    let absent = key_id(0x01);
    let label_only = key_id(0x02);
    let trusted = key_id(0x03);
    let revoked_global = key_id(0x04);
    let untrusted_local = key_id(0x05);
    let untrusted_global_retrusted_local = key_id(0x06);
    let revoked_global_labeled_local = key_id(0x07);

    let mut global = ScopeStore::default();
    global
        .set_label(label_only, "label-only".to_owned())
        .unwrap();
    global.set_trusted(trusted, Some("ok".to_owned())).unwrap();
    global
        .set_revoked(revoked_global, Some("lost".to_owned()), None)
        .unwrap();
    global
        .set_trusted(untrusted_local, Some("was-trusted".to_owned()))
        .unwrap();
    global.clear_trust(untrusted_global_retrusted_local, true);
    global
        .set_revoked(revoked_global_labeled_local, Some("old".to_owned()), None)
        .unwrap();

    let mut local = ScopeStore::default();
    local.clear_trust(untrusted_local, true);
    local
        .set_trusted(untrusted_global_retrusted_local, None)
        .unwrap();
    local
        .set_label(revoked_global_labeled_local, "renamed".to_owned())
        .unwrap();

    let merged = TrustStore::merge(&global, &local);
    assert!(!merged.is_excluded_signer(&absent));
    assert!(!merged.is_excluded_signer(&label_only));
    assert!(!merged.is_excluded_signer(&trusted));
    assert!(merged.is_excluded_signer(&revoked_global));
    assert!(merged.is_excluded_signer(&untrusted_local));
    assert!(!merged.is_excluded_signer(&untrusted_global_retrusted_local));
    assert!(merged.is_excluded_signer(&revoked_global_labeled_local));
}

#[test]
fn trust_manifest_round_trip_and_validation() {
    let pair_a = KeyPair::generate(Profile::Default).unwrap();
    let pub_a = PublicKeyFile {
        key: pair_a.public().clone(),
    }
    .encode()
    .unwrap();
    let id_a = pair_a.key_id();
    let id_b = key_id(0xbb);
    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: id_a,
            label: "alice-laptop".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Inline(pub_a)),
        })
        .unwrap();
    manifest
        .upsert(ManifestEntry {
            key_id: id_b,
            label: "bob-old".to_owned(),
            status: ManifestStatus::Revoked,
            reason: Some("lost device".to_owned()),
            public_key: Some(ManifestPublicKey::Path("keys/bob.pub".to_owned())),
        })
        .unwrap();

    let rendered = manifest.render();
    let parsed = TrustManifest::parse(rendered.as_bytes(), Path::new("team.manifest")).unwrap();
    assert_eq!(parsed, manifest);
    assert_eq!(parsed.render(), rendered);

    let resolved_a =
        TrustManifest::resolve_public_key(&parsed.entries()[&id_a], Path::new(".")).unwrap();
    assert_eq!(resolved_a.unwrap().key_id(), id_a);

    // Reject parent traversal in public_key_path.
    let bad_path = format!(
        "format = 1\n\n[signer]\nkey_id = {}\nlabel = evil\npublic_key_path = ../secret.pub\n",
        hex::encode(id_b.as_bytes())
    );
    assert!(TrustManifest::parse(bad_path.as_bytes(), Path::new("m")).is_err());

    // Reject secret key material in manifest.
    let bad_secret = format!(
        "format = 1\n# pqvcs-secret-key-v1:deadbeef\n[signer]\nkey_id = {}\nlabel = x\n",
        hex::encode(id_b.as_bytes())
    );
    assert!(TrustManifest::parse(bad_secret.as_bytes(), Path::new("m")).is_err());
}

#[test]
fn load_trust_anchor_path_accepts_manifest_active_keys_and_skips_revoked() {
    let dir = crate::ops::test_support::TestDir::new();
    let active_inline = KeyPair::generate(Profile::Default).unwrap();
    let active_path = KeyPair::generate(Profile::Default).unwrap();
    let revoked_key = KeyPair::generate(Profile::Default).unwrap();

    let inline_bytes = PublicKeyFile {
        key: active_inline.public().clone(),
    }
    .encode()
    .unwrap();
    let path_bytes = PublicKeyFile {
        key: active_path.public().clone(),
    }
    .encode()
    .unwrap();
    let revoked_bytes = PublicKeyFile {
        key: revoked_key.public().clone(),
    }
    .encode()
    .unwrap();

    let keys_subdir = dir.0.join("keys");
    fs::create_dir_all(&keys_subdir).unwrap();
    fs::write(keys_subdir.join("active.pub"), &path_bytes).unwrap();

    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: active_inline.key_id(),
            label: "alice".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Inline(inline_bytes)),
        })
        .unwrap();
    manifest
        .upsert(ManifestEntry {
            key_id: active_path.key_id(),
            label: "carol".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Path("keys/active.pub".to_owned())),
        })
        .unwrap();
    manifest
        .upsert(ManifestEntry {
            key_id: revoked_key.key_id(),
            label: "bob".to_owned(),
            status: ManifestStatus::Revoked,
            reason: Some("compromised".to_owned()),
            public_key: Some(ManifestPublicKey::Inline(revoked_bytes)),
        })
        .unwrap();

    let manifest_path = dir.0.join("team.manifest");
    manifest.save(&manifest_path).unwrap();

    let mut loaded = Vec::new();
    load_trust_anchor_path(&manifest_path, &mut loaded).unwrap();
    let loaded_ids: Vec<KeyId> = loaded.iter().map(|k| k.key_id()).collect();
    assert_eq!(loaded_ids.len(), 2);
    assert!(loaded_ids.contains(&active_inline.key_id()));
    assert!(loaded_ids.contains(&active_path.key_id()));
    assert!(!loaded_ids.contains(&revoked_key.key_id()));
}

#[test]
fn load_trust_anchor_path_rejects_oversized_binary_and_oversized_manifest_key() {
    let dir = crate::ops::test_support::TestDir::new();
    let oversized_bin = dir.0.join("oversized.pub");
    fs::write(
        &oversized_bin,
        vec![b'x'; (MAX_TRUST_ANCHOR_FILE_BYTES + 1) as usize],
    )
    .unwrap();
    let mut keys = Vec::new();
    assert!(matches!(
        load_trust_anchor_path(&oversized_bin, &mut keys),
        Err(TrustAnchorLoadError::TooLarge {
            field: "trustAnchors.bytes",
            ..
        })
    ));

    let pair = KeyPair::generate(Profile::Default).unwrap();
    let big_rel = dir.0.join("big.pub");
    fs::write(
        &big_rel,
        vec![0u8; (MAX_MANIFEST_PUBLIC_KEY_LEN + 1) as usize],
    )
    .unwrap();
    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: pair.key_id(),
            label: "big".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Path("big.pub".to_owned())),
        })
        .unwrap();
    let manifest_path = dir.0.join("big.manifest");
    manifest.save(&manifest_path).unwrap();
    assert!(matches!(
        load_trust_anchor_path(&manifest_path, &mut keys),
        Err(TrustAnchorLoadError::TooLarge { .. })
    ));
}

#[cfg(unix)]
#[test]
fn load_trust_anchor_path_rejects_symlinks_for_manifest_and_relative_public_key() {
    use std::os::unix::fs::symlink;

    let dir = crate::ops::test_support::TestDir::new();
    let pair = KeyPair::generate(Profile::Default).unwrap();
    let pk_bytes = PublicKeyFile {
        key: pair.public().clone(),
    }
    .encode()
    .unwrap();
    let real_pk = dir.0.join("real.pub");
    fs::write(&real_pk, &pk_bytes).unwrap();
    let sym_pk = dir.0.join("link.pub");
    symlink(&real_pk, &sym_pk).unwrap();

    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: pair.key_id(),
            label: "sym".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Path("link.pub".to_owned())),
        })
        .unwrap();
    let manifest_path = dir.0.join("team.manifest");
    manifest.save(&manifest_path).unwrap();

    let mut keys = Vec::new();
    assert!(matches!(
        load_trust_anchor_path(&manifest_path, &mut keys),
        Err(TrustAnchorLoadError::Symlink { .. })
    ));
    assert!(
        TrustManifest::resolve_public_key(&manifest.entries()[&pair.key_id()], &dir.0).is_err()
    );

    let sym_manifest = dir.0.join("link.manifest");
    symlink(&manifest_path, &sym_manifest).unwrap();
    assert!(matches!(
        load_trust_anchor_path(&sym_manifest, &mut keys),
        Err(TrustAnchorLoadError::Symlink { .. })
    ));
    assert!(TrustManifest::load(&sym_manifest).is_err());
}

#[test]
fn load_repo_signers_filters_revoked_and_untrusted_keys() {
    let dir = crate::ops::test_support::TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let active_pair = KeyPair::generate(Profile::Default).unwrap();
    let revoked_pair = KeyPair::generate(Profile::Default).unwrap();
    let untrusted_pair = KeyPair::generate(Profile::Default).unwrap();
    let labeled_pair = KeyPair::generate(Profile::Default).unwrap();

    for pair in [&active_pair, &revoked_pair, &untrusted_pair, &labeled_pair] {
        crate::keys::ensure_signer_file(&repo, pair.public()).unwrap();
    }

    let mut local = ScopeStore::default();
    local
        .set_revoked(revoked_pair.key_id(), Some("compromised".to_owned()), None)
        .unwrap();
    local.clear_trust(untrusted_pair.key_id(), true);
    local
        .set_label(labeled_pair.key_id(), "dev-laptop".to_owned())
        .unwrap();
    local.save(&local_store_path(&repo), false).unwrap();

    let mut keys = Vec::new();
    load_repo_signers(&dir.0, &mut keys).unwrap();
    let ids: Vec<KeyId> = keys.iter().map(|k| k.key_id()).collect();
    assert!(ids.contains(&active_pair.key_id()));
    assert!(ids.contains(&labeled_pair.key_id()));
    assert!(!ids.contains(&revoked_pair.key_id()));
    assert!(!ids.contains(&untrusted_pair.key_id()));
}

#[test]
fn load_trust_anchor_path_accepts_manifest_over_64kib_and_rejects_over_manifest_limit() {
    let dir = crate::ops::test_support::TestDir::new();
    let pair = KeyPair::generate(Profile::Default).unwrap();
    let pk_bytes = PublicKeyFile {
        key: pair.public().clone(),
    }
    .encode()
    .unwrap();

    let mut manifest = TrustManifest::default();
    manifest
        .upsert(ManifestEntry {
            key_id: pair.key_id(),
            label: "large-manifest-key".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Inline(pk_bytes)),
        })
        .unwrap();

    let base_path = dir.0.join("base.manifest");
    manifest.save(&base_path).unwrap();
    let mut text = fs::read_to_string(&base_path).unwrap();
    // Pad with comment lines so the plain-text `format = 1` manifest exceeds
    // MAX_TRUST_ANCHOR_FILE_BYTES (64 KiB) and exercises the two-stage read path.
    let comment_line = "# padding comment line to exercise staged manifest loading\n";
    while (text.len() as u64) <= MAX_TRUST_ANCHOR_FILE_BYTES + 4_096 {
        text.push_str(comment_line);
    }
    let large_manifest_path = dir.0.join("large.manifest");
    fs::write(&large_manifest_path, &text).unwrap();

    let mut loaded = Vec::new();
    load_trust_anchor_path(&large_manifest_path, &mut loaded).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].key_id(), pair.key_id());

    // A `format = 1` manifest exceeding MAX_MANIFEST_LEN (4 MiB) is rejected as TooLarge.
    let mut oversized = String::from("format = 1\n");
    let pad_chunk = "# 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    while (oversized.len() as u64) <= crate::trust_manifest::MAX_MANIFEST_LEN + 64 {
        oversized.push_str(pad_chunk);
    }
    let oversized_path = dir.0.join("oversized.manifest");
    fs::write(&oversized_path, &oversized).unwrap();
    let mut keys = Vec::new();
    assert!(matches!(
        load_trust_anchor_path(&oversized_path, &mut keys),
        Err(TrustAnchorLoadError::TooLarge {
            resource: "trust-manifest bytes",
            ..
        })
    ));
}
