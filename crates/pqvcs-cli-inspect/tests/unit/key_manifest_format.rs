use std::path::Path;

use pqvcs_cli_inspect::commands::key::manifest_format::{
    ManifestEntry, ManifestPublicKey, ManifestStatus, TrustManifest,
};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

fn key_id(byte: u8) -> KeyId {
    KeyId([byte; 48])
}

#[test]
fn trust_manifest_round_trip_and_validation() {
    let pair_a =
        pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default).unwrap();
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
            public_key: Some(ManifestPublicKey::Inline(pub_a.clone())),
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
