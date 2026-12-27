use super::*;
use pqvcs_kernel::crypto::verify_signature;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir(prefix: &str) -> PathBuf {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_private_vault_key(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn key_uri_parses_all_supported_schemes() {
    assert_eq!(
        KeyUri::parse("keychain://corp-sign/release").unwrap(),
        KeyUri::OsKeychain {
            service: "corp-sign".to_owned(),
            account: "release".to_owned(),
            raw: "keychain://corp-sign/release".to_owned(),
        }
    );
    assert_eq!(
        KeyUri::parse("keychain://release").unwrap(),
        KeyUri::OsKeychain {
            service: "pqvcs-sign".to_owned(),
            account: "release".to_owned(),
            raw: "keychain://pqvcs-sign/release".to_owned(),
        }
    );
    assert_eq!(
        KeyUri::parse("pkcs11:token=yubihsm;object=release-key;slot-id=0").unwrap(),
        KeyUri::Pkcs11 {
            token: Some("yubihsm".to_owned()),
            object: "release-key".to_owned(),
            slot_id: Some("0".to_owned()),
            module_path: None,
            raw: "pkcs11:token=yubihsm;object=release-key;slot-id=0".to_owned(),
        }
    );
    assert_eq!(
        KeyUri::parse("kms://aws/alias/prod-release").unwrap(),
        KeyUri::CloudKms {
            provider: "aws".to_owned(),
            key_id: "alias/prod-release".to_owned(),
            raw: "kms://aws/alias/prod-release".to_owned(),
        }
    );
    assert_eq!(
        KeyUri::parse("gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k").unwrap(),
        KeyUri::CloudKms {
            provider: "gcp".to_owned(),
            key_id: "projects/p/locations/global/keyRings/r/cryptoKeys/k".to_owned(),
            raw: "gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k".to_owned(),
        }
    );
}

#[test]
fn key_uri_rejects_traversal_and_unknown_schemes() {
    assert!(KeyUri::parse("http://example.com/key").is_err());
    assert!(KeyUri::parse("keychain://../escape").is_err());
    assert!(KeyUri::parse("pkcs11:token=hsm").is_err());
    assert!(KeyUri::parse("kms://aws/../../etc/passwd").is_err());
}

#[test]
fn software_signer_signs_and_verifies() {
    let pair = KeyPair::generate(Profile::Default).unwrap();
    let signer = SoftwareSigner::new(pair, "test software key");
    assert_eq!(signer.kind(), SignerBackendKind::Software);
    let msg = b"canonical statement bytes";
    let sig = signer.sign(msg).unwrap();
    assert!(verify_signature(signer.public_key(), msg, &sig).is_ok());
}

#[test]
fn external_signer_load_metadata_matches_open_for_vault_dirs() {
    let base = unique_test_dir("pqvcs-keystore-signer-meta");
    for profile in [Profile::Default, Profile::Strict] {
        let (_pair, secret) = KeyPair::generate_exportable(profile).unwrap();
        let text = secret.to_text().unwrap();

        // OsKeychainSigner (PQVCS_KEYCHAIN_STORE_DIR)
        let kc_dir = base.join(format!("kc-{profile:?}"));
        write_private_vault_key(
            &kc_dir.join("corp").join("release"),
            text.as_str().as_bytes(),
        );
        let kc_env =
            |name: &str| (name == KEYCHAIN_STORE_DIR_VAR).then(|| kc_dir.clone().into_os_string());
        let kc_uri = "keychain://corp/release";
        let kc_open = OsKeychainSigner::open("corp", "release", kc_uri, kc_env).unwrap();
        let kc_meta = OsKeychainSigner::load_metadata("corp", "release", kc_uri, kc_env).unwrap();
        assert_eq!(kc_meta, (kc_open.key_id(), kc_open.alg()));
        assert_eq!(kc_meta, (secret.key_id(), secret.alg()));

        // Pkcs11Signer (PQVCS_PKCS11_TOKEN_DIR)
        let p11_dir = base.join(format!("p11-{profile:?}"));
        write_private_vault_key(
            &p11_dir.join("hsm").join("release-key"),
            text.as_str().as_bytes(),
        );
        let p11_env =
            |name: &str| (name == PKCS11_TOKEN_DIR_VAR).then(|| p11_dir.clone().into_os_string());
        let p11_uri = "pkcs11:token=hsm;object=release-key";
        let p11_open = Pkcs11Signer::open(Some("hsm"), "release-key", p11_uri, p11_env).unwrap();
        let p11_meta =
            Pkcs11Signer::load_metadata(Some("hsm"), "release-key", p11_uri, p11_env).unwrap();
        let p11_meta_opts = Pkcs11Signer::load_metadata_with_options(
            Some("hsm"),
            "release-key",
            Some("0"),
            None,
            p11_uri,
            p11_env,
        )
        .unwrap();
        assert_eq!(p11_meta, (p11_open.key_id(), p11_open.alg()));
        assert_eq!(p11_meta_opts, (p11_open.key_id(), p11_open.alg()));

        // CloudKmsSigner (PQVCS_KMS_MOCK_DIR)
        let kms_dir = base.join(format!("kms-{profile:?}"));
        write_private_vault_key(
            &kms_dir.join("local").join("alias_prod"),
            text.as_str().as_bytes(),
        );
        let kms_env =
            |name: &str| (name == KMS_MOCK_DIR_VAR).then(|| kms_dir.clone().into_os_string());
        let kms_uri = "kms://local/alias/prod";
        let kms_open = CloudKmsSigner::open("local", "alias/prod", kms_uri, kms_env).unwrap();
        let kms_meta =
            CloudKmsSigner::load_metadata("local", "alias/prod", kms_uri, kms_env).unwrap();
        assert_eq!(kms_meta, (kms_open.key_id(), kms_open.alg()));
    }
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn external_signer_load_metadata_rejects_malformed_and_oversized_keys() {
    let base = unique_test_dir("pqvcs-keystore-signer-meta-err");

    // Malformed key text
    let bad_kc_dir = base.join("kc-bad");
    write_private_vault_key(&bad_kc_dir.join("corp").join("bad"), b"not-a-valid-key\n");
    let kc_env =
        |name: &str| (name == KEYCHAIN_STORE_DIR_VAR).then(|| bad_kc_dir.clone().into_os_string());
    assert!(OsKeychainSigner::load_metadata("corp", "bad", "keychain://corp/bad", kc_env).is_err());

    // Invalid UTF-8
    let bad_p11_dir = base.join("p11-utf8");
    write_private_vault_key(&bad_p11_dir.join("hsm").join("bad"), &[0xff, 0xfe, 0xfd]);
    let p11_env =
        |name: &str| (name == PKCS11_TOKEN_DIR_VAR).then(|| bad_p11_dir.clone().into_os_string());
    assert!(Pkcs11Signer::load_metadata(
        Some("hsm"),
        "bad",
        "pkcs11:token=hsm;object=bad",
        p11_env
    )
    .is_err());

    // Oversized (> 512 bytes)
    let big_kms_dir = base.join("kms-big");
    write_private_vault_key(&big_kms_dir.join("local").join("big"), &vec![b'a'; 600]);
    let kms_env =
        |name: &str| (name == KMS_MOCK_DIR_VAR).then(|| big_kms_dir.clone().into_os_string());
    assert!(CloudKmsSigner::load_metadata("local", "big", "kms://local/big", kms_env).is_err());

    fs::remove_dir_all(&base).unwrap();
}
