//! Unit tests for `Pkcs11Signer::open_with_options` feature-gating behavior.

#[cfg(not(feature = "pkcs11"))]
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::{verify_signature, KeyPair, Profile};

#[cfg(not(feature = "pkcs11"))]
use super::{KeyStoreError, PKCS11_HELPER_VAR, PKCS11_MODULE_VAR};
use super::{Pkcs11Signer, SignerBackend, SignerBackendKind, PKCS11_TOKEN_DIR_VAR};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqvcs-keystore-pkcs11-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pkcs11_open_with_options_supports_token_dir_without_native_feature() {
    let tmp = TempDir::new("token-dir");
    let token_dir = tmp.0.join("yubihsm");
    std::fs::create_dir_all(&token_dir).unwrap();
    let key_path = token_dir.join("release-key");

    let (pair, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap();
    std::fs::write(&key_path, secret_text.as_str()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let root = tmp.0.as_os_str().to_os_string();
    let signer = Pkcs11Signer::open_with_options(
        Some("yubihsm"),
        "release-key",
        Some("0"),
        Some("/nonexistent/libpkcs11.so"),
        "pkcs11:token=yubihsm;object=release-key",
        |var| {
            if var == PKCS11_TOKEN_DIR_VAR {
                Some(root.clone())
            } else {
                None
            }
        },
    )
    .expect("PQVCS_PKCS11_TOKEN_DIR must work regardless of pkcs11 feature");

    assert_eq!(signer.kind(), SignerBackendKind::Pkcs11);
    assert_eq!(signer.public_key().key_id(), pair.public().key_id());
    let msg = b"token dir pkcs11 payload";
    let sig = signer.sign(msg).unwrap();
    assert!(verify_signature(signer.public_key(), msg, &sig).is_ok());
}

#[cfg(not(feature = "pkcs11"))]
#[test]
fn pkcs11_open_with_options_returns_actionable_error_when_feature_disabled() {
    let err = Pkcs11Signer::open_with_options(
        Some("hsm"),
        "release-key",
        Some("0"),
        Some("/usr/lib/libsofthsm2.so"),
        "pkcs11:token=hsm;object=release-key;module-path=/usr/lib/libsofthsm2.so",
        |_| None,
    )
    .expect_err("native module loading must fail when pkcs11 feature is disabled");

    match err {
        KeyStoreError::Backend { backend, reason } => {
            assert_eq!(backend, "pkcs11");
            assert!(
                reason.contains("--features native-pkcs11") && reason.contains("--features pkcs11"),
                "expected '--features native-pkcs11' and '--features pkcs11' in error reason, got: {reason}"
            );
            assert!(
                reason.contains(PKCS11_HELPER_VAR) && reason.contains(PKCS11_TOKEN_DIR_VAR),
                "expected helper/token-dir guidance in error reason, got: {reason}"
            );
        }
        other => panic!("expected KeyStoreError::Backend, got: {other:?}"),
    }

    let env_err = Pkcs11Signer::open_with_options(
        Some("hsm"),
        "release-key",
        None,
        None,
        "pkcs11:token=hsm;object=release-key",
        |var| {
            if var == PKCS11_MODULE_VAR {
                Some(OsString::from("/usr/lib/libsofthsm2.so"))
            } else {
                None
            }
        },
    )
    .expect_err("PQVCS_PKCS11_MODULE must also return feature-disabled error");
    assert!(env_err.to_string().contains("--features pkcs11"));

    let meta_err = Pkcs11Signer::load_metadata_with_options(
        Some("hsm"),
        "release-key",
        Some("0"),
        Some("/usr/lib/libsofthsm2.so"),
        "pkcs11:token=hsm;object=release-key;module-path=/usr/lib/libsofthsm2.so",
        |_| None,
    )
    .expect_err("native metadata lookup must fail when pkcs11 feature is disabled");
    assert!(meta_err.to_string().contains("--features pkcs11"));
}
