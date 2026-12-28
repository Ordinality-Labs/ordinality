//! End-to-end native PKCS#11 test against a real SoftHSM2 token (no helper subprocess).

#[cfg(target_os = "linux")]
#[test]
fn native_pkcs11_store_and_open_real_softhsm2_token() {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use pqvcs_kernel::crypto::{verify_signature, KeyPair, Profile};
    use pqvcs_platform_signers::pkcs11::{
        open_native_pkcs11, store_data_object, Pkcs11OpenOptions,
    };

    let module_path = Path::new("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so");
    if !module_path.exists() {
        return;
    }

    let tmp = std::env::temp_dir().join(format!("pqvcs-softhsm2-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let tokens_dir = tmp.join("tokens");
    fs::create_dir_all(&tokens_dir).unwrap();
    let conf_path = tmp.join("softhsm2.conf");
    fs::write(
        &conf_path,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens_dir.display()
        ),
    )
    .unwrap();

    // SoftHSM2 reads SOFTHSM2_CONF during C_Initialize.
    // SAFETY: single-test integration binary with no concurrent env readers.
    unsafe {
        std::env::set_var("SOFTHSM2_CONF", &conf_path);
    }

    let init = Command::new("softhsm2-util")
        .env("SOFTHSM2_CONF", &conf_path)
        .args([
            "--init-token",
            "--free",
            "--label",
            "ord-e2e",
            "--so-pin",
            "0000",
            "--pin",
            "1234",
        ])
        .output()
        .expect("softhsm2-util must be installed");
    assert!(
        init.status.success(),
        "softhsm2-util failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let stdout = String::from_utf8_lossy(&init.stdout);
    let slot_id: u64 = stdout
        .split_whitespace()
        .last()
        .and_then(|s| s.parse().ok())
        .expect("parse reassigned slot id");

    let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap();

    let slot_str = slot_id.to_string();
    let cfg = Pkcs11OpenOptions {
        module_path,
        slot_id: Some(slot_str.as_str()),
        token: Some("ord-e2e"),
        object: "release-key",
        pin: Some("1234"),
    };

    store_data_object(&cfg, secret_text.as_str().as_bytes()).expect("store key in SoftHSM2");

    let handle = open_native_pkcs11(&cfg).expect("open native PKCS#11 signer from SoftHSM2");
    assert_eq!(handle.public_key().key_id(), kp.public().key_id());

    let msg = b"native pkcs11 softhsm2 signed payload";
    let sig = handle.sign(msg).expect("native PKCS#11 sign");
    verify_signature(kp.public(), msg, &sig).expect("signature must verify");

    // Repeated open and store calls in the same process must reuse the cached
    // initialized module context without CKR_CRYPTOKI_ALREADY_INITIALIZED.
    let cfg_second = Pkcs11OpenOptions {
        object: "release-key-2",
        ..cfg
    };
    store_data_object(&cfg_second, secret_text.as_str().as_bytes())
        .expect("store second key in SoftHSM2");
    let handle2 =
        open_native_pkcs11(&cfg_second).expect("open second native PKCS#11 handle in same process");
    assert_eq!(handle2.public_key().key_id(), kp.public().key_id());
    let sig2 = handle2.sign(msg).expect("second handle sign");
    verify_signature(kp.public(), msg, &sig2).expect("second signature must verify");

    let _ = fs::remove_dir_all(&tmp);
}
