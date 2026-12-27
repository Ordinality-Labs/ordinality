//! Integration tests verifying fail-closed behavior when `pqvcs-sign` is built
//! without the opt-in `https-transport` Cargo feature.

use std::fs;

use pqvcs_kernel::crypto::{KeyPair, Profile};

use crate::backend_https_helpers::{now_secs, sign_es256_jwt, write_private_key, AwsLcP256Key};
use crate::common::Tool;

#[test]
fn oidc_online_discovery_fails_closed_without_https_transport_feature() {
    let tool = Tool::new("oidc-https-disabled");
    let oidc_key = AwsLcP256Key::generate();
    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("release.bin");
    fs::write(&artifact, b"oidc online discovery disabled").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let now = now_secs();
    let issuer = "https://127.0.0.1:8443";
    let jwt = sign_es256_jwt(
        &oidc_key,
        "kid-disabled",
        issuer,
        "Ordinality-Labs/demo",
        &eph_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att = tool.dir().join("release.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--out",
            att.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());

    let out = tool.run([
        "--json",
        "verify",
        "--oidc-issuer",
        issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("\"kind\":\"oidc_verification_failed\""),
        "{stderr}"
    );
    assert!(stderr.contains("--features https-transport"), "{stderr}");
    assert!(stderr.contains("--oidc-jwks"), "{stderr}");
    assert!(stderr.contains("--offline"), "{stderr}");
}

#[test]
fn tlog_submission_fails_closed_without_https_transport_feature() {
    let tool = Tool::new("tlog-https-disabled");
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_path = tool.dir().join("signer.key");
    write_private_key(&key_path, secret.to_text().unwrap().as_str());

    let artifact = tool.dir().join("logged-release.tar.gz");
    let sig_path = tool.dir().join("logged-release.tar.gz.pqsig");
    fs::write(&artifact, b"tlog submission disabled").unwrap();

    // Human mode: fails fast before creating .pqsig, prints no `signed ...`, and
    // omits the OIDC offline verification hint.
    let human = tool.run([
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--tlog-url",
        "https://127.0.0.1:8443",
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(human.status.code(), Some(1));
    assert!(
        !sig_path.exists(),
        ".pqsig file must not be written when --tlog-url preflight fails"
    );
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        !human_stdout.contains("signed "),
        "stdout must not report signing on preflight failure: {human_stdout}"
    );
    let human_stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        human_stderr.contains("--features https-transport"),
        "{human_stderr}"
    );
    assert!(
        !human_stderr.contains("--oidc-jwks"),
        "signing error must omit --oidc-jwks hint: {human_stderr}"
    );
    assert!(
        !human_stderr.contains("--offline"),
        "signing error must omit --offline hint: {human_stderr}"
    );

    // JSON mode: same fail-fast behavior and no .pqsig file left on disk.
    let out = tool.run([
        "--json",
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--tlog-url",
        "https://127.0.0.1:8443",
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !sig_path.exists(),
        ".pqsig file must not be written in --json mode when --tlog-url preflight fails"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("\"kind\":\"tlog_verification_failed\""),
        "{stderr}"
    );
    assert!(stderr.contains("--features https-transport"), "{stderr}");
    assert!(!stderr.contains("--oidc-jwks"), "{stderr}");
    assert!(!stderr.contains("--offline"), "{stderr}");

    // Environment variable PQVCS_TLOG_URL also fails fast before writing .pqsig.
    let env_out = tool
        .command([
            "sign",
            "--key-file",
            key_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .env("PQVCS_TLOG_URL", "https://127.0.0.1:8443")
        .output()
        .unwrap();
    assert_eq!(env_out.status.code(), Some(1));
    assert!(!sig_path.exists());
    let env_stderr = String::from_utf8_lossy(&env_out.stderr);
    assert!(
        env_stderr.contains("--features https-transport"),
        "{env_stderr}"
    );
    assert!(!env_stderr.contains("--oidc-jwks"), "{env_stderr}");
    assert!(!env_stderr.contains("--offline"), "{env_stderr}");
}

#[test]
fn cloud_kms_sign_fails_closed_without_offline_verification_hint() {
    let tool = Tool::new("kms-sign-https-disabled");
    let artifact = tool.dir().join("kms-release.bin");
    let sig_path = tool.dir().join("kms-release.bin.pqsig");
    fs::write(&artifact, b"cloud-kms signing disabled").unwrap();

    let out = tool
        .command([
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "kms://ordinality-test/keys/prod-release",
            artifact.to_str().unwrap(),
        ])
        .env("PQVCS_KMS_ENDPOINT", "https://127.0.0.1:8443")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!sig_path.exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--features https-transport"), "{stderr}");
    assert!(
        !stderr.contains("--oidc-jwks"),
        "cloud-kms error must omit --oidc-jwks hint: {stderr}"
    );
    assert!(
        !stderr.contains("--offline"),
        "cloud-kms error must omit --offline hint: {stderr}"
    );
}
