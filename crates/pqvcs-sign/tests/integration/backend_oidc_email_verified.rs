//! Integration tests for OIDC `email_verified` subject matching enforcement.

use std::fs;

use pqvcs_kernel::crypto::{KeyPair, Profile};

use crate::backend_https_helpers::{
    jwk_for_p256, now_secs, sign_es256_jwt_payload, write_private_key, AwsLcP256Key,
};
use crate::common::Tool;

#[test]
fn oidc_subject_email_requires_boolean_email_verified_true() {
    let oidc_key = AwsLcP256Key::generate();
    let jwks_json = format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "dev-k1"));
    let (ephem_kp, ephem_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let ephem_key_id = hex::encode(ephem_kp.public().key_id().as_bytes());
    let now = now_secs();
    let exp = now + 3600;
    let issuer = "https://idp.example.test";
    let email = "release-signer@example.test";
    let sub = "unverified-user-123";

    let tool = Tool::new("oidc-email-verified");
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(&jwks_path, &jwks_json).unwrap();
    let ephem_key_path = tool.dir().join("ephem.key");
    write_private_key(&ephem_key_path, ephem_secret.to_text().unwrap().as_str());
    let artifact = tool.dir().join("artifact.bin");
    fs::write(&artifact, b"oidc-email-verified-payload").unwrap();

    let sign_out = tool.run([
        "sign",
        "--key-file",
        ephem_key_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let attest = |name: &str, extra_email_verified: &str| {
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"{sub}","email":"{email}"{extra_email_verified},"aud":"ordinality-cli","nonce":"pqvcs-sign:{ephem_key_id}","iat":{now},"nbf":{now},"exp":{exp}}}"#
        );
        let jwt = sign_es256_jwt_payload(&oidc_key, "dev-k1", &payload);
        let att_path = tool.dir().join(format!("att-{name}.json"));
        let out = tool
            .command([
                "key",
                "attest-oidc",
                "--key-file",
                ephem_key_path.to_str().unwrap(),
                "--out",
                att_path.to_str().unwrap(),
            ])
            .env("PQVCS_OIDC_TOKEN", &jwt)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "attest-oidc ({name}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        att_path
    };

    // Unverified cases: false, omitted, string "true", and integer 1 must all be rejected
    // for --oidc-subject <email>, must omit email from attestation claims metadata, and
    // must still allow matching exact `sub`.
    for (name, claim) in [
        ("false", r#","email_verified":false"#),
        ("omitted", ""),
        ("string-true", r#","email_verified":"true""#),
        ("num-one", r#","email_verified":1"#),
    ] {
        let att_path = attest(name, claim);
        let att_text = fs::read_to_string(&att_path).unwrap();
        assert!(
            att_text.contains(r#""email":null"#),
            "attestation ({name}) must not advertise unverified email in claims metadata: {att_text}"
        );

        let verify_email = tool.run([
            "verify",
            "--offline",
            "--oidc-issuer",
            issuer,
            "--oidc-jwks",
            jwks_path.to_str().unwrap(),
            "--oidc-subject",
            email,
            "--oidc-attestation",
            att_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            !verify_email.status.success(),
            "verify --oidc-subject <email> must fail when email_verified is {name}"
        );
        let stderr = String::from_utf8_lossy(&verify_email.stderr);
        assert!(
            stderr.contains("unverified email claim ignored"),
            "expected unverified email diagnostic for {name}, got: {stderr}"
        );

        let verify_sub = tool.run([
            "verify",
            "--offline",
            "--oidc-issuer",
            issuer,
            "--oidc-jwks",
            jwks_path.to_str().unwrap(),
            "--oidc-subject",
            sub,
            "--oidc-attestation",
            att_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            verify_sub.status.success(),
            "verify --oidc-subject <sub> must still succeed when email_verified is {name}: {}",
            String::from_utf8_lossy(&verify_sub.stderr)
        );
    }

    // Verified case: boolean email_verified: true must succeed for --oidc-subject <email>
    // and record email in attestation claims metadata.
    let att_true = attest("true", r#","email_verified":true"#);
    let att_true_text = fs::read_to_string(&att_true).unwrap();
    assert!(
        att_true_text.contains(&format!(r#""email":"{email}""#)),
        "attestation (true) should record verified email in claims metadata: {att_true_text}"
    );
    let verify_true = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        issuer,
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-subject",
        email,
        "--oidc-attestation",
        att_true.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_true.status.success(),
        "verify --oidc-subject <email> with email_verified=true failed: {}",
        String::from_utf8_lossy(&verify_true.stderr)
    );
}
