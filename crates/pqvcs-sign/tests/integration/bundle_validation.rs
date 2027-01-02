//! End-to-end CLI validation tests for strict `ordinality.bundle.v1` JSON schema
//! enforcement (`verification_material` required, unknown root and nested keys rejected).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

fn parse_json(s: &str) -> Result<JsonValue, String> {
    let opts = ParseOptions {
        max_depth: 32,
        duplicate_keys: DuplicateKeyPolicy::Overwrite,
        surrogates: SurrogatePolicy::Reject,
        leading_zeros: LeadingZeroPolicy::Allow,
        numbers: NumberMode::IntU64OrI64,
    };
    parse_with_options(s, opts).map_err(|e| format!("{e:?}"))
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-bundle-validation-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(crate::common::binary())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("execute pqvcs-sign")
}

fn keygen(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = run_cli(&["keygen", "-o", key_path.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let v = parse_json(&stdout).expect("json");
    let key_id = v
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("key_id"))
        .and_then(JsonValue::as_str)
        .expect("data.key_id")
        .to_owned();
    (key_path, key_id)
}

#[test]
fn pqbundle_strict_validation_rejects_missing_verification_material_and_unknown_keys() {
    let dir = temp_dir("strict");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("release.bin");
    fs::write(&artifact, b"strict validation payload").unwrap();

    assert!(run_cli(&[
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--bundle",
        artifact.to_str().unwrap(),
    ])
    .status
    .success());
    let sig_text = fs::read_to_string(dir.join("release.bin.pqbundle")).unwrap();

    let dsse_path = dir.join("release.intoto.pqbundle");
    assert!(run_cli(&[
        "attest",
        "--key-file",
        key_path.to_str().unwrap(),
        "--out",
        dsse_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ])
    .status
    .success());
    let dsse_text = fs::read_to_string(&dsse_path).unwrap();

    for (name, text, needle) in [
        (
            "missing-vm",
            sig_text.replacen(r#","verification_material":{}"#, "", 1),
            "verification_material",
        ),
        (
            "unknown-root-key",
            sig_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{},"extra_root":true"#,
                1,
            ),
            "unknown bundle field",
        ),
        (
            "unknown-vm-key",
            sig_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{"extra_vm":true}"#,
                1,
            ),
            "unknown verification_material field",
        ),
    ] {
        let p = dir.join(format!("sig-{name}.pqbundle"));
        fs::write(&p, &text).unwrap();
        let out = run_cli(&[
            "verify",
            "--bundle",
            p.to_str().unwrap(),
            "--key",
            &key_id,
            "--offline",
            artifact.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "sig case {name} must fail");
        assert!(String::from_utf8_lossy(&out.stderr).contains(needle));
        assert!(!run_cli(&["inspect", p.to_str().unwrap()]).status.success());
    }

    for (name, text, needle) in [
        (
            "missing-vm",
            dsse_text.replacen(r#","verification_material":{}"#, "", 1),
            "verification_material",
        ),
        (
            "unknown-root-key",
            dsse_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{},"extra_root":true"#,
                1,
            ),
            "unknown bundle field",
        ),
        (
            "unknown-vm-key",
            dsse_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{"extra_vm":true}"#,
                1,
            ),
            "unknown verification_material field",
        ),
    ] {
        let p = dir.join(format!("dsse-{name}.pqbundle"));
        fs::write(&p, &text).unwrap();
        let out = run_cli(&[
            "verify-attestation",
            "--bundle",
            p.to_str().unwrap(),
            "--key",
            &key_id,
            "--offline",
            artifact.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "dsse case {name} must fail");
        assert!(String::from_utf8_lossy(&out.stderr).contains(needle));
        assert!(!run_cli(&["inspect", p.to_str().unwrap()]).status.success());
    }

    // Valid bundles with empty `{}` and `null` optional verification_material fields must still pass.
    let sig_nulls = dir.join("sig-null-vm.pqbundle");
    fs::write(
        &sig_nulls,
        sig_text.replacen(
            r#""verification_material":{}"#,
            r#""verification_material":{"oidc_attestation":null,"tlog_proof":null,"rfc3161_timestamp_b64":null,"revocation_manifest":null}"#,
            1,
        ),
    )
    .unwrap();
    assert!(
        run_cli(&[
            "verify",
            "--bundle",
            sig_nulls.to_str().unwrap(),
            "--key",
            &key_id,
            "--offline",
            artifact.to_str().unwrap(),
        ])
        .status
        .success(),
        "signature bundle with null verification_material fields must verify"
    );
    assert!(
        run_cli(&["inspect", sig_nulls.to_str().unwrap()])
            .status
            .success(),
        "signature bundle with null verification_material fields must inspect"
    );

    let dsse_nulls = dir.join("dsse-null-vm.pqbundle");
    fs::write(
        &dsse_nulls,
        dsse_text.replacen(
            r#""verification_material":{}"#,
            r#""verification_material":{"oidc_attestation":null,"tlog_proof":null,"rfc3161_timestamp_b64":null,"revocation_manifest":null}"#,
            1,
        ),
    )
    .unwrap();
    assert!(
        run_cli(&[
            "verify-attestation",
            "--bundle",
            dsse_nulls.to_str().unwrap(),
            "--key",
            &key_id,
            "--offline",
            artifact.to_str().unwrap(),
        ])
        .status
        .success(),
        "DSSE bundle with null verification_material fields must verify"
    );
    assert!(
        run_cli(&["inspect", dsse_nulls.to_str().unwrap()])
            .status
            .success(),
        "DSSE bundle with null verification_material fields must inspect"
    );
    let _ = fs::remove_dir_all(&dir);
}
