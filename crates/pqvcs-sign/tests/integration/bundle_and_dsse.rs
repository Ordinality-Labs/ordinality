//! End-to-end tests for `.pqbundle` single-file verification bundles and
//! DSSE / in-toto Statement v1 attestations (`attest` and `verify-attestation`).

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
        "pqvcs-sign-bundle-dsse-{label}-{}-{n}",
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
fn sign_verify_and_inspect_pqbundle_round_trip() {
    let dir = temp_dir("roundtrip");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("release.tar.gz");
    fs::write(&artifact, b"ordinality release payload v1\n").unwrap();

    // Sign with --bundle
    let sign_out = run_cli(&[
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--bundle",
        "--repo",
        "Ordinality-Labs/ordinality",
        "--tag",
        "v0.2.0",
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "sign --bundle failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let bundle_path = dir.join("release.tar.gz.pqbundle");
    assert!(bundle_path.is_file(), "expected .pqbundle to be created");
    assert!(
        !dir.join("release.tar.gz.pqsig").exists(),
        "sign --bundle should not leave a sidecar .pqsig file"
    );

    // Check bundle JSON schema
    let bundle_text = fs::read_to_string(&bundle_path).unwrap();
    let bundle_json = parse_json(&bundle_text).expect("valid bundle JSON");
    let obj = bundle_json.as_object().expect("bundle object");
    assert_eq!(
        obj.get("media_type").and_then(JsonValue::as_str),
        Some("application/vnd.ordinality.bundle.v1+json")
    );
    assert_eq!(
        obj.get("schema").and_then(JsonValue::as_str),
        Some("ordinality.bundle.v1")
    );
    assert_eq!(
        obj.get("kind").and_then(JsonValue::as_str),
        Some("signature")
    );
    assert!(
        obj.get("signature_b64").is_some(),
        "expected embedded signature_b64"
    );

    // Verify with --bundle --offline
    let verify_out = run_cli(&[
        "verify",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--repo",
        "Ordinality-Labs/ordinality",
        "--tag",
        "v0.2.0",
        "--offline",
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_out.status.success(),
        "verify --bundle failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json = parse_json(&String::from_utf8(verify_out.stdout).unwrap()).unwrap();
    assert_eq!(
        verify_json
            .as_object()
            .and_then(|o| o.get("ok"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // Inspect .pqbundle (human and JSON)
    let inspect_human = run_cli(&["inspect", bundle_path.to_str().unwrap()]);
    assert!(
        inspect_human.status.success(),
        "inspect human failed: {}",
        String::from_utf8_lossy(&inspect_human.stderr)
    );
    let human_stdout = String::from_utf8(inspect_human.stdout).unwrap();
    assert!(human_stdout.contains("ordinality.bundle.v1 (signature)"));
    assert!(human_stdout.contains("materials"));

    let inspect_json_out = run_cli(&["inspect", "--json", bundle_path.to_str().unwrap()]);
    assert!(
        inspect_json_out.status.success(),
        "inspect json failed: {}",
        String::from_utf8_lossy(&inspect_json_out.stderr)
    );
    let inspect_json = parse_json(&String::from_utf8(inspect_json_out.stdout).unwrap()).unwrap();
    let iobj = inspect_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .unwrap();
    assert_eq!(
        iobj.get("bundle_schema").and_then(JsonValue::as_str),
        Some("ordinality.bundle.v1")
    );
    assert_eq!(
        iobj.get("bundle_kind").and_then(JsonValue::as_str),
        Some("signature")
    );

    // Tampered artifact must fail verification
    fs::write(&artifact, b"tampered payload\n").unwrap();
    let bad_verify = run_cli(&[
        "verify",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !bad_verify.status.success(),
        "tampered artifact must fail bundle verification"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pqbundle_embedded_revocation_manifest_rejects_revoked_signer() {
    let dir = temp_dir("revocation");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("app.bin");
    fs::write(&artifact, b"binary contents").unwrap();

    // Create a self-signed revocation manifest revoking key_id
    let rev_path = dir.join("revocations.json");
    let rev_out = run_cli(&[
        "key",
        "revoke",
        "--key-file",
        key_path.to_str().unwrap(),
        "--reason",
        "key-compromise",
        "--out",
        rev_path.to_str().unwrap(),
    ]);
    assert!(
        rev_out.status.success(),
        "key revoke failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );

    // Sign into a .pqbundle embedding the revocation snapshot
    let sign_out = run_cli(&[
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--bundle",
        "--revocation-file",
        rev_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "sign --bundle --revocation-file failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let bundle_path = dir.join("app.bin.pqbundle");
    assert!(bundle_path.is_file());

    // Offline verification with NO external --revocation-file must still reject the revoked key!
    let verify_out = run_cli(&[
        "verify",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !verify_out.status.success(),
        "verify --bundle must reject signer revoked in embedded revocationManifest"
    );
    let stderr = String::from_utf8_lossy(&verify_out.stderr);
    assert!(
        stderr.to_lowercase().contains("revok"),
        "expected revocation error in stderr, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pqbundle_rejects_oversized_and_malformed_inputs() {
    let dir = temp_dir("malformed");
    let (_, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("app.bin");
    fs::write(&artifact, b"hello").unwrap();

    // Malformed JSON
    let bad_bundle = dir.join("bad.pqbundle");
    fs::write(&bad_bundle, b"{not json").unwrap();
    let out = run_cli(&[
        "verify",
        "--bundle",
        bad_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!out.status.success());

    // Oversized bundle (> 1 MiB cap)
    let huge_bundle = dir.join("huge.pqbundle");
    fs::write(&huge_bundle, vec![b' '; 1024 * 1024 + 64]).unwrap();
    let out_huge = run_cli(&[
        "verify",
        "--bundle",
        huge_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!out_huge.status.success());
    let stderr = String::from_utf8_lossy(&out_huge.stderr);
    assert!(
        stderr.contains("size limit") || stderr.contains("exceeds"),
        "expected bounded-size rejection, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dsse_attest_verify_and_inspect_slsa_spdx_cyclonedx() {
    let dir = temp_dir("dsse");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let (_, other_key_id) = keygen(&dir, "other.key");

    let artifact = dir.join("ord-linux-x86_64.tar.gz");
    fs::write(&artifact, b"compiled binary archive").unwrap();

    let predicate_path = dir.join("slsa-predicate.json");
    fs::write(
        &predicate_path,
        r#"{"buildDefinition":{"buildType":"https://ordinality.dev/ci/v1"},"runDetails":{"builder":{"id":"https://github.com/actions"}}}"#,
    )
    .unwrap();

    // Attest with slsa-provenance alias
    let bundle_path = dir.join("ord.intoto.pqbundle");
    let att_out = run_cli(&[
        "attest",
        "--key-file",
        key_path.to_str().unwrap(),
        "--predicate-type",
        "slsa-provenance",
        "--predicate",
        predicate_path.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        att_out.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&att_out.stderr)
    );
    assert!(bundle_path.is_file());

    // Verify attestation with matching predicate-type alias & key
    let ver_out = run_cli(&[
        "verify-attestation",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--predicate-type",
        "slsa-provenance",
        "--offline",
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        ver_out.status.success(),
        "verify-attestation failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let vjson = parse_json(&String::from_utf8(ver_out.stdout).unwrap()).unwrap();
    let vobj = vjson.as_object().unwrap();
    assert_eq!(vobj.get("ok").and_then(JsonValue::as_bool), Some(true));
    let vdata = vobj.get("data").and_then(JsonValue::as_object).unwrap();
    assert_eq!(
        vdata.get("predicate_type").and_then(JsonValue::as_str),
        Some("https://slsa.dev/provenance/v1")
    );

    // Inspect DSSE bundle (human + JSON)
    let inspect_human = run_cli(&["inspect", bundle_path.to_str().unwrap()]);
    assert!(
        inspect_human.status.success(),
        "inspect dsse human failed: {}",
        String::from_utf8_lossy(&inspect_human.stderr)
    );
    let h_str = String::from_utf8(inspect_human.stdout).unwrap();
    assert!(h_str.contains("ordinality.bundle.v1 (dsse_attestation)"));
    assert!(h_str.contains("https://slsa.dev/provenance/v1"));

    let inspect_json = run_cli(&["inspect", "--json", bundle_path.to_str().unwrap()]);
    assert!(inspect_json.status.success());
    let ij = parse_json(&String::from_utf8(inspect_json.stdout).unwrap()).unwrap();
    assert_eq!(
        ij.as_object()
            .and_then(|o| o.get("data"))
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("bundle_kind"))
            .and_then(JsonValue::as_str),
        Some("dsse_attestation")
    );

    // Wrong predicate-type must fail
    let wrong_pt = run_cli(&[
        "verify-attestation",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--predicate-type",
        "spdx",
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !wrong_pt.status.success(),
        "mismatched predicate-type must fail"
    );

    // Wrong pinned key must fail
    let wrong_key = run_cli(&[
        "verify-attestation",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &other_key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!wrong_key.status.success(), "wrong pinned key must fail");

    // Tampered DSSE envelope payload must fail
    let raw = fs::read_to_string(&bundle_path).unwrap();
    let tampered = raw.replacen("\"payload\":\"", "\"payload\":\"AAAA", 1);
    let tampered_path = dir.join("tampered.pqbundle");
    fs::write(&tampered_path, tampered).unwrap();
    let bad_sig = run_cli(&[
        "verify-attestation",
        "--bundle",
        tampered_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !bad_sig.status.success(),
        "tampered DSSE payload must fail signature verification"
    );

    // Wrong artifact contents must fail subject digest verification
    let wrong_artifact = dir.join("other.tar.gz");
    fs::write(&wrong_artifact, b"different bytes").unwrap();
    let bad_subject = run_cli(&[
        "verify-attestation",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        wrong_artifact.to_str().unwrap(),
    ]);
    assert!(
        !bad_subject.status.success(),
        "mismatched artifact digest must fail verify-attestation"
    );

    // Also verify spdx and cyclonedx aliases resolve properly
    for (alias, expected_uri) in [
        ("spdx", "https://spdx.dev/Document"),
        ("cyclonedx", "https://cyclonedx.org/bom"),
    ] {
        let out_b = dir.join(format!("{alias}.pqbundle"));
        let a = run_cli(&[
            "attest",
            "--key-file",
            key_path.to_str().unwrap(),
            "--predicate-type",
            alias,
            "--predicate",
            predicate_path.to_str().unwrap(),
            "--out",
            out_b.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            a.status.success(),
            "attest {alias} failed: {}",
            String::from_utf8_lossy(&a.stderr)
        );
        let v = run_cli(&[
            "verify-attestation",
            "--bundle",
            out_b.to_str().unwrap(),
            "--key",
            &key_id,
            "--predicate-type",
            expected_uri,
            "--offline",
            artifact.to_str().unwrap(),
        ]);
        assert!(
            v.status.success(),
            "verify-attestation {alias} failed: {}",
            String::from_utf8_lossy(&v.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_bundle_and_dsse_overlap_revocations_and_error_precedence() {
    let dir = temp_dir("cli-overlap");
    let (key_path, key_id) = keygen(&dir, "signer.key");
    let (other_key_path, _other_key_id) = keygen(&dir, "other.key");

    let artifact = dir.join("release-64k.bin");
    fs::write(&artifact, vec![0x5au8; 64 * 1024]).unwrap();

    // Unrelated revocation manifest (valid signature, does not revoke signer)
    let unrelated_rev = dir.join("unrelated-rev.json");
    let r = run_cli(&[
        "key",
        "revoke",
        "--key-file",
        other_key_path.to_str().unwrap(),
        "--reason",
        "superseded",
        "--out",
        unrelated_rev.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));

    // Revocation manifest revoking signer
    let signer_rev = dir.join("signer-rev.json");
    let r = run_cli(&[
        "key",
        "revoke",
        "--key-file",
        key_path.to_str().unwrap(),
        "--reason",
        "key-compromise",
        "--out",
        signer_rev.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));

    // 1. Sign into .pqbundle with embedded unrelated revocation manifest -> verify passes
    let sign_out = run_cli(&[
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--bundle",
        "--revocation-file",
        unrelated_rev.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let sig_bundle = dir.join("release-64k.bin.pqbundle");
    let verify_out = run_cli(&[
        "verify",
        "--bundle",
        sig_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--offline",
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_out.status.success(),
        "verify --bundle failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 2. DSSE attest with embedded unrelated revocation manifest -> verify-attestation passes
    //    with both embedded and external revocation manifests active concurrently.
    let dsse_bundle = dir.join("release-64k.bin.intoto.pqbundle");
    let attest_out = run_cli(&[
        "attest",
        "--key-file",
        key_path.to_str().unwrap(),
        "--revocation-file",
        unrelated_rev.to_str().unwrap(),
        "--out",
        dsse_bundle.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        attest_out.status.success(),
        "{}",
        String::from_utf8_lossy(&attest_out.stderr)
    );
    let va_ok = run_cli(&[
        "verify-attestation",
        "--bundle",
        dsse_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--revocation-file",
        unrelated_rev.to_str().unwrap(),
        "--offline",
        "--json",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        va_ok.status.success(),
        "verify-attestation failed: {}",
        String::from_utf8_lossy(&va_ok.stderr)
    );

    // 3. Simultaneous revoked external manifest + missing artifact -> key_revoked wins over io_error.
    let missing_artifact = dir.join("missing.bin");
    let va_revoked = run_cli(&[
        "verify-attestation",
        "--bundle",
        dsse_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--revocation-file",
        signer_rev.to_str().unwrap(),
        "--offline",
        "--json",
        missing_artifact.to_str().unwrap(),
    ]);
    assert!(!va_revoked.status.success());
    let raw_out = if va_revoked.stdout.is_empty() {
        String::from_utf8(va_revoked.stderr).unwrap()
    } else {
        String::from_utf8(va_revoked.stdout).unwrap()
    };
    let err_json = parse_json(&raw_out).unwrap();
    let kind = err_json
        .as_object()
        .and_then(|o| o.get("error"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("kind"))
        .and_then(JsonValue::as_str);
    assert_eq!(kind, Some("key_revoked"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pqbundle_header_validation_rejects_mismatched_media_type_kind_and_empty_timestamp() {
    let dir = temp_dir("headers");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("release.bin");
    fs::write(&artifact, b"header validation payload").unwrap();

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
            "wrong-media",
            sig_text.replacen(
                "application/vnd.ordinality.bundle.v1+json",
                "application/json",
                1,
            ),
            "media_type",
        ),
        (
            "missing-media",
            sig_text.replacen(
                r#""media_type":"application/vnd.ordinality.bundle.v1+json","#,
                "",
                1,
            ),
            "media_type",
        ),
        (
            "wrong-kind",
            sig_text.replacen(r#""kind":"signature""#, r#""kind":"dsse_attestation""#, 1),
            "kind",
        ),
        (
            "missing-kind",
            sig_text.replacen(r#""kind":"signature","#, "", 1),
            "kind",
        ),
        (
            "empty-ts",
            sig_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{"rfc3161_timestamp_b64":""}"#,
                1,
            ),
            "must not be empty",
        ),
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
            "wrong-media",
            dsse_text.replacen(
                "application/vnd.ordinality.bundle.v1+json",
                "application/json",
                1,
            ),
            "media_type",
        ),
        (
            "wrong-kind",
            dsse_text.replacen(r#""kind":"dsse_attestation""#, r#""kind":"signature""#, 1),
            "kind",
        ),
        (
            "empty-ts",
            dsse_text.replacen(
                r#""verification_material":{}"#,
                r#""verification_material":{"rfc3161_timestamp_b64":""}"#,
                1,
            ),
            "must not be empty",
        ),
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
