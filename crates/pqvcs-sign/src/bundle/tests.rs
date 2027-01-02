use super::{parse_bundle_json, BundleContent, BUNDLE_MEDIA_TYPE, BUNDLE_SCHEMA};

fn minimal_sig_bundle(vm_field: &str, extra_root: &str) -> String {
    format!(
        r#"{{"schema":"{BUNDLE_SCHEMA}","media_type":"{BUNDLE_MEDIA_TYPE}","kind":"signature","signature_b64":"AAAA"{vm_field}{extra_root}}}"#
    )
}

fn minimal_dsse_bundle(vm_field: &str, extra_root: &str) -> String {
    format!(
        r#"{{"schema":"{BUNDLE_SCHEMA}","media_type":"{BUNDLE_MEDIA_TYPE}","kind":"dsse_attestation","dsse_envelope":{{}}{vm_field}{extra_root}}}"#
    )
}

#[test]
fn parse_bundle_accepts_empty_verification_material_and_null_optional_fields() {
    let sig_empty = parse_bundle_json(&minimal_sig_bundle(r#","verification_material":{}"#, ""))
        .expect("empty verification_material must be valid for signature bundle");
    assert!(matches!(sig_empty.content, BundleContent::Signature(_)));
    assert!(sig_empty.verification_material.oidc_attestation.is_none());
    assert!(sig_empty.verification_material.tlog_proof.is_none());
    assert!(sig_empty
        .verification_material
        .rfc3161_timestamp_b64
        .is_none());
    assert!(sig_empty
        .verification_material
        .revocation_manifest
        .is_none());

    let dsse_empty = parse_bundle_json(&minimal_dsse_bundle(r#","verification_material":{}"#, ""))
        .expect("empty verification_material must be valid for DSSE bundle");
    assert!(matches!(dsse_empty.content, BundleContent::DsseEnvelope(_)));

    let nulls = parse_bundle_json(&minimal_sig_bundle(
        r#","verification_material":{"oidc_attestation":null,"tlog_proof":null,"rfc3161_timestamp_b64":null,"revocation_manifest":null}"#,
        "",
    ))
    .expect("null optional verification_material fields must remain valid");
    assert!(nulls.verification_material.oidc_attestation.is_none());
    assert!(nulls.verification_material.tlog_proof.is_none());
    assert!(nulls.verification_material.rfc3161_timestamp_b64.is_none());
    assert!(nulls.verification_material.revocation_manifest.is_none());
}

#[test]
fn parse_bundle_rejects_missing_or_non_object_verification_material() {
    let missing_sig = parse_bundle_json(&minimal_sig_bundle("", "")).unwrap_err();
    assert!(
        missing_sig.contains("verification_material"),
        "unexpected error: {missing_sig}"
    );

    let missing_dsse = parse_bundle_json(&minimal_dsse_bundle("", "")).unwrap_err();
    assert!(
        missing_dsse.contains("verification_material"),
        "unexpected error: {missing_dsse}"
    );

    let null_vm =
        parse_bundle_json(&minimal_sig_bundle(r#","verification_material":null"#, "")).unwrap_err();
    assert!(
        null_vm.contains("verification_material must be a JSON object"),
        "unexpected error: {null_vm}"
    );
}

#[test]
fn parse_bundle_rejects_unknown_root_and_verification_material_keys() {
    let unknown_root_sig = parse_bundle_json(&minimal_sig_bundle(
        r#","verification_material":{}"#,
        r#","extra_root":1"#,
    ))
    .unwrap_err();
    assert!(
        unknown_root_sig.contains("unknown bundle field 'extra_root'"),
        "unexpected error: {unknown_root_sig}"
    );

    let unknown_root_dsse = parse_bundle_json(&minimal_dsse_bundle(
        r#","verification_material":{}"#,
        r#","extra_dsse":true"#,
    ))
    .unwrap_err();
    assert!(
        unknown_root_dsse.contains("unknown bundle field 'extra_dsse'"),
        "unexpected error: {unknown_root_dsse}"
    );

    let unknown_vm = parse_bundle_json(&minimal_sig_bundle(
        r#","verification_material":{"unexpected_nested":"value"}"#,
        "",
    ))
    .unwrap_err();
    assert!(
        unknown_vm.contains("unknown verification_material field 'unexpected_nested'"),
        "unexpected error: {unknown_vm}"
    );
}
