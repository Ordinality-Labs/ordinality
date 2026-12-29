//! Checks every worked example in `docs/onramp/format.md` against the kernel's
//! golden vectors, byte for byte (on-ramp task 9.2, Requirement 15.12).
//!
//! A block opened with ```` ```hex <vector file> <field> ```` lists one item
//! per line, then `;` and a comment. An item is hex bytes, or `{name}` for
//! the vector's `name` field. Joined, the items must equal `<field>`, or, when
//! the opening line ends with `contains`, appear in it. A block opened with
//! ```` ```text <vector file> <field> ```` holds the field's ASCII bytes.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};
use pqvcs_sign::{
    convert_rekor_response_to_proof, derive_rekor_key_id, oidc_binding_payload, rekor_key_id_input,
    rekor_leaf_hash, rekor_set_payload, rekor_spki_der, revocation_signing_payload,
    RevocationEntryKind,
};

use crate::backend_https_helpers::{
    build_rfc3161_timestamp_resp, format_generalized_time, now_secs, sign_es256_jwt,
    write_private_key, AwsLcP256Key,
};
use crate::common::Tool;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The single case in a vector file, as `key -> bytes`.
fn load_vector(name: &str) -> HashMap<String, Vec<u8>> {
    let path = repo_root()
        .join("crates/pqvcs-kernel/vectors/onramp")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut fields = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (key, value) = line.split_once(" =").unwrap();
        let value = value.trim();
        if key == "tcId" {
            continue;
        }
        let bytes = hex::decode(value).unwrap_or_else(|e| panic!("{name} {key}: {e}"));
        assert!(
            fields.insert(key.to_owned(), bytes).is_none(),
            "{name}: {key} twice"
        );
    }
    fields
}

#[test]
fn every_worked_example_matches_its_vector() {
    let doc = std::fs::read_to_string(repo_root().join("docs/onramp/format.md")).unwrap();
    let mut lines = doc.lines();
    let mut seen = BTreeSet::new();
    let mut blocks = 0;
    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, field] => (*kind, *file, *field, false),
            ["hex", file, field, "contains"] => ("hex", *file, *field, true),
            _ => {
                // Any other fenced block: skip to its end.
                if !info.is_empty() {
                    for l in lines.by_ref() {
                        if l == "```" {
                            break;
                        }
                    }
                }
                continue;
            }
        };
        let vector = load_vector(file);
        let expected = vector
            .get(field)
            .unwrap_or_else(|| panic!("{file} has no field {field}"));
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(body.len(), 1, "{file} {field}: one line of text");
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(name) => bytes.extend_from_slice(
                            vector
                                .get(name)
                                .unwrap_or_else(|| panic!("{file} has no field {name}")),
                        ),
                        None => bytes.extend(
                            hex::decode(item).unwrap_or_else(|e| panic!("{file}: {item}: {e}")),
                        ),
                    }
                }
            }
            bytes
        };
        if contains {
            assert!(
                expected
                    .windows(actual.len())
                    .any(|w| w == actual.as_slice()),
                "{file} {field}: the example is not part of the vector"
            );
        } else {
            assert!(
                actual == *expected,
                "{file} {field}: the example differs from the vector"
            );
        }
        seen.insert(file.to_owned());
        blocks += 1;
    }
    assert!(blocks >= 13, "only {blocks} checked examples");

    // Every on-ramp vector file is a worked example.
    let all: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/onramp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    assert_eq!(seen, all);
}

fn u64_be(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("8-byte big-endian u64"))
}

fn key_id_from_bytes(bytes: &[u8]) -> KeyId {
    KeyId(bytes.try_into().expect("48-byte Key_ID"))
}

#[test]
fn live_sidecar_payload_encoders_match_golden_vectors() {
    // 1. tlog-leaf.txt
    let leaf_vec = load_vector("tlog-leaf.txt");
    let leaf_bytes = tlog_leaf_payload(
        &leaf_vec["statement"],
        u64_be(&leaf_vec["integrated_time_ms"]),
    );
    assert_eq!(leaf_bytes, leaf_vec["encoding"], "tlog-leaf encoding drift");
    let lh = leaf_hash(HashAlgorithm::Sha384, &leaf_bytes);
    assert_eq!(
        lh, leaf_vec["leaf_hash_sha384"],
        "tlog-leaf RFC 9162 leaf hash drift"
    );

    // 2. tlog-checkpoint.txt
    let cp_vec = load_vector("tlog-checkpoint.txt");
    let origin = std::str::from_utf8(&cp_vec["origin"]).unwrap();
    let hash_alg = HashAlgorithm::from_name(&cp_vec["hash_algorithm"]).unwrap();
    let cp_bytes = tlog_checkpoint_payload(
        origin,
        u64_be(&cp_vec["tree_size"]),
        hash_alg,
        &cp_vec["root_hash"],
        u64_be(&cp_vec["checkpoint_time_ms"]),
    );
    assert_eq!(
        cp_bytes, cp_vec["encoding"],
        "tlog-checkpoint encoding drift"
    );

    // 3. oidc-attestation-binding.txt
    let oidc_vec = load_vector("oidc-attestation-binding.txt");
    let eph_id = key_id_from_bytes(&oidc_vec["ephemeral_key_id"]);
    let oidc_token = std::str::from_utf8(&oidc_vec["oidc_token"]).unwrap();
    let rfc3161 = if oidc_vec["rfc3161_timestamp_token"].is_empty() {
        None
    } else {
        Some(std::str::from_utf8(&oidc_vec["rfc3161_timestamp_token"]).unwrap())
    };
    let binding_bytes = oidc_binding_payload(
        &eph_id,
        oidc_token,
        rfc3161,
        u64_be(&oidc_vec["created_at_ms"]),
    );
    assert_eq!(
        binding_bytes, oidc_vec["encoding"],
        "oidc-attestation-binding encoding drift"
    );

    // 4. revocation-entry.txt
    let rev_vec = load_vector("revocation-entry.txt");
    let kind = match std::str::from_utf8(&rev_vec["kind"]).unwrap() {
        "revoke" => RevocationEntryKind::Revoke,
        "rotate" => RevocationEntryKind::Rotate,
        other => panic!("unexpected revocation kind: {other}"),
    };
    let revoked = key_id_from_bytes(&rev_vec["revoked_key_id"]);
    let replacement = if rev_vec["replacement_key_id"].is_empty() {
        None
    } else {
        Some(key_id_from_bytes(&rev_vec["replacement_key_id"]))
    };
    let reason = std::str::from_utf8(&rev_vec["reason"]).unwrap();
    let rev_bytes = revocation_signing_payload(
        kind,
        &revoked,
        replacement.as_ref(),
        reason,
        u64_be(&rev_vec["effective_at_ms"]),
    );
    assert_eq!(
        rev_bytes, rev_vec["encoding"],
        "revocation-entry encoding drift"
    );

    // 5. rekor-leaf.txt
    let rekor_leaf_vec = load_vector("rekor-leaf.txt");
    let rekor_lh = rekor_leaf_hash(&rekor_leaf_vec["body"]);
    assert_eq!(
        rekor_lh.as_slice(),
        rekor_leaf_vec["leaf_hash_sha256"].as_slice(),
        "rekor-leaf RFC 6962 SHA-256 leaf hash drift"
    );

    // 6. rekor-key-id.txt
    let rekor_key_vec = load_vector("rekor-key-id.txt");
    let rekor_alg = std::str::from_utf8(&rekor_key_vec["checkpoint_key_algorithm"]).unwrap();
    let rekor_pk = &rekor_key_vec["checkpoint_public_key"];
    let rekor_origin = std::str::from_utf8(&rekor_key_vec["origin"]).unwrap();
    let spki = rekor_spki_der(rekor_pk).unwrap();
    assert_eq!(spki, rekor_key_vec["spki_der"], "rekor SPKI DER drift");
    assert_eq!(
        pqvcs_kernel::crypto::jws::sha256_digest(&spki).as_slice(),
        rekor_key_vec["log_id"].as_slice(),
        "rekor log_id SHA-256(SPKI) drift"
    );
    let key_id_in = rekor_key_id_input(rekor_alg, rekor_pk, rekor_origin);
    assert_eq!(
        key_id_in, rekor_key_vec["encoding"],
        "rekor-key-id encoding drift"
    );
    let derived_key_id = derive_rekor_key_id(rekor_alg, rekor_pk, rekor_origin);
    assert_eq!(
        derived_key_id.as_bytes().as_slice(),
        rekor_key_vec["log_key_id"].as_slice(),
        "rekor-key-id SHA-384 digest drift"
    );

    // 7. rekor-set-payload.txt
    let rekor_set_vec = load_vector("rekor-set-payload.txt");
    let body_b64 = std::str::from_utf8(&rekor_set_vec["body_b64"]).unwrap();
    let set_log_id = std::str::from_utf8(&rekor_set_vec["log_id"]).unwrap();
    let set_bytes = rekor_set_payload(
        body_b64,
        u64_be(&rekor_set_vec["integrated_time"]),
        set_log_id,
        u64_be(&rekor_set_vec["log_index"]),
    );
    assert_eq!(
        set_bytes, rekor_set_vec["set_payload"],
        "rekor-set-payload canonical JSON drift"
    );
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn matches_schema_pattern(pattern: &str, value: &str) -> bool {
    match pattern {
        "^(sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$" => {
            if let Some(rest) = value.strip_prefix("sha384:") {
                rest.len() == 96 && is_lower_hex(rest)
            } else if let Some(rest) = value.strip_prefix("sha512:") {
                rest.len() == 128 && is_lower_hex(rest)
            } else {
                false
            }
        }
        "^([0-9a-fA-F]{96}|[0-9a-fA-F]{128})$" => {
            (value.len() == 96 || value.len() == 128) && is_hex(value)
        }
        "^[0-9a-fA-F]{64}$" => value.len() == 64 && is_hex(value),
        "^([0-9a-fA-F]{64}|04[0-9a-fA-F]{128})$" => {
            (value.len() == 64 && is_hex(value))
                || (value.len() == 130 && value.starts_with("04") && is_hex(value))
        }
        "^[0-9a-fA-F]{96}$" => value.len() == 96 && is_hex(value),
        "^[0-9a-fA-F]+$" => !value.is_empty() && is_hex(value),
        "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$" => {
            let parts: Vec<&str> = value.split('.').collect();
            parts.len() == 3
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
        }
        "^[A-Za-z0-9+/=\\r\\n\\t ]+$" => {
            !value.is_empty()
                && value.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n' | b'\t' | b' ')
                })
        }
        other => panic!("unsupported JSON Schema pattern in format_doc.rs validator: {other}"),
    }
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    parse_with_options(
        input,
        ParseOptions {
            max_depth: 32,
            duplicate_keys: DuplicateKeyPolicy::Overwrite,
            surrogates: SurrogatePolicy::Reject,
            leading_zeros: LeadingZeroPolicy::Allow,
            numbers: NumberMode::IntU64OrI64,
        },
    )
    .map_err(|err| err.to_string())
}

fn json_type_name(val: &JsonValue) -> &'static str {
    match val {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::U64(_) | JsonValue::I64(_) => "integer",
        JsonValue::RawNumber(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn validate_against_schema(
    instance: &JsonValue,
    schema: &JsonValue,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema node must be an object"))?;

    if let Some(expected_type) = schema_obj.get("type") {
        let actual_type = json_type_name(instance);
        let type_ok = match expected_type {
            JsonValue::String(t) => t == actual_type,
            JsonValue::Array(ts) => ts.iter().any(|t| t.as_str() == Some(actual_type)),
            _ => return Err(format!("{path}: invalid schema 'type'")),
        };
        if !type_ok {
            return Err(format!(
                "{path}: expected type {expected_type:?}, got {actual_type}"
            ));
        }
    }

    if let Some(c) = schema_obj.get("const")
        && instance != c
    {
        return Err(format!("{path}: expected const {c:?}, got {instance:?}"));
    }

    if let Some(JsonValue::Array(variants)) = schema_obj.get("enum")
        && !variants.iter().any(|v| v == instance)
    {
        return Err(format!(
            "{path}: value {instance:?} not in enum {variants:?}"
        ));
    }

    match instance {
        JsonValue::String(s) => {
            if let Some(min_len) = schema_obj.get("minLength").and_then(JsonValue::as_u64)
                && (s.chars().count() as u64) < min_len
            {
                return Err(format!("{path}: string shorter than minLength {min_len}"));
            }
            if let Some(pattern) = schema_obj.get("pattern").and_then(JsonValue::as_str)
                && !matches_schema_pattern(pattern, s)
            {
                return Err(format!(
                    "{path}: string '{s}' does not match pattern '{pattern}'"
                ));
            }
        }
        JsonValue::U64(n) => {
            if let Some(min) = schema_obj.get("minimum").and_then(JsonValue::as_u64)
                && *n < min
            {
                return Err(format!("{path}: integer {n} < minimum {min}"));
            }
        }
        JsonValue::I64(n) => {
            if let Some(min) = schema_obj.get("minimum").and_then(JsonValue::as_u64)
                && (*n < 0 || (*n as u64) < min)
            {
                return Err(format!("{path}: integer {n} < minimum {min}"));
            }
        }
        JsonValue::Array(items) => {
            if let Some(item_schema) = schema_obj.get("items") {
                for (i, item) in items.iter().enumerate() {
                    validate_against_schema(item, item_schema, &format!("{path}[{i}]"))?;
                }
            }
        }
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(reqs)) = schema_obj.get("required") {
                for req in reqs {
                    let key = req.as_str().expect("required entries must be strings");
                    if !map.contains_key(key) {
                        return Err(format!("{path}: missing required key '{key}'"));
                    }
                }
            }
            let props = schema_obj.get("properties").and_then(JsonValue::as_object);
            let disallow_extra = matches!(
                schema_obj.get("additionalProperties"),
                Some(JsonValue::Bool(false))
            );
            for (k, v) in map {
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    validate_against_schema(v, prop_schema, &format!("{path}.{k}"))?;
                } else if disallow_extra {
                    return Err(format!("{path}: unexpected additional property '{k}'"));
                }
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::RawNumber(_) => {}
    }

    Ok(())
}

fn load_onramp_schema(filename: &str) -> JsonValue {
    let path = repo_root().join("docs/onramp/schemas").join(filename);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_json(&text).unwrap_or_else(|e| panic!("{}: invalid JSON: {e}", path.display()))
}

#[test]
fn live_sidecar_outputs_validate_against_published_json_schemas() {
    let tlog_schema = load_onramp_schema("tlog-proof-v1.schema.json");
    let rekor_schema = load_onramp_schema("rekor-proof-v1.schema.json");
    let oidc_schema = load_onramp_schema("oidc-attestation-v1.schema.json");
    let rev_schema = load_onramp_schema("revocation-v1.schema.json");

    // 1. Live ordinality.tlog-proof.v1 output
    let artifact_signer = KeyPair::generate(Profile::Default).unwrap();
    let log_signer = KeyPair::generate(Profile::Default).unwrap();
    let digest = ArtifactDigest::new(HashAlgorithm::Sha384, &[0x42u8; 48]).unwrap();
    let claims = Claims {
        name: Some(b"schema-test-artifact.bin".to_vec()),
        signing_time: 1_735_689_600_000,
        ..Claims::default()
    };
    let sig_file = SignatureFile::sign(&artifact_signer, digest, 20, claims).unwrap();
    let statement_id = sig_file.statement_id().unwrap().to_string();
    let leaf = tlog_leaf_payload(&sig_file.signed.payload, 1_735_689_600_000);
    let root_hash = leaf_hash(HashAlgorithm::Sha384, &leaf);
    let cp_payload = tlog_checkpoint_payload(
        "ordinality.example/tlog/v1",
        1,
        HashAlgorithm::Sha384,
        &root_hash,
        1_735_689_601_000,
    );
    let cp_sig = log_signer.sign(&cp_payload).unwrap();
    let tlog_json = render_tlog_proof_json(
        &statement_id,
        0,
        1_735_689_600_000,
        &[],
        "ordinality.example/tlog/v1",
        1,
        HashAlgorithm::Sha384,
        &root_hash,
        1_735_689_601_000,
        log_signer.public(),
        &cp_sig,
    );
    let tlog_val = parse_json(&tlog_json).unwrap();
    validate_against_schema(&tlog_val, &tlog_schema, "$")
        .expect("live tlog-proof.v1 JSON must match tlog-proof-v1.schema.json");

    // 1b. Live ordinality.rekor-proof.v1 output (Ed25519 checkpoint key)
    let rekor_key_vec = load_vector("rekor-key-id.txt");
    let rekor_pk = &rekor_key_vec["checkpoint_public_key"];
    let rekor_log_id = hex::encode(&rekor_key_vec["log_id"]);
    let rekor_leaf_vec = load_vector("rekor-leaf.txt");
    let rekor_root_hex = hex::encode(&rekor_leaf_vec["leaf_hash_sha256"]);
    let rekor_set_vec = load_vector("rekor-set-payload.txt");
    let rekor_body_b64 = std::str::from_utf8(&rekor_set_vec["body_b64"]).unwrap();
    let rekor_resp = format!(
        r#"{{"uuid-schema-test":{{"body":"{rekor_body_b64}","integratedTime":1735689600,"logID":"{rekor_log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"c2V0LXNpZ25hdHVyZQ==","inclusionProof":{{"checkpoint":"rekor.example/tlog/v1\n1\nqpRxkYMqOZT7OlpPJJX3Mo3z5SM0Wj414NgkD8Xkjlk=\n\n\u2014 rekor.example AAAAAAAA\n","hashes":[],"logIndex":0,"rootHash":"{rekor_root_hex}","treeSize":1}}}}}}}}"#
    );
    let (rekor_json, _) =
        convert_rekor_response_to_proof(&rekor_resp, &statement_id, rekor_pk).unwrap();
    let rekor_val = parse_json(&rekor_json).unwrap();
    validate_against_schema(&rekor_val, &rekor_schema, "$")
        .expect("live rekor-proof.v1 JSON must match rekor-proof-v1.schema.json");

    // 2. Live ordinality.oidc-attestation.v1 output (without and with RFC 3161 timestamp)
    let tool = Tool::new("format-doc-schemas");
    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());
    let oidc_key = AwsLcP256Key::generate();
    let now = now_secs();
    let jwt = sign_es256_jwt(
        &oidc_key,
        "kid-schema",
        "https://token.actions.githubusercontent.com",
        "Ordinality-Labs/ordinality",
        &eph_id,
        now.saturating_sub(60),
        now + 600,
    );

    let att_no_ts = tool.dir().join("att-no-ts.oidc.json");
    let out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--out",
            att_no_ts.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let oidc_val = parse_json(&fs::read_to_string(&att_no_ts).unwrap()).unwrap();
    validate_against_schema(&oidc_val, &oidc_schema, "$")
        .expect("live oidc-attestation.v1 (no TSA) must match oidc-attestation-v1.schema.json");

    // With RFC 3161 timestamp token bound to jwt.as_bytes()
    let tsa_key = AwsLcP256Key::generate();
    let tsr_der = build_rfc3161_timestamp_resp(
        &tsa_key,
        jwt.as_bytes(),
        &format_generalized_time(now),
        false,
    );
    let tsr_path = tool.dir().join("token.tsr");
    fs::write(&tsr_path, &tsr_der).unwrap();
    let att_with_ts = tool.dir().join("att-with-ts.oidc.json");
    let out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            tsr_path.to_str().unwrap(),
            "--out",
            att_with_ts.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let oidc_ts_val = parse_json(&fs::read_to_string(&att_with_ts).unwrap()).unwrap();
    validate_against_schema(&oidc_ts_val, &oidc_schema, "$")
        .expect("live oidc-attestation.v1 (with TSA) must match oidc-attestation-v1.schema.json");

    // 3. Live ordinality.revocation.v1 output (revoke + rotate)
    let rev_manifest = tool.dir().join("revocations.json");
    let out = tool.run([
        "key",
        "revoke",
        "--key-file",
        eph_path.to_str().unwrap(),
        "--out",
        rev_manifest.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let new_key_out = tool.dir().join("rotated.key");
    let out = tool.run([
        "key",
        "rotate",
        "--key-file",
        eph_path.to_str().unwrap(),
        "--new-key-out",
        new_key_out.to_str().unwrap(),
        "--manifest-out",
        rev_manifest.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rev_val = parse_json(&fs::read_to_string(&rev_manifest).unwrap()).unwrap();
    validate_against_schema(&rev_val, &rev_schema, "$")
        .expect("live revocation.v1 manifest must match revocation-v1.schema.json");

    // 4. Negative checks: schema validator rejects malformed sidecars
    let bad_schema = parse_json(r#"{"schema":"ordinality.tlog-proof.v99"}"#).unwrap();
    assert!(validate_against_schema(&bad_schema, &tlog_schema, "$").is_err());
    let extra_prop =
        parse_json(r#"{"schema":"ordinality.revocation.v1","entries":[],"extra":1}"#).unwrap();
    assert!(validate_against_schema(&extra_prop, &rev_schema, "$").is_err());
    let missing_rekor_pk = parse_json(
        r#"{"schema":"ordinality.rekor-proof.v1","statement_id":"sha384:000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","uuid":"u","log_id":"0000000000000000000000000000000000000000000000000000000000000000","log_index":0,"integrated_time":1,"body":"e30=","signed_entry_timestamp":"AAAA","checkpoint_key_algorithm":"ed25519","inclusion_proof":{"log_index":0,"tree_size":1,"root_hash":"0000000000000000000000000000000000000000000000000000000000000000","hashes":[],"checkpoint":"o\n1\nAAAA\n\n— o AAAAAAAA\n"}}"#,
    )
    .unwrap();
    assert!(validate_against_schema(&missing_rekor_pk, &rekor_schema, "$").is_err());
}

#[cfg(feature = "https-transport")]
#[test]
fn live_rekor_sign_sidecar_validates_against_rekor_proof_schema() {
    use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};

    use crate::backend_https_helpers::{b64_std, LocalHttpsServer};

    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let rekor_pk = rekor_key.public_key_bytes();
    let rekor_spki = rekor_spki_der(&rekor_pk).unwrap();
    let rekor_log_id = hex::encode(sha256_digest(&rekor_spki));
    let rekor_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        b64_std(&rekor_spki)
    );
    let origin = "rekor.example/schema-live/v1";

    let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
        if method == "POST" && path == "/api/v1/log/entries" {
            let body_b64 = b64_std(body);
            let root = rekor_leaf_hash(body);
            let root_hex = hex::encode(root);
            let note_body = format!("{origin}\n1\n{}\n", b64_std(&root));
            let sig = rekor_key.sign(note_body.as_bytes());
            let mut sig_payload = vec![0x01, 0x02, 0x03, 0x04];
            sig_payload.extend_from_slice(&sig);
            let checkpoint = format!(
                "{note_body}\n\u{2014} rekor.example {}\n",
                b64_std(&sig_payload)
            )
            .replace('\n', "\\n");
            let integrated_time = now_secs();
            let set_payload = rekor_set_payload(&body_b64, integrated_time, &rekor_log_id, 0);
            let set_b64 = b64_std(&rekor_key.sign(&set_payload));
            let resp = format!(
                r#"{{"uuid-live":{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{rekor_log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint}","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#
            );
            (201, "application/json", resp.into_bytes())
        } else if method == "GET" && path == "/api/v1/log/publicKey" {
            (200, "application/x-pem-file", rekor_pem.as_bytes().to_vec())
        } else {
            (404, "application/json", b"{}".to_vec())
        }
    }));

    let tool = Tool::new("format-doc-rekor-live");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let (_kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_file = tool.dir().join("signer.key");
    write_private_key(&key_file, secret.to_text().unwrap().as_str());
    let artifact = tool.dir().join("release.bin");
    fs::write(&artifact, b"rekor-schema-validation-payload").unwrap();

    let out = tool.run([
        "sign",
        "--key-file",
        key_file.to_str().unwrap(),
        "--tlog-url",
        &format!("{}/api/v1/log/entries", server.base_url()),
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    server.shutdown();
    assert!(
        out.status.success(),
        "pqvcs-sign sign with Rekor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rekor_schema = load_onramp_schema("rekor-proof-v1.schema.json");
    let sidecar_text = fs::read_to_string(tool.dir().join("release.bin.pqsig.tlog.json")).unwrap();
    let sidecar_val = parse_json(&sidecar_text).unwrap();
    validate_against_schema(&sidecar_val, &rekor_schema, "$")
        .expect("live pqvcs-sign sign Rekor sidecar must match rekor-proof-v1.schema.json");
}
