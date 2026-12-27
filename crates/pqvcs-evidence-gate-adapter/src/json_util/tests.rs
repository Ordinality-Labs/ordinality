use std::fs;

use super::*;
use serde_json::json;

#[test]
fn field_extractors_accept_valid_values_and_reject_missing_or_wrong_types() {
    let valid = json!({
        "name": "ok",
        "n": 42,
        "flag": true,
        "items": [1, 2],
        "nested": {"a": 1}
    });
    assert_eq!(text(&valid, "root", "name").unwrap(), "ok");
    assert_eq!(count(&valid, "root", "n").unwrap(), 42);
    assert_eq!(count_u64(&valid, "root", "n").unwrap(), 42);
    assert!(boolean(&valid, "root", "flag").unwrap());
    assert_eq!(array(&valid, "root", "items").unwrap().len(), 2);
    assert!(object(&valid, "root", "nested").unwrap().is_object());

    let missing_text = text(&valid, "root", "absent").unwrap_err();
    assert_eq!(
        missing_text.to_string(),
        "root: missing string field absent"
    );

    let wrong_u64 = count_u64(&json!({"n": -1}), "root", "n").unwrap_err();
    assert_eq!(
        wrong_u64.to_string(),
        "root: missing nonnegative integer field n"
    );

    let string_u64 = count_u64(&json!({"n": "42"}), "root", "n").unwrap_err();
    assert_eq!(
        string_u64.to_string(),
        "root: missing nonnegative integer field n"
    );

    let missing_bool = boolean(&valid, "root", "missing_bool").unwrap_err();
    assert_eq!(
        missing_bool.to_string(),
        "root: missing boolean field missing_bool"
    );

    let missing_array = array(&valid, "root", "name").unwrap_err();
    assert_eq!(missing_array.to_string(), "root: missing array field name");

    let non_object = object(&valid, "root", "items").unwrap_err();
    assert_eq!(non_object.to_string(), "root: missing object field items");
}

#[test]
fn require_keys_rejects_non_objects_and_unexpected_keys() {
    let valid = json!({"a": 1, "b": 2});
    require_keys(&valid, "packet", &["a", "b", "c"]).unwrap();

    let non_obj = require_keys(&json!([1, 2]), "packet", &["a"]).unwrap_err();
    assert_eq!(non_obj.to_string(), "packet: expected object");

    let extra = require_keys(&json!({"a": 1, "extra": true}), "packet", &["a"]).unwrap_err();
    assert_eq!(extra.to_string(), "packet: unexpected field extra");
}

#[test]
fn parse_freeze_validates_fields_and_closed_keys() {
    let valid = json!({"commit": "abc", "tree": "def"});
    let freeze = parse_freeze(&valid, "packet.freeze").unwrap();
    assert_eq!(freeze.commit, "abc");
    assert_eq!(freeze.tree, "def");

    let extra = parse_freeze(
        &json!({"commit": "abc", "tree": "def", "extra": 1}),
        "packet.freeze",
    )
    .unwrap_err();
    assert_eq!(extra.to_string(), "packet.freeze: unexpected field extra");

    let missing = parse_freeze(&json!({"commit": "abc"}), "packet.freeze").unwrap_err();
    assert_eq!(
        missing.to_string(),
        "packet.freeze: missing string field tree"
    );
}

#[test]
fn parse_host_platform_accepts_linux_windows_and_rejects_invalid() {
    assert_eq!(
        parse_host_platform(&json!({"platform": "linux"}), "row").unwrap(),
        HostPlatform::Linux
    );
    assert_eq!(
        parse_host_platform(&json!({"platform": "windows"}), "row").unwrap(),
        HostPlatform::Windows
    );

    let invalid = parse_host_platform(&json!({"platform": "macos"}), "row").unwrap_err();
    assert_eq!(invalid.to_string(), "row: unsupported platform macos");

    let missing = parse_host_platform(&json!({}), "platform").unwrap_err();
    assert_eq!(
        missing.to_string(),
        "platform: missing string field platform"
    );
}

#[test]
fn parse_producer_validates_fields_types_and_closed_keys() {
    let valid = json!({
        "identity": "independent-gen",
        "version": "1.0.0",
        "implementation_sha256": "aaaa",
        "input_manifest_sha256": "bbbb",
        "independence_verified": true,
        "no_production_parser_reuse_verified": true,
        "no_production_encoder_reuse_verified": false
    });
    let producer = parse_producer(&valid, "corpus.generator").unwrap();
    assert_eq!(producer.identity, "independent-gen");
    assert_eq!(producer.version, "1.0.0");
    assert_eq!(producer.implementation_sha256, "aaaa");
    assert_eq!(producer.input_manifest_sha256, "bbbb");
    assert!(producer.independence_verified);
    assert!(producer.no_production_parser_reuse_verified);
    assert!(!producer.no_production_encoder_reuse_verified);

    let missing = parse_producer(
        &json!({
            "identity": "independent-gen",
            "version": "1.0.0",
            "implementation_sha256": "aaaa",
            "independence_verified": true,
            "no_production_parser_reuse_verified": true,
            "no_production_encoder_reuse_verified": true
        }),
        "corpus.generator",
    )
    .unwrap_err();
    assert_eq!(
        missing.to_string(),
        "corpus.generator: missing string field input_manifest_sha256"
    );

    let wrong_type = parse_producer(
        &json!({
            "identity": "independent-gen",
            "version": "1.0.0",
            "implementation_sha256": "aaaa",
            "input_manifest_sha256": "bbbb",
            "independence_verified": "yes",
            "no_production_parser_reuse_verified": true,
            "no_production_encoder_reuse_verified": true
        }),
        "corpus.generator",
    )
    .unwrap_err();
    assert_eq!(
        wrong_type.to_string(),
        "corpus.generator: missing boolean field independence_verified"
    );

    let unexpected = parse_producer(
        &json!({
            "identity": "independent-gen",
            "version": "1.0.0",
            "implementation_sha256": "aaaa",
            "input_manifest_sha256": "bbbb",
            "independence_verified": true,
            "no_production_parser_reuse_verified": true,
            "no_production_encoder_reuse_verified": true,
            "extra": 1
        }),
        "corpus.generator",
    )
    .unwrap_err();
    assert_eq!(
        unexpected.to_string(),
        "corpus.generator: unexpected field extra"
    );
}

#[test]
fn parse_vector_family_validates_fields_types_and_closed_keys() {
    let valid = json!({
        "family": "envelope",
        "positive_cases": 10,
        "negative_cases": 5,
        "single_field_mutations": 3,
        "valid_prefix_truncations": 2,
        "artifact_sha256": "cccc"
    });
    let family = parse_vector_family(&valid, "corpus.family_coverage[]").unwrap();
    assert_eq!(family.family, "envelope");
    assert_eq!(family.positive_cases, 10);
    assert_eq!(family.negative_cases, 5);
    assert_eq!(family.single_field_mutations, 3);
    assert_eq!(family.valid_prefix_truncations, 2);
    assert_eq!(family.artifact_sha256, "cccc");

    let missing = parse_vector_family(
        &json!({
            "family": "envelope",
            "positive_cases": 10,
            "negative_cases": 5,
            "single_field_mutations": 3,
            "valid_prefix_truncations": 2
        }),
        "corpus.family_coverage[]",
    )
    .unwrap_err();
    assert_eq!(
        missing.to_string(),
        "corpus.family_coverage[]: missing string field artifact_sha256"
    );

    let wrong_type = parse_vector_family(
        &json!({
            "family": "envelope",
            "positive_cases": -1,
            "negative_cases": 5,
            "single_field_mutations": 3,
            "valid_prefix_truncations": 2,
            "artifact_sha256": "cccc"
        }),
        "corpus.family_coverage[]",
    )
    .unwrap_err();
    assert_eq!(
        wrong_type.to_string(),
        "corpus.family_coverage[]: missing nonnegative integer field positive_cases"
    );

    let unexpected = parse_vector_family(
        &json!({
            "family": "envelope",
            "positive_cases": 10,
            "negative_cases": 5,
            "single_field_mutations": 3,
            "valid_prefix_truncations": 2,
            "artifact_sha256": "cccc",
            "unexpected": true
        }),
        "corpus.family_coverage[]",
    )
    .unwrap_err();
    assert_eq!(
        unexpected.to_string(),
        "corpus.family_coverage[]: unexpected field unexpected"
    );
}

#[test]
fn read_json_file_handles_valid_missing_and_malformed_files() {
    let base = std::env::temp_dir().join(format!("pqvcs-json-util-test-{}", std::process::id()));
    let valid_path = base.with_extension("valid.json");
    let malformed_path = base.with_extension("malformed.json");
    let missing_path = base.with_extension("missing.json");

    fs::write(&valid_path, br#"{"ok":true}"#).unwrap();
    fs::write(&malformed_path, b"{not valid json").unwrap();

    let parsed = read_json_file(&valid_path).unwrap();
    assert_eq!(parsed, json!({"ok": true}));

    let missing_err = read_json_file(&missing_path).unwrap_err();
    assert!(matches!(missing_err, AdapterError::Input(_)));
    assert!(missing_err
        .to_string()
        .starts_with(&format!("{}: ", missing_path.display())));

    let malformed_err = read_json_file(&malformed_path).unwrap_err();
    assert!(matches!(malformed_err, AdapterError::Input(_)));
    assert!(malformed_err
        .to_string()
        .starts_with(&format!("{}: ", malformed_path.display())));

    let _ = fs::remove_file(&valid_path);
    let _ = fs::remove_file(&malformed_path);
}

#[test]
fn read_json_file_rejects_directory() {
    let dir = std::env::temp_dir().join(format!("pqvcs-json-util-test-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();

    let err = read_json_file(&dir).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(err.to_string().starts_with(&format!("{}: ", dir.display())));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_json_file_enforces_max_byte_limit() {
    let base =
        std::env::temp_dir().join(format!("pqvcs-json-util-test-size-{}", std::process::id()));
    let at_limit_path = base.with_extension("at-limit.json");
    let over_limit_path = base.with_extension("over-limit.json");
    let over_default_limit_path = base.with_extension("over-default-limit.json");

    let small_limit = 64u64;
    let max_len = usize::try_from(small_limit).unwrap();
    let mut at_limit_bytes = vec![b' '; max_len];
    at_limit_bytes[max_len - 2] = b'{';
    at_limit_bytes[max_len - 1] = b'}';
    fs::write(&at_limit_path, &at_limit_bytes).unwrap();

    let parsed = read_json_file_with_limit(&at_limit_path, small_limit).unwrap();
    assert_eq!(parsed, json!({}));

    let mut over_limit_bytes = vec![b' '; max_len + 1];
    over_limit_bytes[max_len - 1] = b'{';
    over_limit_bytes[max_len] = b'}';
    fs::write(&over_limit_path, &over_limit_bytes).unwrap();

    let err = read_json_file_with_limit(&over_limit_path, small_limit).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(err
        .to_string()
        .contains(&format!("exceeds maximum size of {small_limit} bytes")));

    assert_eq!(MAX_JSON_PACKET_BYTES, 16 * 1024 * 1024);
    let sparse = fs::File::create(&over_default_limit_path).unwrap();
    sparse.set_len(MAX_JSON_PACKET_BYTES + 1).unwrap();
    drop(sparse);

    let default_err = read_json_file(&over_default_limit_path).unwrap_err();
    assert!(matches!(default_err, AdapterError::Input(_)));
    assert!(default_err.to_string().contains(&format!(
        "exceeds maximum size of {MAX_JSON_PACKET_BYTES} bytes"
    )));

    let _ = fs::remove_file(&at_limit_path);
    let _ = fs::remove_file(&over_limit_path);
    let _ = fs::remove_file(&over_default_limit_path);
}

#[cfg(unix)]
#[test]
fn read_json_file_rejects_symlink() {
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!(
        "pqvcs-json-util-test-symlink-{}",
        std::process::id()
    ));
    let target_path = base.with_extension("target.json");
    let link_path = base.with_extension("link.json");
    let _ = fs::remove_file(&link_path);
    let _ = fs::remove_file(&target_path);

    fs::write(&target_path, br#"{"ok":true}"#).unwrap();
    symlink(&target_path, &link_path).unwrap();

    let err = read_json_file(&link_path).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(err
        .to_string()
        .starts_with(&format!("{}: ", link_path.display())));

    let _ = fs::remove_file(&link_path);
    let _ = fs::remove_file(&target_path);
}

#[cfg(unix)]
#[test]
fn read_json_file_rejects_fifo_without_blocking() {
    use std::process::Command;

    let fifo_path = std::env::temp_dir().join(format!(
        "pqvcs-json-util-test-fifo-{}.json",
        std::process::id()
    ));
    let _ = fs::remove_file(&fifo_path);

    let status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(status.success(), "mkfifo failed with {status}");

    let err = read_json_file(&fifo_path).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(err
        .to_string()
        .starts_with(&format!("{}: ", fifo_path.display())));
    assert!(err.to_string().contains("expected a regular file"));

    let _ = fs::remove_file(&fifo_path);
}

#[test]
fn read_json_file_rejects_duplicate_keys_in_root_and_nested_objects() {
    let base = std::env::temp_dir().join(format!(
        "pqvcs-json-util-test-dup-keys-{}",
        std::process::id()
    ));
    let cases = [
        ("root", br#"{"a":1,"a":2}"#.as_slice()),
        ("nested", br#"{"outer":{"k":true,"k":false}}"#.as_slice()),
        ("array", br#"{"items":[{"x":1,"x":2}]}"#.as_slice()),
        ("escaped", br#"{"a":1,"\u0061":2}"#.as_slice()),
    ];

    for (label, payload) in cases {
        let path = base.with_extension(format!("{label}.json"));
        fs::write(&path, payload).unwrap();
        let err = read_json_file(&path).unwrap_err();
        assert!(
            matches!(err, AdapterError::Input(_)),
            "{label} should fail as Input error, got {err:?}"
        );
        assert!(
            err.to_string().contains("duplicate object key"),
            "{label} error should mention duplicate object key, got: {err}"
        );
        let _ = fs::remove_file(&path);
    }
}

#[test]
fn read_json_file_enforces_nesting_depth_limit() {
    let base =
        std::env::temp_dir().join(format!("pqvcs-json-util-test-depth-{}", std::process::id()));
    let make_nested = |depth: usize| {
        let mut s = String::new();
        for _ in 0..depth {
            s.push_str(r#"{"a":"#);
        }
        s.push_str("{}");
        for _ in 0..depth {
            s.push('}');
        }
        s
    };

    let at_limit_path = base.with_extension("at-limit.json");
    fs::write(&at_limit_path, make_nested(MAX_JSON_PACKET_DEPTH)).unwrap();
    assert!(read_json_file(&at_limit_path).is_ok());
    let _ = fs::remove_file(&at_limit_path);

    let over_limit_path = base.with_extension("over-limit.json");
    fs::write(&over_limit_path, make_nested(MAX_JSON_PACKET_DEPTH + 1)).unwrap();
    let err = read_json_file(&over_limit_path).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(
        err.to_string()
            .contains("nesting depth exceeds adapter limit"),
        "unexpected depth error: {err}"
    );
    let _ = fs::remove_file(&over_limit_path);
}

#[test]
fn read_json_file_rejects_trailing_bytes() {
    let path = std::env::temp_dir().join(format!(
        "pqvcs-json-util-test-trailing-{}.json",
        std::process::id()
    ));
    fs::write(&path, br#"{"ok":true} {"trailing":1}"#).unwrap();
    let err = read_json_file(&path).unwrap_err();
    assert!(matches!(err, AdapterError::Input(_)));
    assert!(err
        .to_string()
        .starts_with(&format!("{}: ", path.display())));
    let _ = fs::remove_file(&path);
}
