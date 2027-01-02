use std::fs;

use super::parser::parse_json_strict;
use super::patterns::{is_supported_pattern, matches_pattern};
use super::{
    assert_valid_against_schema, repo_root, validate_against_schema, validate_instance,
    validate_metaschema,
};

#[test]
fn m9_schema_rejects_duplicate_keys_and_mutated_invalid_artifacts() {
    // 1. Duplicate keys are rejected.
    let dup = r#"{"schema":"ordinality.cli.v1","schema":"ordinality.cli.v1","command":"rehearse pairs","ok":true,"data":{}}"#;
    let err = validate_against_schema("docs/m9/schemas/rehearsal-v1.schema.json", dup).unwrap_err();
    assert!(
        err.iter().any(|e| e.contains("duplicate JSON object key")),
        "{err:?}"
    );

    // 2. Valid minimal repair-package passes, and deliberately mutated versions fail.
    let valid_pkg = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse package","ok":true,"data":{"#,
        r#""schema":"pqvcs/repair-package/v1","advisory":true,"#,
        r#""base":{"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"sha384:bbbb","hash_algorithm":"sha384"},"#,
        r#""candidate":{"source":"git-ref","name":"refs/heads/f2","head":"cccccccccccccccccccccccccccccccccccccccc","state":"rehearsed"},"#,
        r#""conflicting_candidates":[{"source":"git-ref","name":"refs/heads/f1","head":"dddddddddddddddddddddddddddddddddddddddd","wave":1,"paths":["a.txt"],"reason":"pair-conflict"}],"#,
        r#""conflicts":[{"path":"a.txt","kind":"content"}],"#,
        r#""wave":2,"wave_explanation":"wave 2","suggested_order":["git-ref:refs/heads/f1","git-ref:refs/heads/f2"],"checks":["cargo test"],"#,
        r#""digests":{"hash_algorithm":"sha384","base_head":"sha384:1111","base_tree":"sha384:bbbb","candidate_head":"sha384:2222","conflicting_heads":[{"name":"git-ref:refs/heads/f1","head":"dddddddddddddddddddddddddddddddddddddddd","digest":"sha384:3333"}],"rehearsal_sha384":null}}}"#
    );
    assert_valid_against_schema("docs/m9/schemas/repair-package-v1.schema.json", valid_pkg);

    for mutated in [
        valid_pkg.replace("\"advisory\":true,", "\"advisory\":true,\"bogus\":1,"),
        valid_pkg.replace("\"kind\":\"content\"", "\"kind\":\"made-up\""),
        valid_pkg.replace("\"wave\":2,", "\"wave\":0,"),
        valid_pkg.replace("\"checks\":[\"cargo test\"],", ""),
    ] {
        assert!(
            validate_against_schema("docs/m9/schemas/repair-package-v1.schema.json", &mutated)
                .is_err(),
            "expected mutated repair-package to fail schema validation: {mutated}"
        );
    }

    // 3. Rehearsal oneOf completion_rule rejects complete:true with non-null incomplete_reason.
    let bad_completion = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse pairs","ok":true,"data":{"#,
        r#""schema":"pqvcs/rehearsal/v1","stage":"pairs","base":{"head":"aaaa","tree":"sha384:bbbb"},"#,
        r#""complete":true,"incomplete_reason":"should be null when complete is true","#,
        r#""overlay_cap_bytes":1024,"candidates":[],"pairs":[],"#,
        r#""totals":{"candidates":0,"pairs":0,"clean_disjoint":0,"clean_overlap":0,"conflict":0,"error":0}}}"#
    );
    assert!(
        validate_against_schema("docs/m9/schemas/rehearsal-v1.schema.json", bad_completion)
            .is_err()
    );
}

#[test]
fn m9_schema_enforces_pattern_and_rejects_malformed_digests() {
    let valid_digest = format!("sha384:{}", "a".repeat(96));
    let base_pkg = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse package","ok":true,"data":{"#,
        r#""schema":"pqvcs/repair-package/v1","advisory":true,"#,
        r#""base":{"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"sha384:bbbb","hash_algorithm":"sha384"},"#,
        r#""candidate":{"source":"git-ref","name":"refs/heads/f2","head":"cccccccccccccccccccccccccccccccccccccccc","state":"rehearsed"},"#,
        r#""conflicting_candidates":[],"conflicts":[],"wave":1,"wave_explanation":null,"suggested_order":[],"checks":[],"#,
        r#""digests":{"hash_algorithm":"sha384","base_head":"sha384:1111","base_tree":"sha384:bbbb","candidate_head":"sha384:2222","conflicting_heads":[],"rehearsal_sha384":null,"resolution_bundle_sha384":"DIGEST"}}}"#
    );
    assert_valid_against_schema(
        "docs/m9/schemas/repair-package-v1.schema.json",
        &base_pkg.replace("DIGEST", &valid_digest),
    );

    for bad_digest in [
        format!("sha384:{}", "A".repeat(96)),
        format!("sha384:{}", "a".repeat(95)),
        format!("sha512:{}", "a".repeat(128)),
        "not-a-digest".to_owned(),
    ] {
        let errs = validate_against_schema(
            "docs/m9/schemas/repair-package-v1.schema.json",
            &base_pkg.replace("DIGEST", &bad_digest),
        )
        .unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("does not match pattern")),
            "bad_digest={bad_digest} errs={errs:?}"
        );
    }
}

#[test]
fn m9_schema_enforces_even_hex_pattern_and_validates_resolution_cache_bundle() {
    let pat = "^([0-9a-f]{2})+$";
    assert!(is_supported_pattern(pat));
    for valid in ["00", "ab", "0123456789abcdef"] {
        assert_eq!(matches_pattern(pat, valid), Ok(true), "valid={valid}");
    }
    for invalid in ["", "a", "abc", "AA", "aB", "zz", "0g", "00 "] {
        assert_eq!(
            matches_pattern(pat, invalid),
            Ok(false),
            "invalid={invalid}"
        );
    }

    let schema_rel = "docs/m9/schemas/resolution-cache-bundle-v1.schema.json";
    let vectors_dir = repo_root().join("crates/pqvcs-kernel/vectors/resolution-cache-bundle");
    for vector_name in ["empty.bundle.json", "multi-entry.bundle.json"] {
        let raw = fs::read_to_string(vectors_dir.join(vector_name)).unwrap();
        assert_valid_against_schema(schema_rel, &raw);
    }

    let multi = fs::read_to_string(vectors_dir.join("multi-entry.bundle.json")).unwrap();
    // Confirm null path_hex remains accepted via the oneOf branch.
    assert!(multi.contains("\"path_hex\":null"));

    for bad_hex in ["", "abc", "ABCD", "zz"] {
        let bad_path = multi.replacen(
            "\"path_hex\":\"646972\"",
            &format!("\"path_hex\":\"{bad_hex}\""),
            1,
        );
        assert_ne!(bad_path, multi);
        assert!(
            validate_against_schema(schema_rel, &bad_path).is_err(),
            "expected bad path_hex={bad_hex:?} to fail schema validation"
        );
    }

    for bad_hex in ["", "abc", "AABB", "zz"] {
        let needle = "\"bytes_hex\":\"70717663732f626c6f622f763100000000116e657374656420747265652066696c650a\"";
        let bad_obj = multi.replacen(needle, &format!("\"bytes_hex\":\"{bad_hex}\""), 1);
        assert_ne!(bad_obj, multi);
        let errs = validate_against_schema(schema_rel, &bad_obj).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("does not match pattern")
                    || e.contains("shorter than minLength")),
            "bad_bytes_hex={bad_hex:?} errs={errs:?}"
        );
    }
}

#[test]
fn m9_schema_enforces_property_names_and_rejects_unrecognized_patterns_and_unsupported_keywords() {
    // 1. propertyNames rejects keys that fail the propertyNames subschema.
    let prop_names_schema = parse_json_strict(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/test/property-names.schema.json",
            "title": "PropertyNames test",
            "type": "object",
            "propertyNames": {
                "type": "string",
                "pattern": "^[A-Za-z0-9_][A-Za-z0-9._-]*$"
            }
        }"#,
    )
    .unwrap();
    assert!(validate_metaschema(&prop_names_schema, "prop_names").is_empty());

    let valid_obj = parse_json_strict(r#"{"good_key": 1, "also.valid-2": 2}"#).unwrap();
    assert!(validate_instance(&valid_obj, &prop_names_schema, &prop_names_schema, "$").is_empty());

    let bad_obj = parse_json_strict(r#"{"-bad-key": 1}"#).unwrap();
    let prop_errs = validate_instance(&bad_obj, &prop_names_schema, &prop_names_schema, "$");
    assert!(
        prop_errs.iter().any(
            |e| e.contains("<propertyName:'-bad-key'>") && e.contains("does not match pattern")
        ),
        "{prop_errs:?}"
    );

    // 2. Unrecognized pattern fails fast in both metaschema and instance validation.
    let unknown_pat_schema = parse_json_strict(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/test/unknown-pattern.schema.json",
            "title": "Unknown pattern test",
            "type": "string",
            "pattern": "^custom-[0-9]+$"
        }"#,
    )
    .unwrap();
    let meta_pat_errs = validate_metaschema(&unknown_pat_schema, "unknown_pat");
    assert!(
        meta_pat_errs
            .iter()
            .any(|e| e.contains("unrecognized schema pattern")),
        "{meta_pat_errs:?}"
    );
    let inst_pat_errs = validate_instance(
        &parse_json_strict(r#""custom-123""#).unwrap(),
        &unknown_pat_schema,
        &unknown_pat_schema,
        "$",
    );
    assert!(
        inst_pat_errs
            .iter()
            .any(|e| e.contains("unrecognized schema pattern")),
        "{inst_pat_errs:?}"
    );

    // 3. Unsupported Draft 2020-12 keywords are rejected rather than silently skipped.
    for (kw, val) in [
        ("format", r#""date-time""#),
        ("multipleOf", "2"),
        ("patternProperties", r#"{"^x-":{"type":"string"}}"#),
        ("unevaluatedProperties", "false"),
        ("if", r#"{"type":"string"}"#),
    ] {
        let raw = format!(
            r#"{{
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://ordinality.local/test/unsupported.schema.json",
                "title": "Unsupported keyword test",
                "{kw}": {val}
            }}"#
        );
        let schema = parse_json_strict(&raw).unwrap();
        let meta_errs = validate_metaschema(&schema, "unsupported");
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword") && e.contains(kw)),
            "kw={kw} meta_errs={meta_errs:?}"
        );
        let inst_errs = validate_instance(&parse_json_strict("{}").unwrap(), &schema, &schema, "$");
        assert!(
            inst_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword") && e.contains(kw)),
            "kw={kw} inst_errs={inst_errs:?}"
        );
    }
}
