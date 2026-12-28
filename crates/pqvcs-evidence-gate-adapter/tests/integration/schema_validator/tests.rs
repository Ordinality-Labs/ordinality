use serde_json::{json, Value};

use super::{
    compile_validated_schema, validate_compiled, validate_metaschema, AnchoredAsciiPattern,
};

fn validate_inline(schema: &Value, instance: &Value) -> Vec<String> {
    let compiled = compile_validated_schema(schema, "<inline>")
        .unwrap_or_else(|errs| panic!("inline metaschema errors: {errs:?}"));
    validate_compiled(&compiled, instance)
}

#[test]
fn anchored_ascii_pattern_covers_all_eight_artifact_schema_regexes() {
    let (hex40, hex39, hex41) = ("a".repeat(40), "a".repeat(39), "a".repeat(41));
    let (hex64, hex63, hex64_up) = ("0123456789abcdef".repeat(4), "0".repeat(63), "A".repeat(64));
    let (id128, id129, id256, id257) = (
        "A".repeat(128),
        "A".repeat(129),
        "z".repeat(256),
        "z".repeat(257),
    );

    let cases: [(&str, &[&str], &[&str]); 8] = [
        (
            "^[ -~]+$",
            &["hello world ~!", " "],
            &["", "line1\nline2", "\t", "caf\u{00e9}"],
        ),
        (
            "^[!-~]+$",
            &["!abc~", "no-spaces/1.0"],
            &["", "has space", "\t", "\u{007f}"],
        ),
        (
            "^[0-9a-f]{40}$",
            &[&hex40, "0123456789abcdef0123456789abcdef01234567"],
            &[&hex39, &hex41, "0123456789abcdef0123456789abcdef0123456g"],
        ),
        ("^[0-9a-f]{64}$", &[&hex64], &[&hex63, &hex64_up, ""]),
        (
            "^[A-Za-z0-9._:@/-]{1,128}$",
            &["org/repo:v1.0_rc-1@sha", &id128],
            &["", "bad space", &id129, "bad$char"],
        ),
        (
            "^[A-Za-z0-9._:@/-]{1,256}$",
            &["runner/linux-x86_64:1.2.3", &id256],
            &["", "bad space", &id257],
        ),
        (
            "^[a-z0-9-]+$",
            &["artifact-v1", "0-9", "-"],
            &["", "Upper", "has_underscore", "has space"],
        ),
        (
            "^fuzz_decode_[a-z0-9_]+$",
            &["fuzz_decode_wire_v1", "fuzz_decode_0"],
            &["fuzz_decode_", "fuzz_decode_Upper", "x_fuzz_decode_a"],
        ),
    ];

    for (pattern, positives, negatives) in cases {
        let compiled = AnchoredAsciiPattern::parse(pattern)
            .unwrap_or_else(|err| panic!("failed to parse '{pattern}': {err}"));
        assert!(
            compiled.uses_fast_path(),
            "artifact pattern '{pattern}' should use fast path"
        );
        for s in positives {
            assert!(
                compiled.is_match(s),
                "pattern '{pattern}' should match {s:?}"
            );
        }
        for s in negatives {
            assert!(
                !compiled.is_match(s),
                "pattern '{pattern}' should NOT match {s:?}"
            );
        }
    }
}

#[test]
fn pattern_fast_path_vs_nfa_fallback() {
    let fast_cases: [(&str, &[&str], &[&str]); 4] = [
        ("^$", &[""], &["a", " "]),
        (
            "^exact_lit$",
            &["exact_lit"],
            &["exact_lit2", "exact_li", ""],
        ),
        (
            "^prefix_[0-9]{2,4}$",
            &["prefix_12", "prefix_1234"],
            &["prefix_1", "prefix_12345", "prefix_ab", "prefix_12\u{00e9}"],
        ),
        ("^a*$", &["", "a", "aaaa"], &["b", "aab", "\u{00e9}"]),
    ];
    for (pat, positives, negatives) in fast_cases {
        let compiled = AnchoredAsciiPattern::parse(pat).expect("parse fast pattern");
        assert!(compiled.uses_fast_path(), "expected fast path for '{pat}'");
        for s in positives {
            assert!(compiled.is_match(s), "'{pat}' should match {s:?}");
        }
        for s in negatives {
            assert!(!compiled.is_match(s), "'{pat}' should NOT match {s:?}");
        }
    }

    let nfa_cases: [(&str, &[&str], &[&str]); 3] = [
        (
            "^[a-z]+-[0-9]+$",
            &["abc-123", "z-0"],
            &["abc-", "-123", "abc-123-4", "abc-1\u{00e9}"],
        ),
        ("^a?b+$", &["b", "ab", "abbb"], &["", "a", "aab"]),
        (
            "^pre_[a-z]+_suf$",
            &["pre_ok_suf", "pre_x_suf"],
            &["pre__suf", "pre_ok_su", "pre_1_suf"],
        ),
    ];
    for (pat, positives, negatives) in nfa_cases {
        let compiled = AnchoredAsciiPattern::parse(pat).expect("parse NFA pattern");
        assert!(
            !compiled.uses_fast_path(),
            "expected NFA fallback for '{pat}'"
        );
        for s in positives {
            assert!(compiled.is_match(s), "'{pat}' should match {s:?}");
        }
        for s in negatives {
            assert!(!compiled.is_match(s), "'{pat}' should NOT match {s:?}");
        }
    }
}

#[test]
fn unsupported_pattern_syntax_returns_error() {
    for bad in [
        "[a-z]+",
        "^[a-z]+",
        "[a-z]+$",
        "^[^a-z]+$",
        "^\\d+$",
        "^(foo|bar)$",
        "^a.b$",
        "^[a-z]+?$",
        "^[z-a]+$",
        "^[]$",
        "^[a-z$",
        "^[a-z]{5,2}$",
        "^[a-z]{abc}$",
        "^+$",
        "^caf\u{00e9}$",
    ] {
        assert!(
            AnchoredAsciiPattern::parse(bad).is_err(),
            "expected Err for '{bad}'"
        );
    }
}

#[test]
fn one_of_and_any_of_semantics() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/combinators.schema.json",
        "title": "Combinators",
        "type": "object",
        "additionalProperties": false,
        "required": ["exclusive", "either"],
        "properties": {
            "exclusive": {
                "oneOf": [
                    { "type": "integer", "minimum": 0, "maximum": 10 },
                    { "type": "integer", "minimum": 5, "maximum": 20 }
                ]
            },
            "either": {
                "anyOf": [{ "const": "ok" }, { "type": "integer", "minimum": 1 }]
            }
        }
    });

    assert!(validate_inline(&schema, &json!({"exclusive": 2, "either": "ok"})).is_empty());
    assert!(validate_inline(&schema, &json!({"exclusive": 15, "either": 3})).is_empty());

    let both_err = validate_inline(&schema, &json!({"exclusive": 7, "either": "ok"}));
    assert!(
        both_err
            .iter()
            .any(|e| e.contains("matched 2 branches in oneOf")),
        "{both_err:?}"
    );

    let none_err = validate_inline(&schema, &json!({"exclusive": 99, "either": 0}));
    assert!(
        none_err
            .iter()
            .any(|e| e.contains("matched 0 branches in oneOf")),
        "{none_err:?}"
    );
    assert!(
        none_err
            .iter()
            .any(|e| e.contains("did not match any branch in anyOf")),
        "{none_err:?}"
    );
}

#[test]
fn additional_properties_and_ref_resolution() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/ref.schema.json",
        "title": "RefTest",
        "$defs": {
            "hex40": { "type": "string", "pattern": "^[0-9a-f]{40}$" },
            "strict_obj": {
                "type": "object",
                "additionalProperties": false,
                "required": ["commit"],
                "properties": { "commit": { "$ref": "#/$defs/hex40" } }
            }
        },
        "$ref": "#/$defs/strict_obj"
    });

    let commit = "a".repeat(40);
    assert!(validate_inline(&schema, &json!({"commit": commit})).is_empty());

    let extra_err = validate_inline(&schema, &json!({"commit": commit, "extra": 1}));
    assert!(
        extra_err
            .iter()
            .any(|e| e.contains("unexpected additional property 'extra'")),
        "{extra_err:?}"
    );

    let bad_pat = validate_inline(&schema, &json!({"commit": "not-hex"}));
    assert!(
        bad_pat.iter().any(|e| e.contains("does not match pattern")),
        "{bad_pat:?}"
    );

    let bad_ref = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/bad-ref.schema.json",
        "title": "BadRef",
        "$ref": "#/$defs/does_not_exist"
    });
    let (meta_errs, _) = validate_metaschema(&bad_ref, "<bad-ref>");
    assert!(
        meta_errs.iter().any(|e| e.contains("unresolvable $ref")),
        "{meta_errs:?}"
    );
}

#[test]
fn cyclic_refs_compile_cleanly_and_enforce_depth_limit_and_siblings() {
    let direct_cycle = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/direct-cycle.schema.json",
        "title": "DirectCycle",
        "$ref": "#"
    });
    let errs = validate_inline(&direct_cycle, &json!({}));
    assert!(
        errs.iter()
            .any(|e| e == "$: maximum schema validation depth exceeded"),
        "{errs:?}"
    );

    let mutual_cycle = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/mutual-cycle.schema.json",
        "title": "MutualCycle",
        "$defs": {
            "a": { "$ref": "#/$defs/b" },
            "b": { "$ref": "#/$defs/a" }
        },
        "$ref": "#/$defs/a"
    });
    let mutual_errs = validate_inline(&mutual_cycle, &json!(1));
    assert!(
        mutual_errs
            .iter()
            .any(|e| e.contains("maximum schema validation depth exceeded")),
        "{mutual_errs:?}"
    );

    let ref_with_siblings = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/ref-siblings.schema.json",
        "title": "RefSiblings",
        "$defs": {
            "base": {
                "type": "object",
                "required": ["a"],
                "properties": { "a": { "type": "integer" } }
            }
        },
        "$ref": "#/$defs/base",
        "required": ["b"],
        "properties": { "b": { "type": "string" } }
    });
    assert!(validate_inline(&ref_with_siblings, &json!({"a": 1, "b": "ok"})).is_empty());
    let missing_sibling = validate_inline(&ref_with_siblings, &json!({"a": 1}));
    assert!(
        missing_sibling
            .iter()
            .any(|e| e == "$: missing required property 'b'"),
        "{missing_sibling:?}"
    );
    let bad_target = validate_inline(&ref_with_siblings, &json!({"a": "bad", "b": "ok"}));
    assert!(
        bad_target
            .iter()
            .any(|e| e.starts_with("$.a: expected type [\"integer\"]")),
        "{bad_target:?}"
    );
}

#[test]
fn nested_lazy_error_paths_format_identically() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/paths.schema.json",
        "title": "Paths",
        "type": "object",
        "properties": {
            "rows": {
                "type": "array",
                "items": {
                    "allOf": [
                        {
                            "type": "object",
                            "propertyNames": { "pattern": "^[a-z_]+$" },
                            "properties": {
                                "count": { "type": "integer", "minimum": 1 }
                            }
                        }
                    ]
                }
            }
        }
    });

    let errs = validate_inline(
        &schema,
        &json!({
            "rows": [
                { "count": 2 },
                { "count": 0, "BadKey": true }
            ]
        }),
    );
    assert!(
        errs.iter()
            .any(|e| { e == "$.rows[1] (allOf[0]): $.rows[1].count: value 0 violates minimum 1" }),
        "{errs:?}"
    );
    assert!(
        errs.iter().any(|e| {
            e == "$.rows[1] (allOf[0]): $.rows[1].<propertyName:'BadKey'>: string 'BadKey' does not match pattern '^[a-z_]+$'"
        }),
        "{errs:?}"
    );
}

#[test]
fn integer_vs_number_const_equality_and_unsupported_keyword_rejection() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/numbers.schema.json",
        "title": "Numbers",
        "type": "object",
        "properties": {
            "i": { "type": "integer", "const": 1 },
            "n": { "type": "number", "enum": [1, 2.5] }
        }
    });
    assert!(validate_inline(&schema, &json!({"i": 1.0, "n": 1.0})).is_empty());
    assert!(!validate_inline(&schema, &json!({"i": 1.5, "n": 1})).is_empty());
    assert!(!validate_inline(&schema, &json!({"i": true, "n": 1})).is_empty());

    let unsupported = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/unsupported.schema.json",
        "title": "Unsupported",
        "type": "string",
        "format": "date-time"
    });
    let (meta_errs, _) = validate_metaschema(&unsupported, "<unsupported>");
    assert!(
        meta_errs
            .iter()
            .any(|e| e.contains("unsupported Draft 2020-12 keyword 'format'")),
        "{meta_errs:?}"
    );
    let compile_errs = compile_validated_schema(&unsupported, "<unsupported>").unwrap_err();
    assert!(
        compile_errs
            .iter()
            .any(|e| e.contains("unsupported Draft 2020-12 keyword 'format'")),
        "{compile_errs:?}"
    );
}
