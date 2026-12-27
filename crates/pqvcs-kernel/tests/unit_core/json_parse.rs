use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonParseError, JsonValue, LeadingZeroPolicy,
    NumberMode, ParseOptions, SurrogatePolicy,
};

const STRICT_U64_OR_I64: ParseOptions = ParseOptions {
    max_depth: 16,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::IntU64OrI64,
};

const FORGE_OPTS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::AnyJsonNumber,
};

const REHEARSE_OPTS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::U64Only,
};

const BISECT_OPTS: ParseOptions = ParseOptions {
    max_depth: 16,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Reject,
    leading_zeros: LeadingZeroPolicy::Allow,
    numbers: NumberMode::I64Only,
};

const SIGN_OPTS: ParseOptions = ParseOptions {
    max_depth: 32,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Reject,
    leading_zeros: LeadingZeroPolicy::Allow,
    numbers: NumberMode::IntU64OrI64,
};

#[test]
fn parses_all_basic_json_types_and_escapes() {
    let input = r#" { "null": null, "t": true, "f": false, "u": 42, "i": -7, "s": "a\"b\\c\/d\be\ff\ng\rh\ti\u0041", "arr": [0, 1, []], "empty": {} } "#;
    let val = parse_with_options(input, STRICT_U64_OR_I64).unwrap();
    let obj = val.as_object().unwrap();
    assert_eq!(obj.get("null"), Some(&JsonValue::Null));
    assert_eq!(obj.get("null").and_then(JsonValue::as_opt_str), Some(None));
    assert_eq!(obj.get("t").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("f").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("u").and_then(JsonValue::as_u64), Some(42));
    assert_eq!(obj.get("u").and_then(JsonValue::as_i64), Some(42));
    assert_eq!(obj.get("i").and_then(JsonValue::as_i64), Some(-7));
    assert_eq!(obj.get("i").and_then(JsonValue::as_u64), None);
    assert_eq!(
        obj.get("s").and_then(JsonValue::as_str),
        Some("a\"b\\c/d\u{0008}e\u{000c}f\ng\rh\tiA")
    );
    assert_eq!(
        obj.get("s").and_then(JsonValue::as_opt_str),
        Some(Some("a\"b\\c/d\u{0008}e\u{000c}f\ng\rh\tiA"))
    );
    assert_eq!(obj.get("t").and_then(JsonValue::as_opt_str), None);
    assert_eq!(
        obj.get("arr").and_then(JsonValue::as_array).unwrap().len(),
        3
    );
    assert!(obj
        .get("empty")
        .and_then(JsonValue::as_object)
        .unwrap()
        .is_empty());
}

#[test]
fn duplicate_key_policy_reject_vs_overwrite() {
    let input = r#"{"a":1,"a":2}"#;
    let err = parse_with_options(input, STRICT_U64_OR_I64).unwrap_err();
    assert!(err.message.contains("duplicate key"));
    assert_eq!(err.to_string(), err.message);

    let err_rehearse = parse_with_options(input, REHEARSE_OPTS).unwrap_err();
    assert!(err_rehearse.message.contains("duplicate key"));

    for opts in [FORGE_OPTS, BISECT_OPTS, SIGN_OPTS] {
        let val = parse_with_options(input, opts).unwrap();
        assert_eq!(
            val.as_object()
                .unwrap()
                .get("a")
                .and_then(JsonValue::as_u64),
            Some(2)
        );
    }
}

#[test]
fn surrogate_policy_decode_vs_reject() {
    // Valid surrogate pair: U+1F600 (grinning face) = \uD83D\uDE00
    let pair = r#""\uD83D\uDE00""#;
    for opts in [STRICT_U64_OR_I64, FORGE_OPTS, REHEARSE_OPTS] {
        let val = parse_with_options(pair, opts).unwrap();
        assert_eq!(val.as_str(), Some("\u{1F600}"));
    }
    for opts in [BISECT_OPTS, SIGN_OPTS] {
        assert!(parse_with_options(pair, opts).is_err());
    }

    // Unpaired high surrogate, bad low surrogate, and lone low surrogate must fail in all modes.
    for bad in [
        r#""\uD83D""#,
        r#""\uD83Dabc""#,
        r#""\uD83D\u0041""#,
        r#""\uDE00""#,
    ] {
        for opts in [
            STRICT_U64_OR_I64,
            FORGE_OPTS,
            REHEARSE_OPTS,
            BISECT_OPTS,
            SIGN_OPTS,
        ] {
            assert!(
                parse_with_options(bad, opts).is_err(),
                "expected error for {bad} under {opts:?}"
            );
        }
    }
}

#[test]
fn leading_zero_policy_reject_vs_allow() {
    for opts in [STRICT_U64_OR_I64, FORGE_OPTS, REHEARSE_OPTS] {
        assert!(parse_with_options("01", opts).is_err());
        assert!(parse_with_options("00", opts).is_err());
        assert_eq!(parse_with_options("0", opts).unwrap().as_u64(), Some(0));
    }
    assert!(parse_with_options("-01", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("-01", FORGE_OPTS).is_err());

    // Valid fractional/exponent numbers starting with 0 under AnyJsonNumber.
    assert_eq!(
        parse_with_options("0.5", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("0.5".to_owned())
    );
    assert_eq!(
        parse_with_options("-0.5", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("-0.5".to_owned())
    );
    assert_eq!(
        parse_with_options("0e10", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("0e10".to_owned())
    );

    // LeadingZeroPolicy::Allow accepts 01 and -01.
    assert_eq!(
        parse_with_options("01", BISECT_OPTS).unwrap(),
        JsonValue::I64(1)
    );
    assert_eq!(
        parse_with_options("-01", BISECT_OPTS).unwrap(),
        JsonValue::I64(-1)
    );
    assert_eq!(
        parse_with_options("01", SIGN_OPTS).unwrap(),
        JsonValue::U64(1)
    );
    assert_eq!(
        parse_with_options("-01", SIGN_OPTS).unwrap(),
        JsonValue::I64(-1)
    );
}

#[test]
fn number_modes_preserve_exact_semantics() {
    // U64Only: accepts 0..=u64::MAX, rejects negative and floats.
    assert_eq!(
        parse_with_options("18446744073709551615", REHEARSE_OPTS).unwrap(),
        JsonValue::U64(u64::MAX)
    );
    assert!(parse_with_options("-1", REHEARSE_OPTS).is_err());
    assert!(parse_with_options("1.5", REHEARSE_OPTS).is_err());
    assert!(parse_with_options("1e5", REHEARSE_OPTS).is_err());
    assert!(parse_with_options("18446744073709551616", REHEARSE_OPTS).is_err());

    // I64Only: accepts i64::MIN..=i64::MAX, rejects >i64::MAX and floats.
    assert_eq!(
        parse_with_options("-9223372036854775808", BISECT_OPTS).unwrap(),
        JsonValue::I64(i64::MIN)
    );
    assert_eq!(
        parse_with_options("9223372036854775807", BISECT_OPTS).unwrap(),
        JsonValue::I64(i64::MAX)
    );
    assert!(parse_with_options("9223372036854775808", BISECT_OPTS).is_err());
    assert!(parse_with_options("1.5", BISECT_OPTS).is_err());

    // IntU64OrI64: non-negative -> U64, negative -> I64, rejects floats.
    assert_eq!(
        parse_with_options("18446744073709551615", STRICT_U64_OR_I64).unwrap(),
        JsonValue::U64(u64::MAX)
    );
    assert_eq!(
        parse_with_options("-9223372036854775808", STRICT_U64_OR_I64).unwrap(),
        JsonValue::I64(i64::MIN)
    );
    assert!(parse_with_options("1.5", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("1e2", STRICT_U64_OR_I64).is_err());

    // AnyJsonNumber: u64 -> U64; negative, float, exponent, or >u64::MAX -> RawNumber.
    assert_eq!(
        parse_with_options("42", FORGE_OPTS).unwrap(),
        JsonValue::U64(42)
    );
    assert_eq!(
        parse_with_options("-42", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("-42".to_owned())
    );
    assert_eq!(
        parse_with_options("3.14", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("3.14".to_owned())
    );
    assert_eq!(
        parse_with_options("1e+5", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("1e+5".to_owned())
    );
    assert_eq!(
        parse_with_options("18446744073709551616", FORGE_OPTS).unwrap(),
        JsonValue::RawNumber("18446744073709551616".to_owned())
    );
    // Malformed float/exponent syntax must still error.
    assert!(parse_with_options("1.", FORGE_OPTS).is_err());
    assert!(parse_with_options("1e", FORGE_OPTS).is_err());
    assert!(parse_with_options("1e+", FORGE_OPTS).is_err());
    assert!(parse_with_options("-", FORGE_OPTS).is_err());
}

#[test]
fn nesting_depth_limit_is_enforced_at_exact_boundary() {
    let opts = ParseOptions {
        max_depth: 3,
        ..STRICT_U64_OR_I64
    };
    // Depth 0 -> 1 -> 2 -> 3 (value inside 3 nested arrays is at depth 3): allowed.
    assert!(parse_with_options("[[[1]]]", opts).is_ok());
    // Depth 4 exceeds max_depth = 3: rejected.
    let err = parse_with_options("[[[[1]]]]", opts).unwrap_err();
    assert!(err.message.contains("depth"));

    // Same for objects.
    assert!(parse_with_options(r#"{"a":{"b":{"c":1}}}"#, opts).is_ok());
    assert!(parse_with_options(r#"{"a":{"b":{"c":{"d":1}}}}"#, opts).is_err());
}

#[test]
fn trailing_bytes_control_chars_and_byte_offsets() {
    let err: JsonParseError = parse_with_options("{} trailing", STRICT_U64_OR_I64).unwrap_err();
    assert_eq!(err.offset, 3);
    assert!(err.message.contains("trailing"));

    let err = parse_with_options("   @bad", FORGE_OPTS).unwrap_err();
    assert_eq!(err.offset, 3);

    // Unescaped control character in string.
    assert!(parse_with_options("\"hi\nthere\"", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("\"hi\x00there\"", STRICT_U64_OR_I64).is_err());

    // Invalid escapes and truncated inputs.
    assert!(parse_with_options("\"\\x\"", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("\"\\u123\"", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("\"\\u123g\"", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("\"unterminated", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("tru", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("{bad:1}", STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options(r#"{"a" 1}"#, STRICT_U64_OR_I64).is_err());
    assert!(parse_with_options("[1 2]", STRICT_U64_OR_I64).is_err());
}
