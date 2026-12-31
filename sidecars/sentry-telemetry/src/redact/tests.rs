use super::{redacted_argv, scrub_json_value, scrub_output_text, scrub_text, OsString, REDACTED};

#[test]
fn scrubs_assignments_bearer_and_url_userinfo() {
    let input = "token=abc123 Authorization: Bearer abcdefghi password: swordfish https://user@example.invalid/path";
    let scrubbed = scrub_text(input);
    assert!(!scrubbed.contains("abc123"));
    assert!(!scrubbed.contains("abcdefghi"));
    assert!(!scrubbed.contains("swordfish"));
    assert!(!scrubbed.contains("public@"));
    assert!(scrubbed.contains(REDACTED));
}

#[test]
fn scrubs_short_authorization_credentials() {
    let scrubbed = scrub_text("Authorization: Basic YTpi");
    assert!(!scrubbed.contains("YTpi"));
    assert!(scrubbed.contains("Basic [redacted]"));
}

#[test]
fn scrubs_complete_quoted_assignment_values() {
    let input = r#"password="alpha \"beta\" gamma" token=abc123"#;
    let scrubbed = scrub_text(input);
    assert!(!scrubbed.contains("alpha"));
    assert!(!scrubbed.contains("beta"));
    assert!(!scrubbed.contains("gamma"));
    assert!(!scrubbed.contains("abc123"));
}

#[test]
fn scrubs_json_like_keys_in_incomplete_records() {
    let input = r#"{"message":"ok","password":"alpha beta"#;
    let scrubbed = scrub_text(input);
    assert!(!scrubbed.contains("alpha"));
    assert!(!scrubbed.contains("beta"));
}

#[test]
fn scrubs_closed_quoted_assignment_values_across_newlines() {
    let scrubbed = scrub_text("password=\"alpha\nbeta\" after");
    assert!(!scrubbed.contains("alpha"));
    assert!(!scrubbed.contains("beta"));
    assert!(scrubbed.contains("after"));
}

#[test]
fn scrubs_json_by_key_and_string_content() {
    let mut value = serde_json::json!({
        "token": "abc123",
        "nested": { "password": "swordfish", "note": "api_key=abc123" },
        "count": 3
    });
    scrub_json_value(&mut value);
    assert_eq!(value["token"], REDACTED);
    assert_eq!(value["nested"]["password"], REDACTED);
    assert!(!value["nested"]["note"]
        .as_str()
        .unwrap_or_default()
        .contains("abc123"));
    assert_eq!(value["count"], 3);
}

#[test]
fn recognizes_camel_case_sensitive_keys() {
    let mut value = serde_json::json!({
        "accessToken": "abc123",
        "APIKey": "key123",
        "nested": { "clientSecret": "secret123" }
    });
    scrub_json_value(&mut value);
    assert_eq!(value["accessToken"], REDACTED);
    assert_eq!(value["APIKey"], REDACTED);
    assert_eq!(value["nested"]["clientSecret"], REDACTED);
}

#[test]
fn scrub_output_text_redacts_structured_json_records() {
    let scrubbed = scrub_output_text(r#"{"message":"ok","password":"swordfish"}"#);
    assert!(!scrubbed.contains("swordfish"));
    assert!(scrubbed.contains(REDACTED));
}

#[test]
fn redacts_sensitive_flag_values() {
    let argv = vec![
        OsString::from("ord"),
        OsString::from("--token"),
        OsString::from("abc123"),
        OsString::from("--password=swordfish"),
        OsString::from("--accessToken"),
        OsString::from("token123"),
        OsString::from("status"),
    ];
    assert_eq!(
        redacted_argv(&argv),
        vec![
            "ord".to_owned(),
            "--token".to_owned(),
            REDACTED.to_owned(),
            format!("--password={REDACTED}"),
            "--accessToken".to_owned(),
            REDACTED.to_owned(),
            "status".to_owned()
        ]
    );
}

#[test]
fn sensitive_executable_and_positional_names_do_not_consume_flags() {
    let argv = vec![
        OsString::from("token-tool"),
        OsString::from("--password"),
        OsString::from("swordfish"),
        OsString::from("create-key"),
        OsString::from("--token"),
        OsString::from("abc123"),
    ];
    assert_eq!(
        redacted_argv(&argv),
        vec![
            "token-tool".to_owned(),
            "--password".to_owned(),
            REDACTED.to_owned(),
            "create-key".to_owned(),
            "--token".to_owned(),
            REDACTED.to_owned()
        ]
    );
}

#[test]
fn scrubs_empty_username_url_passwords() {
    assert_eq!(
        scrub_text("https://:example-only@example.invalid/path"),
        "https://[redacted]@example.invalid/path"
    );
    assert_eq!(
        scrub_text("https://user:example-only@example.invalid/path"),
        "https://[redacted]@example.invalid/path"
    );
    assert_eq!(
        scrub_text("https://user@example.invalid/path"),
        "https://[redacted]@example.invalid/path"
    );
}

#[test]
fn scrubs_non_http_url_userinfo() {
    assert_eq!(
        scrub_text("redis://:example-only@example.invalid/0"),
        "redis://[redacted]@example.invalid/0"
    );
    assert_eq!(
        scrub_text("postgresql://user:example-only@example.invalid/db"),
        "postgresql://[redacted]@example.invalid/db"
    );
    assert_eq!(
        scrub_text("postgres://user@example.invalid/db"),
        "postgres://[redacted]@example.invalid/db"
    );
}

#[test]
fn long_nonsensitive_assignment_chains_still_reveal_nested_secrets() {
    let mut input = "a=".repeat(8_192);
    input.push_str("token=example-only");
    let scrubbed = scrub_text(&input);
    assert!(!scrubbed.contains("example-only"));
    assert!(scrubbed.ends_with("token=[redacted]"));
    assert_eq!(
        scrubbed.len(),
        input.len() - "example-only".len() + REDACTED.len()
    );
}

#[test]
fn bare_nonsensitive_assignment_values_do_not_hide_secrets() {
    assert_eq!(
        scrub_text("wrapper=token=example-only"),
        "wrapper=token=[redacted]"
    );
}

#[test]
fn nonsensitive_assignment_wrappers_do_not_hide_secrets() {
    assert_eq!(
        scrub_text("INFO: token=example-only"),
        "INFO: token=[redacted]"
    );
    assert_eq!(
        scrub_text("INFO: password: swordfish"),
        "INFO: password:[redacted]"
    );
    assert_eq!(
        scrub_text(r#"message="password=example-only""#),
        r#"message="password=[redacted]""#
    );
}

#[test]
fn scrubs_private_key_assignments_in_text() {
    let bare = scrub_text("PRIVATE_KEY=example-only");
    assert!(!bare.contains("example-only"));
    assert!(bare.contains(REDACTED));

    let pretty_json = scrub_text(r#""private_key": "alpha beta","#);
    assert!(!pretty_json.contains("alpha"));
    assert!(!pretty_json.contains("beta"));
    assert!(pretty_json.contains(REDACTED));

    assert_eq!(scrub_text("mode=fast"), "mode=fast");
}

#[test]
fn sensitive_flag_masked_as_value_still_masks_its_own_value() {
    let argv = vec![
        OsString::from("ord"),
        OsString::from("--private"),
        OsString::from("--password"),
        OsString::from("example-only"),
    ];
    assert_eq!(
        redacted_argv(&argv),
        vec![
            "ord".to_owned(),
            "--private".to_owned(),
            REDACTED.to_owned(),
            REDACTED.to_owned()
        ]
    );
}
