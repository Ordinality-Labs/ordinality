use super::{parse_sample_rate, resolve_dsn, resolve_release, resolve_sample_rate, DsnResolution};

fn test_dsn() -> String {
    ["https://", "public", "@example.invalid", "/1"].concat()
}

#[test]
fn https_dsn_is_enabled() {
    let dsn = test_dsn();
    assert_eq!(resolve_dsn(Some(dsn.clone())), DsnResolution::Enabled(dsn));
}

#[test]
fn empty_dsn_is_disabled() {
    assert_eq!(resolve_dsn(Some("  ".to_owned())), DsnResolution::Disabled);
    assert_eq!(resolve_dsn(None), DsnResolution::Disabled);
}

#[test]
fn invalid_and_insecure_dsns_are_rejected() {
    assert_eq!(
        resolve_dsn(Some("not a dsn".to_owned())),
        DsnResolution::Invalid("not a valid DSN")
    );
    assert_eq!(
        resolve_dsn(Some("http://public@example.invalid/1".to_owned())),
        DsnResolution::Invalid("only HTTPS DSNs are accepted")
    );
}

#[test]
fn release_uses_explicit_precedence() {
    assert_eq!(
        resolve_release(Some("cli"), Some("sentry"), Some("ord")),
        Some("cli".to_owned())
    );
    assert_eq!(
        resolve_release(None, Some("sentry"), Some("ord")),
        Some("sentry".to_owned())
    );
    assert_eq!(
        resolve_release(None, None, Some("ord")),
        Some("ord".to_owned())
    );
    assert_eq!(resolve_release(None, None, None), None);
}

#[test]
fn sample_rate_validation() {
    assert_eq!(parse_sample_rate("0.25"), Ok(0.25));
    assert_eq!(parse_sample_rate("0"), Ok(0.0));
    assert_eq!(parse_sample_rate("1"), Ok(1.0));
    assert!(parse_sample_rate("1.01").is_err());
    assert!(parse_sample_rate("NaN").is_err());
}

#[test]
fn sample_rate_environment_fallback() {
    assert_eq!(resolve_sample_rate(Some(0.2), Some("bad")), (0.2, false));
    assert_eq!(resolve_sample_rate(None, Some("0.3")), (0.3, false));
    assert_eq!(resolve_sample_rate(None, Some("bad")), (1.0, true));
    assert_eq!(resolve_sample_rate(None, None), (1.0, false));
}
