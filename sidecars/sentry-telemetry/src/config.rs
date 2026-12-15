/// Result of reading and validating the Sentry DSN configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsnResolution {
    Disabled,
    Invalid(&'static str),
    Enabled(String),
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Parses a trace sample rate and enforces Sentry's inclusive 0.0..=1.0 range.
pub fn parse_sample_rate(value: &str) -> Result<f32, String> {
    let rate = value
        .parse::<f32>()
        .map_err(|_| "expected a number from 0.0 through 1.0".to_owned())?;
    if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
        return Err("expected a number from 0.0 through 1.0".to_owned());
    }
    Ok(rate)
}

/// Resolves CLI configuration first, then SENTRY_TRACES_SAMPLE_RATE, then the CLI default.
/// The boolean is true when an environment value was present but invalid.
pub fn resolve_sample_rate(cli: Option<f32>, environment: Option<&str>) -> (f32, bool) {
    if let Some(rate) = cli {
        return (rate, false);
    }
    if let Some(value) = nonempty(environment) {
        return match parse_sample_rate(&value) {
            Ok(rate) => (rate, false),
            Err(_) => (1.0, true),
        };
    }
    (1.0, false)
}

/// Resolves the release in explicit precedence order and drops empty values.
pub fn resolve_release(
    cli: Option<&str>,
    sentry_environment: Option<&str>,
    ord_environment: Option<&str>,
) -> Option<String> {
    nonempty(cli)
        .or_else(|| nonempty(sentry_environment))
        .or_else(|| nonempty(ord_environment))
}

/// Resolves the environment, falling back to the build-profile convention used by Sentry.
pub fn resolve_environment(cli: Option<&str>, sentry_environment: Option<&str>) -> String {
    nonempty(cli)
        .or_else(|| nonempty(sentry_environment))
        .unwrap_or_else(|| {
            if cfg!(debug_assertions) {
                "development".to_owned()
            } else {
                "production".to_owned()
            }
        })
}

/// Validates the DSN without retaining or returning error text containing the configured value.
pub fn resolve_dsn(value: Option<String>) -> DsnResolution {
    let Some(dsn) = nonempty(value.as_deref()) else {
        return DsnResolution::Disabled;
    };
    let Ok(parsed) = dsn.parse::<sentry::types::Dsn>() else {
        return DsnResolution::Invalid("not a valid DSN");
    };
    if parsed.scheme() != sentry::types::Scheme::Https {
        return DsnResolution::Invalid("only HTTPS DSNs are accepted");
    }
    DsnResolution::Enabled(dsn)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
