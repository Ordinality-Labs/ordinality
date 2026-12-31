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
mod tests;
