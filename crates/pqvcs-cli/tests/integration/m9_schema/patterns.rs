//! Zero-dependency JSON Schema `pattern` matcher for `docs/m9/schemas/`.
//!
//! Fails fast by returning an error on any unrecognized pattern string so new
//! schema patterns cannot be silently skipped.

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` if `pattern` is recognized by this validator.
pub(super) fn is_supported_pattern(pattern: &str) -> bool {
    matches_pattern(pattern, "").is_ok()
}

/// Evaluates `value` against a supported `docs/m9/schemas/` `pattern` string.
///
/// Returns `Err` for any unrecognized pattern string.
pub(super) fn matches_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        "^(sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$" => {
            if let Some(rest) = value.strip_prefix("sha384:") {
                Ok(rest.len() == 96 && is_lower_hex(rest))
            } else if let Some(rest) = value.strip_prefix("sha512:") {
                Ok(rest.len() == 128 && is_lower_hex(rest))
            } else {
                Ok(false)
            }
        }
        "^sha384:[0-9a-f]{96}$" => Ok(value
            .strip_prefix("sha384:")
            .is_some_and(|rest| rest.len() == 96 && is_lower_hex(rest))),
        "^[0-9a-f]{96}$" => Ok(value.len() == 96 && is_lower_hex(value)),
        "^[0-9a-f]{40}$" => Ok(value.len() == 40 && is_lower_hex(value)),
        "^[0-9a-f]{40,64}$" => Ok((40..=64).contains(&value.len()) && is_lower_hex(value)),
        "^([0-9a-f]{2})+$" => {
            Ok(!value.is_empty() && value.len().is_multiple_of(2) && is_lower_hex(value))
        }
        "^[A-Za-z0-9_][A-Za-z0-9._-]*$" => {
            let Some((&first, rest)) = value.as_bytes().split_first() else {
                return Ok(false);
            };
            let first_ok = first.is_ascii_alphanumeric() || first == b'_';
            let rest_ok = rest
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            Ok(first_ok && rest_ok)
        }
        other => Err(format!("unrecognized schema pattern '{other}'")),
    }
}
