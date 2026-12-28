//! Lock-timeout duration parser for `--lock-timeout`.

pub(in crate::cli) fn parse_lock_timeout(raw: &str) -> Result<std::time::Duration, String> {
    if raw.is_empty() {
        return Err("lock timeout cannot be empty".to_owned());
    }
    if let Some(ms_str) = raw.strip_suffix("ms") {
        let ms = parse_unsigned_digits(ms_str, raw)?;
        return Ok(std::time::Duration::from_millis(ms));
    }
    if let Some(sec_str) = raw.strip_suffix('s') {
        let secs = parse_unsigned_digits(sec_str, raw)?;
        return Ok(std::time::Duration::from_secs(secs));
    }
    if let Some(min_str) = raw.strip_suffix('m') {
        let mins = parse_unsigned_digits(min_str, raw)?;
        let secs = mins
            .checked_mul(60)
            .ok_or_else(|| format!("lock timeout '{raw}' is too large"))?;
        return Ok(std::time::Duration::from_secs(secs));
    }
    let ms = parse_unsigned_digits(raw, raw)?;
    Ok(std::time::Duration::from_millis(ms))
}

fn parse_unsigned_digits(digits: &str, raw: &str) -> Result<u64, String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid lock timeout '{raw}': expected milliseconds or a duration like 500ms, 10s, or 2m"
        ));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("lock timeout '{raw}' is too large"))
}
