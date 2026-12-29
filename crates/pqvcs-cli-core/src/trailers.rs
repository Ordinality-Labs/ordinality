//! Pure Git trailer parsing, spacing, and deduplication helpers shared by
//! message authoring (`ord save`/`describe`/`squash`/`merge`) and colocated
//! Git commit export.

use crate::error::CliError;

/// Returns whether `line` (without trailing newline) has the syntax of a Git
/// trailer (`Token: value`, where `Token` is ASCII alphanumeric or `-`).
pub(crate) fn is_git_trailer_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some(token) = line.get(..colon) else {
        return false;
    };
    let Some(rest) = line.get(colon.saturating_add(1)..) else {
        return false;
    };
    !token.is_empty()
        && token
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && rest.starts_with(b" ")
}

/// Validates and normalizes a CLI `--trailer` argument (`TOKEN=VALUE` or
/// `TOKEN: VALUE`) into canonical `Token: Value` form.
pub fn parse_trailer(raw: &str) -> Result<String, CliError> {
    if raw.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(CliError::Editor(
            "invalid --trailer value: trailers cannot contain newlines or NUL bytes".to_owned(),
        ));
    }
    let sep_pos = raw.find([':', '=']).ok_or_else(|| {
        CliError::Editor(format!(
            "invalid --trailer '{raw}': expected 'TOKEN=VALUE' or 'TOKEN: VALUE'"
        ))
    })?;
    let (raw_token, rest) = raw.split_at(sep_pos);
    let raw_value = rest.get(1..).unwrap_or("");
    let token = raw_token.trim();
    let value = raw_value.trim();

    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(CliError::Editor(format!(
            "invalid --trailer token '{token}': expected ASCII letters, digits, or '-'"
        )));
    }
    if value.is_empty() {
        return Err(CliError::Editor(format!(
            "invalid --trailer '{raw}': trailer value cannot be empty"
        )));
    }
    Ok(format!("{token}: {value}"))
}

/// Appends `message` to `body`, adding `trailers` using standard Git trailer
/// paragraph spacing without duplicating trailers already present in a trailing
/// trailer block or repeated in `trailers`.
///
/// When `trailers` is empty, `message` is copied byte-for-byte unchanged.
pub fn append_trailers_bytes(body: &mut Vec<u8>, message: &[u8], trailers: &[&[u8]]) {
    if trailers.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    // Deduplicate incoming trailers while preserving order.
    let mut wanted: Vec<&[u8]> = Vec::with_capacity(trailers.len());
    for &trailer in trailers {
        if !wanted.contains(&trailer) {
            wanted.push(trailer);
        }
    }

    // Strip trailing LF/CR bytes only to inspect the final paragraph.
    let trimmed_end = message
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r')
        .map_or(0, |idx| idx.saturating_add(1));
    let trimmed = message.get(..trimmed_end).unwrap_or(&[]);

    if trimmed.is_empty() {
        for trailer in &wanted {
            body.extend_from_slice(trailer);
            body.push(b'\n');
        }
        return;
    }

    // Find the last paragraph (lines after the last blank line, supporting LF,
    // CRLF, and mixed line endings).
    let lines: Vec<&[u8]> = trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    let last_para_start = lines
        .iter()
        .rposition(|line| line.is_empty())
        .map_or(0, |pos| pos.saturating_add(1));
    let para_lines = lines.get(last_para_start..).unwrap_or(&[]);
    let ends_with_trailers =
        !para_lines.is_empty() && para_lines.iter().all(|line| is_git_trailer_line(line));

    let missing: Vec<&[u8]> = if ends_with_trailers {
        wanted
            .into_iter()
            .filter(|trailer| !para_lines.contains(trailer))
            .collect()
    } else {
        wanted
    };

    if missing.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    body.extend_from_slice(trimmed);
    if ends_with_trailers {
        body.push(b'\n');
    } else {
        body.extend_from_slice(b"\n\n");
    }
    for trailer in missing {
        body.extend_from_slice(trailer);
        body.push(b'\n');
    }
}

/// Appends formatted `trailers` to a UTF-8 `message` using standard Git trailer
/// spacing and deduplication, preserving the no-trailing-newline convention of
/// `Change.description` when `message` does not end with a newline.
pub fn append_trailers_str(message: &str, trailers: &[String]) -> String {
    if trailers.is_empty() {
        return message.to_owned();
    }
    let refs: Vec<&[u8]> = trailers.iter().map(String::as_bytes).collect();
    let mut out = Vec::with_capacity(message.len().saturating_add(64));
    append_trailers_bytes(&mut out, message.as_bytes(), &refs);
    if !message.ends_with('\n') && out.last() == Some(&b'\n') {
        out.pop();
    }
    String::from_utf8(out).unwrap_or_else(|_| message.to_owned())
}
