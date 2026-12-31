//! Path stripping, C-style unquoting, and safety validation for `ord apply`.

use pqvcs_kernel::history::check_entry_name;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem};

pub(super) fn is_dev_null(path: &[u8]) -> bool {
    path == b"/dev/null"
}

fn is_drive_qualified(path: &[u8]) -> bool {
    path.len() >= 2
        && path.first().is_some_and(u8::is_ascii_alphabetic)
        && path.get(1) == Some(&b':')
}

fn validate_relative_components(path: &[u8], kind: &str) -> Result<Vec<u8>, CliError> {
    let mut validated = Vec::with_capacity(path.len());
    for (idx, comp) in path.split(|&b| b == b'/').enumerate() {
        if comp.is_empty() || comp == b"." || comp == b".." {
            return Err(CliError::Apply(format!(
                "invalid path component in {kind}: {}",
                escape(path)
            )));
        }
        check_entry_name(comp)
            .map_err(|_| CliError::Apply(format!("rejected unsafe {kind}: {}", escape(path))))?;
        if is_hfs_repository_alias(comp) {
            return Err(CliError::Apply(format!(
                "refusing {kind} targeting repository metadata alias: {}",
                escape(path)
            )));
        }
        if let Some(problem) = windows_name_problem(comp) {
            return Err(CliError::Apply(format!(
                "rejected unportable {kind} ({}): {}",
                problem.reason(),
                escape(path)
            )));
        }
        if idx > 0 {
            validated.push(b'/');
        }
        validated.extend_from_slice(comp);
    }
    Ok(validated)
}

/// Validates and normalizes a `--directory` root prefix for `ord apply`.
///
/// Trailing `/` separators are trimmed. Empty inputs, NUL bytes, backslashes,
/// absolute paths, Windows drive prefixes, `.`/`..` segments, `.ord`/`.git`
/// aliases, and Windows-unportable names are rejected.
pub fn validate_directory_prefix(raw: &[u8]) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::Apply(
            "--directory prefix must not be empty".to_owned(),
        ));
    }
    if raw.contains(&0) {
        return Err(CliError::Apply(format!(
            "--directory prefix contains NUL byte: {}",
            escape(raw)
        )));
    }
    if raw.contains(&b'\\') {
        return Err(CliError::Apply(format!(
            "--directory prefix contains unsupported backslash: {}",
            escape(raw)
        )));
    }
    if raw.starts_with(b"/") {
        return Err(CliError::Apply(format!(
            "--directory prefix must be relative, not absolute: {}",
            escape(raw)
        )));
    }
    if is_drive_qualified(raw) {
        return Err(CliError::Apply(format!(
            "--directory prefix must be relative, not drive-qualified: {}",
            escape(raw)
        )));
    }

    let mut trimmed = raw;
    while let Some(rest) = trimmed.strip_suffix(b"/") {
        trimmed = rest;
    }
    if trimmed.is_empty() {
        return Err(CliError::Apply(
            "--directory prefix must not be empty".to_owned(),
        ));
    }

    let validated = validate_relative_components(trimmed, "--directory prefix")?;
    if validated.is_empty() {
        return Err(CliError::Apply(
            "--directory prefix must not be empty".to_owned(),
        ));
    }
    Ok(validated)
}

/// Prepends a validated `--directory` root prefix to a stripped relative patch path,
/// enforcing the same safety checks as [`strip_and_validate_path`].
pub fn prepend_directory_prefix(prefix: &[u8], path: &[u8]) -> Result<Vec<u8>, CliError> {
    let valid_prefix = validate_directory_prefix(prefix)?;
    let valid_path = strip_and_validate_path(path, 0)?;
    let mut joined = Vec::with_capacity(
        valid_prefix
            .len()
            .saturating_add(1)
            .saturating_add(valid_path.len()),
    );
    joined.extend_from_slice(&valid_prefix);
    joined.push(b'/');
    joined.extend_from_slice(&valid_path);
    strip_and_validate_path(&joined, 0)
}

/// Strips `strip` leading `/` components from `raw` and validates every
/// remaining path component against traversal, absolute paths, NUL bytes,
/// `.ord`/`.git` HFS aliases, and Windows portability rules.
pub fn strip_and_validate_path(raw: &[u8], strip: usize) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::Apply("patch contains an empty path".to_owned()));
    }
    if raw.contains(&0) {
        return Err(CliError::Apply(format!(
            "patch path contains NUL byte: {}",
            escape(raw)
        )));
    }
    if raw.contains(&b'\\') {
        return Err(CliError::Apply(format!(
            "patch path contains unsupported backslash: {}",
            escape(raw)
        )));
    }
    // Reject absolute paths when `-p 0` is used (or when stripping does not
    // remove a leading slash, e.g. `//etc/passwd`).
    if strip == 0 && raw.starts_with(b"/") {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not absolute: {}",
            escape(raw)
        )));
    }

    // Reject Windows drive-letter prefixes such as `C:/foo` before stripping.
    if is_drive_qualified(raw) {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not drive-qualified: {}",
            escape(raw)
        )));
    }

    let stripped = strip_prefix_components(raw, strip)?;
    if stripped.is_empty() || stripped.starts_with(b"/") || stripped.ends_with(b"/") {
        return Err(CliError::Apply(format!(
            "invalid patch path after -p {strip}: {}",
            escape(raw)
        )));
    }

    // Reject drive prefix even after stripping (e.g. `a/C:/foo` with `-p 1`).
    if is_drive_qualified(stripped) {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not drive-qualified: {}",
            escape(stripped)
        )));
    }

    let validated = validate_relative_components(stripped, "patch path")?;

    if validated.is_empty() {
        return Err(CliError::Apply(format!(
            "patch path is empty after -p {strip}: {}",
            escape(raw)
        )));
    }
    Ok(validated)
}

fn strip_prefix_components(raw: &[u8], strip: usize) -> Result<&[u8], CliError> {
    if strip == 0 {
        return Ok(raw);
    }
    // Reject absolute paths before stripping (e.g. `/etc/passwd` with `-p 1`
    // must still be rejected as absolute, not silently turned into `etc/passwd`).
    if raw.starts_with(b"/") {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not absolute: {}",
            escape(raw)
        )));
    }
    let mut rest = raw;
    for _ in 0..strip {
        let Some(slash) = rest.iter().position(|&b| b == b'/') else {
            return Err(CliError::Apply(format!(
                "cannot strip {strip} path component(s) from '{}'",
                escape(raw)
            )));
        };
        let next_start = slash.saturating_add(1);
        rest = rest.get(next_start..).unwrap_or_default();
    }
    if rest.is_empty() {
        return Err(CliError::Apply(format!(
            "stripping {strip} path component(s) from '{}' left an empty path",
            escape(raw)
        )));
    }
    Ok(rest)
}

pub(super) fn parse_header_path(spec: &[u8]) -> Result<Vec<u8>, CliError> {
    // Strip optional tab-delimited timestamp (e.g. `a/foo.txt\t2026-01-01 ...`).
    let path_part = match spec.iter().position(|&b| b == b'\t') {
        Some(tab) => spec.get(..tab).unwrap_or(spec),
        None => spec,
    };
    if path_part.starts_with(b"\"") {
        return unquote_c_path(path_part);
    }
    Ok(path_part.to_vec())
}

fn unquote_c_path(quoted: &[u8]) -> Result<Vec<u8>, CliError> {
    let Some(inner) = quoted
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
    else {
        return Err(CliError::Apply(format!(
            "unterminated quoted path in patch header: {}",
            escape(quoted)
        )));
    };
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while let Some(&b) = inner.get(i) {
        if b != b'\\' {
            out.push(b);
            i = i.saturating_add(1);
            continue;
        }
        let next = inner.get(i.saturating_add(1)).copied().ok_or_else(|| {
            CliError::Apply(format!(
                "trailing backslash in quoted patch path: {}",
                escape(quoted)
            ))
        })?;
        match next {
            b'\\' => {
                out.push(b'\\');
                i = i.saturating_add(2);
            }
            b'"' => {
                out.push(b'"');
                i = i.saturating_add(2);
            }
            b'n' => {
                out.push(b'\n');
                i = i.saturating_add(2);
            }
            b'r' => {
                out.push(b'\r');
                i = i.saturating_add(2);
            }
            b't' => {
                out.push(b'\t');
                i = i.saturating_add(2);
            }
            b'0'..=b'3' => {
                let d1 = inner.get(i.saturating_add(2)).copied();
                let d2 = inner.get(i.saturating_add(3)).copied();
                match (d1, d2) {
                    (Some(b1 @ b'0'..=b'7'), Some(b2 @ b'0'..=b'7')) => {
                        let val = next
                            .saturating_sub(b'0')
                            .saturating_mul(64)
                            .saturating_add(b1.saturating_sub(b'0').saturating_mul(8))
                            .saturating_add(b2.saturating_sub(b'0'));
                        out.push(val);
                        i = i.saturating_add(4);
                    }
                    _ => {
                        return Err(CliError::Apply(format!(
                            "invalid octal escape in quoted patch path: {}",
                            escape(quoted)
                        )));
                    }
                }
            }
            _ => {
                return Err(CliError::Apply(format!(
                    "unsupported escape in quoted patch path: {}",
                    escape(quoted)
                )));
            }
        }
    }
    Ok(out)
}

pub(super) fn parse_diff_git_paths(line: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let rest = line.strip_prefix(b"diff --git ")?;
    let sep = rest.iter().position(|&b| b == b' ')?;
    let left = rest.get(..sep)?;
    let right = rest.get(sep.saturating_add(1)..)?;
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left.to_vec(), right.to_vec()))
}
