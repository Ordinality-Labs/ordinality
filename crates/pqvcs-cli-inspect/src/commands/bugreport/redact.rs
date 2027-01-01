//! Text redaction helpers for `ord bugreport`.
//!
//! Redacts repository paths, home directories, custom `ORD_KEY_DIR` /
//! `PQVCS_KEY_DIR` / resolved key-store paths, PEM/armored key blocks,
//! `Secret_Key_Text` lines, bearer/prefixed tokens, URL credentials, and
//! secret key-value assignments.

use std::path::{Path, PathBuf};

use pqvcs_keystore::DEVICE_KEY_DIR_VARS;

/// Redacts home directories, repository absolute paths, key-store paths,
/// environment tokens, credentials, and key material from diagnostic text.
pub(crate) fn redact_text(input: &str, extra_paths: &[PathBuf], key_dir: Option<&Path>) -> String {
    let mut out = input.to_owned();

    // 1. Collect explicit repository paths (`<REPO>`) and key-store paths (`<KEY_DIR>`),
    // sorting longest-first so nested paths redact cleanly.
    let mut path_replacements: Vec<(String, &'static str)> = Vec::new();
    for path in extra_paths {
        if let Some(s) = path.to_str() {
            let trimmed = s.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() && trimmed != "/" {
                path_replacements.push((trimmed.to_owned(), "<REPO>"));
            }
        }
    }

    if let Some(dir) = key_dir
        && let Some(s) = dir.to_str()
    {
        let trimmed = s.trim_end_matches(['/', '\\']);
        if !trimmed.is_empty() && trimmed != "/" {
            path_replacements.push((trimmed.to_owned(), "<KEY_DIR>"));
        }
    }

    for var in DEVICE_KEY_DIR_VARS {
        if let Some(value) = pqvcs_cli_core::env::var_os(var)
            && let Some(s) = value.to_str()
        {
            let trimmed = s.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() && trimmed != "/" {
                path_replacements.push((trimmed.to_owned(), "<KEY_DIR>"));
            }
        }
    }

    path_replacements.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    path_replacements.dedup_by(|a, b| a.0 == b.0);

    for (path, placeholder) in &path_replacements {
        replace_path_variants(&mut out, path, placeholder);
    }

    // 2. Redact current environment home directories.
    for var in ["HOME", "USERPROFILE"] {
        if let Ok(home) = pqvcs_cli_core::env::var(var)
            && !home.is_empty()
            && home != "/"
        {
            let trimmed = home.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() {
                replace_path_variants(&mut out, trimmed, "<HOME>");
            }
        }
    }

    // 3. Redact generic OS home directory prefixes (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`).
    out = redact_home_patterns(&out);

    // 4. Redact PEM / armored key blocks and Secret_Key_Text markers.
    out = redact_pem_blocks(&out);
    out = redact_secret_key_lines(&out);

    // 5. Redact common tokens, Bearer headers, AWS keys, URL credentials, and secret assignments.
    out = redact_tokens_and_secrets(&out);

    out
}

fn replace_path_variants(out: &mut String, path: &str, placeholder: &str) {
    let display_escaped = pqvcs_cli_core::display::escape(path.as_bytes());
    if display_escaped != path {
        let json_double_escaped = display_escaped.replace('\\', "\\\\");
        if json_double_escaped != display_escaped {
            *out = out.replace(&json_double_escaped, placeholder);
        }
        *out = out.replace(&display_escaped, placeholder);
    }
    let backslash_escaped = path.replace('\\', "\\\\");
    if backslash_escaped != path && backslash_escaped != display_escaped {
        *out = out.replace(&backslash_escaped, placeholder);
    }
    *out = out.replace(path, placeholder);
    let forward = path.replace('\\', "/");
    if forward != path {
        *out = out.replace(&forward, placeholder);
    }
}

fn redact_home_patterns(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        if let Some(after) = rest
            .strip_prefix("/home/")
            .or_else(|| rest.strip_prefix("/Users/"))
        {
            let user_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                .count();
            if user_len > 0 {
                let prefix_len = if rest.starts_with("/home/") { 6 } else { 7 };
                result.push_str("<HOME>");
                i = i.saturating_add(prefix_len).saturating_add(user_len);
                continue;
            }
        }
        // Windows drive home path: `X:\Users\<user>`, `X:\\Users\\<user>`, or `X:/Users/<user>`
        if bytes.get(i).is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(i.saturating_add(1)) == Some(&b':')
        {
            let after_drive = &input[i.saturating_add(2)..];
            let matched = after_drive
                .strip_prefix("\\\\Users\\\\")
                .map(|after| (9usize, after))
                .or_else(|| {
                    after_drive
                        .strip_prefix("\\Users\\")
                        .map(|after| (7usize, after))
                })
                .or_else(|| {
                    after_drive
                        .strip_prefix("/Users/")
                        .map(|after| (7usize, after))
                });
            if let Some((prefix_len, after)) = matched {
                let user_len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    .count();
                if user_len > 0 {
                    result.push_str("<HOME>");
                    i = i
                        .saturating_add(2)
                        .saturating_add(prefix_len)
                        .saturating_add(user_len);
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            result.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    result
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin_idx]);
        let after_begin = &rest[begin_idx..];
        if let Some(end_idx) = after_begin.find("-----END ") {
            let after_end = &after_begin[end_idx..];
            if let Some(close_idx) = after_end.find("-----") {
                let tail = &after_end[close_idx.saturating_add(5)..];
                if let Some(final_dashes) = tail.find("-----") {
                    out.push_str("<REDACTED_KEY>");
                    rest = &tail[final_dashes.saturating_add(5)..];
                    continue;
                }
            }
        }
        out.push_str("<REDACTED_KEY>");
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_secret_key_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for chunk in input.split_inclusive('\n') {
        let lower = chunk.to_ascii_lowercase();
        if lower.contains("secret_key_text")
            || lower.contains("pqvcs/secretkey/")
            || lower.contains("private_key")
            || lower.contains("private key")
        {
            out.push_str("<REDACTED_KEY>");
            if chunk.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn redact_tokens_and_secrets(input: &str) -> String {
    let mut out = redact_prefixed_tokens(
        input,
        &[
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "AKIA",
            "sk-",
            "xoxb-",
            "xoxp-",
        ],
    );
    out = redact_bearer_tokens(&out);
    out = redact_url_credentials(&out);
    out = redact_secret_assignments(&out);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_prefixed_tokens(input: &str, prefixes: &[&str]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let matched = prefixes.iter().find_map(|prefix| {
            let after = rest.strip_prefix(prefix)?;
            let tail_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            (tail_len >= 8).then_some(prefix.len().saturating_add(tail_len))
        });
        if let Some(len) = matched {
            out.push_str("<REDACTED_TOKEN>");
            i = i.saturating_add(len);
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case("bearer ") {
            let after = &rest[7..];
            let tok_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            if tok_len > 0 {
                out.push_str("Bearer <REDACTED_TOKEN>");
                i = i.saturating_add(7).saturating_add(tok_len);
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos.saturating_add(3);
        let after_scheme = &rest[after_scheme_idx..];
        let authority_end = after_scheme
            .find(['/', ' ', '\t', '\n', '\r', '"', '\''])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(&rest[..after_scheme_idx]);
            out.push_str("<REDACTED>@");
            rest = &after_scheme[at_pos.saturating_add(1)..];
        } else {
            out.push_str(&rest[..after_scheme_idx.saturating_add(authority_end)]);
            rest = &after_scheme[authority_end..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_secret_assignments(input: &str) -> String {
    let secret_keys = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "API_KEY",
        "AUTH_KEY",
    ];
    let mut out = String::with_capacity(input.len());
    for chunk in input.split_inclusive('\n') {
        let line = chunk.strip_suffix('\n').unwrap_or(chunk);
        let has_nl = chunk.ends_with('\n');
        let mut replaced = None;
        if let Some(eq_idx) = line.find('=') {
            let lhs = line[..eq_idx].trim();
            let lhs_upper = lhs.to_ascii_uppercase();
            if secret_keys.iter().any(|k| lhs_upper.contains(k))
                && !line[eq_idx.saturating_add(1)..].trim().is_empty()
            {
                replaced = Some(format!("{}=<REDACTED>", &line[..eq_idx]));
            }
        }
        if let Some(r) = replaced {
            out.push_str(&r);
        } else {
            out.push_str(line);
        }
        if has_nl {
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests;
