//! Encoding, JSON lookup, and local Git branch checkout helpers for native forge HTTP adapters.

use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use pqvcs_kernel::json::JsonValue;

use crate::display::escape;
use crate::error::CliError;

/// Convenience lookup on [`JsonValue::Object`] matching `serde_json::Value::get`.
pub(crate) trait JsonExt {
    fn get(&self, key: &str) -> Option<&JsonValue>;
}

impl JsonExt for JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

/// JSON-escapes a string including surrounding double quotes.
pub(crate) fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encodes a URL path segment or query value.
pub(crate) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Checks out a pull/merge request head branch locally using `git fetch` + `git checkout`.
pub(crate) fn git_checkout_head_branch(
    head_ref: &str,
    working_dir: Option<&Path>,
) -> Result<(), CliError> {
    if head_ref.is_empty() || head_ref.starts_with('-') {
        return Err(CliError::Forge(
            "cannot check out pull request: source branch name is missing or invalid".to_owned(),
        ));
    }
    let mut fetch = Command::new("git");
    fetch
        .args(["fetch", "origin", head_ref])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut fetch);
    if let Some(dir) = working_dir {
        fetch.current_dir(dir);
    }
    let fetch_out = fetch.output().map_err(|e| {
        CliError::Forge(format!(
            "git fetch failed to start: {}",
            escape(e.to_string().as_bytes())
        ))
    })?;
    if !fetch_out.status.success() {
        return Err(CliError::Forge(format!(
            "git fetch origin {head_ref} failed: {}",
            escape(&fetch_out.stderr)
        )));
    }

    let mut checkout = Command::new("git");
    checkout
        .args(["checkout", "-B", head_ref, "FETCH_HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut checkout);
    if let Some(dir) = working_dir {
        checkout.current_dir(dir);
    }
    let co_out = checkout.output().map_err(|e| {
        CliError::Forge(format!(
            "git checkout failed to start: {}",
            escape(e.to_string().as_bytes())
        ))
    })?;
    if !co_out.status.success() {
        return Err(CliError::Forge(format!(
            "git checkout {head_ref} failed: {}",
            escape(&co_out.stderr)
        )));
    }
    Ok(())
}
