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

/// Standard base64 encoder (RFC 4648) used for HTTP Basic and Proxy-Authorization headers.
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        if let Some(&c) = TABLE.get(((triple >> 18) & 0x3f) as usize) {
            out.push(char::from(c));
        }
        if let Some(&c) = TABLE.get(((triple >> 12) & 0x3f) as usize) {
            out.push(char::from(c));
        }
        if chunk.len() > 1 {
            if let Some(&c) = TABLE.get(((triple >> 6) & 0x3f) as usize) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            if let Some(&c) = TABLE.get((triple & 0x3f) as usize) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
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

impl super::ReviewRequest {
    /// Returns `true` when this review includes one or more inline comments.
    pub(crate) fn has_inline_comments(&self) -> bool {
        !self.comments.is_empty() || self.path.is_some() || self.line.is_some()
    }

    /// Returns all inline comments for this review, normalizing legacy `path`/`line`/`body`
    /// fields when `comments` is empty.
    pub(crate) fn resolved_comments(&self) -> Vec<super::ReviewComment> {
        if !self.comments.is_empty() {
            return self.comments.clone();
        }
        if let (Some(path), Some(line)) = (self.path.as_deref(), self.line) {
            return vec![super::ReviewComment {
                path: path.to_owned(),
                line,
                body: self.body.clone().unwrap_or_default(),
            }];
        }
        Vec::new()
    }

    /// Returns the distinct top-level summary body, if any.
    ///
    /// When `comments` is empty and legacy `path`/`line` are set, `body` belongs to the
    /// inline comment rather than a separate top-level summary.
    pub(crate) fn summary_body(&self) -> Option<&str> {
        if self.comments.is_empty() && self.path.is_some() && self.line.is_some() {
            return None;
        }
        self.body.as_deref().filter(|b| !b.is_empty())
    }
}

/// Annotates a forge error during a multi-request batch review with how many
/// inline comments already succeeded before the failure.
pub(crate) fn with_partial_review_context(
    err: CliError,
    posted_comments: usize,
    total_comments: usize,
    stage: &str,
) -> CliError {
    if posted_comments == 0 {
        return err;
    }
    CliError::Forge(format!(
        "{stage} failed after {posted_comments} of {total_comments} inline comment(s) succeeded: {err}"
    ))
}
