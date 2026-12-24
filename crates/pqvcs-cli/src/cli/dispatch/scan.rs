//! Argv scanning helpers for stage-one CLI dispatch.

use std::ffi::{OsStr, OsString};

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

/// Skip leading global flags starting at `idx`, returning the index of the
/// first non-flag token if all skipped flags are well-formed known global
/// flags, or `None` to fall back to a broader parser.
pub(super) fn skip_global_flags(args: &[OsString], mut idx: usize) -> Option<usize> {
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return None;
        }
        if matches!(text, "--no-pager" | "-q" | "--quiet" | "-v" | "--verbose") {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "-C" | "-R" | "--repository" | "--color" | "--time" | "--lock-timeout"
        ) {
            let next = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next) {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("--color="))
            .or_else(|| text.strip_prefix("--time="))
            .or_else(|| text.strip_prefix("--lock-timeout="))
        {
            let _ = rest;
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C").or_else(|| text.strip_prefix("-R")) {
            if !rest.is_empty() {
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(idx);
    }
    None
}

pub(super) fn has_help_flag_before_separator(args: &[OsString]) -> bool {
    for arg in args {
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            return true;
        }
    }
    false
}
