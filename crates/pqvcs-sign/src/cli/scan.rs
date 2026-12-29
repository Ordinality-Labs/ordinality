//! Stage-one argv scanning for `pqvcs-sign` lazy `clap` dispatch.

use std::ffi::{OsStr, OsString};

use super::{KeyChild, KeyDispatch, StageOneMatch, TopCommand};

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeadingScan {
    Token(usize),
    HelpFlag,
    EndOfArgs,
    Fallback,
}

fn scan_leading_global_flags(args: &[OsString], mut idx: usize) -> LeadingScan {
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            return LeadingScan::Fallback;
        };
        if text == "-h" || text == "--help" {
            return LeadingScan::HelpFlag;
        }
        if matches!(text, "--" | "-V" | "--version") {
            return LeadingScan::Fallback;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return LeadingScan::Fallback;
            };
            let Some(next_text) = next.to_str() else {
                return LeadingScan::Fallback;
            };
            if next_text.starts_with('-') {
                return LeadingScan::Fallback;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return LeadingScan::Fallback;
        }
        return LeadingScan::Token(idx);
    }
    LeadingScan::EndOfArgs
}

/// Skip known leading global flags starting at `idx`, returning the index of
/// the first non-flag token or `None` to fall back to full `Cli::command()`.
fn skip_global_flags(args: &[OsString], idx: usize) -> Option<usize> {
    match scan_leading_global_flags(args, idx) {
        LeadingScan::Token(token_idx) => Some(token_idx),
        LeadingScan::HelpFlag | LeadingScan::EndOfArgs | LeadingScan::Fallback => None,
    }
}

pub(super) fn is_top_level_help_request(args: &[OsString]) -> bool {
    if args.len() <= 1 {
        return true;
    }
    match scan_leading_global_flags(args, 1) {
        LeadingScan::HelpFlag => true,
        LeadingScan::Token(idx) => {
            args.get(idx).and_then(|arg| arg.to_str()) == Some("help")
                && idx.saturating_add(1) == args.len()
        }
        LeadingScan::EndOfArgs | LeadingScan::Fallback => false,
    }
}

fn has_help_flag_before_separator(args: &[OsString]) -> bool {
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

/// Inspect arguments following `key` to determine whether a nested lifecycle
/// subcommand (`rotate`, `revoke`, `attest-oidc`), `key` help, base `key`
/// flags, or a scoped shallow `key` error is invoked, or whether parsing
/// should fall back to full `Cli::command()`.
fn scan_key_dispatch(args: &[OsString], start_idx: usize) -> Option<(KeyDispatch, bool)> {
    let mut idx = start_idx;
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "-h" || text == "--help" {
            return Some((KeyDispatch::HelpSummary, false));
        }
        if matches!(text, "--" | "-V" | "--version") {
            return None;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let next = args.get(idx.saturating_add(1))?;
            let next_text = next.to_str()?;
            if next_text.starts_with('-') {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "--key-file" | "--signer-backend" | "--key-uri" | "--ca-bundle" | "--profile"
        ) {
            let next = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next.as_os_str()) {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--key-file=")
            || text.starts_with("--signer-backend=")
            || text.starts_with("--key-uri=")
            || text.starts_with("--ca-bundle=")
            || text.starts_with("--profile=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return Some((KeyDispatch::ShallowError, false));
        }
        if text == "help" {
            let next_idx = idx.saturating_add(1);
            if next_idx == args.len() {
                return Some((KeyDispatch::HelpSummary, true));
            }
            let Some(child_idx) = skip_global_flags(args, next_idx) else {
                return Some((KeyDispatch::ShallowError, true));
            };
            let child_name = args.get(child_idx)?.to_str()?;
            return match KeyChild::from_name(child_name) {
                Some(child) => Some((KeyDispatch::Child(child), true)),
                None => Some((KeyDispatch::ShallowError, true)),
            };
        }
        return match KeyChild::from_name(text) {
            Some(child) => Some((KeyDispatch::Child(child), false)),
            None => Some((KeyDispatch::ShallowError, false)),
        };
    }

    Some((KeyDispatch::BaseOnly, false))
}

pub(super) fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;

    if top_name == "help" {
        let target_idx = skip_global_flags(args, top_idx.saturating_add(1))?;
        let target_name = args.get(target_idx)?.to_str()?;
        let top = TopCommand::from_name(target_name)?;
        if top != TopCommand::Key {
            return Some(StageOneMatch {
                top,
                key_dispatch: None,
                via_help: true,
            });
        }
        let next_idx = target_idx.saturating_add(1);
        if next_idx == args.len() {
            return Some(StageOneMatch {
                top,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            });
        }
        if has_help_flag_before_separator(args.get(next_idx..).unwrap_or_default()) {
            return Some(StageOneMatch {
                top,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            });
        }
        let child_idx = skip_global_flags(args, next_idx)?;
        let child_name = args.get(child_idx)?.to_str()?;
        let key_dispatch = match KeyChild::from_name(child_name) {
            Some(child) => KeyDispatch::Child(child),
            None => KeyDispatch::ShallowError,
        };
        return Some(StageOneMatch {
            top,
            key_dispatch: Some(key_dispatch),
            via_help: true,
        });
    }

    let top = TopCommand::from_name(top_name)?;

    if top != TopCommand::Key {
        return Some(StageOneMatch {
            top,
            key_dispatch: None,
            via_help: false,
        });
    }

    let (key_dispatch, via_help) = scan_key_dispatch(args, top_idx.saturating_add(1))?;
    Some(StageOneMatch {
        top,
        key_dispatch: Some(key_dispatch),
        via_help,
    })
}

/// Scan past leading global flags and `-V`/`--version` to detect invocations
/// that combine `--version` with a known subcommand (e.g. `--version sign` or
/// `--version sign file.bin`) so they parse against a single scoped subcommand
/// instead of constructing full `Cli::command()`.
pub(super) fn scan_version_subcommand_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let mut idx = 1usize;
    let mut saw_version = false;
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if matches!(text, "-V" | "--version") {
            saw_version = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let next = args.get(idx.saturating_add(1))?.to_str()?;
            if next.starts_with('-') {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        if !saw_version {
            return None;
        }
        let top = TopCommand::from_name(text)?;
        if top != TopCommand::Key {
            return Some(StageOneMatch {
                top,
                key_dispatch: None,
                via_help: false,
            });
        }
        let (key_dispatch, via_help) = scan_key_dispatch(args, idx.saturating_add(1))?;
        return Some(StageOneMatch {
            top,
            key_dispatch: Some(key_dispatch),
            via_help,
        });
    }
    None
}
