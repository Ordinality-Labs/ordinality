//! Fast-path argument matching for bare `--version` / `-V` and plain `key`
//! invocations in `pqvcs-sign`, bypassing `clap` completely.

use std::ffi::OsString;
use std::path::PathBuf;

use super::ColorChoice;
use crate::keys::ProfileArg;
use crate::output::OutputMode;

/// Maximum number of CLI tokens (after `argv[0]`) that a fast-path
/// invocation can contain: `key`, one of `--json`/`-q`/`--quiet`,
/// `--color <WHEN>`, `--key-file <F>`, and `--profile <P>` (8 tokens total).
const MAX_FAST_PATH_ARGS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum FastPath {
    Version(OutputMode),
    Key {
        mode: OutputMode,
        key_file: Option<PathBuf>,
        profile: Option<ProfileArg>,
    },
}

fn parse_color_arg(val: &str) -> Option<ColorChoice> {
    match val {
        "auto" => Some(ColorChoice::Auto),
        "always" => Some(ColorChoice::Always),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

fn parse_profile_arg(val: &str) -> Option<ProfileArg> {
    match val {
        "default" => Some(ProfileArg::Default),
        "strict" => Some(ProfileArg::Strict),
        _ => None,
    }
}

fn match_version_fast_path(args: &[OsString]) -> Option<OutputMode> {
    let mut iter = args.iter();
    let mut seen_version = false;
    let mut seen_json = false;
    let mut seen_quiet = false;
    let mut seen_color = false;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match arg {
            "--version" | "-V" => {
                if seen_version {
                    return None;
                }
                seen_version = true;
            }
            "--json" => {
                if seen_json || seen_quiet {
                    return None;
                }
                seen_json = true;
            }
            "-q" | "--quiet" => {
                if seen_quiet || seen_json {
                    return None;
                }
                seen_quiet = true;
            }
            "--color" => {
                if seen_color {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                parse_color_arg(val)?;
                seen_color = true;
            }
            _ => {
                let val = arg.strip_prefix("--color=")?;
                if seen_color {
                    return None;
                }
                parse_color_arg(val)?;
                seen_color = true;
            }
        }
    }

    if !seen_version {
        return None;
    }
    Some(if seen_json {
        OutputMode::Json
    } else if seen_quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    })
}

fn match_key_fast_path(args: &[OsString]) -> Option<FastPath> {
    let mut iter = args.iter();
    let mut seen_key = false;
    let mut seen_json = false;
    let mut seen_quiet = false;
    let mut seen_color = false;
    let mut key_file: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        if !seen_key {
            match arg {
                "key" => seen_key = true,
                "--json" => {
                    if seen_json || seen_quiet {
                        return None;
                    }
                    seen_json = true;
                }
                "-q" | "--quiet" => {
                    if seen_quiet || seen_json {
                        return None;
                    }
                    seen_quiet = true;
                }
                "--color" => {
                    if seen_color {
                        return None;
                    }
                    let val = iter.next()?.to_str()?;
                    parse_color_arg(val)?;
                    seen_color = true;
                }
                _ => {
                    let val = arg.strip_prefix("--color=")?;
                    if seen_color {
                        return None;
                    }
                    parse_color_arg(val)?;
                    seen_color = true;
                }
            }
            continue;
        }

        match arg {
            "--json" => {
                if seen_json || seen_quiet {
                    return None;
                }
                seen_json = true;
            }
            "-q" | "--quiet" => {
                if seen_quiet || seen_json {
                    return None;
                }
                seen_quiet = true;
            }
            "--color" => {
                if seen_color {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                parse_color_arg(val)?;
                seen_color = true;
            }
            "--key-file" => {
                if key_file.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                if val.is_empty() || val.starts_with('-') {
                    return None;
                }
                key_file = Some(PathBuf::from(val));
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                profile = Some(parse_profile_arg(val)?);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--color=") {
                    if seen_color {
                        return None;
                    }
                    parse_color_arg(val)?;
                    seen_color = true;
                } else if let Some(val) = arg.strip_prefix("--key-file=") {
                    if key_file.is_some() || val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    key_file = Some(PathBuf::from(val));
                } else {
                    let val = arg.strip_prefix("--profile=")?;
                    if profile.is_some() {
                        return None;
                    }
                    profile = Some(parse_profile_arg(val)?);
                }
            }
        }
    }

    if !seen_key {
        return None;
    }
    let mode = if seen_json {
        OutputMode::Json
    } else if seen_quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    Some(FastPath::Key {
        mode,
        key_file,
        profile,
    })
}

/// Fast path for bare `--version` / `-V` and plain `key` invocations
/// (optionally combined with `--json`, `-q`, `--quiet`, `--color`,
/// `--key-file`, or `--profile`), bypassing `clap` completely.
#[doc(hidden)]
pub fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if args.len() > MAX_FAST_PATH_ARGS {
        return None;
    }
    if let Some(mode) = match_version_fast_path(args) {
        return Some(FastPath::Version(mode));
    }
    match_key_fast_path(args)
}
