//! Fast-path argument matching for hot `pqvcs-sign` invocations (`--version`,
//! plain `key`, `inspect`, common `sign` / `verify`, and standard Git `git-signer`),
//! bypassing `clap` command construction completely.

use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_kernel::crypto::KeyId;

use super::fast_path_sign::match_sign_rest;
use super::ColorChoice;
use crate::git_signer::GitSignerArgs;
use crate::keys::ProfileArg;
use crate::output::OutputMode;
use crate::sign::SignArgs;
use crate::verify::{parse_key_id, InspectArgs, VerifyArgs};

/// Per-command maximum CLI token counts (after `argv[0]`) handled by the fast path.
const MAX_VERSION_FAST_PATH_ARGS: usize = 5;
const MAX_KEY_FAST_PATH_ARGS: usize = 8;
const MAX_INSPECT_FAST_PATH_ARGS: usize = 6;
pub(super) const MAX_SIGN_FAST_PATH_ARGS: usize = 512;
const MAX_VERIFY_FAST_PATH_ARGS: usize = 512;
const MAX_GIT_SIGNER_FAST_PATH_ARGS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FastPath {
    Version(OutputMode),
    Key {
        mode: OutputMode,
        key_file: Option<PathBuf>,
        profile: Option<ProfileArg>,
    },
    Inspect {
        mode: OutputMode,
        args: InspectArgs,
    },
    Sign {
        mode: OutputMode,
        args: Box<SignArgs>,
    },
    Verify {
        mode: OutputMode,
        args: Box<VerifyArgs>,
    },
    GitSigner {
        mode: OutputMode,
        args: Box<GitSignerArgs>,
    },
}

pub(super) fn parse_color_arg(val: &str) -> Option<ColorChoice> {
    match val {
        "auto" => Some(ColorChoice::Auto),
        "always" => Some(ColorChoice::Always),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

pub(super) fn parse_profile_arg(val: &str) -> Option<ProfileArg> {
    match val {
        "default" => Some(ProfileArg::Default),
        "strict" => Some(ProfileArg::Strict),
        _ => None,
    }
}

pub(super) fn non_flag_value(val: &str) -> Option<&str> {
    if val.is_empty() || val.starts_with('-') {
        None
    } else {
        Some(val)
    }
}

pub(super) fn next_non_flag_value<'a>(
    iter: &mut std::slice::Iter<'a, OsString>,
) -> Option<&'a str> {
    let val = iter.next()?.to_str()?;
    non_flag_value(val)
}

fn parse_status_fd(val: &str) -> Option<u32> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse::<u32>().ok()
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct GlobalFlags {
    seen_json: bool,
    seen_quiet: bool,
    color: Option<ColorChoice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GlobalFlagStep {
    Consumed,
    ConflictOrInvalid,
    NotGlobal,
}

impl GlobalFlags {
    pub(super) fn try_consume(
        &mut self,
        arg: &str,
        iter: &mut std::slice::Iter<'_, OsString>,
    ) -> GlobalFlagStep {
        match arg {
            "--json" => {
                if self.seen_json || self.seen_quiet {
                    return GlobalFlagStep::ConflictOrInvalid;
                }
                self.seen_json = true;
                GlobalFlagStep::Consumed
            }
            "-q" | "--quiet" => {
                if self.seen_quiet || self.seen_json {
                    return GlobalFlagStep::ConflictOrInvalid;
                }
                self.seen_quiet = true;
                GlobalFlagStep::Consumed
            }
            "--color" => {
                if self.color.is_some() {
                    return GlobalFlagStep::ConflictOrInvalid;
                }
                let Some(val) = iter.next().and_then(|raw| raw.to_str()) else {
                    return GlobalFlagStep::ConflictOrInvalid;
                };
                let Some(choice) = parse_color_arg(val) else {
                    return GlobalFlagStep::ConflictOrInvalid;
                };
                self.color = Some(choice);
                GlobalFlagStep::Consumed
            }
            _ => {
                let Some(val) = arg.strip_prefix("--color=") else {
                    return GlobalFlagStep::NotGlobal;
                };
                if self.color.is_some() {
                    return GlobalFlagStep::ConflictOrInvalid;
                }
                let Some(choice) = parse_color_arg(val) else {
                    return GlobalFlagStep::ConflictOrInvalid;
                };
                self.color = Some(choice);
                GlobalFlagStep::Consumed
            }
        }
    }

    pub(super) fn output_mode(
        self,
        resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
    ) -> OutputMode {
        resolve(
            self.seen_json,
            self.seen_quiet,
            self.color.unwrap_or_default(),
        )
    }
}

fn match_version_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_VERSION_FAST_PATH_ARGS {
        return None;
    }
    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid | GlobalFlagStep::NotGlobal => return None,
        }
    }
    Some(FastPath::Version(globals.output_mode(resolve)))
}

fn match_key_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_KEY_FAST_PATH_ARGS {
        return None;
    }
    let mut key_file: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        match arg {
            "--key-file" => {
                if key_file.is_some() {
                    return None;
                }
                let val = next_non_flag_value(&mut iter)?;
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
                if let Some(val) = arg.strip_prefix("--key-file=") {
                    if key_file.is_some() {
                        return None;
                    }
                    let val = non_flag_value(val)?;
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

    Some(FastPath::Key {
        mode: globals.output_mode(resolve),
        key_file,
        profile,
    })
}

fn match_inspect_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_INSPECT_FAST_PATH_ARGS {
        return None;
    }
    let mut signature: Option<PathBuf> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        let val = non_flag_value(arg)?;
        if signature.is_some() {
            return None;
        }
        signature = Some(PathBuf::from(val));
    }

    Some(FastPath::Inspect {
        mode: globals.output_mode(resolve),
        args: InspectArgs {
            signature: signature?,
        },
    })
}

fn match_verify_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_VERIFY_FAST_PATH_ARGS {
        return None;
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let mut keys: Vec<KeyId> = Vec::new();
    let mut key_files: Vec<PathBuf> = Vec::new();
    let mut sig: Option<PathBuf> = None;
    let mut sig_dir: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;
    let mut offline = false;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        match arg {
            "--key" => {
                let val = iter.next()?.to_str()?;
                keys.push(parse_key_id(val).ok()?);
            }
            "--key-file" => {
                let val = next_non_flag_value(&mut iter)?;
                key_files.push(PathBuf::from(val));
            }
            "--sig" => {
                if sig.is_some() || sig_dir.is_some() {
                    return None;
                }
                let val = next_non_flag_value(&mut iter)?;
                sig = Some(PathBuf::from(val));
            }
            "--sig-dir" => {
                if sig_dir.is_some() || sig.is_some() {
                    return None;
                }
                let val = next_non_flag_value(&mut iter)?;
                sig_dir = Some(PathBuf::from(val));
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                profile = Some(parse_profile_arg(val)?);
            }
            "--offline" => {
                if offline {
                    return None;
                }
                offline = true;
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--key=") {
                    keys.push(parse_key_id(val).ok()?);
                } else if let Some(val) = arg.strip_prefix("--key-file=") {
                    key_files.push(PathBuf::from(non_flag_value(val)?));
                } else if let Some(val) = arg.strip_prefix("--sig=") {
                    if sig.is_some() || sig_dir.is_some() {
                        return None;
                    }
                    sig = Some(PathBuf::from(non_flag_value(val)?));
                } else if let Some(val) = arg.strip_prefix("--sig-dir=") {
                    if sig_dir.is_some() || sig.is_some() {
                        return None;
                    }
                    sig_dir = Some(PathBuf::from(non_flag_value(val)?));
                } else if let Some(val) = arg.strip_prefix("--profile=") {
                    if profile.is_some() {
                        return None;
                    }
                    profile = Some(parse_profile_arg(val)?);
                } else {
                    files.push(PathBuf::from(non_flag_value(arg)?));
                }
            }
        }
    }

    if files.is_empty() || (keys.is_empty() && key_files.is_empty()) {
        return None;
    }

    Some(FastPath::Verify {
        mode: globals.output_mode(resolve),
        args: Box::new(VerifyArgs {
            files,
            keys,
            key_files,
            oidc_issuer: None,
            oidc_repo: None,
            oidc_subject: None,
            oidc_jwks: None,
            oidc_attestation: None,
            offline,
            ca_bundle: None,
            tlog_proof: None,
            tlog_key: None,
            tlog_root: None,
            tsa_cert: None,
            revocation_file: None,
            revocation_authorities: Vec::new(),
            sig,
            sig_dir,
            bundle: None,
            digest: None,
            profile,
            name: None,
            repo: None,
            revision: None,
            tag: None,
            run: None,
        }),
    })
}

fn match_git_signer_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_GIT_SIGNER_FAST_PATH_ARGS {
        return None;
    }
    let mut detach_sign = false;
    let mut sign = false;
    let mut armor = false;
    let mut local_user: Option<String> = None;
    let mut verify = false;
    let mut status_fd: Option<u32> = None;
    let mut keyid_format: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut batch = false;
    let mut no_tty = false;
    let mut verbose = false;
    let mut yes = false;
    let mut key_file: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;
    let mut files: Vec<PathBuf> = Vec::new();

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        if arg == "-" {
            files.push(PathBuf::from("-"));
            continue;
        }

        match arg {
            "--detach-sign" => {
                if detach_sign {
                    return None;
                }
                detach_sign = true;
            }
            "--sign" => {
                if sign {
                    return None;
                }
                sign = true;
            }
            "--armor" => {
                if armor {
                    return None;
                }
                armor = true;
            }
            "--local-user" => {
                if local_user.is_some() {
                    return None;
                }
                local_user = Some(next_non_flag_value(&mut iter)?.to_owned());
            }
            "--verify" => {
                if verify {
                    return None;
                }
                verify = true;
            }
            "--status-fd" => {
                if status_fd.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                status_fd = Some(parse_status_fd(val)?);
            }
            "--keyid-format" => {
                if keyid_format.is_some() {
                    return None;
                }
                keyid_format = Some(next_non_flag_value(&mut iter)?.to_owned());
            }
            "--output" => {
                if output.is_some() {
                    return None;
                }
                output = Some(PathBuf::from(next_non_flag_value(&mut iter)?));
            }
            "--batch" => {
                if batch {
                    return None;
                }
                batch = true;
            }
            "--no-tty" => {
                if no_tty {
                    return None;
                }
                no_tty = true;
            }
            "--verbose" => {
                if verbose {
                    return None;
                }
                verbose = true;
            }
            "--yes" => {
                if yes {
                    return None;
                }
                yes = true;
            }
            "--key-file" => {
                if key_file.is_some() {
                    return None;
                }
                key_file = Some(PathBuf::from(next_non_flag_value(&mut iter)?));
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                profile = Some(parse_profile_arg(val)?);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--local-user=") {
                    if local_user.is_some() {
                        return None;
                    }
                    local_user = Some(non_flag_value(val)?.to_owned());
                } else if let Some(val) = arg.strip_prefix("--status-fd=") {
                    if status_fd.is_some() {
                        return None;
                    }
                    status_fd = Some(parse_status_fd(val)?);
                } else if let Some(val) = arg.strip_prefix("--keyid-format=") {
                    if keyid_format.is_some() {
                        return None;
                    }
                    keyid_format = Some(non_flag_value(val)?.to_owned());
                } else if let Some(val) = arg.strip_prefix("--output=") {
                    if output.is_some() {
                        return None;
                    }
                    output = Some(PathBuf::from(non_flag_value(val)?));
                } else if let Some(val) = arg.strip_prefix("--key-file=") {
                    if key_file.is_some() {
                        return None;
                    }
                    key_file = Some(PathBuf::from(non_flag_value(val)?));
                } else if let Some(val) = arg.strip_prefix("--profile=") {
                    if profile.is_some() {
                        return None;
                    }
                    profile = Some(parse_profile_arg(val)?);
                } else if arg.starts_with("--") {
                    return None;
                } else if let Some(short_cluster) = arg.strip_prefix('-') {
                    for (offset, ch) in short_cluster.char_indices() {
                        match ch {
                            'b' => {
                                if detach_sign {
                                    return None;
                                }
                                detach_sign = true;
                            }
                            's' => {
                                if sign {
                                    return None;
                                }
                                sign = true;
                            }
                            'a' => {
                                if armor {
                                    return None;
                                }
                                armor = true;
                            }
                            'v' => {
                                if verbose {
                                    return None;
                                }
                                verbose = true;
                            }
                            'u' => {
                                if local_user.is_some() {
                                    return None;
                                }
                                let rest =
                                    short_cluster.get(offset.saturating_add(ch.len_utf8())..)?;
                                let val = if rest.is_empty() {
                                    next_non_flag_value(&mut iter)?
                                } else {
                                    non_flag_value(rest)?
                                };
                                local_user = Some(val.to_owned());
                                break;
                            }
                            'o' => {
                                if output.is_some() {
                                    return None;
                                }
                                let rest =
                                    short_cluster.get(offset.saturating_add(ch.len_utf8())..)?;
                                let val = if rest.is_empty() {
                                    next_non_flag_value(&mut iter)?
                                } else {
                                    non_flag_value(rest)?
                                };
                                output = Some(PathBuf::from(val));
                                break;
                            }
                            _ => return None,
                        }
                    }
                } else {
                    files.push(PathBuf::from(non_flag_value(arg)?));
                }
            }
        }
    }

    Some(FastPath::GitSigner {
        mode: globals.output_mode(resolve),
        args: Box::new(GitSignerArgs {
            detach_sign,
            sign,
            armor,
            local_user,
            verify,
            status_fd,
            keyid_format,
            output,
            batch,
            no_tty,
            verbose,
            yes,
            key_file,
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile,
            pins: Vec::new(),
            pins_file: None,
            revocation_file: None,
            revocation_authorities: Vec::new(),
            format: None,
            ssh_key: None,
            pqsig_dir: None,
            files,
        }),
    })
}

/// Fast path for bare `--version` / `-V`, plain `key`, `inspect`, common
/// `verify`, and standard Git `git-signer` invocations, bypassing `clap`
/// completely.
pub(super) fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match_fast_path_with_resolver(args, OutputMode::resolve)
}

#[cfg(test)]
pub(super) fn match_fast_path_with_env_and_tty(
    args: &[OsString],
    env: impl Fn(&str) -> Option<OsString>,
    stdout_is_tty: impl FnOnce() -> bool,
    stderr_is_tty: impl FnOnce() -> bool,
) -> Option<FastPath> {
    match_fast_path_with_resolver(args, |json, quiet, color| {
        OutputMode::resolve_with_env_and_tty(json, quiet, color, env, stdout_is_tty, stderr_is_tty)
    })
}

fn match_fast_path_with_resolver(
    args: &[OsString],
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if args.is_empty() || args.len() > MAX_VERIFY_FAST_PATH_ARGS {
        return None;
    }

    let mut globals = GlobalFlags::default();
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => match arg {
                "--version" | "-V" => {
                    return match_version_rest(args.len(), globals, iter, resolve)
                }
                "key" => return match_key_rest(args.len(), globals, iter, resolve),
                "inspect" => return match_inspect_rest(args.len(), globals, iter, resolve),
                "sign" => return match_sign_rest(args.len(), globals, iter, resolve),
                "verify" => return match_verify_rest(args.len(), globals, iter, resolve),
                "git-signer" => return match_git_signer_rest(args.len(), globals, iter, resolve),
                _ => return None,
            },
        }
    }

    None
}
