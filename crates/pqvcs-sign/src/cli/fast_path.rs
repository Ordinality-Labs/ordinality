//! Fast-path argument matching for hot `pqvcs-sign` invocations (`--version`,
//! plain `key`, `inspect`, common `sign` / `verify`, and standard Git `git-signer`),
//! bypassing `clap` command construction completely.

use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_sign_cli_schema::{
    parse_digest, parse_key_id, ArtifactDigestArg, KeyIdArg, SignerBackendArg,
};

use super::fast_path_sign::match_sign_rest;
use super::ColorChoice;
use crate::git_signer::{GitSignFormat, GitSignerArgs};
use crate::keys::ProfileArg;
use crate::output::OutputMode;
use crate::sign::SignArgs;
use crate::verify::{InspectArgs, VerifyArgs};

/// Per-command maximum CLI token counts (after `argv[0]`) handled by the fast path.
const MAX_VERSION_FAST_PATH_ARGS: usize = 5;
const MAX_KEY_FAST_PATH_ARGS: usize = 16;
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
        signer_backend: Option<SignerBackendArg>,
        key_uri: Option<String>,
        ca_bundle: Option<PathBuf>,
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

pub(super) fn parse_signer_backend_arg(val: &str) -> Option<SignerBackendArg> {
    match val {
        "software" => Some(SignerBackendArg::Software),
        "os-keychain" => Some(SignerBackendArg::OsKeychain),
        "pkcs11" => Some(SignerBackendArg::Pkcs11),
        "cloud-kms" => Some(SignerBackendArg::CloudKms),
        _ => None,
    }
}

fn parse_git_sign_format(val: &str) -> Option<GitSignFormat> {
    match val {
        "pq" => Some(GitSignFormat::Pq),
        "ssh" => Some(GitSignFormat::Ssh),
        "dual" => Some(GitSignFormat::Dual),
        _ => None,
    }
}

fn set_once_bool(slot: &mut bool) -> Option<()> {
    if *slot {
        return None;
    }
    *slot = true;
    Some(())
}

fn set_once_path(slot: &mut Option<PathBuf>, val: &str) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(PathBuf::from(non_flag_value(val)?));
    Some(())
}

fn set_once_string(slot: &mut Option<String>, val: &str) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(non_flag_value(val)?.to_owned());
    Some(())
}

fn set_once_parsed<T>(
    slot: &mut Option<T>,
    val: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(parse(val)?);
    Some(())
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

pub(super) fn collect_trailing_files(
    iter: &mut std::slice::Iter<'_, OsString>,
    files: &mut Vec<PathBuf>,
) -> Option<()> {
    for raw in iter.by_ref() {
        let val = raw.to_str()?;
        if val.is_empty() {
            return None;
        }
        files.push(PathBuf::from(val));
    }
    Some(())
}

fn set_exclusive_path(
    slot: &mut Option<PathBuf>,
    other_a: &Option<PathBuf>,
    other_b: &Option<PathBuf>,
    val: &str,
) -> Option<()> {
    if slot.is_some() || other_a.is_some() || other_b.is_some() {
        return None;
    }
    *slot = Some(PathBuf::from(non_flag_value(val)?));
    Some(())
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
    let mut signer_backend: Option<SignerBackendArg> = None;
    let mut key_uri: Option<String> = None;
    let mut ca_bundle: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        match arg {
            "--" => {
                if iter.next().is_some() {
                    return None;
                }
                break;
            }
            "--key-file" => set_once_path(&mut key_file, iter.next()?.to_str()?)?,
            "--signer-backend" => {
                set_once_parsed(
                    &mut signer_backend,
                    iter.next()?.to_str()?,
                    parse_signer_backend_arg,
                )?;
            }
            "--key-uri" => set_once_string(&mut key_uri, iter.next()?.to_str()?)?,
            "--ca-bundle" => set_once_path(&mut ca_bundle, iter.next()?.to_str()?)?,
            "--profile" => {
                set_once_parsed(&mut profile, iter.next()?.to_str()?, parse_profile_arg)?;
            }
            _ if arg.starts_with("--") => {
                let (flag, val) = arg.split_once('=')?;
                match flag {
                    "--key-file" => set_once_path(&mut key_file, val)?,
                    "--signer-backend" => {
                        set_once_parsed(&mut signer_backend, val, parse_signer_backend_arg)?;
                    }
                    "--key-uri" => set_once_string(&mut key_uri, val)?,
                    "--ca-bundle" => set_once_path(&mut ca_bundle, val)?,
                    "--profile" => set_once_parsed(&mut profile, val, parse_profile_arg)?,
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    Some(FastPath::Key {
        mode: globals.output_mode(resolve),
        key_file,
        signer_backend,
        key_uri,
        ca_bundle,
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
    let mut keys: Vec<KeyIdArg> = Vec::new();
    let mut key_files: Vec<PathBuf> = Vec::new();
    let mut oidc_issuer: Option<String> = None;
    let mut oidc_repo: Option<String> = None;
    let mut oidc_subject: Option<String> = None;
    let mut oidc_jwks: Option<PathBuf> = None;
    let mut oidc_attestation: Option<PathBuf> = None;
    let mut offline = false;
    let mut ca_bundle: Option<PathBuf> = None;
    let mut tlog_proof: Option<PathBuf> = None;
    let mut tlog_key: Option<KeyIdArg> = None;
    let mut tlog_root: Option<String> = None;
    let mut tsa_cert: Option<PathBuf> = None;
    let mut revocation_file: Option<PathBuf> = None;
    let mut revocation_authorities: Vec<KeyIdArg> = Vec::new();
    let mut sig: Option<PathBuf> = None;
    let mut sig_dir: Option<PathBuf> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut digest: Option<ArtifactDigestArg> = None;
    let mut profile: Option<ProfileArg> = None;
    let mut name: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut revision: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut run: Option<String> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        match globals.try_consume(arg, &mut iter) {
            GlobalFlagStep::Consumed => continue,
            GlobalFlagStep::ConflictOrInvalid => return None,
            GlobalFlagStep::NotGlobal => {}
        }

        match arg {
            "--" => {
                collect_trailing_files(&mut iter, &mut files)?;
                break;
            }
            "--key" => keys.push(parse_key_id(iter.next()?.to_str()?).ok()?),
            "--key-file" => key_files.push(PathBuf::from(next_non_flag_value(&mut iter)?)),
            "--oidc-issuer" => set_once_string(&mut oidc_issuer, iter.next()?.to_str()?)?,
            "--oidc-repo" => set_once_string(&mut oidc_repo, iter.next()?.to_str()?)?,
            "--oidc-subject" => set_once_string(&mut oidc_subject, iter.next()?.to_str()?)?,
            "--oidc-jwks" => set_once_path(&mut oidc_jwks, iter.next()?.to_str()?)?,
            "--oidc-attestation" => set_once_path(&mut oidc_attestation, iter.next()?.to_str()?)?,
            "--offline" => set_once_bool(&mut offline)?,
            "--ca-bundle" => set_once_path(&mut ca_bundle, iter.next()?.to_str()?)?,
            "--tlog-proof" => set_once_path(&mut tlog_proof, iter.next()?.to_str()?)?,
            "--tlog-key" => {
                set_once_parsed(&mut tlog_key, iter.next()?.to_str()?, |v| {
                    parse_key_id(v).ok()
                })?;
            }
            "--tlog-root" => set_once_string(&mut tlog_root, iter.next()?.to_str()?)?,
            "--tsa-cert" => set_once_path(&mut tsa_cert, iter.next()?.to_str()?)?,
            "--revocation-file" => set_once_path(&mut revocation_file, iter.next()?.to_str()?)?,
            "--revocation-authority" => {
                revocation_authorities.push(parse_key_id(iter.next()?.to_str()?).ok()?);
            }
            "--sig" => set_exclusive_path(&mut sig, &sig_dir, &bundle, iter.next()?.to_str()?)?,
            "--sig-dir" => {
                set_exclusive_path(&mut sig_dir, &sig, &bundle, iter.next()?.to_str()?)?;
            }
            "--bundle" => {
                set_exclusive_path(&mut bundle, &sig, &sig_dir, iter.next()?.to_str()?)?;
            }
            "--digest" => {
                set_once_parsed(&mut digest, iter.next()?.to_str()?, |v| {
                    parse_digest(v).ok()
                })?;
            }
            "--profile" => {
                set_once_parsed(&mut profile, iter.next()?.to_str()?, parse_profile_arg)?;
            }
            "--name" => set_once_string(&mut name, iter.next()?.to_str()?)?,
            "--repo" => set_once_string(&mut repo, iter.next()?.to_str()?)?,
            "--revision" => set_once_string(&mut revision, iter.next()?.to_str()?)?,
            "--tag" => set_once_string(&mut tag, iter.next()?.to_str()?)?,
            "--run" => set_once_string(&mut run, iter.next()?.to_str()?)?,
            _ if arg.starts_with("--") => {
                let (flag, val) = arg.split_once('=')?;
                match flag {
                    "--key" => keys.push(parse_key_id(val).ok()?),
                    "--key-file" => key_files.push(PathBuf::from(non_flag_value(val)?)),
                    "--oidc-issuer" => set_once_string(&mut oidc_issuer, val)?,
                    "--oidc-repo" => set_once_string(&mut oidc_repo, val)?,
                    "--oidc-subject" => set_once_string(&mut oidc_subject, val)?,
                    "--oidc-jwks" => set_once_path(&mut oidc_jwks, val)?,
                    "--oidc-attestation" => set_once_path(&mut oidc_attestation, val)?,
                    "--ca-bundle" => set_once_path(&mut ca_bundle, val)?,
                    "--tlog-proof" => set_once_path(&mut tlog_proof, val)?,
                    "--tlog-key" => {
                        set_once_parsed(&mut tlog_key, val, |v| parse_key_id(v).ok())?;
                    }
                    "--tlog-root" => set_once_string(&mut tlog_root, val)?,
                    "--tsa-cert" => set_once_path(&mut tsa_cert, val)?,
                    "--revocation-file" => set_once_path(&mut revocation_file, val)?,
                    "--revocation-authority" => {
                        revocation_authorities.push(parse_key_id(val).ok()?);
                    }
                    "--sig" => set_exclusive_path(&mut sig, &sig_dir, &bundle, val)?,
                    "--sig-dir" => set_exclusive_path(&mut sig_dir, &sig, &bundle, val)?,
                    "--bundle" => set_exclusive_path(&mut bundle, &sig, &sig_dir, val)?,
                    "--digest" => set_once_parsed(&mut digest, val, |v| parse_digest(v).ok())?,
                    "--profile" => set_once_parsed(&mut profile, val, parse_profile_arg)?,
                    "--name" => set_once_string(&mut name, val)?,
                    "--repo" => set_once_string(&mut repo, val)?,
                    "--revision" => set_once_string(&mut revision, val)?,
                    "--tag" => set_once_string(&mut tag, val)?,
                    "--run" => set_once_string(&mut run, val)?,
                    _ => return None,
                }
            }
            _ => files.push(PathBuf::from(non_flag_value(arg)?)),
        }
    }

    let has_anchor = !keys.is_empty()
        || !key_files.is_empty()
        || oidc_repo.is_some()
        || oidc_issuer.is_some()
        || oidc_subject.is_some();
    if files.is_empty() || !has_anchor {
        return None;
    }

    Some(FastPath::Verify {
        mode: globals.output_mode(resolve),
        args: Box::new(VerifyArgs {
            files,
            keys,
            key_files,
            oidc_issuer,
            oidc_repo,
            oidc_subject,
            oidc_jwks,
            oidc_attestation,
            offline,
            ca_bundle,
            tlog_proof,
            tlog_key,
            tlog_root,
            tsa_cert,
            revocation_file,
            revocation_authorities,
            sig,
            sig_dir,
            bundle,
            digest,
            profile,
            name,
            repo,
            revision,
            tag,
            run,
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
    let mut signer_backend: Option<SignerBackendArg> = None;
    let mut key_uri: Option<String> = None;
    let mut ca_bundle: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;
    let mut pins: Vec<KeyIdArg> = Vec::new();
    let mut pins_file: Option<PathBuf> = None;
    let mut revocation_file: Option<PathBuf> = None;
    let mut revocation_authorities: Vec<KeyIdArg> = Vec::new();
    let mut format: Option<GitSignFormat> = None;
    let mut ssh_key: Option<PathBuf> = None;
    let mut pqsig_dir: Option<PathBuf> = None;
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
            "--" => {
                collect_trailing_files(&mut iter, &mut files)?;
                break;
            }
            "--detach-sign" => set_once_bool(&mut detach_sign)?,
            "--sign" => set_once_bool(&mut sign)?,
            "--armor" => set_once_bool(&mut armor)?,
            "--local-user" => set_once_string(&mut local_user, iter.next()?.to_str()?)?,
            "--verify" => set_once_bool(&mut verify)?,
            "--status-fd" => {
                set_once_parsed(&mut status_fd, iter.next()?.to_str()?, parse_status_fd)?;
            }
            "--keyid-format" => set_once_string(&mut keyid_format, iter.next()?.to_str()?)?,
            "--output" => set_once_path(&mut output, iter.next()?.to_str()?)?,
            "--batch" => set_once_bool(&mut batch)?,
            "--no-tty" => set_once_bool(&mut no_tty)?,
            "--verbose" => set_once_bool(&mut verbose)?,
            "--yes" => set_once_bool(&mut yes)?,
            "--key-file" => set_once_path(&mut key_file, iter.next()?.to_str()?)?,
            "--signer-backend" => {
                set_once_parsed(
                    &mut signer_backend,
                    iter.next()?.to_str()?,
                    parse_signer_backend_arg,
                )?;
            }
            "--key-uri" => set_once_string(&mut key_uri, iter.next()?.to_str()?)?,
            "--ca-bundle" => set_once_path(&mut ca_bundle, iter.next()?.to_str()?)?,
            "--profile" => {
                set_once_parsed(&mut profile, iter.next()?.to_str()?, parse_profile_arg)?;
            }
            "--pin" => pins.push(parse_key_id(iter.next()?.to_str()?).ok()?),
            "--pins-file" => set_once_path(&mut pins_file, iter.next()?.to_str()?)?,
            "--revocation-file" => set_once_path(&mut revocation_file, iter.next()?.to_str()?)?,
            "--revocation-authority" => {
                revocation_authorities.push(parse_key_id(iter.next()?.to_str()?).ok()?);
            }
            "--format" => {
                set_once_parsed(&mut format, iter.next()?.to_str()?, parse_git_sign_format)?;
            }
            "--ssh-key" => set_once_path(&mut ssh_key, iter.next()?.to_str()?)?,
            "--pqsig-dir" => set_once_path(&mut pqsig_dir, iter.next()?.to_str()?)?,
            _ if arg.starts_with("--") => {
                let (flag, val) = arg.split_once('=')?;
                match flag {
                    "--local-user" => set_once_string(&mut local_user, val)?,
                    "--status-fd" => set_once_parsed(&mut status_fd, val, parse_status_fd)?,
                    "--keyid-format" => set_once_string(&mut keyid_format, val)?,
                    "--output" => set_once_path(&mut output, val)?,
                    "--key-file" => set_once_path(&mut key_file, val)?,
                    "--signer-backend" => {
                        set_once_parsed(&mut signer_backend, val, parse_signer_backend_arg)?;
                    }
                    "--key-uri" => set_once_string(&mut key_uri, val)?,
                    "--ca-bundle" => set_once_path(&mut ca_bundle, val)?,
                    "--profile" => set_once_parsed(&mut profile, val, parse_profile_arg)?,
                    "--pin" => pins.push(parse_key_id(val).ok()?),
                    "--pins-file" => set_once_path(&mut pins_file, val)?,
                    "--revocation-file" => set_once_path(&mut revocation_file, val)?,
                    "--revocation-authority" => {
                        revocation_authorities.push(parse_key_id(val).ok()?);
                    }
                    "--format" => set_once_parsed(&mut format, val, parse_git_sign_format)?,
                    "--ssh-key" => set_once_path(&mut ssh_key, val)?,
                    "--pqsig-dir" => set_once_path(&mut pqsig_dir, val)?,
                    _ => return None,
                }
            }
            _ => {
                if let Some(short_cluster) = arg.strip_prefix('-') {
                    for (offset, ch) in short_cluster.char_indices() {
                        match ch {
                            'b' => set_once_bool(&mut detach_sign)?,
                            's' => set_once_bool(&mut sign)?,
                            'a' => set_once_bool(&mut armor)?,
                            'v' => set_once_bool(&mut verbose)?,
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
            signer_backend,
            key_uri,
            ca_bundle,
            profile,
            pins,
            pins_file,
            revocation_file,
            revocation_authorities,
            format,
            ssh_key,
            pqsig_dir,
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
