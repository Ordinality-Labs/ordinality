//! Fast-path argument matching for common `pqvcs-sign sign` invocations,
//! bypassing `clap` command construction completely.

use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_sign_cli_schema::SignerBackendArg;

use super::fast_path::{
    collect_trailing_files, next_non_flag_value, non_flag_value, parse_profile_arg,
    parse_signer_backend_arg, FastPath, GlobalFlagStep, GlobalFlags, MAX_SIGN_FAST_PATH_ARGS,
};
use super::ColorChoice;
use crate::keys::ProfileArg;
use crate::output::OutputMode;
use crate::sign::{HashArg, SignArgs};

fn parse_hash_arg(val: &str) -> Option<HashArg> {
    match val {
        "sha384" => Some(HashArg::Sha384),
        "sha512" => Some(HashArg::Sha512),
        _ => None,
    }
}

fn set_opt_path(slot: &mut Option<PathBuf>, val: &str) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(PathBuf::from(non_flag_value(val)?));
    Some(())
}

fn set_opt_str(slot: &mut Option<String>, val: &str) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(non_flag_value(val)?.to_owned());
    Some(())
}

pub(super) fn match_sign_rest(
    total_len: usize,
    mut globals: GlobalFlags,
    mut iter: std::slice::Iter<'_, OsString>,
    resolve: impl FnOnce(bool, bool, ColorChoice) -> OutputMode,
) -> Option<FastPath> {
    if total_len > MAX_SIGN_FAST_PATH_ARGS {
        return None;
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let mut out_dir: Option<PathBuf> = None;
    let mut hash: Option<HashArg> = None;
    let mut name: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut revision: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut run: Option<String> = None;
    let mut force = false;
    let mut key_file: Option<PathBuf> = None;
    let mut signer_backend: Option<SignerBackendArg> = None;
    let mut key_uri: Option<String> = None;
    let mut tlog_url: Option<String> = None;
    let mut ca_bundle: Option<PathBuf> = None;
    let mut bundle = false;
    let mut oidc_attestation: Option<PathBuf> = None;
    let mut revocation_file: Option<PathBuf> = None;
    let mut timestamp_token: Option<PathBuf> = None;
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
                collect_trailing_files(&mut iter, &mut files)?;
                break;
            }
            "-f" | "--force" => {
                if force {
                    return None;
                }
                force = true;
            }
            "--bundle" => {
                if bundle {
                    return None;
                }
                bundle = true;
            }
            "--key-file" => set_opt_path(&mut key_file, next_non_flag_value(&mut iter)?)?,
            "--signer-backend" => {
                if signer_backend.is_some() {
                    return None;
                }
                signer_backend = Some(parse_signer_backend_arg(iter.next()?.to_str()?)?);
            }
            "--key-uri" => set_opt_str(&mut key_uri, next_non_flag_value(&mut iter)?)?,
            "--out-dir" => set_opt_path(&mut out_dir, next_non_flag_value(&mut iter)?)?,
            "--ca-bundle" => set_opt_path(&mut ca_bundle, next_non_flag_value(&mut iter)?)?,
            "--oidc-attestation" => {
                set_opt_path(&mut oidc_attestation, next_non_flag_value(&mut iter)?)?
            }
            "--revocation-file" => {
                set_opt_path(&mut revocation_file, next_non_flag_value(&mut iter)?)?
            }
            "--timestamp-token" => {
                set_opt_path(&mut timestamp_token, next_non_flag_value(&mut iter)?)?
            }
            "--name" => set_opt_str(&mut name, next_non_flag_value(&mut iter)?)?,
            "--repo" => set_opt_str(&mut repo, next_non_flag_value(&mut iter)?)?,
            "--revision" => set_opt_str(&mut revision, next_non_flag_value(&mut iter)?)?,
            "--tag" => set_opt_str(&mut tag, next_non_flag_value(&mut iter)?)?,
            "--run" => set_opt_str(&mut run, next_non_flag_value(&mut iter)?)?,
            "--tlog-url" => set_opt_str(&mut tlog_url, next_non_flag_value(&mut iter)?)?,
            "--hash" => {
                if hash.is_some() {
                    return None;
                }
                hash = Some(parse_hash_arg(iter.next()?.to_str()?)?);
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                profile = Some(parse_profile_arg(iter.next()?.to_str()?)?);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--key-file=") {
                    set_opt_path(&mut key_file, val)?;
                } else if let Some(val) = arg.strip_prefix("--signer-backend=") {
                    if signer_backend.is_some() {
                        return None;
                    }
                    signer_backend = Some(parse_signer_backend_arg(val)?);
                } else if let Some(val) = arg.strip_prefix("--key-uri=") {
                    set_opt_str(&mut key_uri, val)?;
                } else if let Some(val) = arg.strip_prefix("--out-dir=") {
                    set_opt_path(&mut out_dir, val)?;
                } else if let Some(val) = arg.strip_prefix("--ca-bundle=") {
                    set_opt_path(&mut ca_bundle, val)?;
                } else if let Some(val) = arg.strip_prefix("--oidc-attestation=") {
                    set_opt_path(&mut oidc_attestation, val)?;
                } else if let Some(val) = arg.strip_prefix("--revocation-file=") {
                    set_opt_path(&mut revocation_file, val)?;
                } else if let Some(val) = arg.strip_prefix("--timestamp-token=") {
                    set_opt_path(&mut timestamp_token, val)?;
                } else if let Some(val) = arg.strip_prefix("--name=") {
                    set_opt_str(&mut name, val)?;
                } else if let Some(val) = arg.strip_prefix("--repo=") {
                    set_opt_str(&mut repo, val)?;
                } else if let Some(val) = arg.strip_prefix("--revision=") {
                    set_opt_str(&mut revision, val)?;
                } else if let Some(val) = arg.strip_prefix("--tag=") {
                    set_opt_str(&mut tag, val)?;
                } else if let Some(val) = arg.strip_prefix("--run=") {
                    set_opt_str(&mut run, val)?;
                } else if let Some(val) = arg.strip_prefix("--tlog-url=") {
                    set_opt_str(&mut tlog_url, val)?;
                } else if let Some(val) = arg.strip_prefix("--hash=") {
                    if hash.is_some() {
                        return None;
                    }
                    hash = Some(parse_hash_arg(val)?);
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

    if files.is_empty() {
        return None;
    }
    if name.is_some() && files.len() != 1 {
        return None;
    }
    if !bundle
        && (oidc_attestation.is_some() || revocation_file.is_some() || timestamp_token.is_some())
    {
        return None;
    }

    Some(FastPath::Sign {
        mode: globals.output_mode(resolve),
        args: Box::new(SignArgs {
            files,
            out_dir,
            hash: hash.unwrap_or(HashArg::Sha384),
            name,
            repo,
            revision,
            tag,
            run,
            force,
            key_file,
            signer_backend,
            key_uri,
            tlog_url,
            ca_bundle,
            bundle,
            oidc_attestation,
            revocation_file,
            timestamp_token,
            profile,
        }),
    })
}
