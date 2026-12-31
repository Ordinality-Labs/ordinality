//! `sign`: writes one Signature_File per input (Requirement 8). Task 5.3.
//!
//! 1. Choose the key, then check that every input is a regular file
//!    (Requirement 5.6).
//! 2. Compute every output path and refuse, before writing anything, if one
//!    exists without `--force` or two outputs collide (Requirement 8.4).
//! 3. Per file: digest, Claims, sign, write to a `create_new` temporary file
//!    in the output directory, `sync_all`, verify the written bytes against
//!    the artifact with the signing Key_ID as the only pin (Requirement 8.6),
//!    then move into place (Requirement 8.5): with a hard link without
//!    `--force`, so a file that appeared after step 2 is never replaced, and
//!    with `rename` with `--force`. The output directory is then flushed.
//!    A failure before the move means publication did not occur; a move or
//!    link error means no new publication; a directory-flush error after a
//!    successful move or link is [`ToolError::PublicationUncertain`]. Other
//!    failures remove the temporary file, so no partial or unverified `.pqsig`
//!    is left. Windows has no portable directory fsync, so durability there
//!    remains the platform's best effort.
//! 4. Print one block per file and, with `--tag`, the upload command
//!    (Requirements 8.7, 8.9). On a failure, stop and list what was signed
//!    and what was not (Requirement 8.8).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Seek, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use pqvcs_kernel::artifact::{verify_artifact, ArtifactDigest, ParsedVerifyKey, SignatureFile};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_keystore::SignerBackend;

use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::keys::{
    create_temp, profile_name, select_key_with_env_and_mode, select_signer_with_env_and_mode,
    sync_dir, ProfileArg, SelectedKey, SelectedSigner, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::{open_regular_file, read_signature_regular_file};
pub(crate) use crate::sign_plan::name_bytes;
#[cfg(test)]
use crate::sign_plan::plan;
use crate::sign_plan::{
    build_claims, inspect_sign_inputs, io_error, plan_with_symlinks, report_batch_failure,
    shell_quote, verify_options,
};
use crate::tlog::TlogSubmissionContext;

mod bundle;
mod staging;
mod sync;
mod tlog_batch;

use self::staging::{cleanup_remaining_staged, cleanup_staged_items, place_staged, stage_batch};
use self::tlog_batch::{
    publish_tlog_outcomes, resolve_tlog_url, submit_and_publish_tlog_batch, TlogItem, TlogPipeline,
    TlogPublishTarget,
};

/// The Signature_File suffix (Requirement 7.3).
pub const SIGNATURE_SUFFIX: &str = ".pqsig";

/// A `--hash` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HashArg {
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl From<HashArg> for HashAlgorithm {
    fn from(h: HashArg) -> Self {
        match h {
            HashArg::Sha384 => HashAlgorithm::Sha384,
            HashArg::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

/// Flags for `pqvcs-sign sign`.
#[derive(Debug, PartialEq, Eq, Args)]
pub struct SignArgs {
    /// The files to sign.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// Write the .pqsig files here instead of next to each file.
    #[arg(long, value_name = "D")]
    pub out_dir: Option<PathBuf>,
    /// The artifact digest's hash algorithm.
    #[arg(long, value_enum, value_name = "ALG", default_value = "sha384")]
    pub hash: HashArg,
    /// The artifact name to sign, instead of the file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// Source repository claim.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// Source revision claim.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// Release tag claim.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// CI run claim.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
    /// Replace existing .pqsig files.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json (or set PQVCS_TLOG_URL; requires `--features https-transport`).
    #[arg(long = "tlog-url", value_name = "URL")]
    pub tlog_url: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars.
    #[arg(long)]
    pub bundle: bool,
    /// Optional OIDC attestation JSON file to embed when `--bundle` is set.
    #[arg(long = "oidc-attestation", value_name = "PATH", requires = "bundle")]
    pub oidc_attestation: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed when `--bundle` is set.
    #[arg(long = "revocation-file", value_name = "PATH", requires = "bundle")]
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set.
    #[arg(long = "timestamp-token", value_name = "PATH", requires = "bundle")]
    pub timestamp_token: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// One input and where its Signature_File goes.
pub(crate) struct Plan<'a> {
    pub(crate) input: &'a Path,
    /// The artifact name to sign.
    pub(crate) name: Vec<u8>,
    /// The output directory.
    pub(crate) dir: PathBuf,
    /// `<dir>/<file name>.pqsig`.
    pub(crate) out: PathBuf,
}

/// A planned signing item together with its canonical output directory for
/// deduplicated directory synchronization in multi-file batches.
pub(crate) struct BatchPlan<'a> {
    pub(crate) plan: Plan<'a>,
    pub(crate) canonical_dir: PathBuf,
    pub(crate) size: u64,
}

/// `pqvcs-sign sign`: signs each file (Requirement 8).
pub fn sign(args: &SignArgs) -> Result<(), ToolError> {
    sign_with_mode(args, OutputMode::HUMAN)
}

/// Like [`sign`], formatting output according to `mode`.
pub fn sign_with_mode(args: &SignArgs, mode: OutputMode) -> Result<(), ToolError> {
    sign_with_signer_env_and_mode(args, |name| std::env::var_os(name), mode).map(|_| ())
}

/// Like [`sign`], selecting any pluggable [`SignerBackend`] via `env` and
/// returning [`SelectedSigner`].
pub(crate) fn sign_with_signer_env_and_mode(
    args: &SignArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedSigner, ToolError> {
    if args.name.is_some() && args.files.len() != 1 {
        clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "--name can be used only with one file\n",
        )
        .exit();
    }
    let tlog_url = resolve_tlog_url(args, &env)?;
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )?;
    sign_with_backend(selected.signer.as_ref(), args, tlog_url.as_deref(), mode)?;
    Ok(selected)
}

/// Like [`sign`], but reads environment variables from `env` and returns the
/// selected software key so existing tests can run in-process.
pub fn sign_with_env(
    args: &SignArgs,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<SelectedKey, ToolError> {
    sign_with_env_and_mode(args, env, OutputMode::HUMAN)
}

/// Like [`sign_with_env`], formatting output according to `mode`.
pub fn sign_with_env_and_mode(
    args: &SignArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    if args.name.is_some() && args.files.len() != 1 {
        clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "--name can be used only with one file\n",
        )
        .exit();
    }
    let tlog_url = resolve_tlog_url(args, &env)?;
    let selected = select_key_with_env_and_mode(
        args.key_file.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )?;
    sign_with_backend(&selected.pair, args, tlog_url.as_deref(), mode)?;
    Ok(selected)
}

fn sign_with_backend(
    key: &dyn SignerBackend,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let mut inspected = inspect_sign_inputs(&args.files)?;
    let plans = plan_with_symlinks(args, &inspected.sizes, &inspected.is_symlink)?;
    if args.bundle {
        return self::bundle::sign_bundles(
            &plans,
            inspected.single_file,
            key,
            args,
            tlog_url,
            mode,
        );
    }

    let mut signed: Vec<&Path> = Vec::new();
    let mut signatures: Vec<&Path> = Vec::new();
    let mut tlog_items: Vec<TlogItem<'_>> = Vec::new();
    let mut json_files: Vec<SignedJsonEntry<'_>> = Vec::new();
    // A closed standard output stops the printing, never the signing.
    let mut out = BatchOut::default();
    let key_id_hex = hex::encode(key.key_id().as_bytes());
    let retain_sig_bytes = tlog_url.is_some();
    if plans.len() <= 1 {
        let mut uncertain: Vec<&Path> = Vec::new();
        for (i, bp) in plans.iter().enumerate() {
            let p = &bp.plan;
            match sign_one_with_bytes(p, inspected.single_file.take(), key, args, retain_sig_bytes)
            {
                Ok((digest, sig_bytes)) => {
                    emit_signed(mode, &mut out, &mut json_files, p, &digest, &key_id_hex);
                    signed.push(p.input);
                    signatures.push(&p.out);
                    if let Some(bytes) = sig_bytes {
                        tlog_items.push(TlogItem {
                            sig_path: &p.out,
                            dir: &p.dir,
                            canonical_dir: &bp.canonical_dir,
                            sig_bytes: bytes,
                        });
                    }
                }
                Err(e) => {
                    let not_signed: Vec<&Path> =
                        if matches!(e, ToolError::PublicationUncertain { .. }) {
                            uncertain.push(p.input);
                            plans
                                .get(i.saturating_add(1)..)
                                .unwrap_or_default()
                                .iter()
                                .map(|bp| bp.plan.input)
                                .collect()
                        } else {
                            plans
                                .get(i..)
                                .unwrap_or_default()
                                .iter()
                                .map(|bp| bp.plan.input)
                                .collect()
                        };
                    return Err(report_batch_failure(
                        mode,
                        p.input,
                        e,
                        &signed,
                        &uncertain,
                        &not_signed,
                    ));
                }
            }
        }
        if let Some(url) = tlog_url {
            submit_and_publish_tlog_batch(
                url,
                &tlog_items,
                args.ca_bundle.as_deref(),
                mode,
                &mut out,
            )?;
        }
    } else {
        sign_batch(
            &plans,
            key,
            args,
            tlog_url,
            mode,
            &key_id_hex,
            &mut out,
            &mut signed,
            &mut signatures,
            &mut json_files,
        )?;
    }

    let upload_command = args.tag.as_ref().map(|tag| {
        let mut command = String::from("gh release upload -- ");
        command.push_str(&shell_quote(tag));
        for sig in &signatures {
            command.push(' ');
            command.push_str(&shell_quote(&sig.to_string_lossy()));
        }
        command
    });
    match mode.format() {
        OutputFormat::Human => {
            if let Some(command) = &upload_command {
                let style = mode.stdout_style();
                out.line(format_args!(
                    "{}\n  {command}",
                    style.dim("Attach the signatures to the release with:")
                ));
            }
            out.finish()?;
        }
        OutputFormat::Quiet => {}
        OutputFormat::Json => {
            let alg = escape(key.alg().id());
            let backend = key.kind().as_str();
            json::write_success_stream("sign", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("profile", profile_name(key.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("backend", backend);
                    obj.field_array("files", |arr| {
                        for entry in &json_files {
                            let file_str = entry.input.display().to_string();
                            let sig_str = entry.out.display().to_string();
                            arr.object(|item| {
                                item.field_str("file", &file_str);
                                item.field_str("signature", &sig_str);
                                item.field_str("digest", &entry.digest);
                            });
                        }
                    });
                    obj.field_opt_str("upload_command", upload_command.as_deref());
                });
            })?;
        }
    }
    Ok(())
}

struct SignedJsonEntry<'a> {
    input: &'a Path,
    out: &'a Path,
    digest: String,
}

fn emit_signed<'a>(
    mode: OutputMode,
    out: &mut BatchOut,
    json_files: &mut Vec<SignedJsonEntry<'a>>,
    p: &'a Plan<'a>,
    digest: &str,
    key_id_hex: &str,
) {
    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            out.line(format_args!("{} {}", style.ok("signed"), p.input.display()));
            out.line(format_args!("  {} {digest}", style.label("digest")));
            out.line(format_args!(
                "  {} {}",
                style.label("key"),
                style.key_id(key_id_hex)
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("signature"),
                p.out.display()
            ));
        }
        OutputFormat::Json => {
            json_files.push(SignedJsonEntry {
                input: p.input,
                out: p.out.as_path(),
                digest: digest.to_owned(),
            });
        }
        OutputFormat::Quiet => {}
    }
}

/// Parallel staging (optionally pipelined with transparency log HTTP submission)
/// followed by sequential ordered publication and deduplicated directory
/// synchronization on the main thread.
#[allow(clippy::too_many_arguments)]
fn sign_batch<'a>(
    plans: &'a [BatchPlan<'a>],
    key: &dyn SignerBackend,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
    key_id_hex: &str,
    out: &mut BatchOut,
    signed: &mut Vec<&'a Path>,
    signatures: &mut Vec<&'a Path>,
    json_files: &mut Vec<SignedJsonEntry<'a>>,
) -> Result<(), ToolError> {
    let parsed_key = ParsedVerifyKey::from_public_key(key.public_key());
    let tlog_ctx = tlog_url.map(|_| TlogSubmissionContext::default());
    let tlog_pipeline = tlog_url
        .zip(tlog_ctx.as_ref())
        .map(|(url, ctx)| TlogPipeline {
            url,
            ca_bundle: args.ca_bundle.as_deref(),
            ctx,
        });
    let defer_file_sync = sync::use_linux_syncfs(plans.len());
    let (staged, tlog_outcomes) = stage_batch(
        plans,
        key,
        &parsed_key,
        args,
        tlog_pipeline,
        defer_file_sync,
    );

    struct PublishedItem<'a> {
        plan: &'a Plan<'a>,
        digest: String,
        dir_group: usize,
    }
    struct DirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_input: &'a Path,
        first_out: &'a Path,
    }

    // Identify the prefix of valid staged items before any placement call,
    // cleaning up any staged temp files after the first staging failure.
    let mut valid_prefix = Vec::with_capacity(plans.len());
    let mut failed_at: Option<(usize, ToolError)> = None;
    let mut iter = plans.iter().enumerate().zip(staged);
    while let Some(((i, bp), stage_result)) = iter.next() {
        match stage_result {
            Ok(item) => valid_prefix.push((i, bp, item)),
            Err(e) => {
                cleanup_remaining_staged(iter);
                failed_at = Some((i, e));
                break;
            }
        }
    }

    // Phase 1: when per-file sync_all was deferred for Linux batch syncfs,
    // flush all unique mounts (falling back to bounded-parallel sync_all on
    // ENOSYS/EPERM) before placing any staged .pqsig into its final path.
    let mut syncfs_supported = defer_file_sync;
    if defer_file_sync && !valid_prefix.is_empty() {
        let phase1_items: Vec<(&Path, &Path)> = valid_prefix
            .iter()
            .map(|(_, bp, item)| (bp.plan.dir.as_path(), item.tmp.as_path()))
            .collect();
        match sync::sync_staged_files_phase1(&phase1_items, true) {
            Ok(used_syncfs) => {
                syncfs_supported = used_syncfs;
            }
            Err((failed_pos, path, source)) => {
                let failed_input = valid_prefix
                    .get(failed_pos)
                    .or_else(|| valid_prefix.first())
                    .map(|(_, bp, _)| bp.plan.input)
                    .unwrap_or_else(|| Path::new(""));
                cleanup_staged_items(valid_prefix.into_iter().map(|(_, _, item)| item));
                let not_signed: Vec<&Path> = plans.iter().map(|bp| bp.plan.input).collect();
                return Err(report_batch_failure(
                    mode,
                    failed_input,
                    io_error(&path, source),
                    signed,
                    &[],
                    &not_signed,
                ));
            }
        }
    }

    let mut published: Vec<PublishedItem<'a>> = Vec::with_capacity(valid_prefix.len());
    let mut dir_groups: Vec<DirGroup<'a>> = Vec::new();
    let mut prefix_iter = valid_prefix.into_iter();
    while let Some((i, bp, staged_item)) = prefix_iter.next() {
        if let Err(e) = place_staged(&bp.plan, args.force, &staged_item.tmp) {
            cleanup_staged_items(prefix_iter.map(|(_, _, item)| item));
            failed_at = Some((i, e));
            break;
        }
        let dir_group = match dir_groups
            .iter()
            .position(|g| g.canonical_dir == bp.canonical_dir.as_path())
        {
            Some(idx) => idx,
            None => {
                let idx = dir_groups.len();
                dir_groups.push(DirGroup {
                    canonical_dir: bp.canonical_dir.as_path(),
                    dir: bp.plan.dir.as_path(),
                    first_input: bp.plan.input,
                    first_out: bp.plan.out.as_path(),
                });
                idx
            }
        };
        published.push(PublishedItem {
            plan: &bp.plan,
            digest: staged_item.digest,
            dir_group,
        });
    }

    // Phase 2: check thread-local directory-sync test hooks on the main thread
    // first, then flush remaining unique mounts with syncfs(2) or bounded-parallel
    // sync_dir fallback.
    let dir_paths: Vec<&Path> = dir_groups.iter().map(|g| g.dir).collect();
    let try_phase2_syncfs = syncfs_supported && sync::use_linux_syncfs(published.len());
    let dir_errors = sync::sync_published_dirs_phase2(&dir_paths, try_phase2_syncfs);

    let mut dir_synced: Vec<bool> = Vec::with_capacity(dir_groups.len());
    let mut first_sync_err: Option<(&'a Path, ToolError)> = None;
    for (group, err) in dir_groups.iter().zip(dir_errors) {
        match err {
            None => dir_synced.push(true),
            Some(source) => {
                dir_synced.push(false);
                if first_sync_err.is_none() {
                    first_sync_err = Some((
                        group.first_input,
                        ToolError::PublicationUncertain {
                            path: group.first_out.to_path_buf(),
                            source,
                        },
                    ));
                }
            }
        }
    }

    let mut uncertain: Vec<&'a Path> = Vec::new();
    for item in published {
        if dir_synced.get(item.dir_group).copied().unwrap_or(false) {
            emit_signed(mode, out, json_files, item.plan, &item.digest, key_id_hex);
            signed.push(item.plan.input);
            signatures.push(&item.plan.out);
        } else {
            uncertain.push(item.plan.input);
        }
    }

    if let Some((i, e)) = failed_at {
        let failed_input = plans
            .get(i)
            .map(|bp| bp.plan.input)
            .unwrap_or_else(|| Path::new(""));
        let not_signed: Vec<&Path> = plans
            .get(i..)
            .unwrap_or_default()
            .iter()
            .map(|bp| bp.plan.input)
            .collect();
        return Err(report_batch_failure(
            mode,
            failed_input,
            e,
            signed,
            &uncertain,
            &not_signed,
        ));
    }

    if let Some((failed_input, e)) = first_sync_err {
        return Err(report_batch_failure(
            mode,
            failed_input,
            e,
            signed,
            &uncertain,
            &[],
        ));
    }

    if let Some(outcomes) = tlog_outcomes {
        publish_tlog_outcomes(
            plans.iter().map(|bp| TlogPublishTarget {
                sig_path: &bp.plan.out,
                dir: &bp.plan.dir,
                canonical_dir: &bp.canonical_dir,
            }),
            outcomes,
            mode,
            out,
        )?;
    }

    Ok(())
}

/// Signs one input; returns its rendered Artifact_Digest.
#[cfg(test)]
fn sign_one(p: &Plan<'_>, key: &dyn SignerBackend, args: &SignArgs) -> Result<String, ToolError> {
    sign_one_with_bytes(p, None, key, args, false).map(|(digest, _)| digest)
}

/// Signs one input; returns its rendered Artifact_Digest and, when
/// `retain_sig_bytes` is true, the verified `.pqsig` bytes as written to disk.
fn sign_one_with_bytes(
    p: &Plan<'_>,
    preopened_input: Option<File>,
    key: &dyn SignerBackend,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Result<(String, Option<Vec<u8>>), ToolError> {
    let mut input_file = match preopened_input {
        Some(file) => file,
        None => open_regular_file(p.input)?,
    };
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
            .map_err(|source| io_error(p.input, source))?;
    let rendered = digest.render();

    let claims = build_claims(p, args);
    let bytes = SignatureFile::sign_with(key.public_key(), digest, length, claims, |msg| {
        key.sign(msg)
    })?
    .encode()?;

    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    // Only a file this call created is ever removed by `write_and_place`.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    let result = write_and_place(
        p,
        key,
        args,
        &bytes,
        &tmp,
        file,
        &mut input_file,
        retain_sig_bytes,
    );
    result.map(|retained| (rendered, retained))
}

struct TempFileGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// Writes `bytes` to `file`, the new temporary file `tmp`, verifies them,
/// and moves them to `p.out`.
#[allow(clippy::too_many_arguments)]
fn write_and_place(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
    retain_sig_bytes: bool,
) -> Result<Option<Vec<u8>>, ToolError> {
    let mut tmp_guard = TempFileGuard {
        path: tmp,
        armed: true,
    };
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk (Requirement 8.6).
    let written = read_signature_regular_file(tmp)?;
    let pins = [key.key_id()];
    let opts = verify_options(p, args, &pins);
    input.rewind().map_err(|source| io_error(p.input, source))?;
    verify_artifact(&written, &mut BufReader::new(input), &opts)?;

    if args.force {
        pqvcs_kernel::atomic_rename::rename_with_retry(tmp, &p.out)
            .map_err(|source| io_error(&p.out, source))?;
        // Rename atomically moved `tmp` to `p.out`; avoid a guaranteed ENOENT unlink.
        tmp_guard.armed = false;
    } else {
        match fs::hard_link(tmp, &p.out) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
                tmp_guard.armed = false;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(ToolError::OutputExists(p.out.clone()))
            }
            // shortcut: any other link failure after creating a file in the
            // same directory is taken as "no hard links here"; add a
            // reservation-file path if users hit it on real release dirs.
            Err(_) => return Err(ToolError::NoHardLinks(p.out.clone())),
        }
    }
    sync_dir_for_publish(&p.dir).map_err(|source| ToolError::PublicationUncertain {
        path: p.out.clone(),
        source,
    })?;
    Ok(if retain_sig_bytes {
        Some(written)
    } else {
        None
    })
}

#[cfg(not(test))]
fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    sync_dir(dir)
}

#[cfg(test)]
fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(fault) = backend_tests::take_dir_sync_fault(dir) {
        return match fault {
            backend_tests::DirSyncFault::Open => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            )),
            backend_tests::DirSyncFault::Flush => {
                Err(io::Error::other("injected directory flush failure"))
            }
        };
    }
    sync_dir(dir)
}

#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod bundle_batch_tests;
