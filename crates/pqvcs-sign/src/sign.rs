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
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::{Args, ValueEnum};
use pqvcs_kernel::artifact::{
    verify_artifact, verify_artifact_with_parsed_key, ArtifactDigest, ParsedVerifyKey,
    SignatureFile, VerifyScratch,
};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::{ArtifactError, SigError};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_keystore::SignerBackend;

use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::keys::{
    create_temp, profile_name, select_key_with_env_and_mode, select_signer_with_env_and_mode,
    sync_dir, ProfileArg, SelectedKey, SelectedSigner, SignerBackendArg,
};
use crate::output::{BatchOut, OutputMode};
use crate::regular_file::{open_regular_file, read_signature_regular_file};
pub(crate) use crate::sign_plan::name_bytes;
use crate::sign_plan::{build_claims, io_error, plan, report_partial, shell_quote, verify_options};
use crate::tlog::{
    default_tlog_proof_path, submit_statement_to_tlog, write_tlog_proof_atomic_nosync,
    VerifiedTlogProof, TLOG_URL_VAR,
};
use crate::verify::lpt_order;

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
#[derive(Debug, Args)]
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
    /// Select a signer backend (`software`, Unix-only `os-keychain`, external-helper `pkcs11`, or external-helper/HTTPS-proxy `cloud-kms`).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND")]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for an external signer bridge or Unix-only keychain (`keychain://...`, `pkcs11:...`, `kms://...`).
    #[arg(long = "key-uri", value_name = "URI")]
    pub key_uri: Option<String>,
    /// Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json.
    #[arg(long = "tlog-url", value_name = "URL")]
    pub tlog_url: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints.
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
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

/// A signed and verified temporary `.pqsig` file ready to be linked or renamed
/// into its final output path.
struct StagedSignature {
    tmp: PathBuf,
    digest: String,
    sig_bytes: Option<Vec<u8>>,
}

/// Verified `.pqsig` payload retained in memory for transparency log submission.
struct TlogItem<'a> {
    sig_path: &'a Path,
    dir: &'a Path,
    canonical_dir: &'a Path,
    sig_bytes: Vec<u8>,
}

/// `pqvcs-sign sign`: signs each file (Requirement 8).
pub fn sign(args: &SignArgs) -> Result<(), ToolError> {
    sign_with_mode(args, OutputMode::Human)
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
    sign_with_env_and_mode(args, env, OutputMode::Human)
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

fn resolve_tlog_url(
    args: &SignArgs,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<String>, ToolError> {
    if let Some(url) = &args.tlog_url {
        return Ok(Some(url.clone()));
    }
    match env(TLOG_URL_VAR).filter(|v| !v.is_empty()) {
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| ToolError::TlogVerification(format!("{TLOG_URL_VAR} is not valid UTF-8"))),
        None => Ok(None),
    }
}

fn sign_with_backend(
    key: &dyn SignerBackend,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let mut input_sizes: Vec<u64> = Vec::with_capacity(args.files.len());
    for input in &args.files {
        let meta = fs::metadata(input).map_err(|source| io_error(input, source))?;
        if !meta.is_file() {
            return Err(ToolError::NotRegularFile(input.clone()));
        }
        input_sizes.push(meta.len());
    }
    let plans = plan(args, &input_sizes)?;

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
            match sign_one_with_bytes(p, key, args, retain_sig_bytes) {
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
    } else {
        sign_batch(
            &plans,
            key,
            args,
            retain_sig_bytes,
            mode,
            &key_id_hex,
            &mut out,
            &mut signed,
            &mut signatures,
            &mut tlog_items,
            &mut json_files,
        )?;
    }

    if let Some(url) = tlog_url {
        submit_and_publish_tlog_batch(url, &tlog_items, args.ca_bundle.as_deref(), mode, &mut out)?;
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
    match mode {
        OutputMode::Human => {
            if let Some(command) = &upload_command {
                out.line(format_args!(
                    "Attach the signatures to the release with:\n  {command}"
                ));
            }
            out.finish()?;
        }
        OutputMode::Quiet => {}
        OutputMode::Json => {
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
    match mode {
        OutputMode::Human => {
            out.line(format_args!("signed {}", p.input.display()));
            out.line(format_args!("  digest {digest}"));
            out.line(format_args!("  key {key_id_hex}"));
            out.line(format_args!("  signature {}", p.out.display()));
        }
        OutputMode::Json => {
            json_files.push(SignedJsonEntry {
                input: p.input,
                out: p.out.as_path(),
                digest: digest.to_owned(),
            });
        }
        OutputMode::Quiet => {}
    }
}

fn report_batch_failure(
    mode: OutputMode,
    failed: &Path,
    err: ToolError,
    signed: &[&Path],
    uncertain: &[&Path],
    not_signed: &[&Path],
) -> ToolError {
    if mode.is_json() {
        return ToolError::BatchSign {
            failed: failed.to_path_buf(),
            source: Box::new(err),
            signed: signed.iter().map(|p| p.to_path_buf()).collect(),
            uncertain: uncertain.iter().map(|p| p.to_path_buf()).collect(),
            not_signed: not_signed.iter().map(|p| p.to_path_buf()).collect(),
        };
    }
    errln!("pqvcs-sign: could not sign {}", failed.display());
    report_partial(signed, uncertain, not_signed);
    err
}

/// Parallel staging followed by sequential ordered publication and deduplicated
/// directory synchronization on the main thread.
#[allow(clippy::too_many_arguments)]
fn sign_batch<'a>(
    plans: &'a [BatchPlan<'a>],
    key: &dyn SignerBackend,
    args: &SignArgs,
    retain_sig_bytes: bool,
    mode: OutputMode,
    key_id_hex: &str,
    out: &mut BatchOut,
    signed: &mut Vec<&'a Path>,
    signatures: &mut Vec<&'a Path>,
    tlog_items: &mut Vec<TlogItem<'a>>,
    json_files: &mut Vec<SignedJsonEntry<'a>>,
) -> Result<(), ToolError> {
    let parsed_key = ParsedVerifyKey::from_public_key(key.public_key());
    let staged = stage_batch(plans, key, &parsed_key, args, retain_sig_bytes);

    struct PublishedItem<'a> {
        plan: &'a Plan<'a>,
        canonical_dir: &'a Path,
        digest: String,
        sig_bytes: Option<Vec<u8>>,
        dir_group: usize,
    }
    struct DirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_input: &'a Path,
        first_out: &'a Path,
    }

    let mut published: Vec<PublishedItem<'a>> = Vec::with_capacity(plans.len());
    let mut dir_groups: Vec<DirGroup<'a>> = Vec::new();
    let mut failed_at: Option<(usize, ToolError)> = None;

    let mut iter = plans.iter().enumerate().zip(staged);
    while let Some(((i, bp), stage_result)) = iter.next() {
        let staged_item = match stage_result {
            Ok(item) => item,
            Err(e) => {
                cleanup_remaining_staged(iter);
                failed_at = Some((i, e));
                break;
            }
        };
        if let Err(e) = place_staged(&bp.plan, args.force, &staged_item.tmp) {
            cleanup_remaining_staged(iter);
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
            canonical_dir: bp.canonical_dir.as_path(),
            digest: staged_item.digest,
            sig_bytes: staged_item.sig_bytes,
            dir_group,
        });
    }

    // Flush each unique directory that received published files once on the
    // main thread so thread-local directory-sync test hooks fire deterministically.
    let mut dir_synced: Vec<bool> = Vec::with_capacity(dir_groups.len());
    let mut first_sync_err: Option<(&'a Path, ToolError)> = None;
    for group in &dir_groups {
        match sync_dir_for_publish(group.dir) {
            Ok(()) => dir_synced.push(true),
            Err(source) => {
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
            if let Some(bytes) = item.sig_bytes {
                tlog_items.push(TlogItem {
                    sig_path: &item.plan.out,
                    dir: &item.plan.dir,
                    canonical_dir: item.canonical_dir,
                    sig_bytes: bytes,
                });
            }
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

    Ok(())
}

fn cleanup_remaining_staged<'a>(
    iter: impl Iterator<
        Item = (
            (usize, &'a BatchPlan<'a>),
            Result<StagedSignature, ToolError>,
        ),
    >,
) {
    for (_, stage_result) in iter {
        if let Ok(item) = stage_result {
            let _ = fs::remove_file(&item.tmp);
        }
    }
}

/// Maximum concurrent transparency log submission workers.
const MAX_TLOG_WORKERS: usize = 8;

fn submit_one_tlog(
    url: &str,
    item: &TlogItem<'_>,
    ca_bundle: Option<&Path>,
) -> Result<(PathBuf, VerifiedTlogProof), ToolError> {
    let (proof_json, verified) = submit_statement_to_tlog(url, &item.sig_bytes, ca_bundle)?;
    let proof_path = default_tlog_proof_path(item.sig_path);
    write_tlog_proof_atomic_nosync(&proof_path, &proof_json)?;
    Ok((proof_path, verified))
}

fn submit_and_publish_tlog_batch(
    url: &str,
    items: &[TlogItem<'_>],
    ca_bundle: Option<&Path>,
    mode: OutputMode,
    out: &mut BatchOut,
) -> Result<(), ToolError> {
    if items.is_empty() {
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_TLOG_WORKERS)
        .min(items.len())
        .max(1);

    let outcomes: Vec<Result<(PathBuf, VerifiedTlogProof), ToolError>> = if workers <= 1 {
        items
            .iter()
            .map(|item| submit_one_tlog(url, item, ca_bundle))
            .collect()
    } else {
        let next = AtomicUsize::new(0);
        let worker_results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers.saturating_sub(1))
                .map(|_| {
                    let next = &next;
                    scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(item) = items.get(idx) else {
                                break;
                            };
                            local.push((idx, submit_one_tlog(url, item, ca_bundle)));
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(workers);
            let mut local = Vec::new();
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(idx) else {
                    break;
                };
                local.push((idx, submit_one_tlog(url, item, ca_bundle)));
            }
            all.push(local);
            for handle in handles {
                match handle.join() {
                    Ok(res) => all.push(res),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            all
        });
        let mut slots: Vec<Option<Result<(PathBuf, VerifiedTlogProof), ToolError>>> =
            std::iter::repeat_with(|| None).take(items.len()).collect();
        for batch in worker_results {
            for (idx, outcome) in batch {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(outcome);
                }
            }
        }
        slots
            .into_iter()
            .map(|slot| {
                slot.unwrap_or_else(|| {
                    Err(ToolError::TlogVerification(
                        "tlog worker did not produce a result".to_owned(),
                    ))
                })
            })
            .collect()
    };

    struct TlogDirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_proof: PathBuf,
    }

    let mut dir_groups: Vec<TlogDirGroup<'_>> = Vec::new();
    let mut succeeded: Vec<(PathBuf, VerifiedTlogProof)> = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<ToolError> = None;

    for (item, outcome) in items.iter().zip(outcomes) {
        match outcome {
            Ok((proof_path, verified)) => {
                if !dir_groups
                    .iter()
                    .any(|g| g.canonical_dir == item.canonical_dir)
                {
                    dir_groups.push(TlogDirGroup {
                        canonical_dir: item.canonical_dir,
                        dir: item.dir,
                        first_proof: proof_path.clone(),
                    });
                }
                succeeded.push((proof_path, verified));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    // Flush each unique proof output directory once on the main thread.
    let mut first_sync_err: Option<ToolError> = None;
    for group in &dir_groups {
        if let Err(source) = sync_dir_for_publish(group.dir)
            && first_sync_err.is_none()
        {
            first_sync_err = Some(ToolError::PublicationUncertain {
                path: group.first_proof.clone(),
                source,
            });
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    if let Some(err) = first_sync_err {
        return Err(err);
    }

    if mode == OutputMode::Human {
        for (proof_path, verified) in succeeded {
            out.line(format_args!(
                "  tlog {} (index {}, tree_size {})",
                proof_path.display(),
                verified.log_index,
                verified.tree_size
            ));
        }
    }
    Ok(())
}

fn stage_batch(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Vec<Result<StagedSignature, ToolError>> {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(plans.len());
    stage_batch_with_workers(plans, key, parsed_key, args, retain_sig_bytes, workers)
}

fn stage_batch_with_workers(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    retain_sig_bytes: bool,
    workers: usize,
) -> Vec<Result<StagedSignature, ToolError>> {
    if plans.is_empty() {
        return Vec::new();
    }
    let workers = workers.max(1).min(plans.len());
    if workers <= 1 {
        return stage_chunk(plans, key, parsed_key, args, retain_sig_bytes);
    }
    let order = lpt_order(plans.iter().map(|bp| bp.size));
    let next = AtomicUsize::new(0);
    let worker_results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.saturating_sub(1))
            .map(|_| {
                let order = &order;
                let next = &next;
                scope.spawn(move || {
                    stage_worker(plans, order, next, key, parsed_key, args, retain_sig_bytes)
                })
            })
            .collect();
        let mut all = Vec::with_capacity(workers);
        all.push(stage_worker(
            plans,
            &order,
            &next,
            key,
            parsed_key,
            args,
            retain_sig_bytes,
        ));
        for handle in handles {
            match handle.join() {
                Ok(res) => all.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        all
    });
    let mut slots: Vec<Option<Result<StagedSignature, ToolError>>> =
        std::iter::repeat_with(|| None).take(plans.len()).collect();
    for batch in worker_results {
        for (orig_idx, outcome) in batch {
            if let Some(slot) = slots.get_mut(orig_idx) {
                *slot = Some(outcome);
            }
        }
    }
    slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or(Err(ToolError::Verify(ArtifactError::BadSignature(
                SigError::Malformed,
            ))))
        })
        .collect()
}

fn stage_worker(
    plans: &[BatchPlan<'_>],
    order: &[usize],
    next: &AtomicUsize,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Vec<(usize, Result<StagedSignature, ToolError>)> {
    let mut results = Vec::new();
    let mut scratch = match VerifyScratch::new() {
        Ok(s) => s,
        Err(e) => {
            loop {
                let pos = next.fetch_add(1, Ordering::Relaxed);
                let Some(&orig_idx) = order.get(pos) else {
                    break;
                };
                results.push((
                    orig_idx,
                    Err(ToolError::Verify(ArtifactError::BadSignature(e.clone()))),
                ));
            }
            return results;
        }
    };
    loop {
        let pos = next.fetch_add(1, Ordering::Relaxed);
        let Some(&orig_idx) = order.get(pos) else {
            break;
        };
        let Some(bp) = plans.get(orig_idx) else {
            continue;
        };
        results.push((
            orig_idx,
            stage_one(
                &bp.plan,
                key,
                parsed_key,
                &mut scratch,
                args,
                retain_sig_bytes,
            ),
        ));
    }
    results
}

fn stage_chunk(
    chunk: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Vec<Result<StagedSignature, ToolError>> {
    let mut scratch = match VerifyScratch::new() {
        Ok(s) => s,
        Err(e) => {
            return chunk
                .iter()
                .map(|_| Err(ToolError::Verify(ArtifactError::BadSignature(e.clone()))))
                .collect();
        }
    };
    chunk
        .iter()
        .map(|bp| {
            stage_one(
                &bp.plan,
                key,
                parsed_key,
                &mut scratch,
                args,
                retain_sig_bytes,
            )
        })
        .collect()
}

fn stage_one(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Result<StagedSignature, ToolError> {
    let mut input_file = open_regular_file(p.input)?;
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
    // Only a file this call created is ever removed below.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    let sig_bytes = match write_and_verify_staged(
        p,
        key,
        parsed_key,
        scratch,
        args,
        &bytes,
        &tmp,
        file,
        &mut input_file,
        retain_sig_bytes,
    ) {
        Ok(retained) => retained,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    Ok(StagedSignature {
        tmp,
        digest: rendered,
        sig_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_and_verify_staged(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
    retain_sig_bytes: bool,
) -> Result<Option<Vec<u8>>, ToolError> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk against a fresh artifact read
    // (Requirement 8.6), reusing the parsed key and worker scratch state.
    let written = read_signature_regular_file(tmp)?;
    let pins = [key.key_id()];
    let opts = verify_options(p, args, &pins);
    input.rewind().map_err(|source| io_error(p.input, source))?;
    verify_artifact_with_parsed_key(
        &written,
        &mut BufReader::new(input),
        &opts,
        parsed_key,
        scratch,
    )?;
    Ok(if retain_sig_bytes {
        Some(written)
    } else {
        None
    })
}

fn place_staged(p: &Plan<'_>, force: bool, tmp: &Path) -> Result<(), ToolError> {
    if force {
        if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(tmp, &p.out) {
            let _ = fs::remove_file(tmp);
            return Err(io_error(&p.out, source));
        }
        Ok(())
    } else {
        let result = match fs::hard_link(tmp, &p.out) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(ToolError::OutputExists(p.out.clone()))
            }
            // shortcut: any other link failure after creating a file in the
            // same directory is taken as "no hard links here"; add a
            // reservation-file path if users hit it on real release dirs.
            Err(_) => Err(ToolError::NoHardLinks(p.out.clone())),
        };
        // Gone after a hard link or removes what a link failure left.
        let _ = fs::remove_file(tmp);
        result
    }
}

/// Signs one input; returns its rendered Artifact_Digest.
#[cfg(test)]
fn sign_one(p: &Plan<'_>, key: &dyn SignerBackend, args: &SignArgs) -> Result<String, ToolError> {
    sign_one_with_bytes(p, key, args, false).map(|(digest, _)| digest)
}

/// Signs one input; returns its rendered Artifact_Digest and, when
/// `retain_sig_bytes` is true, the verified `.pqsig` bytes as written to disk.
fn sign_one_with_bytes(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    args: &SignArgs,
    retain_sig_bytes: bool,
) -> Result<(String, Option<Vec<u8>>), ToolError> {
    let mut input_file = open_regular_file(p.input)?;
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
    // Only a file this call created is ever removed below.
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
    // Gone after a hard link or a rename; removes what a failure left.
    let _ = fs::remove_file(&tmp);
    result.map(|retained| (rendered, retained))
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
    } else {
        match fs::hard_link(tmp, &p.out) {
            Ok(()) => {}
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
