//! `verify` (check a file against pinned Key_IDs) and `inspect` (show a
//! Signature_File without trusting it). Requirements 9 and 10. Task 5.4.
//!
//! Every check is the kernel's [`verify_artifact`]; this module only reads
//! the files, parses the flags and prints. Text from a Signature_File is
//! shown through [`escape`] (Requirement 10.3).

use std::cmp::Reverse;
use std::ffi::OsString;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::Args;
use pqvcs_kernel::artifact::{
    verify_artifact, ArtifactDigest, ArtifactVerifier, ArtifactVerifyScratch, Claims,
    SignatureFile, VerifiedArtifact, VerifyOptions,
};
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::{ArtifactError, SigError};

use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::{profile_name, ProfileArg};
use crate::oidc::{
    check_signing_time_within_oidc_window, load_offline_jwks, resolve_attestation_path,
    verify_oidc_attestation, OfflineJwks, VerifiedOidcAttestation, DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::output::{BatchOut, OutputMode};
use crate::regular_file::{
    open_regular_file, read_regular_file_bounded, read_signature_regular_file,
};
use crate::revocation::{load_revocation_manifest, RevocationManifest};
use crate::sign::{name_bytes, SIGNATURE_SUFFIX};

/// Maximum size of a `--key-file`, in bytes (64 KiB).
const MAX_KEY_FILE_LEN: usize = 64 * 1024;
/// Minimum number of files in a batch before spawning scoped worker threads.
const PARALLEL_BATCH_THRESHOLD: usize = 2;

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The files to verify.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present_any = ["key_files", "oidc_repo", "oidc_issuer"]
    )]
    pub keys: Vec<KeyId>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present_any = ["keys", "oidc_repo", "oidc_issuer"]
    )]
    pub key_files: Vec<PathBuf>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions).
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`).
    #[arg(long = "oidc-repo", value_name = "OWNER/NAME")]
    pub oidc_repo: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    #[arg(long = "oidc-jwks", value_name = "PATH")]
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json).
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// The signature file (default: FILE.pqsig; one input only).
    #[arg(long, value_name = "S", conflicts_with = "sig_dir")]
    pub sig: Option<PathBuf>,
    /// Look for .pqsig files in this directory instead of next to each file.
    #[arg(long, value_name = "D", conflicts_with = "sig")]
    pub sig_dir: Option<PathBuf>,
    /// Also require this digest, as sha384:<hex> or sha512:<hex> (one input only).
    #[arg(long, value_name = "D", value_parser = parse_digest)]
    pub digest: Option<ArtifactDigest>,
    /// The profile the signature must use.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// The signed name to expect, instead of FILE's file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// The signed source repository to expect.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// The signed source revision to expect.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// The signed release tag to expect.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// The signed CI run to expect.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
}

/// Flags for `pqvcs-sign inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// The signature file to show.
    #[arg(value_name = "FILE.pqsig")]
    pub signature: PathBuf,
}

/// A Key_ID: exactly 96 hexadecimal characters, either case.
pub(crate) fn parse_key_id(s: &str) -> Result<KeyId, String> {
    let bad = || "expected a Key_ID: 96 hexadecimal characters".to_owned();
    if s.len() != KeyId::LEN.saturating_mul(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut id = [0u8; KeyId::LEN];
    hex::decode_to_slice(s, &mut id).map_err(|_| bad())?;
    Ok(KeyId(id))
}

/// Parses 96-character hex Key_IDs from key-file bytes, ignoring blank lines
/// and `#` comments. Rejects invalid UTF-8, malformed hex lines, and files
/// containing zero keys.
fn parse_key_file_bytes(path: &Path, bytes: &[u8]) -> Result<Vec<KeyId>, ToolError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ToolError::KeyFile {
        path: path.to_path_buf(),
        reason: "key file is not valid UTF-8".to_owned(),
    })?;
    let mut ids = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let content = raw_line.split('#').next().unwrap_or("").trim();
        if content.is_empty() {
            continue;
        }
        let line_no = idx.saturating_add(1);
        let id = parse_key_id(content).map_err(|reason| ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: format!("line {line_no}: {reason}"),
        })?;
        ids.push(id);
    }
    if ids.is_empty() {
        return Err(ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: "key file contains no Key_IDs".to_owned(),
        });
    }
    Ok(ids)
}

/// Loads pinned Key_IDs from a regular `--key-file`, capped at 64 KiB.
pub(crate) fn load_key_file_public(path: &Path) -> Result<Vec<KeyId>, ToolError> {
    load_key_file(path)
}

/// Loads pinned Key_IDs from a regular `--key-file`, capped at 64 KiB.
fn load_key_file(path: &Path) -> Result<Vec<KeyId>, ToolError> {
    let bytes = match read_regular_file_bounded(path, MAX_KEY_FILE_LEN as u64) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(ToolError::KeyFile {
                path: path.to_path_buf(),
                reason: "key file is larger than 64 KiB".to_owned(),
            });
        }
        Err(ToolError::NotRegularFile(p)) => {
            return Err(ToolError::KeyFile {
                path: p,
                reason: "not a regular file".to_owned(),
            });
        }
        Err(ToolError::Io { path, source }) => {
            return Err(ToolError::KeyFile {
                path,
                reason: source.to_string(),
            });
        }
        Err(other) => return Err(other),
    };
    parse_key_file_bytes(path, &bytes)
}

/// Validates that `--sig-dir` exists, is a directory, and is readable before
/// any artifact is opened.
fn validate_sig_dir(dir: &Path) -> Result<(), ToolError> {
    let meta = std::fs::metadata(dir).map_err(|source| ToolError::SigDir {
        path: dir.to_path_buf(),
        reason: source.to_string(),
    })?;
    if !meta.is_dir() {
        return Err(ToolError::SigDir {
            path: dir.to_path_buf(),
            reason: "not a directory".to_owned(),
        });
    }
    std::fs::read_dir(dir).map_err(|source| ToolError::SigDir {
        path: dir.to_path_buf(),
        reason: source.to_string(),
    })?;
    Ok(())
}

/// Merges inline `--key` pins and `--key-file` pins, validating all key files
/// before any artifact is read.
fn load_pins(args: &VerifyArgs, oidc_mode: bool) -> Result<Vec<KeyId>, ToolError> {
    let mut pins = args.keys.clone();
    for path in &args.key_files {
        for id in load_key_file(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() && !oidc_mode {
        return Err(ToolError::Verify(ArtifactError::NoPins));
    }
    Ok(pins)
}

/// An Artifact_Digest in its rendered form (Requirement 5.3).
fn parse_digest(s: &str) -> Result<ArtifactDigest, String> {
    ArtifactDigest::parse(s)
        .map_err(|_| "expected sha384:<96 lowercase hex> or sha512:<128 lowercase hex>".to_owned())
}

fn io_error(path: &Path, source: std::io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Reads a Signature_File, at most 64 KiB and one byte (Requirement 7.4).
fn read_sig(path: &Path) -> Result<Vec<u8>, ToolError> {
    read_signature_regular_file(path)
}

/// Computes the `.pqsig` path for `input` according to `--sig` and `--sig-dir`.
fn resolve_sig_path(input: &Path, args: &VerifyArgs) -> Result<PathBuf, ToolError> {
    if let Some(sig) = &args.sig {
        return Ok(sig.clone());
    }
    if let Some(dir) = &args.sig_dir {
        let file_name = input
            .file_name()
            .ok_or_else(|| ToolError::NotRegularFile(input.to_path_buf()))?;
        let mut sig_name = OsString::from(file_name);
        sig_name.push(SIGNATURE_SUFFIX);
        return Ok(dir.join(sig_name));
    }
    let mut p = input.as_os_str().to_os_string();
    p.push(SIGNATURE_SUFFIX);
    Ok(PathBuf::from(p))
}

type FileVerifyOutcome =
    Result<(PathBuf, VerifiedArtifact, Option<VerifiedOidcAttestation>), ToolError>;

struct VerifyContext {
    pins: Vec<KeyId>,
    revocations: Option<RevocationManifest>,
    oidc_jwks: Option<OfflineJwks>,
    oidc_mode: bool,
}

/// Verifies a single file against `ctx` and `args`.
fn verify_one(input: &Path, ctx: &VerifyContext, args: &VerifyArgs) -> FileVerifyOutcome {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let attested = if ctx.oidc_mode {
        let jwks = ctx.oidc_jwks.as_ref().ok_or_else(|| {
            ToolError::OidcVerification("missing offline OIDC JWKS snapshot".to_owned())
        })?;
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        let att_path = resolve_attestation_path(&sig_path, args.oidc_attestation.as_deref());
        let att = verify_oidc_attestation(&att_path, jwks, issuer, args.oidc_repo.as_deref())?;
        if !ctx.pins.is_empty() && !ctx.pins.contains(&att.key_id) {
            return Err(ToolError::Verify(ArtifactError::KeyNotPinned {
                signer: att.key_id,
            }));
        }
        if let Some(ref rev) = ctx.revocations {
            rev.check_not_revoked(&att.key_id)?;
        }
        Some(att)
    } else {
        None
    };

    let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
    let effective_pins: &[KeyId] = match &oidc_pin {
        Some(p) => p,
        None => &ctx.pins,
    };

    let file = open_regular_file(input)?;
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => input.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins: effective_pins,
        profile: args.profile.map(Profile::from),
        digest_pin: args.digest.as_ref(),
        expected_name: &expected_name,
        expected_repo: args.repo.as_deref().map(str::as_bytes),
        expected_revision: args.revision.as_deref().map(str::as_bytes),
        expected_tag: args.tag.as_deref().map(str::as_bytes),
        expected_run: args.run.as_deref().map(str::as_bytes),
    };
    let v = verify_artifact(&sig, &mut BufReader::new(file), &opts).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(input, source),
        other => other.into(),
    })?;
    if let Some(ref rev) = ctx.revocations {
        rev.check_not_revoked(&v.key_id)?;
    }
    if let Some(ref att) = attested {
        check_signing_time_within_oidc_window(v.claims.signing_time, att)?;
    }
    Ok((sig_path, v, attested))
}

/// Verifies a single file using a shared [`ArtifactVerifier`] and per-worker
/// [`ArtifactVerifyScratch`].
fn verify_one_with(
    input: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    verifier: &ArtifactVerifier,
    scratch: &mut ArtifactVerifyScratch,
) -> FileVerifyOutcome {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let attested = if ctx.oidc_mode {
        let jwks = ctx.oidc_jwks.as_ref().ok_or_else(|| {
            ToolError::OidcVerification("missing offline OIDC JWKS snapshot".to_owned())
        })?;
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        let att_path = resolve_attestation_path(&sig_path, args.oidc_attestation.as_deref());
        let att = verify_oidc_attestation(&att_path, jwks, issuer, args.oidc_repo.as_deref())?;
        if !ctx.pins.is_empty() && !ctx.pins.contains(&att.key_id) {
            return Err(ToolError::Verify(ArtifactError::KeyNotPinned {
                signer: att.key_id,
            }));
        }
        if let Some(ref rev) = ctx.revocations {
            rev.check_not_revoked(&att.key_id)?;
        }
        Some(att)
    } else {
        None
    };

    let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
    let effective_pins: &[KeyId] = match &oidc_pin {
        Some(p) => p,
        None => &ctx.pins,
    };

    let file = open_regular_file(input)?;
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => input.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins: effective_pins,
        profile: args.profile.map(Profile::from),
        digest_pin: args.digest.as_ref(),
        expected_name: &expected_name,
        expected_repo: args.repo.as_deref().map(str::as_bytes),
        expected_revision: args.revision.as_deref().map(str::as_bytes),
        expected_tag: args.tag.as_deref().map(str::as_bytes),
        expected_run: args.run.as_deref().map(str::as_bytes),
    };
    let v = verifier
        .verify_with_scratch(scratch, &sig, &mut BufReader::new(file), &opts)
        .map_err(|e| match e {
            ArtifactError::Io(source) => io_error(input, source),
            other => other.into(),
        })?;
    if let Some(ref rev) = ctx.revocations {
        rev.check_not_revoked(&v.key_id)?;
    }
    if let Some(ref att) = attested {
        check_signing_time_within_oidc_window(v.claims.signing_time, att)?;
    }
    Ok((sig_path, v, attested))
}

/// Selects the worker count for multi-file batch verification, falling back to
/// inline sequential execution for small batches or single-core hosts.
fn batch_worker_count(file_count: usize) -> usize {
    if file_count < PARALLEL_BATCH_THRESHOLD {
        return 1;
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(file_count)
}

fn verify_batch_chunk(
    verifier: &ArtifactVerifier,
    files: &[PathBuf],
    ctx: &VerifyContext,
    args: &VerifyArgs,
    out: &mut [Option<FileVerifyOutcome>],
) {
    let mut scratch = match ArtifactVerifyScratch::new() {
        Ok(s) => s,
        Err(e) => {
            for slot in out {
                *slot = Some(Err(ToolError::Verify(ArtifactError::BadSignature(
                    e.clone(),
                ))));
            }
            return;
        }
    };
    for (input, slot) in files.iter().zip(out.iter_mut()) {
        *slot = Some(verify_one_with(input, ctx, args, verifier, &mut scratch));
    }
}

/// Best-effort regular-file size hint for LPT batch scheduling.
///
/// Uses [`std::fs::symlink_metadata`] so symlinks are never followed during
/// scheduling; missing, non-regular, or unreadable paths fall back to `0` so
/// [`open_regular_file`] remains the authoritative check.
fn size_hint(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map_or(0, |meta| meta.len())
}

/// Returns original item indices ordered by descending size (Longest Processing
/// Time first), breaking ties by ascending original index.
pub(crate) fn lpt_order(sizes: impl IntoIterator<Item = u64>) -> Vec<usize> {
    let mut indexed: Vec<(usize, u64)> = sizes.into_iter().enumerate().collect();
    indexed.sort_by_key(|&(idx, size)| (Reverse(size), idx));
    indexed.into_iter().map(|(idx, _)| idx).collect()
}

fn verify_batch_worker(
    verifier: &ArtifactVerifier,
    files: &[PathBuf],
    order: &[usize],
    next: &AtomicUsize,
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> Vec<(usize, FileVerifyOutcome)> {
    let mut results = Vec::new();
    let mut scratch = match ArtifactVerifyScratch::new() {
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
        let Some(input) = files.get(orig_idx) else {
            continue;
        };
        results.push((
            orig_idx,
            verify_one_with(input, ctx, args, verifier, &mut scratch),
        ));
    }
    results
}

/// Verifies `files` using `workers` threads (inline when `workers <= 1`),
/// returning per-file outcomes in exact input argument order without writing
/// to stdout or stderr from worker threads.
fn verify_batch_with_workers(
    files: &[PathBuf],
    ctx: &VerifyContext,
    args: &VerifyArgs,
    workers: usize,
) -> Vec<FileVerifyOutcome> {
    if files.is_empty() {
        return Vec::new();
    }
    let verifier = ArtifactVerifier::new();
    let mut slots: Vec<Option<FileVerifyOutcome>> =
        std::iter::repeat_with(|| None).take(files.len()).collect();
    let workers = workers.max(1).min(files.len());
    if workers <= 1 {
        verify_batch_chunk(&verifier, files, ctx, args, &mut slots);
    } else {
        let order = lpt_order(files.iter().map(|p| size_hint(p)));
        let next = AtomicUsize::new(0);
        let worker_results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers.saturating_sub(1))
                .map(|_| {
                    let verifier = &verifier;
                    let order = &order;
                    let next = &next;
                    scope
                        .spawn(move || verify_batch_worker(verifier, files, order, next, ctx, args))
                })
                .collect();
            let mut all = Vec::with_capacity(workers);
            all.push(verify_batch_worker(
                &verifier, files, &order, &next, ctx, args,
            ));
            for handle in handles {
                match handle.join() {
                    Ok(res) => all.push(res),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            all
        });
        for batch in worker_results {
            for (orig_idx, outcome) in batch {
                if let Some(slot) = slots.get_mut(orig_idx) {
                    *slot = Some(outcome);
                }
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

/// Streams the JSON object fields for a single verified file.
fn write_verified_fields<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    input: &Path,
    sig_path: &Path,
    v: &VerifiedArtifact,
    attested: Option<&VerifiedOidcAttestation>,
) {
    let file_str = input.display().to_string();
    let sig_str = sig_path.display().to_string();
    let digest = v.digest.render();
    let key_id = hex::encode(v.key_id.as_bytes());
    let alg = escape(v.alg.id());
    let statement_id = v.statement_id.to_string();
    obj.field_bool("verified", true);
    obj.field_str("file", &file_str);
    obj.field_str("signature", &sig_str);
    obj.field_str("digest", &digest);
    obj.field_u64("length", v.length);
    obj.field_str("key_id", &key_id);
    obj.field_str("profile", profile_name(v.profile));
    obj.field_str("algorithm", &alg);
    obj.field_str("statement_id", &statement_id);
    obj.field_object("claims", |claims| write_claims_fields(claims, &v.claims));
    if let Some(att) = attested {
        obj.field_object("oidc", |oidc| {
            oidc.field_str("issuer", &att.issuer);
            oidc.field_opt_str("repository", att.repository.as_deref());
            oidc.field_opt_str("subject", att.subject.as_deref());
            oidc.field_opt_str("workflow", att.workflow.as_deref());
            oidc.field_bool("has_timestamp_token", att.has_timestamp_token);
        });
    }
}

/// Writes the human-readable verification block for one file into `out`,
/// separating claims checked by `verify` from unchecked signer claims.
fn write_verified_human(
    out: &mut BatchOut,
    input: &Path,
    v: &VerifiedArtifact,
    attested: Option<&VerifiedOidcAttestation>,
    args: &VerifyArgs,
) {
    out.line(format_args!("verified {}", input.display()));
    out.line(format_args!("  digest     {}", v.digest));
    out.line(format_args!("  length     {}", v.length));
    out.line(format_args!(
        "  key        {}",
        hex::encode(v.key_id.as_bytes())
    ));
    out.line(format_args!(
        "  profile    {} ({})",
        profile_name(v.profile),
        escape(v.alg.id())
    ));
    out.line(format_args!("  statement  {}", v.statement_id));
    if let Some(att) = attested {
        out.line(format_args!("  oidc       issuer={}", att.issuer));
        if let Some(repo) = &att.repository {
            out.line(format_args!("  oidc_repo  {repo}"));
        }
    }
    write_verified_claims_batch(out, &v.claims, args);
}

/// `pqvcs-sign verify`: verifies one or more files (Requirement 9). `main`
/// prints a single-file verification failure as `NOT VERIFIED: <reason>`,
/// pre-verification setup failures as `pqvcs-sign: <reason>`, and batch
/// failures as per-file `NOT VERIFIED <file>: <reason>` lines followed by a
/// summary line.
pub fn verify(args: &VerifyArgs) -> Result<(), ToolError> {
    verify_with_mode(args, OutputMode::Human)
}

/// Like [`verify`], formatting output according to `mode`.
pub fn verify_with_mode(args: &VerifyArgs, mode: OutputMode) -> Result<(), ToolError> {
    if args.files.len() != 1 {
        if args.sig.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--sig can be used only with one file\n",
            )
            .exit();
        }
        if args.digest.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--digest can be used only with one file\n",
            )
            .exit();
        }
        if args.name.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--name can be used only with one file\n",
            )
            .exit();
        }
    }

    let oidc_mode = args.oidc_repo.is_some() || args.oidc_issuer.is_some();
    let pins = load_pins(args, oidc_mode)?;
    if let Some(dir) = &args.sig_dir {
        validate_sig_dir(dir)?;
    }
    let revocations = match &args.revocation_file {
        Some(path) => Some(load_revocation_manifest(path)?),
        None => None,
    };
    let oidc_jwks = if oidc_mode {
        Some(load_offline_jwks(args.oidc_jwks.as_deref())?)
    } else {
        None
    };
    let ctx = VerifyContext {
        pins,
        revocations,
        oidc_jwks,
        oidc_mode,
    };

    if let [single] = args.files.as_slice() {
        let (sig_path, v, attested) = verify_one(single, &ctx, args)?;
        return match mode {
            OutputMode::Human => {
                let mut out = BatchOut::default();
                write_verified_human(&mut out, single, &v, attested.as_ref(), args);
                out.line(format_args!(
                    "Pin the digest and the key, not the .pqsig file."
                ));
                out.finish()
            }
            OutputMode::Quiet => Ok(()),
            OutputMode::Json => json::write_success_stream("verify", |w| {
                w.object(|obj| {
                    write_verified_fields(obj, single, &sig_path, &v, attested.as_ref());
                });
            }),
        };
    }

    let outcomes = verify_batch_with_workers(
        &args.files,
        &ctx,
        args,
        batch_worker_count(args.files.len()),
    );

    let mut out = BatchOut::default();
    let mut verified_paths: Vec<PathBuf> = Vec::new();
    let mut failed: Vec<(PathBuf, ToolError)> = Vec::new();
    let mut json_files: Vec<(
        &Path,
        PathBuf,
        VerifiedArtifact,
        Option<VerifiedOidcAttestation>,
    )> = Vec::new();

    for (input, outcome) in args.files.iter().zip(outcomes) {
        match outcome {
            Ok((sig_path, v, attested)) => {
                verified_paths.push(input.clone());
                match mode {
                    OutputMode::Human => {
                        write_verified_human(&mut out, input, &v, attested.as_ref(), args)
                    }
                    OutputMode::Json => json_files.push((input.as_path(), sig_path, v, attested)),
                    OutputMode::Quiet => {}
                }
            }
            Err(e) => {
                if !mode.is_json() {
                    errln!("NOT VERIFIED {}: {e}", input.display());
                }
                failed.push((input.clone(), e));
            }
        }
    }

    if !failed.is_empty() {
        return Err(ToolError::BatchVerify {
            verified: verified_paths,
            failed,
        });
    }

    match mode {
        OutputMode::Human => {
            out.line(format_args!(
                "Pin the digest and the key, not the .pqsig file."
            ));
            out.finish()
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => json::write_success_stream("verify", |w| {
            w.object(|obj| {
                obj.field_bool("verified", true);
                obj.field_array("files", |arr| {
                    for (input, sig_path, v, attested) in &json_files {
                        arr.object(|item| {
                            write_verified_fields(item, input, sig_path, v, attested.as_ref());
                        });
                    }
                });
            });
        }),
    }
}

/// `pqvcs-sign inspect`: shows a Signature_File without trusting it
/// (Requirement 10).
pub fn inspect(args: &InspectArgs) -> Result<(), ToolError> {
    inspect_with_mode(args, OutputMode::Human)
}

/// Like [`inspect`], formatting output according to `mode`.
pub fn inspect_with_mode(args: &InspectArgs, mode: OutputMode) -> Result<(), ToolError> {
    let bytes = read_sig(&args.signature)?;
    let malformed = |e| ToolError::Verify(ArtifactError::Malformed(e));
    let file = SignatureFile::decode(&bytes).map_err(malformed)?;
    let statement = file.statement().map_err(malformed)?;
    let s = &statement.record;
    let statement_id = file.statement_id()?;

    match mode {
        OutputMode::Human => {
            outln!("not verified: this only shows what the file says");
            outln!("  file       {}", args.signature.display());
            outln!(
                "  profile    {} ({})",
                profile_name(statement.header.profile),
                escape(statement.header.alg.id())
            );
            outln!("  key        {}", hex::encode(s.signer.key_id().as_bytes()));
            outln!("  digest     {}", s.digest);
            outln!("  length     {}", s.length);
            outln!("  statement  {statement_id}");
            outln!("claims made by the signer (not checked by anyone):");
            print_claims(&s.claims)?;
            outln!(
                "To trust this file, check it with `pqvcs-sign verify <file> --key <Key_ID>`, using a \
                 Key_ID the project publishes, not the one above."
            );
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let file_str = args.signature.display().to_string();
            let alg = escape(statement.header.alg.id());
            let key_id = hex::encode(s.signer.key_id().as_bytes());
            let digest = s.digest.render();
            let stmt_id = statement_id.to_string();
            json::write_success_stream("inspect", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", false);
                    obj.field_str("file", &file_str);
                    obj.field_str("profile", profile_name(statement.header.profile));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("key_id", &key_id);
                    obj.field_str("digest", &digest);
                    obj.field_u64("length", s.length);
                    obj.field_str("statement_id", &stmt_id);
                    obj.field_object("claims", |claims| write_claims_fields(claims, &s.claims));
                });
            })
        }
    }
}

/// Streams untrusted Claims for JSON output, escaping bytes before JSON string
/// encoding so control characters and invalid UTF-8 remain deterministic
/// printable text.
fn write_claims_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, c: &Claims) {
    let name = c.name.as_deref().map(escape);
    let repository = c.source_repository.as_deref().map(escape);
    let revision = c.source_revision.as_deref().map(escape);
    let tag = c.release_tag.as_deref().map(escape);
    let run = c.ci_run.as_deref().map(escape);
    let signed_at_utc = utc_time(c.signing_time);
    obj.field_opt_str("name", name.as_deref());
    obj.field_opt_str("repository", repository.as_deref());
    obj.field_opt_str("revision", revision.as_deref());
    obj.field_opt_str("tag", tag.as_deref());
    obj.field_opt_str("run", run.as_deref());
    obj.field_str("signed_at_utc", &signed_at_utc);
    obj.field_u64("signed_at_ms", c.signing_time);
}

/// Prints the Claims, escaped; an absent claim shows as `(none)`.
fn print_claims(c: &Claims) -> Result<(), ToolError> {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    outln!("  name       {}", show(&c.name));
    outln!("  repository {}", show(&c.source_repository));
    outln!("  revision   {}", show(&c.source_revision));
    outln!("  tag        {}", show(&c.release_tag));
    outln!("  run        {}", show(&c.ci_run));
    outln!("  signed at  {} (UTC)", utc_time(c.signing_time));
    Ok(())
}

/// Writes the Claims into `BatchOut`, separating claims checked against the
/// caller's inputs/flags from unchecked signer claims. All claim values are
/// escaped; an absent claim shows as `(none)`.
fn write_verified_claims_batch(out: &mut BatchOut, c: &Claims, args: &VerifyArgs) {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    let optional = [
        ("repository", &c.source_repository, args.repo.is_some()),
        ("revision  ", &c.source_revision, args.revision.is_some()),
        ("tag       ", &c.release_tag, args.tag.is_some()),
        ("run       ", &c.ci_run, args.run.is_some()),
    ];

    out.line(format_args!(
        "claims checked (matched against your inputs; not attested by a third-party log):"
    ));
    out.line(format_args!("  name       {}", show(&c.name)));
    for (label, value, checked) in &optional {
        if *checked {
            out.line(format_args!("  {label} {}", show(value)));
        }
    }

    out.line(format_args!(
        "unchecked signer claims (not checked by anyone):"
    ));
    for (label, value, checked) in &optional {
        if !*checked {
            out.line(format_args!("  {label} {}", show(value)));
        }
    }
    out.line(format_args!(
        "  signed at  {} (UTC)",
        utc_time(c.signing_time)
    ));
}

#[cfg(test)]
mod tests;
