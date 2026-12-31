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
use std::sync::Arc;

use clap::Args;
use pqvcs_kernel::artifact::{
    decode_signature_file_for_verify, verify_artifact, verify_artifact_concurrent, ArtifactDigest,
    ArtifactVerifier, ArtifactVerifyScratch, DecodedSigner, SignatureFile, VerifiedArtifact,
    VerifyOptions,
};
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::ArtifactError;

use crate::error::ToolError;
use crate::json;
use crate::keys::ProfileArg;
use crate::oidc::{
    check_signing_time_within_oidc_window, check_witnessed_time_within_oidc_window,
    load_trusted_tsa_keys, resolve_attestation_path, verify_oidc_attestation_text_with_tsa_keys,
    verify_oidc_attestation_with_tsa_keys, JwksResolver, VerifiedOidcAttestation,
    DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::oidc_jwks::read_bounded_utf8;
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::{
    open_regular_file, open_regular_file_with_metadata, read_regular_file_bounded,
    read_signature_regular_file,
};
use crate::revocation::{load_revocation_manifest, RevocationManifest};
use crate::rfc3161::TrustedTsaKeys;
use crate::sign::{name_bytes, SIGNATURE_SUFFIX};
use crate::tlog::{
    resolve_tlog_proof_path, verify_tlog_proof_file, verify_tlog_proof_file_cached,
    VerifiedTlogProof,
};
use crate::verify_output::{write_verified_fields, write_verified_human};

mod batch;
mod bundle;
pub(crate) mod cache;
#[cfg(test)]
use batch::size_hint;
use batch::{batch_worker_count, verify_batch_with_workers};
use cache::OidcAttestationCacheKey;
pub(crate) use cache::{BatchVerifyCache, CheckpointCacheKey, RekorCheckpointCacheKey};

/// Maximum size of a `--key-file`, in bytes (64 KiB).
const MAX_KEY_FILE_LEN: usize = 64 * 1024;
/// Minimum number of files in a batch before spawning scoped worker threads.
const PARALLEL_BATCH_THRESHOLD: usize = 2;
/// Minimum regular-file length in bytes before overlapping Step 6 signature
/// verification with Step 7 streaming hashing in single-file verification.
const PARALLEL_HASH_SIG_THRESHOLD: u64 = 256 * 1024;

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, PartialEq, Eq, Args)]
pub struct VerifyArgs {
    /// The files to verify.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present_any = ["key_files", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub keys: Vec<KeyId>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present_any = ["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub key_files: Vec<PathBuf>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    #[arg(long = "oidc-repo", value_name = "OWNER/NAME")]
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim).
    #[arg(long = "oidc-subject", value_name = "SUBJECT")]
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    #[arg(long = "oidc-jwks", value_name = "PATH")]
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json).
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit --oidc-jwks or cached JWKS.
    #[arg(long)]
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery (or set PQVCS_CA_BUNDLE; requires `--features https-transport`).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Explicit transparency log proof file (requires --tlog-key or --tlog-root; default: <FILE>.pqsig.tlog.json when pinned; one input only).
    #[arg(long = "tlog-proof", value_name = "PATH")]
    pub tlog_proof: Option<PathBuf>,
    /// Require and pin this transparency log operator Key_ID (96 hex characters).
    #[arg(long = "tlog-key", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub tlog_key: Option<KeyId>,
    /// Require and pin this transparency log checkpoint Merkle root hash (hex).
    #[arg(long = "tlog-root", value_name = "HEX")]
    pub tlog_root: Option<String>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set PQVCS_TSA_CERT_FILE).
    #[arg(long = "tsa-cert", value_name = "PATH")]
    pub tsa_cert: Option<PathBuf>,
    /// Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex chars). Repeat for several.
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyId>,
    /// The signature file (default: FILE.pqsig; one input only).
    #[arg(long, value_name = "S", conflicts_with_all = ["sig_dir", "bundle"])]
    pub sig: Option<PathBuf>,
    /// Look for .pqsig files in this directory instead of next to each file.
    #[arg(long, value_name = "D", conflicts_with_all = ["sig", "bundle"])]
    pub sig_dir: Option<PathBuf>,
    /// Single-file offline verification bundle (`<FILE>.pqbundle`; one input only).
    #[arg(long, value_name = "PATH", conflicts_with_all = ["sig", "sig_dir"])]
    pub bundle: Option<PathBuf>,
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
#[derive(Debug, PartialEq, Eq, Args)]
pub struct InspectArgs {
    /// The .pqsig or .pqbundle file to show.
    #[arg(value_name = "FILE")]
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
pub(crate) fn parse_digest(s: &str) -> Result<ArtifactDigest, String> {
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

type FileVerifyOutcome = Result<
    (
        PathBuf,
        VerifiedArtifact,
        Option<VerifiedOidcAttestation>,
        Option<VerifiedTlogProof>,
    ),
    ToolError,
>;

struct VerifyContext {
    pins: Vec<KeyId>,
    revocations: Option<RevocationManifest>,
    oidc_jwks: Option<JwksResolver>,
    oidc_mode: bool,
    tsa_keys: Option<Arc<TrustedTsaKeys>>,
    tlog_key: Option<KeyId>,
    tlog_root: Option<String>,
    require_tlog: bool,
    batch_cache: BatchVerifyCache,
}

fn verify_oidc_for_sig(
    sig_path: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    use_cache: bool,
    allow_parallel: bool,
) -> Result<Option<VerifiedOidcAttestation>, ToolError> {
    if !ctx.oidc_mode {
        return Ok(None);
    }
    let resolver = ctx
        .oidc_jwks
        .as_ref()
        .ok_or_else(|| ToolError::OidcVerification("missing OIDC JWKS resolver".to_owned()))?;
    let issuer = args
        .oidc_issuer
        .as_deref()
        .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
    let att_path = resolve_attestation_path(sig_path, args.oidc_attestation.as_deref());
    let att = if use_cache {
        let att_text = read_bounded_utf8(&att_path, "OIDC attestation")?;
        let cache_key = OidcAttestationCacheKey::compute(
            att_text.as_bytes(),
            issuer,
            args.oidc_repo.as_deref(),
            resolver,
            ctx.tsa_keys.as_deref(),
        );
        let cached = ctx.batch_cache.get_or_verify_oidc(cache_key, || {
            verify_oidc_attestation_text_with_tsa_keys(
                &att_path,
                &att_text,
                resolver,
                issuer,
                args.oidc_repo.as_deref(),
                ctx.tsa_keys.as_ref(),
                allow_parallel,
            )
        })?;
        (*cached).clone()
    } else {
        verify_oidc_attestation_with_tsa_keys(
            &att_path,
            resolver,
            issuer,
            args.oidc_repo.as_deref(),
            ctx.tsa_keys.as_ref(),
            allow_parallel,
        )?
    };
    if let Some(want_sub) = args.oidc_subject.as_deref() {
        let matches_sub = att.subject.as_deref() == Some(want_sub);
        let matches_email = att.email.as_deref() == Some(want_sub);
        if !matches_sub && !matches_email {
            let actual = att
                .subject
                .as_deref()
                .or(att.email.as_deref())
                .unwrap_or("(missing)");
            let note = if att.unverified_email_ignored {
                " (unverified email claim ignored; requires email_verified=true)"
            } else {
                ""
            };
            return Err(ToolError::OidcVerification(format!(
                "OIDC subject mismatch: expected '{want_sub}', got '{actual}'{note}"
            )));
        }
    }
    if !ctx.pins.is_empty() && !ctx.pins.contains(&att.key_id) {
        return Err(ToolError::Verify(ArtifactError::KeyNotPinned {
            signer: att.key_id,
        }));
    }
    if let Some(ref rev) = ctx.revocations {
        rev.check_not_revoked(&att.key_id)?;
    }
    Ok(Some(att))
}

fn resolve_required_tlog_path(
    sig_path: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> Result<Option<PathBuf>, ToolError> {
    if ctx.tlog_key.is_none() && ctx.tlog_root.is_none() {
        if args.tlog_proof.is_some() {
            return Err(ToolError::TlogVerification(
                "--tlog-proof requires a pinned trust anchor (--tlog-key or --tlog-root)"
                    .to_owned(),
            ));
        }
        return Ok(None);
    }
    let Some(tlog_path) = resolve_tlog_proof_path(sig_path, args.tlog_proof.as_deref()) else {
        if ctx.require_tlog {
            return Err(ToolError::TlogVerification(format!(
                "transparency log verification required, but no proof file found for {}",
                sig_path.display()
            )));
        }
        return Ok(None);
    };
    Ok(Some(tlog_path))
}

fn verify_tlog_for_sig(
    sig_path: &Path,
    sig_bytes: &[u8],
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> Result<Option<VerifiedTlogProof>, ToolError> {
    let Some(tlog_path) = resolve_required_tlog_path(sig_path, ctx, args)? else {
        return Ok(None);
    };
    let proof = verify_tlog_proof_file(
        &tlog_path,
        sig_bytes,
        ctx.tlog_key.as_ref(),
        ctx.tlog_root.as_deref(),
    )?;
    Ok(Some(proof))
}

fn verify_oidc_witnessed_times(
    v: &VerifiedArtifact,
    attested: Option<&VerifiedOidcAttestation>,
    tlog: Option<&VerifiedTlogProof>,
) -> Result<(), ToolError> {
    let Some(att) = attested else {
        return Ok(());
    };
    check_signing_time_within_oidc_window(v.claims.signing_time, att)?;
    if let Some(proof) = tlog {
        check_witnessed_time_within_oidc_window(
            proof.integrated_time_ms,
            att,
            "transparency log integrated_time",
        )?;
    }
    if let Some(ts_secs) = att.verified_timestamp_secs {
        check_witnessed_time_within_oidc_window(
            ts_secs.saturating_mul(1000),
            att,
            "RFC 3161 timestamp",
        )?;
    }
    Ok(())
}

#[cfg(test)]
std::thread_local! {
    static PARALLELISM_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_parallelism_probe_count() {
    PARALLELISM_PROBES.with(|c| c.set(0));
}

#[cfg(test)]
fn parallelism_probe_count() -> usize {
    PARALLELISM_PROBES.with(std::cell::Cell::get)
}

pub(crate) fn available_parallelism() -> usize {
    #[cfg(test)]
    PARALLELISM_PROBES.with(|c| c.set(c.get().saturating_add(1)));
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

/// Extracts the signer `KeyId` embedded in `.pqsig` bytes so single-file OIDC
/// verification can speculatively overlap artifact checks before attestation
/// verification finishes. Returns `None` if decoding fails so the fallback path
/// preserves exact `Malformed` / file-open error precedence.
fn provisional_signer_key_id(sig: &[u8]) -> Option<KeyId> {
    let decoded = decode_signature_file_for_verify(sig, None).ok()?;
    match decoded.signer {
        DecodedSigner::Decoded(pk) => Some(pk.key_id()),
        DecodedSigner::Cached { key_id, .. } => Some(key_id),
    }
}

fn verify_artifact_file(
    input: &Path,
    sig: &[u8],
    effective_pins: &[KeyId],
    args: &VerifyArgs,
    allow_concurrent: Option<bool>,
) -> Result<VerifiedArtifact, ToolError> {
    let (file, meta) = open_regular_file_with_metadata(input)?;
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
    let mut reader = BufReader::new(file);
    let result = if meta.len() >= PARALLEL_HASH_SIG_THRESHOLD
        && allow_concurrent.unwrap_or_else(|| available_parallelism() >= 2)
    {
        verify_artifact_concurrent(sig, &mut reader, &opts)
    } else {
        verify_artifact(sig, &mut reader, &opts)
    };
    result.map_err(|e| match e {
        ArtifactError::Io(source) => io_error(input, source),
        other => other.into(),
    })
}

/// Verifies a single file against `ctx` and `args`, overlapping independent
/// verification stages when parallelism >= 2 while preserving strict serial
/// error precedence and deferring `available_parallelism()` when neither OIDC
/// nor transparency-log anchoring is active and the artifact is below
/// [`PARALLEL_HASH_SIG_THRESHOLD`].
fn verify_one_inner(
    input: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    parallelism_override: Option<usize>,
) -> FileVerifyOutcome {
    if let Some(bundle_path) = &args.bundle {
        return bundle::verify_one_bundle(input, bundle_path, ctx, args, parallelism_override);
    }
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let has_tlog_anchor = ctx.tlog_key.is_some() || ctx.tlog_root.is_some();

    let (attested, tlog, v) = if ctx.oidc_mode || has_tlog_anchor {
        let can_overlap = parallelism_override.unwrap_or_else(available_parallelism) >= 2;
        if !ctx.oidc_mode && has_tlog_anchor && can_overlap {
            let (tlog_res, artifact_res) = std::thread::scope(|scope| {
                let tlog_handle = scope.spawn(|| verify_tlog_for_sig(&sig_path, &sig, ctx, args));
                let artifact_res = verify_artifact_file(input, &sig, &ctx.pins, args, Some(true));
                let tlog_res = match tlog_handle.join() {
                    Ok(res) => res,
                    Err(payload) => std::panic::resume_unwind(payload),
                };
                (tlog_res, artifact_res)
            });
            let tlog = tlog_res?;
            let v = artifact_res?;
            (None, tlog, v)
        } else if ctx.oidc_mode && can_overlap {
            let sig_bytes = sig.as_slice();
            let provisional_key_id = provisional_signer_key_id(sig_bytes);
            let (oidc_res, tlog_res, artifact_res) = std::thread::scope(|scope| {
                let artifact_handle = provisional_key_id.map(|pk_id| {
                    scope.spawn(move || {
                        verify_artifact_file(input, sig_bytes, &[pk_id], args, Some(true))
                    })
                });
                let tlog_handle = has_tlog_anchor
                    .then(|| scope.spawn(|| verify_tlog_for_sig(&sig_path, sig_bytes, ctx, args)));
                let oidc_res = verify_oidc_for_sig(&sig_path, ctx, args, false, can_overlap);
                let tlog_res = match tlog_handle {
                    Some(handle) => match handle.join() {
                        Ok(res) => res,
                        Err(payload) => std::panic::resume_unwind(payload),
                    },
                    None => verify_tlog_for_sig(&sig_path, sig_bytes, ctx, args),
                };
                let artifact_res = artifact_handle.map(|handle| match handle.join() {
                    Ok(res) => res,
                    Err(payload) => std::panic::resume_unwind(payload),
                });
                (oidc_res, tlog_res, artifact_res)
            });
            let attested = oidc_res?;
            let tlog = tlog_res?;
            let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
            let effective_pins: &[KeyId] = match &oidc_pin {
                Some(p) => p,
                None => &ctx.pins,
            };
            let v = match (provisional_key_id, artifact_res) {
                (Some(pk_id), Some(res))
                    if attested.as_ref().is_some_and(|a| a.key_id == pk_id) =>
                {
                    res?
                }
                _ => verify_artifact_file(input, sig_bytes, effective_pins, args, Some(false))?,
            };
            (attested, tlog, v)
        } else {
            let attested = verify_oidc_for_sig(&sig_path, ctx, args, false, can_overlap)?;
            let tlog = verify_tlog_for_sig(&sig_path, &sig, ctx, args)?;
            let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
            let effective_pins: &[KeyId] = match &oidc_pin {
                Some(p) => p,
                None => &ctx.pins,
            };
            let v = verify_artifact_file(input, &sig, effective_pins, args, Some(can_overlap))?;
            (attested, tlog, v)
        }
    } else {
        let attested = verify_oidc_for_sig(&sig_path, ctx, args, false, false)?;
        let tlog = verify_tlog_for_sig(&sig_path, &sig, ctx, args)?;
        let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
        let effective_pins: &[KeyId] = match &oidc_pin {
            Some(p) => p,
            None => &ctx.pins,
        };
        let allow_concurrent = parallelism_override.map(|p| p >= 2);
        let v = verify_artifact_file(input, &sig, effective_pins, args, allow_concurrent)?;
        (attested, tlog, v)
    };

    if let Some(ref rev) = ctx.revocations {
        rev.check_not_revoked(&v.key_id)?;
    }
    verify_oidc_witnessed_times(&v, attested.as_ref(), tlog.as_ref())?;
    Ok((sig_path, v, attested, tlog))
}

/// Verifies a single file against `ctx` and `args`, overlapping independent
/// verification stages when `parallelism >= 2` while preserving strict serial
/// error precedence.
#[cfg(test)]
fn verify_one_with_parallelism(
    input: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    parallelism: usize,
) -> FileVerifyOutcome {
    verify_one_inner(input, ctx, args, Some(parallelism))
}

/// Verifies a single file against `ctx` and `args`.
fn verify_one(input: &Path, ctx: &VerifyContext, args: &VerifyArgs) -> FileVerifyOutcome {
    verify_one_inner(input, ctx, args, None)
}

fn verify_tlog_for_sig_cached(
    sig_path: &Path,
    sig_bytes: &[u8],
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> Result<Option<VerifiedTlogProof>, ToolError> {
    let Some(tlog_path) = resolve_required_tlog_path(sig_path, ctx, args)? else {
        return Ok(None);
    };
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let proof = verify_tlog_proof_file_cached(
        &tlog_path,
        sig_bytes,
        &sig_file.signed.payload,
        &statement_id,
        ctx.tlog_key.as_ref(),
        ctx.tlog_root.as_deref(),
        &ctx.batch_cache,
    )?;
    Ok(Some(proof))
}

/// Verifies a single file using a shared [`ArtifactVerifier`], per-worker
/// [`ArtifactVerifyScratch`], and batch-scoped [`BatchVerifyCache`].
fn verify_one_with(
    input: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    verifier: &ArtifactVerifier,
    scratch: &mut ArtifactVerifyScratch,
    allow_oidc_parallel: bool,
) -> FileVerifyOutcome {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let attested = verify_oidc_for_sig(&sig_path, ctx, args, true, allow_oidc_parallel)?;
    let tlog = if ctx.tlog_key.is_some() || ctx.tlog_root.is_some() || args.tlog_proof.is_some() {
        verify_tlog_for_sig_cached(&sig_path, &sig, ctx, args)?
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
    verify_oidc_witnessed_times(&v, attested.as_ref(), tlog.as_ref())?;
    Ok((sig_path, v, attested, tlog))
}

/// Returns original item indices ordered by descending size (Longest Processing
/// Time first), breaking ties by ascending original index.
pub(crate) fn lpt_order(sizes: impl IntoIterator<Item = u64>) -> Vec<usize> {
    let mut indexed: Vec<(usize, u64)> = sizes.into_iter().enumerate().collect();
    indexed.sort_by_key(|&(idx, size)| (Reverse(size), idx));
    indexed.into_iter().map(|(idx, _)| idx).collect()
}

/// `pqvcs-sign verify`: verifies one or more files (Requirement 9), formatting
/// output according to `mode`. `main` prints a single-file verification failure
/// as `NOT VERIFIED: <reason>`, pre-verification setup failures as
/// `pqvcs-sign: <reason>`, and batch failures as per-file
/// `NOT VERIFIED <file>: <reason>` lines followed by a summary line.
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
        if args.tlog_proof.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--tlog-proof can be used only with one file\n",
            )
            .exit();
        }
        if args.bundle.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--bundle can be used only with one file\n",
            )
            .exit();
        }
    }

    let oidc_mode =
        args.oidc_repo.is_some() || args.oidc_issuer.is_some() || args.oidc_subject.is_some();
    let pins = load_pins(args, oidc_mode)?;
    if let Some(dir) = &args.sig_dir {
        validate_sig_dir(dir)?;
    }
    let revocations = match &args.revocation_file {
        Some(path) => Some(load_revocation_manifest(
            path,
            &args.revocation_authorities,
        )?),
        None => None,
    };
    let oidc_jwks = if oidc_mode {
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        Some(JwksResolver::new(
            issuer,
            args.oidc_jwks.as_deref(),
            args.offline,
            args.ca_bundle.as_deref(),
        )?)
    } else {
        None
    };
    let tsa_keys = load_trusted_tsa_keys(args.tsa_cert.as_deref())?;
    let tlog_root = match args.tlog_root.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::TlogVerification(
                    "--tlog-root must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let has_tlog_anchor = args.tlog_key.is_some() || tlog_root.is_some();
    if args.tlog_proof.is_some() && !has_tlog_anchor {
        return Err(ToolError::TlogVerification(
            "--tlog-proof requires a pinned trust anchor (--tlog-key or --tlog-root)".to_owned(),
        ));
    }
    let require_tlog = has_tlog_anchor;
    let ctx = VerifyContext {
        pins,
        revocations,
        oidc_jwks,
        oidc_mode,
        tsa_keys,
        tlog_key: args.tlog_key,
        tlog_root,
        require_tlog,
        batch_cache: BatchVerifyCache::default(),
    };

    if let [single] = args.files.as_slice() {
        let (sig_path, v, attested, tlog) = verify_one(single, &ctx, args)?;
        return match mode.format() {
            OutputFormat::Human => {
                let style = mode.stdout_style();
                let mut out = BatchOut::default();
                write_verified_human(
                    &mut out,
                    single,
                    &v,
                    attested.as_ref(),
                    tlog.as_ref(),
                    args,
                    style,
                );
                out.line(format_args!(
                    "{}",
                    style.dim("Pin the digest and the key, not the .pqsig file.")
                ));
                out.finish()
            }
            OutputFormat::Quiet => Ok(()),
            OutputFormat::Json => json::write_success_stream("verify", |w| {
                w.object(|obj| {
                    write_verified_fields(
                        obj,
                        single,
                        &sig_path,
                        &v,
                        attested.as_ref(),
                        tlog.as_ref(),
                    );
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
    type VerifiedJsonEntry<'a> = (
        &'a Path,
        PathBuf,
        VerifiedArtifact,
        Option<VerifiedOidcAttestation>,
        Option<VerifiedTlogProof>,
    );
    let mut json_files: Vec<VerifiedJsonEntry<'_>> = Vec::new();

    let style = mode.stdout_style();
    let err_style = mode.stderr_style();
    for (input, outcome) in args.files.iter().zip(outcomes) {
        match outcome {
            Ok((sig_path, v, attested, tlog)) => {
                verified_paths.push(input.clone());
                match mode.format() {
                    OutputFormat::Human => write_verified_human(
                        &mut out,
                        input,
                        &v,
                        attested.as_ref(),
                        tlog.as_ref(),
                        args,
                        style,
                    ),
                    OutputFormat::Json => {
                        json_files.push((input.as_path(), sig_path, v, attested, tlog))
                    }
                    OutputFormat::Quiet => {}
                }
            }
            Err(e) => {
                if !mode.is_json() {
                    errln!("{} {}: {e}", err_style.err("NOT VERIFIED"), input.display());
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

    match mode.format() {
        OutputFormat::Human => {
            out.line(format_args!(
                "{}",
                style.dim("Pin the digest and the key, not the .pqsig file.")
            ));
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => json::write_success_stream("verify", |w| {
            w.object(|obj| {
                obj.field_bool("verified", true);
                obj.field_array("files", |arr| {
                    for (input, sig_path, v, attested, tlog) in &json_files {
                        arr.object(|item| {
                            write_verified_fields(
                                item,
                                input,
                                sig_path,
                                v,
                                attested.as_ref(),
                                tlog.as_ref(),
                            );
                        });
                    }
                });
            });
        }),
    }
}

mod inspect;
pub use inspect::inspect_with_mode;

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
pub(crate) mod tests;
