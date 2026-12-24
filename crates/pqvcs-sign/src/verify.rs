//! `verify` (check a file against pinned Key_IDs) and `inspect` (show a
//! Signature_File without trusting it). Requirements 9 and 10. Task 5.4.
//!
//! Every check is the kernel's [`verify_artifact`]; this module only reads
//! the files, parses the flags and prints. Text from a Signature_File is
//! shown through [`escape`] (Requirement 10.3).

use std::ffi::OsString;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::artifact::{
    read_signature_file, verify_artifact, ArtifactDigest, ArtifactVerifier, ArtifactVerifyScratch,
    Claims, SignatureFile, VerifiedArtifact, VerifyOptions,
};
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::{ArtifactError, SigError};

use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::{profile_name, ProfileArg};
use crate::output::{BatchOut, OutputMode};
use crate::regular_file::open_regular_file;
use crate::sign::{name_bytes, SIGNATURE_SUFFIX};

/// Maximum size of a `--key-file`, in bytes (64 KiB).
const MAX_KEY_FILE_LEN: usize = 64 * 1024;
/// Read cap for `--key-file`: one byte over [`MAX_KEY_FILE_LEN`].
const KEY_FILE_READ_CAP: u64 = 65_537;
/// Minimum number of files in a batch before spawning scoped worker threads.
const PARALLEL_BATCH_THRESHOLD: usize = 4;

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
        required_unless_present = "key_files"
    )]
    pub keys: Vec<KeyId>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present = "keys"
    )]
    pub key_files: Vec<PathBuf>,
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
fn parse_key_id(s: &str) -> Result<KeyId, String> {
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
fn load_key_file(path: &Path) -> Result<Vec<KeyId>, ToolError> {
    let mut file = open_regular_file(path).map_err(|err| match err {
        ToolError::NotRegularFile(p) => ToolError::KeyFile {
            path: p,
            reason: "not a regular file".to_owned(),
        },
        ToolError::Io { path, source } => ToolError::KeyFile {
            path,
            reason: source.to_string(),
        },
        other => other,
    })?;
    let hinted = file
        .metadata()
        .ok()
        .map(|meta| meta.len())
        .filter(|&len| len > 0)
        .map_or(1024, |len| len.saturating_add(32))
        .min(KEY_FILE_READ_CAP);
    let initial_cap = usize::try_from(hinted).unwrap_or(1024);
    let mut bytes = Vec::with_capacity(initial_cap);
    Read::take(&mut file, KEY_FILE_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: source.to_string(),
        })?;
    if bytes.len() > MAX_KEY_FILE_LEN {
        return Err(ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: "key file is larger than 64 KiB".to_owned(),
        });
    }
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
fn load_pins(args: &VerifyArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut pins = args.keys.clone();
    for path in &args.key_files {
        for id in load_key_file(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() {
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
    let mut file = open_regular_file(path)?;
    read_signature_file(&mut file).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(path, source),
        other => other.into(),
    })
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

type FileVerifyOutcome = Result<(PathBuf, VerifiedArtifact), ToolError>;

/// Verifies a single file against `pins` and `args`.
fn verify_one(input: &Path, pins: &[KeyId], args: &VerifyArgs) -> FileVerifyOutcome {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let file = open_regular_file(input)?;
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => input.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins,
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
    Ok((sig_path, v))
}

/// Verifies a single file using a shared [`ArtifactVerifier`] and per-worker
/// [`ArtifactVerifyScratch`].
fn verify_one_with(
    input: &Path,
    pins: &[KeyId],
    args: &VerifyArgs,
    verifier: &ArtifactVerifier,
    scratch: &mut ArtifactVerifyScratch,
) -> FileVerifyOutcome {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let file = open_regular_file(input)?;
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => input.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins,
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
    Ok((sig_path, v))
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
    pins: &[KeyId],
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
        *slot = Some(verify_one_with(input, pins, args, verifier, &mut scratch));
    }
}

/// Verifies `files` using `workers` threads (inline when `workers <= 1`),
/// returning per-file outcomes in exact input argument order without writing
/// to stdout or stderr from worker threads.
fn verify_batch_with_workers(
    files: &[PathBuf],
    pins: &[KeyId],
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
        verify_batch_chunk(&verifier, files, pins, args, &mut slots);
    } else {
        let chunk_size = files.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let mut in_chunks = files.chunks(chunk_size);
            let mut out_chunks = slots.chunks_mut(chunk_size);
            let last_in = in_chunks.next_back();
            let last_out = out_chunks.next_back();
            for (in_chunk, out_chunk) in in_chunks.zip(out_chunks) {
                let verifier = &verifier;
                scope.spawn(move || verify_batch_chunk(verifier, in_chunk, pins, args, out_chunk));
            }
            if let (Some(in_chunk), Some(out_chunk)) = (last_in, last_out) {
                verify_batch_chunk(&verifier, in_chunk, pins, args, out_chunk);
            }
        });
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
    obj.field_str("key_id", &key_id);
    obj.field_str("profile", profile_name(v.profile));
    obj.field_str("algorithm", &alg);
    obj.field_str("statement_id", &statement_id);
    obj.field_object("claims", |claims| write_claims_fields(claims, &v.claims));
}

/// Writes the human-readable verification block for one file into `out`,
/// separating claims checked by `verify` from unchecked signer claims.
fn write_verified_human(out: &mut BatchOut, input: &Path, v: &VerifiedArtifact, args: &VerifyArgs) {
    out.line(format_args!("verified {}", input.display()));
    out.line(format_args!("  digest     {}", v.digest));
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

    let pins = load_pins(args)?;
    if let Some(dir) = &args.sig_dir {
        validate_sig_dir(dir)?;
    }

    if let [single] = args.files.as_slice() {
        let (sig_path, v) = verify_one(single, &pins, args)?;
        return match mode {
            OutputMode::Human => {
                let mut out = BatchOut::default();
                write_verified_human(&mut out, single, &v, args);
                out.line(format_args!(
                    "Pin the digest and the key, not the .pqsig file."
                ));
                out.finish()
            }
            OutputMode::Quiet => Ok(()),
            OutputMode::Json => json::write_success_stream("verify", |w| {
                w.object(|obj| write_verified_fields(obj, single, &sig_path, &v));
            }),
        };
    }

    let outcomes = verify_batch_with_workers(
        &args.files,
        &pins,
        args,
        batch_worker_count(args.files.len()),
    );

    let mut out = BatchOut::default();
    let mut verified_paths: Vec<PathBuf> = Vec::new();
    let mut failed: Vec<(PathBuf, ToolError)> = Vec::new();
    let mut verified_items: Vec<(&Path, PathBuf, VerifiedArtifact)> = Vec::new();

    for (input, outcome) in args.files.iter().zip(outcomes) {
        match outcome {
            Ok((sig_path, v)) => {
                verified_paths.push(input.clone());
                match mode {
                    OutputMode::Human => write_verified_human(&mut out, input, &v, args),
                    OutputMode::Json => verified_items.push((input.as_path(), sig_path, v)),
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
                    for (input, sig_path, v) in &verified_items {
                        arr.object(|item| write_verified_fields(item, input, sig_path, v));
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
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn key_file_parses_hex_comments_and_blank_lines() {
        let k1 = "01".repeat(48);
        let k2 = "AB".repeat(48);
        let content = format!(
            "# Release signing keys\n\n  {k1}  \r\n# inline comment below\n{k2} # 2026 key\n   \n"
        );
        let ids = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap();
        assert_eq!(ids, vec![KeyId([0x01; 48]), KeyId([0xab; 48])]);
    }

    #[test]
    fn key_file_rejects_empty_and_comment_only_files() {
        for content in ["", "   \n\t\r\n", "# only a comment\n# and another\n"] {
            let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
            assert_eq!(err.stable_kind(), "key_file_error");
            assert!(err.to_string().contains("no Key_IDs"), "{err}");
        }
    }

    #[test]
    fn key_file_rejects_malformed_hex_with_line_number() {
        let valid = "aa".repeat(48);
        let content = format!("# header\n{valid}\nnot-a-valid-key\n");
        let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        let msg = err.to_string();
        assert!(msg.contains("line 3"), "{msg}");
        assert!(msg.contains("96 hexadecimal characters"), "{msg}");
    }

    #[test]
    fn key_file_rejects_invalid_utf8() {
        let err = parse_key_file_bytes(Path::new("keys.txt"), &[0xff, 0xfe]).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn key_file_rejects_oversized_file() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-key-file-big-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.txt");
        fs::write(&path, vec![b'#'; MAX_KEY_FILE_LEN + 1]).unwrap();
        let err = load_key_file(&path).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("64 KiB"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_file_handles_empty_and_exact_limit_files() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-key-file-bounds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let empty_path = dir.join("empty.txt");
        fs::write(&empty_path, b"").unwrap();
        let err = load_key_file(&empty_path).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("no Key_IDs"), "{err}");

        let exact_path = dir.join("exact.txt");
        let key_hex = "ab".repeat(KeyId::LEN);
        let mut content = format!("{key_hex}\n# ");
        content.push_str(&"x".repeat(MAX_KEY_FILE_LEN - content.len() - 1));
        content.push('\n');
        assert_eq!(content.len(), MAX_KEY_FILE_LEN);
        fs::write(&exact_path, &content).unwrap();
        let ids = load_key_file(&exact_path).unwrap();
        assert_eq!(ids, vec![KeyId([0xab; KeyId::LEN])]);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validate_sig_dir_accepts_directory_and_rejects_missing_or_file() {
        let dir = std::env::temp_dir().join(format!("pqvcs-sign-sig-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(validate_sig_dir(&dir).is_ok());

        let missing = dir.join("missing");
        let err = validate_sig_dir(&missing).unwrap_err();
        assert_eq!(err.stable_kind(), "sig_dir_error");
        assert!(err.is_verify_setup_error());

        let file = dir.join("regular.txt");
        fs::write(&file, b"hello").unwrap();
        let err = validate_sig_dir(&file).unwrap_err();
        assert_eq!(err.stable_kind(), "sig_dir_error");
        assert!(err.is_verify_setup_error());
        assert!(err.to_string().contains("not a directory"), "{err}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backend_batch_verify_single_and_multi_worker_match_for_mixed_inputs() {
        use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
        use pqvcs_kernel::crypto::{KeyPair, Profile};
        use pqvcs_kernel::hash::HashAlgorithm;

        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-batch-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key = KeyPair::generate(Profile::Default).unwrap();
        let strict_key = KeyPair::generate(Profile::Strict).unwrap();
        let unpinned_key = KeyPair::generate(Profile::Default).unwrap();
        let pins = vec![key.key_id(), strict_key.key_id()];

        let mut files = Vec::new();
        for i in 0..12usize {
            let name = format!("item-{i:02}.bin");
            let path = dir.join(&name);
            let data = vec![u8::try_from(i).unwrap(); 2048 + i * 31];
            fs::write(&path, &data).unwrap();
            let (digest, length) =
                ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
            let sig_path = dir.join(format!("{name}.pqsig"));
            match i {
                // Missing signature file
                2 => {}
                // Malformed signature file
                5 => {
                    fs::write(&sig_path, b"not a valid pqsig").unwrap();
                }
                // Unpinned signer key
                8 => {
                    let sig = SignatureFile::sign(
                        &unpinned_key,
                        digest,
                        length,
                        Claims::new(100).with_name(name.as_bytes()),
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                    fs::write(&sig_path, sig).unwrap();
                }
                // Tampered artifact bytes (digest mismatch)
                10 => {
                    let sig = SignatureFile::sign(
                        &key,
                        digest,
                        length,
                        Claims::new(100).with_name(name.as_bytes()),
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                    fs::write(&sig_path, sig).unwrap();
                    let mut bad = data;
                    bad[0] ^= 0xff;
                    fs::write(&path, bad).unwrap();
                }
                // Valid composite or strict artifact
                _ => {
                    let signer = if i % 2 == 0 { &key } else { &strict_key };
                    let sig = SignatureFile::sign(
                        signer,
                        digest,
                        length,
                        Claims::new(100 + u64::try_from(i).unwrap()).with_name(name.as_bytes()),
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                    fs::write(&sig_path, sig).unwrap();
                }
            }
            files.push(path);
        }

        let args = VerifyArgs {
            files: files.clone(),
            keys: pins.clone(),
            key_files: Vec::new(),
            sig: None,
            sig_dir: None,
            digest: None,
            profile: None,
            name: None,
            repo: None,
            revision: None,
            tag: None,
            run: None,
        };

        let seq = verify_batch_with_workers(&files, &pins, &args, 1);
        let par = verify_batch_with_workers(&files, &pins, &args, 4);
        assert_eq!(seq.len(), par.len());
        for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
            match (a, b) {
                (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
                (Err(ea), Err(eb)) => {
                    assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                    assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
                }
                (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
            }
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
