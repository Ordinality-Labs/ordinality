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

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Seek, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use pqvcs_kernel::artifact::{
    read_signature_file, verify_artifact, verify_artifact_with_parsed_key, ArtifactDigest, Claims,
    ParsedVerifyKey, SignatureFile, VerifyOptions, VerifyScratch,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::ArtifactError;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::keys::{
    create_temp, profile_name, select_key_with_env_and_mode, sync_dir, ProfileArg, SelectedKey,
};
use crate::output::{self, BatchOut, OutputMode};
use crate::regular_file::open_regular_file;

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
    #[arg(long)]
    pub force: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// One input and where its Signature_File goes.
struct Plan<'a> {
    input: &'a Path,
    /// The artifact name to sign.
    name: Vec<u8>,
    /// The output directory.
    dir: PathBuf,
    /// `<dir>/<file name>.pqsig`.
    out: PathBuf,
}

/// A planned signing item together with its canonical output directory for
/// deduplicated directory synchronization in multi-file batches.
struct BatchPlan<'a> {
    plan: Plan<'a>,
    canonical_dir: PathBuf,
}

/// A signed and verified temporary `.pqsig` file ready to be linked or renamed
/// into its final output path.
struct StagedSignature {
    tmp: PathBuf,
    digest: String,
}

/// `pqvcs-sign sign`: signs each file (Requirement 8).
pub fn sign(args: &SignArgs) -> Result<(), ToolError> {
    sign_with_mode(args, OutputMode::Human)
}

/// Like [`sign`], formatting output according to `mode`.
pub fn sign_with_mode(args: &SignArgs, mode: OutputMode) -> Result<(), ToolError> {
    sign_with_env_and_mode(args, |name| std::env::var_os(name), mode).map(|_| ())
}

/// Like [`sign`], but reads environment variables from `env` and returns the
/// selected key so tests can run in-process without spawning the binary.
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
    let selected = select_key_with_env_and_mode(
        args.key_file.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )?;
    let key = &selected.pair;
    for input in &args.files {
        match open_regular_file(input) {
            Ok(_) => {}
            Err(ToolError::Io { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied =>
            {
                let meta = fs::metadata(input).map_err(|source| io_error(input, source))?;
                if !meta.is_file() {
                    return Err(ToolError::NotRegularFile(input.clone()));
                }
            }
            Err(e) => return Err(e),
        }
    }
    let plans = plan(args)?;

    let mut signed: Vec<&Path> = Vec::new();
    let mut signatures: Vec<&Path> = Vec::new();
    let mut json_files: Vec<Json> = Vec::new();
    // A closed standard output stops the printing, never the signing.
    let mut out = BatchOut::default();
    let key_id_hex = hex::encode(key.key_id().as_bytes());
    if plans.len() <= 1 {
        let mut uncertain: Vec<&Path> = Vec::new();
        for (i, bp) in plans.iter().enumerate() {
            let p = &bp.plan;
            match sign_one(p, key, args) {
                Ok(digest) => {
                    emit_signed(mode, &mut out, &mut json_files, p, &digest, &key_id_hex);
                    signed.push(p.input);
                    signatures.push(&p.out);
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
            let data = Json::Object(vec![
                ("key_id", Json::text(key_id_hex)),
                ("profile", Json::text(profile_name(key.profile()))),
                ("algorithm", Json::text(escape(key.alg().id()))),
                ("files", Json::Array(json_files)),
                ("upload_command", Json::opt_text(upload_command)),
            ]);
            output::write_raw_out(&json::success("sign", data))?;
        }
    }
    Ok(selected)
}

fn emit_signed(
    mode: OutputMode,
    out: &mut BatchOut,
    json_files: &mut Vec<Json>,
    p: &Plan<'_>,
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
            json_files.push(Json::Object(vec![
                ("file", Json::text(p.input.display().to_string())),
                ("signature", Json::text(p.out.display().to_string())),
                ("digest", Json::text(digest.to_owned())),
            ]));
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
    key: &KeyPair,
    args: &SignArgs,
    mode: OutputMode,
    key_id_hex: &str,
    out: &mut BatchOut,
    signed: &mut Vec<&'a Path>,
    signatures: &mut Vec<&'a Path>,
    json_files: &mut Vec<Json>,
) -> Result<(), ToolError> {
    let parsed_key = ParsedVerifyKey::from_public_key(key.public());
    let staged = stage_batch(plans, key, &parsed_key, args);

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
            digest: staged_item.digest,
            dir_group,
        });
    }

    // Flush each unique directory that received published files once on the
    // main thread so thread-local directory-sync test hooks fire deterministically.
    let mut dir_synced: Vec<bool> = Vec::with_capacity(dir_groups.len());
    let mut first_sync_err: Option<(&'a Path, ToolError)> = None;
    for group in &dir_groups {
        match sync_dir(group.dir) {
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

fn stage_batch(
    plans: &[BatchPlan<'_>],
    key: &KeyPair,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
) -> Vec<Result<StagedSignature, ToolError>> {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(plans.len());
    if workers <= 1 {
        return stage_chunk(plans, key, parsed_key, args);
    }
    let chunk_size = plans.len().div_ceil(workers);
    let mut staged = Vec::with_capacity(plans.len());
    std::thread::scope(|scope| {
        let mut chunks = plans.chunks(chunk_size);
        let last_chunk = chunks.next_back();
        let handles: Vec<_> = chunks
            .map(|chunk| scope.spawn(move || stage_chunk(chunk, key, parsed_key, args)))
            .collect();
        let last_results = last_chunk
            .map(|chunk| stage_chunk(chunk, key, parsed_key, args))
            .unwrap_or_default();
        for handle in handles {
            match handle.join() {
                Ok(chunk_results) => staged.extend(chunk_results),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        staged.extend(last_results);
    });
    staged
}

fn stage_chunk(
    chunk: &[BatchPlan<'_>],
    key: &KeyPair,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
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
        .map(|bp| stage_one(&bp.plan, key, parsed_key, &mut scratch, args))
        .collect()
}

fn stage_one(
    p: &Plan<'_>,
    key: &KeyPair,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
) -> Result<StagedSignature, ToolError> {
    let mut input_file = open_regular_file(p.input)?;
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
            .map_err(|source| io_error(p.input, source))?;
    let rendered = digest.render();
    let claims = build_claims(p, args);
    let bytes = SignatureFile::sign(key, digest, length, claims)?.encode()?;

    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    // Only a file this call created is ever removed below.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    if let Err(e) = write_and_verify_staged(
        p,
        key,
        parsed_key,
        scratch,
        args,
        &bytes,
        &tmp,
        file,
        &mut input_file,
    ) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(StagedSignature {
        tmp,
        digest: rendered,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_and_verify_staged(
    p: &Plan<'_>,
    key: &KeyPair,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
) -> Result<(), ToolError> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk against a fresh artifact read
    // (Requirement 8.6), reusing the parsed key and worker scratch state.
    let written = read_signature_file(&mut open_regular_file(tmp)?)?;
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
    Ok(())
}

fn place_staged(p: &Plan<'_>, force: bool, tmp: &Path) -> Result<(), ToolError> {
    if force {
        if let Err(source) = fs::rename(tmp, &p.out) {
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

/// Lists the signed, uncertain and unsigned inputs on standard error
/// (Requirement 8.8). An uncertain input's signature file exists but cannot
/// be reported as either durably signed or safely unpublished.
fn report_partial(signed: &[&Path], uncertain: &[&Path], not_signed: &[&Path]) {
    let mut text = String::from("signed:");
    if signed.is_empty() {
        text.push_str(" none");
    }
    for p in signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    if !uncertain.is_empty() {
        text.push_str("\npublished but durability uncertain:");
        for p in uncertain {
            text.push_str(&format!("\n  {}", p.display()));
        }
    }
    text.push_str("\nnot signed:");
    for p in not_signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    errln!("{text}");
}

/// Computes every output path and checks them before anything is written
/// (Requirement 8.4).
fn plan(args: &SignArgs) -> Result<Vec<BatchPlan<'_>>, ToolError> {
    let mut plans = Vec::with_capacity(args.files.len());
    // Canonical forms, so `a` and `./a` are seen as one path.
    let mut seen_outputs: Vec<PathBuf> = Vec::new();
    let mut inputs: Vec<PathBuf> = Vec::new();
    for input in &args.files {
        inputs.push(fs::canonicalize(input).map_err(|source| io_error(input, source))?);
    }
    for input in &args.files {
        let file_name = input
            .file_name()
            .ok_or_else(|| ToolError::NotRegularFile(input.clone()))?;
        let mut out_name = OsString::from(file_name);
        out_name.push(SIGNATURE_SUFFIX);
        let (dir, out) = match (&args.out_dir, input.parent()) {
            (Some(d), _) => (d.clone(), d.join(&out_name)),
            (None, Some(p)) if !p.as_os_str().is_empty() => (p.to_path_buf(), p.join(&out_name)),
            (None, _) => (PathBuf::from("."), PathBuf::from(&out_name)),
        };
        // shortcut: on case-insensitive filesystems `A` and `a` aren't seen
        // as colliding here; the no-replace move still refuses the second.
        let canonical_dir = fs::canonicalize(&dir).map_err(|source| io_error(&dir, source))?;
        let canonical_out = canonical_dir.join(&out_name);
        if seen_outputs.contains(&canonical_out) || inputs.contains(&canonical_out) {
            return Err(ToolError::OutputCollision(out));
        }
        seen_outputs.push(canonical_out);
        let name = match &args.name {
            Some(n) => n.as_bytes().to_vec(),
            None => name_bytes(file_name),
        };
        plans.push(BatchPlan {
            plan: Plan {
                input,
                name,
                dir,
                out,
            },
            canonical_dir,
        });
    }
    if !args.force {
        if let Some(bp) = plans
            .iter()
            .find(|bp| fs::symlink_metadata(&bp.plan.out).is_ok())
        {
            return Err(ToolError::OutputExists(bp.plan.out.clone()));
        }
    }
    Ok(plans)
}

/// A file name's bytes, as the artifact name claim and as `verify` expects it.
pub fn name_bytes(file_name: &OsStr) -> Vec<u8> {
    file_name.as_encoded_bytes().to_vec()
}

fn build_claims(p: &Plan<'_>, args: &SignArgs) -> Claims {
    let mut claims = Claims::new(SystemClock.now()).with_name(p.name.clone());
    if let Some(v) = &args.repo {
        claims = claims.with_source_repository(v.as_bytes());
    }
    if let Some(v) = &args.revision {
        claims = claims.with_source_revision(v.as_bytes());
    }
    if let Some(v) = &args.tag {
        claims = claims.with_release_tag(v.as_bytes());
    }
    if let Some(v) = &args.run {
        claims = claims.with_ci_run(v.as_bytes());
    }
    claims
}

fn verify_options<'a>(
    p: &'a Plan<'a>,
    args: &'a SignArgs,
    pins: &'a [pqvcs_kernel::crypto::KeyId],
) -> VerifyOptions<'a> {
    fn non_empty(v: &Option<String>) -> Option<&[u8]> {
        v.as_deref().map(str::as_bytes).filter(|b| !b.is_empty())
    }
    VerifyOptions {
        pins,
        profile: None,
        digest_pin: None,
        expected_name: &p.name,
        expected_repo: non_empty(&args.repo),
        expected_revision: non_empty(&args.revision),
        expected_tag: non_empty(&args.tag),
        expected_run: non_empty(&args.run),
    }
}

/// Signs one input; returns its rendered Artifact_Digest.
fn sign_one(p: &Plan<'_>, key: &KeyPair, args: &SignArgs) -> Result<String, ToolError> {
    let mut input_file = open_regular_file(p.input)?;
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
            .map_err(|source| io_error(p.input, source))?;
    let rendered = digest.render();

    let claims = build_claims(p, args);
    let bytes = SignatureFile::sign(key, digest, length, claims)?.encode()?;

    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    // Only a file this call created is ever removed below.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    let result = write_and_place(p, key, args, &bytes, &tmp, file, &mut input_file);
    // Gone after a hard link or a rename; removes what a failure left.
    let _ = fs::remove_file(&tmp);
    result.map(|()| rendered)
}

/// Writes `bytes` to `file`, the new temporary file `tmp`, verifies them,
/// and moves them to `p.out`.
fn write_and_place(
    p: &Plan<'_>,
    key: &KeyPair,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
) -> Result<(), ToolError> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk (Requirement 8.6).
    let written = read_signature_file(&mut open_regular_file(tmp)?)?;
    let pins = [key.key_id()];
    let opts = verify_options(p, args, &pins);
    input.rewind().map_err(|source| io_error(p.input, source))?;
    verify_artifact(&written, &mut BufReader::new(input), &opts)?;

    if args.force {
        fs::rename(tmp, &p.out).map_err(|source| io_error(&p.out, source))?;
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
    Ok(())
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

fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Quotes `s` for a POSIX shell: unchanged if it has only safe characters,
/// otherwise in single quotes with each `'` written as `'\''`.
pub fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        });
    if safe {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote("v1.0"), "v1.0");
        assert_eq!(
            shell_quote("dist/app-1.0.tar.gz.pqsig"),
            "dist/app-1.0.tar.gz.pqsig"
        );
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;

    fn args(force: bool) -> SignArgs {
        SignArgs {
            files: Vec::new(),
            out_dir: None,
            hash: HashArg::Sha384,
            name: None,
            repo: None,
            revision: None,
            tag: None,
            run: None,
            force,
            key_file: None,
            profile: None,
        }
    }

    /// A `.pqsig` that appears after the existence check (step 2) and before
    /// the move is never replaced without `--force` (Requirement 8.5); the
    /// race is staged by calling step 3 on a plan whose output now exists.
    #[test]
    fn a_signature_created_after_the_check_is_left_untouched() {
        let dir = std::env::temp_dir().join(format!("pqvcs-sign-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let input = dir.join("app");
        fs::write(&input, b"app").unwrap();
        let out = dir.join("app.pqsig");
        let p = Plan {
            input: &input,
            name: b"app".to_vec(),
            dir: dir.clone(),
            out: out.clone(),
        };
        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        fs::write(&out, b"someone else's file").unwrap();

        let err = sign_one(&p, &key, &args(false)).unwrap_err();
        assert!(
            matches!(err, ToolError::OutputExists(ref o) if o == &out),
            "{err:?}"
        );
        assert_eq!(fs::read(&out).unwrap(), b"someone else's file");
        let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 2, "{left:?}");

        // With --force the move replaces it.
        sign_one(&p, &key, &args(true)).unwrap();
        assert_ne!(fs::read(&out).unwrap(), b"someone else's file");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum DirSyncFault {
        Open,
        Flush,
    }

    #[cfg(unix)]
    thread_local! {
        static DIR_SYNC_FAULTS: std::cell::RefCell<std::collections::VecDeque<(PathBuf, DirSyncFault)>> =
            const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    }

    #[cfg(unix)]
    fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
        DIR_SYNC_FAULTS.with(|faults| faults.borrow_mut().push_back((dir.into(), fault)));
    }

    #[cfg(unix)]
    pub(super) fn take_dir_sync_fault(dir: &Path) -> Option<DirSyncFault> {
        DIR_SYNC_FAULTS.with(|faults| {
            let mut faults = faults.borrow_mut();
            let index = faults.iter().position(|(target, _)| target == dir)?;
            faults.remove(index).map(|(_, fault)| fault)
        })
    }

    /// Directory-open and directory-flush failures are injected only after a
    /// hard link or rename has succeeded. The output is therefore present,
    /// the result is uncertain rather than success or clean failure, and a
    /// no-force retry refuses to replace it. These are simulated operating
    /// system failures in disposable directories, not physical power-loss
    /// evidence.
    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_after_publication_is_uncertain() {
        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        for force in [false, true] {
            for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
                let dir = std::env::temp_dir().join(format!(
                    "pqvcs-sign-publish-uncertain-{}-{force}-{:?}",
                    std::process::id(),
                    fault
                ));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir).unwrap();
                let input = dir.join("app");
                fs::write(&input, b"app").unwrap();
                let out = dir.join("app.pqsig");
                let p = Plan {
                    input: &input,
                    name: b"app".to_vec(),
                    dir: dir.clone(),
                    out: out.clone(),
                };
                fail_next_dir_sync_for_test(&dir, fault);

                let err = sign_one(&p, &key, &args(force)).unwrap_err();
                match err {
                    ToolError::PublicationUncertain { path, source } => {
                        assert_eq!(path, out);
                        assert!(
                            source.to_string().contains("injected directory"),
                            "{source}"
                        );
                    }
                    other => panic!("{other:?}"),
                }
                assert!(
                    out.is_file(),
                    "publication happened before the flush failed"
                );
                assert_eq!(
                    fs::read_dir(&dir).unwrap().count(),
                    2,
                    "no temporary file left"
                );

                let retry = sign_one(&p, &key, &args(false)).unwrap_err();
                assert!(
                    matches!(retry, ToolError::OutputExists(ref o) if o == &out),
                    "{retry:?}"
                );
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_hard_link_failure_is_no_hard_links() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-no-hard-links-{}", std::process::id()));
        let tmp_dir = Path::new("/dev/shm").join(format!(
            "pqvcs-sign-no-hard-links-tmp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let input = dir.join("app");
        fs::write(&input, b"app").unwrap();
        let out = dir.join("app.pqsig");
        let p = Plan {
            input: &input,
            name: b"app".to_vec(),
            dir: dir.clone(),
            out: out.clone(),
        };
        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let args = args(false);
        let mut input_file = open_regular_file(p.input).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
                .unwrap();
        let bytes = SignatureFile::sign(
            &key,
            digest,
            length,
            Claims::new(0).with_name(p.name.clone()),
        )
        .unwrap()
        .encode()
        .unwrap();

        // write_and_place accepts the temp file as a parameter. Putting it on
        // a different filesystem makes the link fail deterministically with
        // EXDEV while the output directory stays writable.
        let tmp = tmp_dir.join("signature-tmp");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .unwrap();
        let err =
            write_and_place(&p, &key, &args, &bytes, &tmp, file, &mut input_file).unwrap_err();
        assert!(
            matches!(err, ToolError::NoHardLinks(ref o) if o == &out),
            "{err:?}"
        );
        assert!(!out.exists());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&tmp_dir).unwrap();
    }

    #[test]
    fn batch_sign_shared_out_dir_produces_valid_signatures() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-batch-shared-{}", std::process::id()));
        let out_dir = dir.join("sigs");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&out_dir).unwrap();

        let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let mut files = Vec::new();
        for idx in 0..8usize {
            let path = dir.join(format!("artifact-{idx:02}.bin"));
            fs::write(&path, vec![u8::try_from(idx).unwrap(); 4096]).unwrap();
            files.push(path);
        }

        let sign_args = SignArgs {
            files: files.clone(),
            out_dir: Some(out_dir.clone()),
            ..args(false)
        };
        let selected = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::Quiet,
        )
        .unwrap();
        assert_eq!(selected.pair.key_id(), key.key_id());

        let pins = [key.key_id()];
        for input in &files {
            let file_name = input.file_name().unwrap();
            let mut sig_name = OsString::from(file_name);
            sig_name.push(SIGNATURE_SUFFIX);
            let sig_path = out_dir.join(sig_name);
            let sig_bytes =
                read_signature_file(&mut open_regular_file(&sig_path).unwrap()).unwrap();
            let expected_name = name_bytes(file_name);
            let opts = VerifyOptions {
                pins: &pins,
                profile: None,
                digest_pin: None,
                expected_name: &expected_name,
                expected_repo: None,
                expected_revision: None,
                expected_tag: None,
                expected_run: None,
            };
            verify_artifact(
                &sig_bytes,
                &mut BufReader::new(open_regular_file(input).unwrap()),
                &opts,
            )
            .unwrap();
        }
        assert_eq!(
            fs::read_dir(&out_dir).unwrap().count(),
            files.len(),
            "no temporary files left in shared out_dir"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mid_batch_staging_failure_cleans_up_later_staged_temps() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-batch-midfail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let a = dir.join("a");
        let b = dir.join("b");
        let c = dir.join("c");
        let d = dir.join("d");
        fs::write(&a, b"alpha").unwrap();
        std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", &b).unwrap();
        fs::write(&c, b"charlie").unwrap();
        fs::write(&d, b"delta").unwrap();

        let sign_args = SignArgs {
            files: vec![a.clone(), b.clone(), c.clone(), d.clone()],
            ..args(false)
        };
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::Json,
        )
        .unwrap_err();
        match err {
            ToolError::BatchSign {
                failed,
                source,
                signed,
                uncertain,
                not_signed,
            } => {
                assert_eq!(failed, b);
                assert!(
                    matches!(*source, ToolError::Verify(ArtifactError::DigestMismatch)),
                    "{source:?}"
                );
                assert_eq!(signed, vec![a.clone()]);
                assert!(uncertain.is_empty(), "{uncertain:?}");
                assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
            }
            other => panic!("{other:?}"),
        }

        assert!(dir.join("a.pqsig").is_file());
        assert!(!dir.join("b.pqsig").exists());
        assert!(!dir.join("c.pqsig").exists());
        assert!(!dir.join("d.pqsig").exists());
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left.len(),
            5,
            "only a, b, c, d, and a.pqsig should remain (no .tmp-* files): {left:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn batch_directory_sync_failure_marks_all_dir_files_uncertain() {
        use pqvcs_keystore::file::{fail_next_dir_sync_for_test, DirSyncFault};

        let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();

        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-sign-batch-sync-uncertain-{}-{:?}",
                std::process::id(),
                fault
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let a = dir.join("a");
            let b = dir.join("b");
            fs::write(&a, b"alpha").unwrap();
            fs::write(&b, b"beta").unwrap();

            fail_next_dir_sync_for_test(&dir, fault);
            let sign_args = SignArgs {
                files: vec![a.clone(), b.clone()],
                ..args(false)
            };
            let err = sign_with_env_and_mode(
                &sign_args,
                |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
                OutputMode::Json,
            )
            .unwrap_err();
            match err {
                ToolError::BatchSign {
                    failed,
                    source,
                    signed,
                    uncertain,
                    not_signed,
                } => {
                    assert_eq!(failed, a);
                    assert!(
                        matches!(
                            *source,
                            ToolError::PublicationUncertain { ref path, .. }
                                if path == &dir.join("a.pqsig")
                        ),
                        "{source:?}"
                    );
                    assert!(signed.is_empty(), "{signed:?}");
                    assert_eq!(uncertain, vec![a.clone(), b.clone()]);
                    assert!(not_signed.is_empty(), "{not_signed:?}");
                }
                other => panic!("{other:?}"),
            }
            assert!(dir.join("a.pqsig").is_file());
            assert!(dir.join("b.pqsig").is_file());
            assert_eq!(
                fs::read_dir(&dir).unwrap().count(),
                4,
                "no temporary files left"
            );

            // Also verify Human/Quiet mode returns PublicationUncertain directly.
            let _ = fs::remove_file(dir.join("a.pqsig"));
            let _ = fs::remove_file(dir.join("b.pqsig"));
            fail_next_dir_sync_for_test(&dir, fault);
            let err = sign_with_env_and_mode(
                &sign_args,
                |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
                OutputMode::Quiet,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ToolError::PublicationUncertain { ref path, .. }
                        if path == &dir.join("a.pqsig")
                ),
                "{err:?}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
