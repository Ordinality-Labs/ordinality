//! `verify` (check a file against pinned Key_IDs) and `inspect` (show a
//! Signature_File without trusting it). Requirements 9 and 10. Task 5.4.
//!
//! Every check is the kernel's [`verify_artifact`]; this module only reads
//! the files, parses the flags and prints. Text from a Signature_File is
//! shown through [`escape`] (Requirement 10.3).

use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::artifact::{
    read_signature_file, verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifyOptions,
};
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::ArtifactError;

use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::keys::{profile_name, ProfileArg};
use crate::output::{self, OutputMode};
use crate::sign::{name_bytes, SIGNATURE_SUFFIX};

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The file to verify.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    #[arg(long = "key", required = true, value_name = "KEY_ID", value_parser = parse_key_id)]
    pub keys: Vec<KeyId>,
    /// The signature file (default: FILE.pqsig).
    #[arg(long, value_name = "FILE")]
    pub sig: Option<PathBuf>,
    /// Also require this digest, as sha384:<hex> or sha512:<hex>.
    #[arg(long, value_name = "DIGEST", value_parser = parse_digest)]
    pub digest: Option<ArtifactDigest>,
    /// The profile the signature must use.
    #[arg(long, value_enum, value_name = "PROFILE")]
    pub profile: Option<ProfileArg>,
    /// The signed name to expect, instead of FILE's file name.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// The signed release tag to expect.
    #[arg(long, value_name = "TAG")]
    pub tag: Option<String>,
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
    let mut file = File::open(path).map_err(|source| io_error(path, source))?;
    read_signature_file(&mut file).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(path, source),
        other => other.into(),
    })
}

/// `pqvcs-sign verify`: verifies one file (Requirement 9). `main` prints a
/// failure as `pqvcs-sign: verification failed: <reason>`.
pub fn verify(args: &VerifyArgs) -> Result<(), ToolError> {
    verify_with_mode(args, OutputMode::Human)
}

/// Like [`verify`], formatting output according to `mode`.
pub fn verify_with_mode(args: &VerifyArgs, mode: OutputMode) -> Result<(), ToolError> {
    let sig_path = args.sig.clone().unwrap_or_else(|| {
        let mut p = args.file.clone().into_os_string();
        p.push(SIGNATURE_SUFFIX);
        PathBuf::from(p)
    });
    let sig = read_sig(&sig_path)?;
    let meta = fs::metadata(&args.file).map_err(|source| io_error(&args.file, source))?;
    if !meta.is_file() {
        return Err(ToolError::NotRegularFile(args.file.clone()));
    }
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => args.file.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins: &args.keys,
        profile: args.profile.map(Profile::from),
        digest_pin: args.digest.as_ref(),
        expected_name: &expected_name,
        expected_tag: args.tag.as_deref().map(str::as_bytes),
    };
    let file = File::open(&args.file).map_err(|source| io_error(&args.file, source))?;
    let v = verify_artifact(&sig, &mut BufReader::new(file), &opts).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(&args.file, source),
        other => other.into(),
    })?;

    match mode {
        OutputMode::Human => {
            outln!("verified {}", args.file.display());
            outln!("  digest     {}", v.digest);
            outln!("  key        {}", hex::encode(v.key_id.as_bytes()));
            outln!(
                "  profile    {} ({})",
                profile_name(v.profile),
                escape(v.alg.id())
            );
            outln!("  statement  {}", v.statement_id);
            outln!("claims made by the signer (not checked by anyone):");
            print_claims(&v.claims)?;
            outln!("Pin the digest and the key, not the .pqsig file.");
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("verified", Json::Bool(true)),
                ("file", Json::text(args.file.display().to_string())),
                ("signature", Json::text(sig_path.display().to_string())),
                ("digest", Json::text(v.digest.render())),
                ("key_id", Json::text(hex::encode(v.key_id.as_bytes()))),
                ("profile", Json::text(profile_name(v.profile))),
                ("algorithm", Json::text(escape(v.alg.id()))),
                ("statement_id", Json::text(v.statement_id.to_string())),
                ("claims", claims_json(&v.claims)),
            ]);
            output::write_raw_out(&json::success("verify", data))
        }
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
            let data = Json::Object(vec![
                ("verified", Json::Bool(false)),
                ("file", Json::text(args.signature.display().to_string())),
                (
                    "profile",
                    Json::text(profile_name(statement.header.profile)),
                ),
                ("algorithm", Json::text(escape(statement.header.alg.id()))),
                (
                    "key_id",
                    Json::text(hex::encode(s.signer.key_id().as_bytes())),
                ),
                ("digest", Json::text(s.digest.render())),
                ("length", Json::Number(s.length)),
                ("statement_id", Json::text(statement_id.to_string())),
                ("claims", claims_json(&s.claims)),
            ]);
            output::write_raw_out(&json::success("inspect", data))
        }
    }
}

/// Encodes untrusted Claims for JSON output, escaping bytes before JSON string
/// encoding so control characters and invalid UTF-8 remain deterministic
/// printable text.
fn claims_json(c: &Claims) -> Json {
    let opt = |v: &Option<Vec<u8>>| Json::opt_text(v.as_deref().map(escape));
    Json::Object(vec![
        ("name", opt(&c.name)),
        ("repository", opt(&c.source_repository)),
        ("revision", opt(&c.source_revision)),
        ("tag", opt(&c.release_tag)),
        ("run", opt(&c.ci_run)),
        ("signed_at_utc", Json::text(utc_time(c.signing_time))),
        ("signed_at_ms", Json::Number(c.signing_time)),
    ])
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
