//! Post-quantum DSSE envelopes and in-toto Statement v1 attestations
//! (`pqvcs-sign attest` and `pqvcs-sign verify-attestation`).
//!
//! Wraps in-toto Statement v1 JSON payloads (`https://in-toto.io/Statement/v1`)
//! — including SLSA Provenance v1, SPDX, and CycloneDX SBOM predicates — inside
//! a standard DSSE v1 envelope signed over DSSE Pre-Authentication Encoding
//! (PAE) with a `pqvcs-kernel` post-quantum key, packaged as a `.pqbundle`
//! (`ordinality.bundle.v1`).

use std::ffi::OsString;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::{KeyId, Profile};

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::bundle::{
    load_verification_material, read_bounded_json_object, write_bundle_atomic, PqBundle,
    BUNDLE_SUFFIX,
};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json, write_json_object_field, JsonValue, JsonWriter};
use crate::keys::{
    profile_name, select_signer_with_env_and_mode, ProfileArg, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::sign::HashArg;
use crate::verify::parse_key_id;

/// Standard DSSE payload type for in-toto statements.
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Standard in-toto Statement v1 type URI.
pub const INTOTO_STATEMENT_TYPE_V1: &str = "https://in-toto.io/Statement/v1";
/// SLSA Provenance v1 predicate type URI.
pub const SLSA_PROVENANCE_V1_TYPE: &str = "https://slsa.dev/provenance/v1";
/// SPDX SBOM predicate type URI.
pub const SPDX_PREDICATE_TYPE: &str = "https://spdx.dev/Document";
/// CycloneDX SBOM predicate type URI.
pub const CYCLONEDX_PREDICATE_TYPE: &str = "https://cyclonedx.org/bom";
/// Maximum predicate JSON file size (512 KiB).
const MAX_PREDICATE_LEN: u64 = 512 * 1024;
/// Default suffix for DSSE attestation bundles when `--out` is omitted.
const ATTESTATION_BUNDLE_SUFFIX: &str = ".intoto.pqbundle";

/// Flags for `pqvcs-sign attest`.
#[derive(Debug, Args)]
pub struct AttestArgs {
    /// Subject artifact file to attest.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    #[arg(
        long = "predicate-type",
        value_name = "TYPE",
        default_value = "slsa-provenance"
    )]
    pub predicate_type: String,
    /// Path to a JSON predicate file (optional for `slsa-provenance`, required for other types).
    #[arg(long = "predicate", value_name = "PATH")]
    pub predicate: Option<PathBuf>,
    /// Output `.pqbundle` path (defaults to `<FILE>.intoto.pqbundle`).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Subject digest hash algorithm.
    #[arg(long, value_enum, value_name = "ALG", default_value = "sha384")]
    pub hash: HashArg,
    /// Subject name to record (defaults to FILE's file name).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Optional source repository URI for synthesized SLSA provenance.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Optional source revision for synthesized SLSA provenance.
    #[arg(long, value_name = "REV")]
    pub revision: Option<String>,
    /// Optional CI run URI for synthesized SLSA provenance.
    #[arg(long, value_name = "RUN")]
    pub run: Option<String>,
    /// Replace an existing output bundle file.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Optional OIDC attestation JSON file to embed in the `.pqbundle`.
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Optional transparency log proof JSON file to embed in the `.pqbundle`.
    #[arg(long = "tlog-proof", value_name = "PATH")]
    pub tlog_proof: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed in the `.pqbundle`.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed in the `.pqbundle`.
    #[arg(long = "timestamp-token", value_name = "PATH")]
    pub timestamp_token: Option<PathBuf>,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS endpoints (requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign verify-attestation`.
#[derive(Debug, Args)]
pub struct VerifyAttestationArgs {
    /// Subject artifact file whose digest must match the attestation.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Path to the `.pqbundle` attestation file.
    #[arg(long = "bundle", value_name = "PATH")]
    pub bundle: PathBuf,
    /// A pinned Key_ID (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present_any = ["key_files", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub keys: Vec<KeyId>,
    /// Read pinned Key_IDs from this file. Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present_any = ["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub key_files: Vec<PathBuf>,
    /// Expected predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    #[arg(long = "predicate-type", value_name = "TYPE")]
    pub predicate_type: Option<String>,
    /// Expected subject name (if omitted, any subject matching the file digest is accepted).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL.
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`).
    #[arg(long = "oidc-repo", value_name = "OWNER/NAME")]
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email`).
    #[arg(long = "oidc-subject", value_name = "SUBJECT")]
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    #[arg(long = "oidc-jwks", value_name = "PATH")]
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (otherwise uses embedded bundle material).
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery; require `--oidc-jwks` or cached JWKS.
    #[arg(long)]
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery.
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens.
    #[arg(long = "tsa-cert", value_name = "PATH")]
    pub tsa_cert: Option<PathBuf>,
    /// Signed revocation manifest checked offline (in addition to any manifest embedded in the bundle).
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys.
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyId>,
}

/// Expands well-known predicate shorthands (`slsa-provenance`, `spdx`, `cyclonedx`)
/// to their canonical in-toto URI, passing full URIs through unchanged.
pub fn resolve_predicate_type(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::Attestation(
            "--predicate-type must not be empty".to_owned(),
        ));
    }
    Ok(match trimmed {
        "slsa-provenance" | "slsa" => SLSA_PROVENANCE_V1_TYPE.to_owned(),
        "spdx" => SPDX_PREDICATE_TYPE.to_owned(),
        "cyclonedx" => CYCLONEDX_PREDICATE_TYPE.to_owned(),
        other => other.to_owned(),
    })
}

/// Computes the standard DSSE v1 Pre-Authentication Encoding (PAE):
/// `DSSEv1 <len(type)> <type> <len(body)> <body>`.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len().saturating_add(payload.len()));
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn default_attestation_out_path(file: &Path) -> Result<PathBuf, ToolError> {
    let file_name = file
        .file_name()
        .ok_or_else(|| ToolError::NotRegularFile(file.to_path_buf()))?;
    let mut out_name = OsString::from(file_name);
    out_name.push(ATTESTATION_BUNDLE_SUFFIX);
    Ok(match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(out_name),
        _ => PathBuf::from(out_name),
    })
}

fn split_rendered_digest(rendered: &str) -> Result<(&str, &str), ToolError> {
    rendered
        .split_once(':')
        .ok_or_else(|| ToolError::Attestation("invalid rendered artifact digest".to_owned()))
}

fn build_default_slsa_predicate(args: &AttestArgs) -> Result<JsonValue, ToolError> {
    let mut w = JsonWriter::new();
    w.object(|obj| {
        obj.field_object("buildDefinition", |bd| {
            bd.field_str(
                "buildType",
                "https://ordinality.dev/buildtypes/pqvcs-sign/v1",
            );
            bd.field_object("externalParameters", |ep| {
                ep.field_opt_str("repository", args.repo.as_deref());
                ep.field_opt_str("revision", args.revision.as_deref());
            });
        });
        obj.field_object("runDetails", |rd| {
            rd.field_object("builder", |b| {
                b.field_str("id", "https://ordinality.dev/pqvcs-sign/v1");
            });
            rd.field_object("metadata", |m| {
                m.field_opt_str("invocationId", args.run.as_deref());
            });
        });
    });
    parse_json(&w.into_string()).map_err(ToolError::Attestation)
}

/// `pqvcs-sign attest`: creates a post-quantum signed DSSE / in-toto Statement v1
/// attestation packaged as a `.pqbundle`.
pub fn attest_with_mode(args: &AttestArgs, mode: OutputMode) -> Result<(), ToolError> {
    attest_with_env_and_mode(args, |name| std::env::var_os(name), mode)
}

/// Like [`attest_with_mode`], reading environment variables from `env`.
pub(crate) fn attest_with_env_and_mode(
    args: &AttestArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let predicate_type = resolve_predicate_type(&args.predicate_type)?;
    let predicate_val = match &args.predicate {
        Some(path) => read_bounded_json_object(path, "predicate", MAX_PREDICATE_LEN)?,
        None if predicate_type == SLSA_PROVENANCE_V1_TYPE => build_default_slsa_predicate(args)?,
        None => {
            return Err(ToolError::Attestation(format!(
                "--predicate <PATH> is required for predicate type '{predicate_type}'"
            )));
        }
    };

    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )?;
    let signer = selected.signer.as_ref();

    let mut input_file = open_regular_file(&args.file)?;
    let (digest, _len) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file)).map_err(
            |source| ToolError::Io {
                path: args.file.clone(),
                source,
            },
        )?;
    let digest_rendered = digest.render();
    let (alg_name, hex_digest) = split_rendered_digest(&digest_rendered)?;

    let subject_name = match &args.name {
        Some(n) => n.clone(),
        None => args
            .file
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .ok_or_else(|| ToolError::NotRegularFile(args.file.clone()))?,
    };

    let mut stmt_writer = JsonWriter::new();
    stmt_writer.object(|stmt| {
        stmt.field_str("_type", INTOTO_STATEMENT_TYPE_V1);
        stmt.field_array("subject", |arr| {
            arr.object(|subj| {
                subj.field_str("name", &subject_name);
                subj.field_object("digest", |d| {
                    d.field_str(alg_name, hex_digest);
                });
            });
        });
        stmt.field_str("predicateType", &predicate_type);
        write_json_object_field(stmt, "predicate", &predicate_val);
    });
    let statement_json = stmt_writer.into_string();
    let pae = dsse_pae(INTOTO_PAYLOAD_TYPE, statement_json.as_bytes());
    let sig = signer.sign(&pae)?;

    let key_id_hex = hex::encode(signer.key_id().as_bytes());
    let alg_id = escape(signer.alg().id());
    let pubkey_hex = hex::encode(signer.public_key().encode());
    let sig_b64 = encode_standard(sig.bytes());
    let payload_b64 = encode_standard(statement_json.as_bytes());

    let mut env_writer = JsonWriter::new();
    env_writer.object(|env_obj| {
        env_obj.field_str("payloadType", INTOTO_PAYLOAD_TYPE);
        env_obj.field_str("payload", &payload_b64);
        env_obj.field_array("signatures", |sigs| {
            sigs.object(|s| {
                s.field_str("keyid", &key_id_hex);
                s.field_str("algorithm", &alg_id);
                s.field_str("publicKey", &pubkey_hex);
                s.field_str("sig", &sig_b64);
            });
        });
    });
    let envelope_val = parse_json(&env_writer.into_string()).map_err(ToolError::Attestation)?;

    let vm = load_verification_material(
        args.oidc_attestation.as_deref(),
        args.tlog_proof.as_deref(),
        args.revocation_file.as_deref(),
        args.timestamp_token.as_deref(),
    )?;
    let bundle = PqBundle::from_dsse(envelope_val, vm);
    let out_path = match &args.out {
        Some(p) => p.clone(),
        None => default_attestation_out_path(&args.file)?,
    };
    write_bundle_atomic(&out_path, &bundle.to_json_string(), args.force)?;

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            let mut out = BatchOut::default();
            out.line(format_args!(
                "{} {}",
                style.ok("attested"),
                args.file.display()
            ));
            out.line(format_args!(
                "  {}    {digest_rendered}",
                style.label("digest")
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("predicate"),
                escape(predicate_type.as_bytes())
            ));
            out.line(format_args!(
                "  {}       {}",
                style.label("key"),
                style.key_id(&key_id_hex)
            ));
            out.line(format_args!(
                "  {}    {}",
                style.label("bundle"),
                out_path.display()
            ));
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let file_str = args.file.display().to_string();
            let bundle_str = out_path.display().to_string();
            json::write_success_stream("attest", |w| {
                w.object(|obj| {
                    obj.field_str("file", &file_str);
                    obj.field_str("bundle", &bundle_str);
                    obj.field_str("digest", &digest_rendered);
                    obj.field_str("predicate_type", &predicate_type);
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("profile", profile_name(signer.profile()));
                    obj.field_str("algorithm", &alg_id);
                });
            })
        }
    }
}

mod verify;
pub use verify::verify_attestation_with_mode;

/// Inspects a parsed DSSE envelope to extract untrusted summary fields for `pqvcs-sign inspect`.
pub(crate) struct DsseInspectSummary {
    pub(crate) payload_type: String,
    pub(crate) predicate_type: Option<String>,
    pub(crate) subjects: Vec<String>,
    pub(crate) signer_key_ids: Vec<String>,
}

pub(crate) fn summarize_dsse_for_inspect(
    envelope: &JsonValue,
) -> Result<DsseInspectSummary, ToolError> {
    let env_obj = envelope
        .as_object()
        .ok_or_else(|| ToolError::Bundle("DSSE envelope must be a JSON object".to_owned()))?;
    let payload_type = env_obj
        .get("payloadType")
        .and_then(JsonValue::as_str)
        .unwrap_or("(missing)")
        .to_owned();
    let mut signer_key_ids = Vec::new();
    if let Some(sigs) = env_obj.get("signatures").and_then(JsonValue::as_array) {
        for s in sigs {
            if let Some(k) = s
                .as_object()
                .and_then(|o| o.get("keyid"))
                .and_then(JsonValue::as_str)
            {
                signer_key_ids.push(k.to_owned());
            }
        }
    }
    let mut predicate_type = None;
    let mut subjects = Vec::new();
    if let Some(payload_b64) = env_obj.get("payload").and_then(JsonValue::as_str)
        && let Ok(bytes) = decode_standard_whitespace(payload_b64)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && let Ok(stmt) = parse_json(text)
        && let Some(stmt_obj) = stmt.as_object()
    {
        predicate_type = stmt_obj
            .get("predicateType")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        if let Some(arr) = stmt_obj.get("subject").and_then(JsonValue::as_array) {
            for subj in arr {
                if let Some(name) = subj
                    .as_object()
                    .and_then(|o| o.get("name"))
                    .and_then(JsonValue::as_str)
                {
                    subjects.push(name.to_owned());
                }
            }
        }
    }
    Ok(DsseInspectSummary {
        payload_type,
        predicate_type,
        subjects,
        signer_key_ids,
    })
}

#[allow(dead_code)]
fn _bundle_suffix_used() -> &'static str {
    BUNDLE_SUFFIX
}

#[cfg(test)]
mod tests;
