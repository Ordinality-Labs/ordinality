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
use pqvcs_kernel::crypto::{verify_signature, KeyId, Profile, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::hash::HashAlgorithm;

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::bundle::{
    load_verification_material, read_bounded_json_object, read_bundle_file, write_bundle_atomic,
    BundleContent, PqBundle, BUNDLE_SUFFIX,
};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json, write_json_object_field, JsonValue, JsonWriter};
use crate::keys::{
    profile_name, select_signer_with_env_and_mode, ProfileArg, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};
use crate::oidc::{
    load_trusted_tsa_keys, verify_oidc_attestation_text_with_tsa_keys, JwksResolver,
    VerifiedOidcAttestation, DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::revocation::{load_revocation_manifest, parse_and_verify_manifest};
use crate::sign::HashArg;
use crate::verify::{load_key_file_public, parse_key_id};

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

/// Verified DSSE attestation summary returned internally.
#[derive(Debug)]
struct VerifiedDsse {
    key_id: KeyId,
    alg: SigAlgorithm,
    predicate_type: String,
    subject_name: String,
    matched_digest: String,
    oidc: Option<VerifiedOidcAttestation>,
}

fn verify_dsse_signature(
    envelope: &JsonValue,
    pins: &[KeyId],
    oidc_key: Option<&KeyId>,
) -> Result<(KeyId, SigAlgorithm, Vec<u8>), ToolError> {
    let env_obj = envelope
        .as_object()
        .ok_or_else(|| ToolError::Attestation("DSSE envelope must be a JSON object".to_owned()))?;
    let payload_type = env_obj
        .get("payloadType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Attestation("DSSE envelope missing payloadType".to_owned()))?;
    if payload_type != INTOTO_PAYLOAD_TYPE {
        return Err(ToolError::Attestation(format!(
            "unsupported DSSE payloadType '{payload_type}'"
        )));
    }
    let payload_b64 = env_obj
        .get("payload")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Attestation("DSSE envelope missing payload".to_owned()))?;
    let payload_bytes = decode_standard_whitespace(payload_b64)
        .map_err(|e| ToolError::Attestation(format!("invalid base64 in DSSE payload: {e}")))?;
    let sigs = env_obj
        .get("signatures")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ToolError::Attestation("DSSE envelope missing signatures".to_owned()))?;
    if sigs.is_empty() {
        return Err(ToolError::Attestation(
            "DSSE envelope contains no signatures".to_owned(),
        ));
    }
    let pae = dsse_pae(payload_type, &payload_bytes);
    let mut last_err = "no matching signature in DSSE envelope".to_owned();
    for entry in sigs {
        let Some(s_obj) = entry.as_object() else {
            last_err = "DSSE signature entry must be an object".to_owned();
            continue;
        };
        let Some(keyid_str) = s_obj.get("keyid").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing keyid".to_owned();
            continue;
        };
        let key_id = match parse_key_id(keyid_str) {
            Ok(id) => id,
            Err(e) => {
                last_err = format!("DSSE signature keyid invalid: {e}");
                continue;
            }
        };
        let Some(alg_str) = s_obj.get("algorithm").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing algorithm".to_owned();
            continue;
        };
        let Some(alg) = SigAlgorithm::from_id(alg_str.as_bytes()) else {
            last_err = format!("unsupported DSSE signature algorithm '{alg_str}'");
            continue;
        };
        let Some(pk_hex) = s_obj.get("publicKey").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing publicKey".to_owned();
            continue;
        };
        let Ok(pk_bytes) = hex::decode(pk_hex) else {
            last_err = "DSSE signature publicKey is not valid hex".to_owned();
            continue;
        };
        let Ok(pk) = PublicKey::from_encoded(alg, &pk_bytes) else {
            last_err = "DSSE signature publicKey is invalid".to_owned();
            continue;
        };
        if pk.key_id() != key_id {
            last_err = "DSSE signature keyid does not match publicKey".to_owned();
            continue;
        }
        let pinned_ok = match oidc_key {
            Some(ok_id) => *ok_id == key_id && (pins.is_empty() || pins.contains(&key_id)),
            None => pins.contains(&key_id),
        };
        if !pinned_ok {
            last_err = format!(
                "DSSE signer key {} is not pinned",
                hex::encode(key_id.as_bytes())
            );
            continue;
        }
        let Some(sig_b64) = s_obj.get("sig").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing sig".to_owned();
            continue;
        };
        let Ok(sig_bytes) = decode_standard_whitespace(sig_b64) else {
            last_err = "DSSE signature sig is not valid base64".to_owned();
            continue;
        };
        let sig = Signature::new(alg, sig_bytes);
        match verify_signature(&pk, &pae, &sig) {
            Ok(()) => return Ok((key_id, alg, payload_bytes)),
            Err(e) => {
                last_err = format!("DSSE cryptographic signature verification failed: {e}");
            }
        }
    }
    Err(ToolError::Attestation(last_err))
}

fn verify_statement_subject(
    payload_bytes: &[u8],
    artifact_path: &Path,
    expected_predicate_type: Option<&str>,
    expected_name: Option<&str>,
) -> Result<(String, String, String), ToolError> {
    let text = std::str::from_utf8(payload_bytes)
        .map_err(|_| ToolError::Attestation("DSSE payload is not valid UTF-8".to_owned()))?;
    let stmt_val = parse_json(text)
        .map_err(|e| ToolError::Attestation(format!("invalid in-toto statement JSON: {e}")))?;
    let stmt_obj = stmt_val
        .as_object()
        .ok_or_else(|| ToolError::Attestation("in-toto statement must be an object".to_owned()))?;
    let stmt_type = stmt_obj
        .get("_type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Attestation("in-toto statement missing _type".to_owned()))?;
    if stmt_type != INTOTO_STATEMENT_TYPE_V1 {
        return Err(ToolError::Attestation(format!(
            "unsupported in-toto statement _type '{stmt_type}'"
        )));
    }
    let predicate_type = stmt_obj
        .get("predicateType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::Attestation("in-toto statement missing predicateType".to_owned())
        })?;
    if let Some(want_pt) = expected_predicate_type
        && predicate_type != want_pt
    {
        return Err(ToolError::Attestation(format!(
            "predicateType mismatch: expected '{want_pt}', got '{predicate_type}'"
        )));
    }
    let subjects = stmt_obj
        .get("subject")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::Attestation("in-toto statement missing subject array".to_owned())
        })?;
    if subjects.is_empty() {
        return Err(ToolError::Attestation(
            "in-toto statement has no subjects".to_owned(),
        ));
    }

    let mut sha384_hex: Option<String> = None;
    let mut sha512_hex: Option<String> = None;
    let compute_digest = |alg: HashAlgorithm| -> Result<String, ToolError> {
        let mut f = open_regular_file(artifact_path)?;
        let (d, _) =
            ArtifactDigest::of_reader(alg, &mut BufReader::new(&mut f)).map_err(|source| {
                ToolError::Io {
                    path: artifact_path.to_path_buf(),
                    source,
                }
            })?;
        let rendered = d.render();
        let (_, hex_part) = split_rendered_digest(&rendered)?;
        Ok(hex_part.to_owned())
    };

    for subj in subjects {
        let Some(subj_obj) = subj.as_object() else {
            continue;
        };
        let subj_name = subj_obj
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if let Some(want_name) = expected_name
            && subj_name != want_name
        {
            continue;
        }
        let Some(digest_obj) = subj_obj.get("digest").and_then(JsonValue::as_object) else {
            continue;
        };
        if let Some(expected_hex) = digest_obj.get("sha384").and_then(JsonValue::as_str) {
            let actual = match &sha384_hex {
                Some(h) => h.clone(),
                None => {
                    let h = compute_digest(HashAlgorithm::Sha384)?;
                    sha384_hex = Some(h.clone());
                    h
                }
            };
            if actual.eq_ignore_ascii_case(expected_hex) {
                return Ok((
                    predicate_type.to_owned(),
                    subj_name.to_owned(),
                    format!("sha384:{actual}"),
                ));
            }
        }
        if let Some(expected_hex) = digest_obj.get("sha512").and_then(JsonValue::as_str) {
            let actual = match &sha512_hex {
                Some(h) => h.clone(),
                None => {
                    let h = compute_digest(HashAlgorithm::Sha512)?;
                    sha512_hex = Some(h.clone());
                    h
                }
            };
            if actual.eq_ignore_ascii_case(expected_hex) {
                return Ok((
                    predicate_type.to_owned(),
                    subj_name.to_owned(),
                    format!("sha512:{actual}"),
                ));
            }
        }
    }

    Err(ToolError::Attestation(format!(
        "subject digest mismatch: {} does not match any subject in the attestation",
        artifact_path.display()
    )))
}

/// `pqvcs-sign verify-attestation`: verifies a DSSE / in-toto `.pqbundle`
/// against a target artifact file.
pub fn verify_attestation_with_mode(
    args: &VerifyAttestationArgs,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let oidc_mode =
        args.oidc_repo.is_some() || args.oidc_issuer.is_some() || args.oidc_subject.is_some();
    let mut pins = args.keys.clone();
    for path in &args.key_files {
        for id in load_key_file_public(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() && !oidc_mode {
        return Err(ToolError::Attestation(
            "verify-attestation requires --key, --key-file, or OIDC flags".to_owned(),
        ));
    }

    let expected_predicate_type = match &args.predicate_type {
        Some(raw) => Some(resolve_predicate_type(raw)?),
        None => None,
    };

    let bundle = read_bundle_file(&args.bundle)?;
    let envelope = match &bundle.content {
        BundleContent::DsseEnvelope(env) => env,
        BundleContent::Signature(_) => {
            return Err(ToolError::Attestation(format!(
                "{} is an artifact signature bundle, not a DSSE attestation bundle (use `pqvcs-sign verify --bundle`)",
                args.bundle.display()
            )));
        }
    };

    let tsa_keys = load_trusted_tsa_keys(args.tsa_cert.as_deref())?;
    let oidc = if oidc_mode {
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        let resolver = JwksResolver::new(
            issuer,
            args.oidc_jwks.as_deref(),
            args.offline,
            args.ca_bundle.as_deref(),
        )?;
        let att_text = if let Some(path) = &args.oidc_attestation {
            crate::oidc_jwks::read_bounded_utf8(path, "OIDC attestation")?
        } else {
            bundle.oidc_attestation_json().ok_or_else(|| {
                ToolError::OidcVerification(format!(
                    "bundle {} contains no embedded OIDC attestation",
                    args.bundle.display()
                ))
            })?
        };
        let att_label_path = args.oidc_attestation.as_deref().unwrap_or(&args.bundle);
        let att = verify_oidc_attestation_text_with_tsa_keys(
            att_label_path,
            &att_text,
            &resolver,
            issuer,
            args.oidc_repo.as_deref(),
            tsa_keys.as_ref(),
            false,
        )?;
        if let Some(want_sub) = args.oidc_subject.as_deref() {
            let matches_sub = att.subject.as_deref() == Some(want_sub);
            let matches_email = att.email.as_deref() == Some(want_sub);
            if !matches_sub && !matches_email {
                let actual = att
                    .subject
                    .as_deref()
                    .or(att.email.as_deref())
                    .unwrap_or("(missing)");
                return Err(ToolError::OidcVerification(format!(
                    "OIDC subject mismatch: expected '{want_sub}', got '{actual}'"
                )));
            }
        }
        Some(att)
    } else {
        None
    };

    let (key_id, alg, payload_bytes) =
        verify_dsse_signature(envelope, &pins, oidc.as_ref().map(|a| &a.key_id))?;

    if let Some(rev_json) = bundle.revocation_manifest_json() {
        let rev = parse_and_verify_manifest(&rev_json, &args.revocation_authorities).map_err(
            |reason| ToolError::RevocationManifest {
                path: args.bundle.clone(),
                reason,
            },
        )?;
        rev.check_not_revoked(&key_id)?;
    }
    if let Some(rev_path) = &args.revocation_file {
        let rev = load_revocation_manifest(rev_path, &args.revocation_authorities)?;
        rev.check_not_revoked(&key_id)?;
    }

    let (predicate_type, subject_name, matched_digest) = verify_statement_subject(
        &payload_bytes,
        &args.file,
        expected_predicate_type.as_deref(),
        args.name.as_deref(),
    )?;

    let verified = VerifiedDsse {
        key_id,
        alg,
        predicate_type,
        subject_name,
        matched_digest,
        oidc,
    };

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            let mut out = BatchOut::default();
            out.line(format_args!(
                "{} {}",
                style.ok("verified attestation"),
                args.file.display()
            ));
            out.line(format_args!(
                "  {}    {}",
                style.label("digest"),
                verified.matched_digest
            ));
            out.line(format_args!(
                "  {}   {}",
                style.label("subject"),
                escape(verified.subject_name.as_bytes())
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("predicate"),
                escape(verified.predicate_type.as_bytes())
            ));
            out.line(format_args!(
                "  {}       {}",
                style.label("key"),
                style.key_id(&hex::encode(verified.key_id.as_bytes()))
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("algorithm"),
                escape(verified.alg.id())
            ));
            if let Some(ref att) = verified.oidc {
                out.line(format_args!(
                    "  {}      issuer={}",
                    style.label("oidc"),
                    escape(att.issuer.as_bytes())
                ));
                if let Some(ref repo) = att.repository {
                    out.line(format_args!(
                        "  {} {}",
                        style.label("oidc_repo"),
                        escape(repo.as_bytes())
                    ));
                }
            }
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let file_str = args.file.display().to_string();
            let bundle_str = args.bundle.display().to_string();
            let key_id_hex = hex::encode(verified.key_id.as_bytes());
            let alg_str = escape(verified.alg.id());
            json::write_success_stream("verify-attestation", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", true);
                    obj.field_str("file", &file_str);
                    obj.field_str("bundle", &bundle_str);
                    obj.field_str("digest", &verified.matched_digest);
                    obj.field_str("subject", &escape(verified.subject_name.as_bytes()));
                    obj.field_str(
                        "predicate_type",
                        &escape(verified.predicate_type.as_bytes()),
                    );
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("algorithm", &alg_str);
                    if let Some(ref att) = verified.oidc {
                        obj.field_object("oidc", |o| {
                            o.field_str("issuer", &att.issuer);
                            o.field_opt_str("repository", att.repository.as_deref());
                            o.field_opt_str("subject", att.subject.as_deref());
                        });
                    }
                });
            })
        }
    }
}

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
