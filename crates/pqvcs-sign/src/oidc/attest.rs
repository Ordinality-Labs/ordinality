//! `pqvcs-sign key attest-oidc` implementation.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use zeroize::Zeroizing;

use super::{
    binding_payload, parse_jwt_compact, validate_rfc3161_der, AttestOidcArgs,
    OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX, OIDC_CLIENT_ID_VAR, OIDC_ISSUER_VAR,
    OIDC_TOKEN_VAR, TSA_URL_VAR,
};
use crate::base64::encode_standard;
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::keys::{create_temp, select_signer_with_env_and_mode, sync_dir};
use crate::oidc_jwks::{load_tsa_cert, read_bounded_bytes};
use crate::output::{OutputFormat, OutputMode};
use crate::rfc3161;

pub(super) fn attest_oidc_with_mode(
    args: &AttestOidcArgs,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        args.profile.map(Profile::from),
        |name| std::env::var_os(name),
        mode,
    )?;
    let key_id = selected.signer.key_id();
    let key_id_hex = hex::encode(key_id.as_bytes());
    let expected_aud = format!("{OIDC_AUDIENCE_PREFIX}{key_id_hex}");

    let token = if args.interactive {
        let issuer = args
            .oidc_issuer
            .clone()
            .or_else(|| std::env::var(OIDC_ISSUER_VAR).ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ToolError::OidcVerification(format!(
                    "--interactive requires --oidc-issuer or {OIDC_ISSUER_VAR}"
                ))
            })?;
        let client_id = args
            .oidc_client_id
            .clone()
            .or_else(|| std::env::var(OIDC_CLIENT_ID_VAR).ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ToolError::OidcVerification(format!(
                    "--interactive requires --oidc-client-id or {OIDC_CLIENT_ID_VAR}"
                ))
            })?;
        let id_token = crate::oidc_pkce::run_interactive_pkce_login(
            &issuer,
            &client_id,
            &expected_aud,
            args.oidc_redirect_port,
            args.no_browser,
            args.ca_bundle.as_deref(),
        )?;
        Zeroizing::new(id_token.trim().to_owned())
    } else {
        let raw_token = std::env::var(OIDC_TOKEN_VAR).map_err(|_| {
            ToolError::OidcVerification(format!(
                "{OIDC_TOKEN_VAR} is not set; supply the OIDC JWT via the environment or use --interactive"
            ))
        })?;
        Zeroizing::new(raw_token.trim().to_owned())
    };
    if token.is_empty() {
        return Err(ToolError::OidcVerification(format!(
            "{OIDC_TOKEN_VAR} is set but empty"
        )));
    }
    let parsed_jwt = parse_jwt_compact(&token).map_err(ToolError::OidcVerification)?;

    let key_bound = parsed_jwt.audiences.iter().any(|a| a == &expected_aud)
        || parsed_jwt.nonce.as_deref() == Some(expected_aud.as_str());
    if !key_bound {
        return Err(ToolError::OidcVerification(format!(
            "OIDC token audience or nonce does not bind this ephemeral key (expected '{expected_aud}')"
        )));
    }

    let tsa_cert = load_tsa_cert(args.tsa_cert.as_deref())?;
    let tsa_url = args
        .tsa_url
        .clone()
        .or_else(|| std::env::var(TSA_URL_VAR).ok())
        .filter(|s| !s.trim().is_empty());

    let rfc3161_b64 = match (&args.timestamp_token, tsa_url.as_deref()) {
        (Some(path), _) => {
            let der = read_bounded_bytes(path, "RFC 3161 timestamp token")?;
            validate_rfc3161_der(&der).map_err(ToolError::OidcVerification)?;
            if let Some(cert_bytes) = tsa_cert.as_deref() {
                let _ = rfc3161::verify_rfc3161_timestamp(&der, token.as_bytes(), cert_bytes)
                    .map_err(ToolError::OidcVerification)?;
            }
            Some(encode_standard(&der))
        }
        (None, Some(url)) => {
            let der = rfc3161::request_timestamp_https(
                url,
                token.as_bytes(),
                tsa_cert.as_deref(),
                args.ca_bundle.as_deref(),
            )
            .map_err(ToolError::OidcVerification)?;
            Some(encode_standard(&der))
        }
        (None, None) => None,
    };

    let created_at_ms = SystemClock.now();
    let payload = binding_payload(&key_id, &token, rfc3161_b64.as_deref(), created_at_ms);
    let binding_sig = selected.signer.sign(&payload)?;
    let pk = selected.signer.public_key();

    let claims_obj = Json::Object(vec![
        ("issuer", Json::text(&parsed_jwt.issuer)),
        ("subject", Json::opt_text(parsed_jwt.subject.as_deref())),
        ("email", Json::opt_text(parsed_jwt.email.as_deref())),
        (
            "audience",
            Json::Array(parsed_jwt.audiences.iter().map(Json::text).collect()),
        ),
        (
            "repository",
            Json::opt_text(parsed_jwt.repository.as_deref()),
        ),
        ("workflow", Json::opt_text(parsed_jwt.workflow.as_deref())),
        ("sha", Json::opt_text(parsed_jwt.sha.as_deref())),
        ("ref", Json::opt_text(parsed_jwt.git_ref.as_deref())),
        ("iat", parsed_jwt.iat.map_or(Json::Null, Json::Number)),
        ("exp", parsed_jwt.exp.map_or(Json::Null, Json::Number)),
    ]);

    let doc = Json::Object(vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        ("ephemeral_key_id", Json::text(&key_id_hex)),
        ("ephemeral_algorithm", Json::text(escape(pk.alg().id()))),
        ("ephemeral_public_key", Json::text(hex::encode(pk.encode()))),
        ("oidc_token", Json::text(token.as_str())),
        ("claims", claims_obj),
        (
            "rfc3161_timestamp_token",
            Json::opt_text(rfc3161_b64.as_deref()),
        ),
        ("created_at_ms", Json::Number(created_at_ms)),
        (
            "binding_signature",
            Json::text(hex::encode(binding_sig.bytes())),
        ),
    ]);
    let mut rendered = doc.render();
    rendered.push('\n');

    let dir = args
        .out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(args.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, &args.out) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: args.out.clone(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: args.out.clone(),
            source,
        });
    }

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            outln!("{} {}", style.ok("attested"), style.key_id(&key_id_hex));
            outln!("{}   {}", style.label("issuer"), parsed_jwt.issuer);
            if let Some(repo) = &parsed_jwt.repository {
                outln!("{}     {repo}", style.label("repo"));
            }
            outln!("{}     {}", style.label("file"), args.out.display());
            Ok(())
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let attestation = args.out.display().to_string();
            json::write_success_stream("key attest-oidc", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("issuer", &parsed_jwt.issuer);
                    obj.field_opt_str("repository", parsed_jwt.repository.as_deref());
                    obj.field_str("attestation", &attestation);
                    obj.field_bool("has_timestamp_token", rfc3161_b64.is_some());
                });
            })
        }
    }
}
