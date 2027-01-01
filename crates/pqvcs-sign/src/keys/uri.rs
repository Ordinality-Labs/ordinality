use std::ffi::OsString;
use std::path::Path;

use pqvcs_kernel::crypto::Profile;
use pqvcs_keystore::{
    CloudKmsSigner, KeyUri, OsKeychainSigner, Pkcs11Signer, SignerBackend, SignerBackendKind,
};
use zeroize::Zeroizing;

use super::{
    check_profile, load_key_file_metadata, signer_backend_kind_from_arg, KeySource,
    SelectedKeyMetadata, SignerBackendArg, KMS_BEARER_TOKEN_VAR, KMS_ENDPOINT_VAR,
    SIGNING_KEY_URI_VAR,
};
use crate::error::ToolError;
use crate::https_kms::HttpsKmsSigner;
use crate::output::OutputMode;

pub(super) fn resolve_effective_key_uri(
    signer_backend: Option<SignerBackendArg>,
    key_uri: Option<&str>,
    key_file: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<(String, KeyUri)>, ToolError> {
    let requested_kind = signer_backend.map(signer_backend_kind_from_arg);
    let effective_uri: Option<String> = match key_uri {
        Some(u) => Some(u.to_owned()),
        None => env(SIGNING_KEY_URI_VAR)
            .filter(|v| !v.is_empty())
            .map(|v| {
                v.into_string().map_err(|_| {
                    ToolError::SignerBackend(format!("{SIGNING_KEY_URI_VAR} is not valid UTF-8"))
                })
            })
            .transpose()?,
    };
    let Some(uri_str) = effective_uri else {
        if let Some(want) = requested_kind
            && want != SignerBackendKind::Software
        {
            return Err(ToolError::SignerBackend(format!(
                "--signer-backend {want} requires --key-uri <URI> (or {SIGNING_KEY_URI_VAR})"
            )));
        }
        return Ok(None);
    };
    if key_file.is_some() {
        return Err(ToolError::SignerBackend(
            "--key-uri cannot be combined with --key-file".to_owned(),
        ));
    }
    let parsed = KeyUri::parse(&uri_str).map_err(|e| ToolError::SignerBackend(e.to_string()))?;
    if let Some(want) = requested_kind
        && parsed.backend_kind() != want
    {
        return Err(ToolError::SignerBackend(format!(
            "--signer-backend {want} does not match key URI '{uri_str}' (implies {})",
            parsed.backend_kind()
        )));
    }
    Ok(Some((uri_str, parsed)))
}

pub(super) fn open_remote_cloud_kms_signer(
    provider: &str,
    key_id: &str,
    raw: &str,
    ca_bundle: Option<&Path>,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<Box<dyn SignerBackend>>, ToolError> {
    let has_helper = env("PQVCS_KMS_HELPER").is_some_and(|v| !v.is_empty());
    let has_mock = env("PQVCS_KMS_MOCK_DIR").is_some_and(|v| !v.is_empty());
    if let Some(ep) = env(KMS_ENDPOINT_VAR).filter(|v| !v.is_empty()) {
        let ep_str = ep.into_string().map_err(|_| {
            ToolError::SignerBackend(format!("{KMS_ENDPOINT_VAR} is not valid UTF-8"))
        })?;
        let bearer = env(KMS_BEARER_TOKEN_VAR)
            .filter(|v| !v.is_empty())
            .and_then(|v| v.into_string().ok())
            .map(Zeroizing::new);
        return Ok(Some(Box::new(HttpsKmsSigner::open(
            &ep_str, provider, key_id, raw, ca_bundle, bearer,
        )?)));
    }
    if !has_helper && !has_mock && matches!(provider, "aws" | "gcp" | "azure") {
        return Ok(Some(crate::cloud_kms::open_native_cloud_kms(
            provider, key_id, raw, ca_bundle, env,
        )?));
    }
    Ok(None)
}

pub(super) fn resolve_key_uri_metadata(
    parsed: KeyUri,
    ca_bundle: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKeyMetadata, ToolError> {
    let selected = match parsed {
        KeyUri::File(path) => {
            let (key_id, alg) = load_key_file_metadata(&path, mode)?;
            SelectedKeyMetadata {
                key_id,
                alg,
                backend: SignerBackendKind::Software,
                source: KeySource::KeyFile(path),
            }
        }
        KeyUri::OsKeychain {
            service,
            account,
            raw,
        } => {
            let (key_id, alg) = OsKeychainSigner::load_metadata(&service, &account, &raw, &env)
                .map_err(|e| ToolError::SignerBackend(e.to_string()))?;
            SelectedKeyMetadata {
                key_id,
                alg,
                backend: SignerBackendKind::OsKeychain,
                source: KeySource::OsKeychain(raw),
            }
        }
        KeyUri::Pkcs11 {
            token,
            object,
            slot_id,
            module_path,
            raw,
        } => {
            let (key_id, alg) = Pkcs11Signer::load_metadata_with_options(
                token.as_deref(),
                &object,
                slot_id.as_deref(),
                module_path.as_deref(),
                &raw,
                &env,
            )
            .map_err(|e| ToolError::SignerBackend(e.to_string()))?;
            SelectedKeyMetadata {
                key_id,
                alg,
                backend: SignerBackendKind::Pkcs11,
                source: KeySource::Pkcs11(raw),
            }
        }
        KeyUri::CloudKms {
            provider,
            key_id,
            raw,
        } => {
            let (key_id, alg) =
                match open_remote_cloud_kms_signer(&provider, &key_id, &raw, ca_bundle, &env)? {
                    Some(remote) => (remote.key_id(), remote.alg()),
                    None => CloudKmsSigner::load_metadata(&provider, &key_id, &raw, &env)
                        .map_err(|e| ToolError::SignerBackend(e.to_string()))?,
                };
            SelectedKeyMetadata {
                key_id,
                alg,
                backend: SignerBackendKind::CloudKms,
                source: KeySource::CloudKms(raw),
            }
        }
    };
    check_profile(selected.alg.profile(), profile)?;
    Ok(selected)
}
