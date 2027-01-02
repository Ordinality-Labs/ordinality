//! Single-file offline verification bundles (`.pqbundle`, schema `ordinality.bundle.v1`).
//!
//! Consolidates an artifact `.pqsig` payload (or a DSSE attestation envelope)
//! together with optional OIDC attestation, transparency log proof (Rekor or
//! Ordinality), RFC 3161 timestamp token, and signed revocation manifest
//! snapshot into one bounded, offline-verifiable JSON document.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::error::ToolError;
use crate::json::{parse_json, render_json_value, write_json_object_field, JsonValue, JsonWriter};
use crate::keys::{create_temp, sync_dir};
use crate::regular_file::read_regular_file_bounded;
use crate::rfc3161::{
    check_rfc3161_imprint, validate_rfc3161_der, verify_parsed_rfc3161_timestamp, TrustedTsaKeys,
};

/// Schema identifier for `.pqbundle` files.
pub const BUNDLE_SCHEMA: &str = "ordinality.bundle.v1";
/// Media type recorded inside `.pqbundle` envelopes.
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.ordinality.bundle.v1+json";
/// File suffix for single-file verification bundles.
pub const BUNDLE_SUFFIX: &str = ".pqbundle";
/// Maximum `.pqbundle` file size in bytes (1 MiB).
pub const MAX_BUNDLE_LEN: usize = 1024 * 1024;
/// Maximum raw RFC 3161 timestamp token size embedded in a bundle (64 KiB).
pub const MAX_TIMESTAMP_TOKEN_LEN: usize = 64 * 1024;

/// Embedded verification materials inside a `.pqbundle`.
#[derive(Debug, Clone, Default)]
pub struct BundleVerificationMaterial {
    /// Optional `ordinality.oidc-attestation.v1` JSON object.
    pub oidc_attestation: Option<JsonValue>,
    /// Optional `ordinality.tlog-proof.v1` JSON object.
    pub tlog_proof: Option<JsonValue>,
    /// Optional base64-encoded DER RFC 3161 timestamp token/response.
    pub rfc3161_timestamp_b64: Option<String>,
    /// Optional `ordinality.revocation.v1` JSON object.
    pub revocation_manifest: Option<JsonValue>,
}

/// Content payload carried by a `.pqbundle`.
#[derive(Debug, Clone)]
pub enum BundleContent {
    /// Raw canonical `.pqsig` bytes for an artifact signature bundle.
    Signature(Vec<u8>),
    /// Post-quantum DSSE envelope JSON object for an in-toto attestation bundle.
    DsseEnvelope(JsonValue),
}

/// A parsed `.pqbundle` document (`ordinality.bundle.v1`).
#[derive(Debug, Clone)]
pub struct PqBundle {
    /// Bundle content (either `.pqsig` bytes or a DSSE envelope).
    pub content: BundleContent,
    /// Optional embedded offline verification materials.
    pub verification_material: BundleVerificationMaterial,
}

impl PqBundle {
    /// Creates an artifact signature bundle wrapping raw `.pqsig` bytes.
    pub fn from_signature(
        sig_bytes: Vec<u8>,
        verification_material: BundleVerificationMaterial,
    ) -> Self {
        Self {
            content: BundleContent::Signature(sig_bytes),
            verification_material,
        }
    }

    /// Creates a DSSE attestation bundle wrapping a DSSE envelope JSON object.
    pub fn from_dsse(
        envelope: JsonValue,
        verification_material: BundleVerificationMaterial,
    ) -> Self {
        Self {
            content: BundleContent::DsseEnvelope(envelope),
            verification_material,
        }
    }

    /// Serializes this bundle to minified, newline-terminated JSON.
    pub fn to_json_string(&self) -> String {
        let mut w = JsonWriter::new();
        w.object(|obj| {
            obj.field_str("schema", BUNDLE_SCHEMA);
            obj.field_str("media_type", BUNDLE_MEDIA_TYPE);
            match &self.content {
                BundleContent::Signature(sig_bytes) => {
                    obj.field_str("kind", "signature");
                    obj.field_str("signature_b64", &encode_standard(sig_bytes));
                }
                BundleContent::DsseEnvelope(envelope) => {
                    obj.field_str("kind", "dsse_attestation");
                    write_json_object_field(obj, "dsse_envelope", envelope);
                }
            }
            obj.field_object("verification_material", |vm| {
                if let Some(ref oidc) = self.verification_material.oidc_attestation {
                    write_json_object_field(vm, "oidc_attestation", oidc);
                }
                if let Some(ref tlog) = self.verification_material.tlog_proof {
                    write_json_object_field(vm, "tlog_proof", tlog);
                }
                if let Some(ref ts_b64) = self.verification_material.rfc3161_timestamp_b64 {
                    vm.field_str("rfc3161_timestamp_b64", ts_b64);
                }
                if let Some(ref rev) = self.verification_material.revocation_manifest {
                    write_json_object_field(vm, "revocation_manifest", rev);
                }
            });
        });
        let mut out = w.into_string();
        out.push('\n');
        out
    }

    /// Renders the embedded OIDC attestation as JSON text, if present.
    pub fn oidc_attestation_json(&self) -> Option<String> {
        self.verification_material
            .oidc_attestation
            .as_ref()
            .map(render_json_value)
    }

    /// Renders the embedded transparency log proof as JSON text, if present.
    pub fn tlog_proof_json(&self) -> Option<String> {
        self.verification_material
            .tlog_proof
            .as_ref()
            .map(render_json_value)
    }

    /// Renders the embedded revocation manifest as JSON text, if present.
    pub fn revocation_manifest_json(&self) -> Option<String> {
        self.verification_material
            .revocation_manifest
            .as_ref()
            .map(render_json_value)
    }

    /// Decodes the embedded RFC 3161 DER timestamp token bytes, if present.
    pub(crate) fn rfc3161_timestamp_der(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(ref ts_b64) = self.verification_material.rfc3161_timestamp_b64 else {
            return Ok(None);
        };
        let decoded = decode_standard_whitespace(ts_b64)
            .map_err(|e| format!("invalid base64 in rfc3161_timestamp_b64: {e}"))?;
        if decoded.is_empty() {
            return Err("verification_material.rfc3161_timestamp_b64 must not be empty".to_owned());
        }
        if decoded.len() > MAX_TIMESTAMP_TOKEN_LEN {
            return Err("embedded RFC 3161 timestamp token exceeds 64 KiB".to_owned());
        }
        Ok(Some(decoded))
    }
}

/// Returns `true` if `bytes` look like a JSON `.pqbundle` document.
pub(crate) fn looks_like_bundle_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'{')
}

/// Reads and parses a `.pqbundle` file with a strict [`MAX_BUNDLE_LEN`] read cap.
pub(crate) fn read_bundle_file(path: &Path) -> Result<PqBundle, ToolError> {
    let bytes = match read_regular_file_bounded(path, MAX_BUNDLE_LEN as u64)? {
        Some(b) => b,
        None => {
            return Err(ToolError::Bundle(format!(
                "{} exceeds maximum bundle size of 1 MiB",
                path.display()
            )));
        }
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ToolError::Bundle(format!("bundle {} is not valid UTF-8", path.display())))?;
    parse_bundle_json(text)
        .map_err(|reason| ToolError::Bundle(format!("invalid bundle {}: {reason}", path.display())))
}

/// Parses a `.pqbundle` JSON document.
pub(crate) fn parse_bundle_json(text: &str) -> Result<PqBundle, String> {
    let root = parse_json(text)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "bundle root must be a JSON object".to_owned())?;
    for key in obj.keys() {
        match key.as_str() {
            "schema"
            | "media_type"
            | "kind"
            | "signature_b64"
            | "dsse_envelope"
            | "verification_material" => {}
            _ => return Err(format!("unknown bundle field '{key}'")),
        }
    }
    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "bundle missing schema".to_owned())?;
    if schema != BUNDLE_SCHEMA {
        return Err(format!("unsupported bundle schema '{schema}'"));
    }
    let media_type = obj
        .get("media_type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "bundle missing media_type".to_owned())?;
    if media_type != BUNDLE_MEDIA_TYPE {
        return Err(format!("unsupported bundle media_type '{media_type}'"));
    }
    let kind = obj
        .get("kind")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "bundle missing kind".to_owned())?;

    let sig_field = obj.get("signature_b64");
    let dsse_field = obj.get("dsse_envelope");
    let content = match (sig_field, dsse_field) {
        (Some(sig_val), None) => {
            if kind != "signature" {
                return Err(format!(
                    "bundle kind '{kind}' does not match signature_b64 payload (expected 'signature')"
                ));
            }
            let b64 = sig_val
                .as_str()
                .ok_or_else(|| "signature_b64 must be a string".to_owned())?;
            let raw = decode_standard_whitespace(b64)
                .map_err(|e| format!("invalid base64 in signature_b64: {e}"))?;
            if raw.is_empty() {
                return Err("signature_b64 must not be empty".to_owned());
            }
            if raw.len() > pqvcs_kernel::artifact::MAX_SIGNATURE_FILE_LEN {
                return Err("embedded .pqsig exceeds maximum signature size".to_owned());
            }
            BundleContent::Signature(raw)
        }
        (None, Some(dsse_val)) => {
            if kind != "dsse_attestation" {
                return Err(format!(
                    "bundle kind '{kind}' does not match dsse_envelope payload (expected 'dsse_attestation')"
                ));
            }
            if dsse_val.as_object().is_none() {
                return Err("dsse_envelope must be a JSON object".to_owned());
            }
            BundleContent::DsseEnvelope(dsse_val.clone())
        }
        (Some(_), Some(_)) => {
            return Err("bundle must not contain both signature_b64 and dsse_envelope".to_owned());
        }
        (None, None) => {
            return Err("bundle missing signature_b64 or dsse_envelope".to_owned());
        }
    };

    let mut vm = BundleVerificationMaterial::default();
    let vm_val = obj
        .get("verification_material")
        .ok_or_else(|| "bundle missing verification_material".to_owned())?;
    let vm_obj = vm_val
        .as_object()
        .ok_or_else(|| "verification_material must be a JSON object".to_owned())?;
    for key in vm_obj.keys() {
        match key.as_str() {
            "oidc_attestation" | "tlog_proof" | "rfc3161_timestamp_b64" | "revocation_manifest" => {
            }
            _ => return Err(format!("unknown verification_material field '{key}'")),
        }
    }
    if let Some(oidc) = vm_obj.get("oidc_attestation")
        && !matches!(oidc, JsonValue::Null)
    {
        if oidc.as_object().is_none() {
            return Err("verification_material.oidc_attestation must be an object".to_owned());
        }
        vm.oidc_attestation = Some(oidc.clone());
    }
    if let Some(tlog) = vm_obj.get("tlog_proof")
        && !matches!(tlog, JsonValue::Null)
    {
        if tlog.as_object().is_none() {
            return Err("verification_material.tlog_proof must be an object".to_owned());
        }
        vm.tlog_proof = Some(tlog.clone());
    }
    if let Some(ts) = vm_obj.get("rfc3161_timestamp_b64")
        && !matches!(ts, JsonValue::Null)
    {
        let ts_str = ts.as_str().ok_or_else(|| {
            "verification_material.rfc3161_timestamp_b64 must be a string".to_owned()
        })?;
        let decoded = decode_standard_whitespace(ts_str)
            .map_err(|e| format!("invalid base64 in rfc3161_timestamp_b64: {e}"))?;
        if decoded.is_empty() {
            return Err("verification_material.rfc3161_timestamp_b64 must not be empty".to_owned());
        }
        if decoded.len() > MAX_TIMESTAMP_TOKEN_LEN {
            return Err("embedded RFC 3161 timestamp token exceeds 64 KiB".to_owned());
        }
        vm.rfc3161_timestamp_b64 = Some(ts_str.to_owned());
    }
    if let Some(rev) = vm_obj.get("revocation_manifest")
        && !matches!(rev, JsonValue::Null)
    {
        if rev.as_object().is_none() {
            return Err("verification_material.revocation_manifest must be an object".to_owned());
        }
        vm.revocation_manifest = Some(rev.clone());
    }

    Ok(PqBundle {
        content,
        verification_material: vm,
    })
}

/// Reads a bounded JSON object file for embedding into a `.pqbundle`.
pub(crate) fn read_bounded_json_object(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<JsonValue, ToolError> {
    let bytes = match read_regular_file_bounded(path, max_bytes)? {
        Some(b) => b,
        None => {
            return Err(ToolError::Bundle(format!(
                "{label} {} exceeds size limit",
                path.display()
            )));
        }
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ToolError::Bundle(format!("{label} {} is not valid UTF-8", path.display())))?;
    let val = parse_json(text).map_err(|e| {
        ToolError::Bundle(format!("invalid JSON in {label} {}: {e}", path.display()))
    })?;
    if val.as_object().is_none() {
        return Err(ToolError::Bundle(format!(
            "{label} {} must be a JSON object",
            path.display()
        )));
    }
    Ok(val)
}

/// Reads an optional RFC 3161 DER timestamp token file with a 64 KiB cap and
/// encodes it as standard base64 for bundle embedding.
pub(crate) fn read_timestamp_token_b64(path: &Path) -> Result<String, ToolError> {
    let bytes = match read_regular_file_bounded(path, MAX_TIMESTAMP_TOKEN_LEN as u64)? {
        Some(b) => b,
        None => {
            return Err(ToolError::Bundle(format!(
                "RFC 3161 timestamp token {} exceeds 64 KiB",
                path.display()
            )));
        }
    };
    if bytes.is_empty() {
        return Err(ToolError::Bundle(format!(
            "RFC 3161 timestamp token {} is empty",
            path.display()
        )));
    }
    Ok(encode_standard(&bytes))
}

/// Loads optional verification materials from CLI paths for embedding in a bundle.
pub(crate) fn load_verification_material(
    oidc_path: Option<&Path>,
    tlog_path: Option<&Path>,
    revocation_path: Option<&Path>,
    timestamp_path: Option<&Path>,
) -> Result<BundleVerificationMaterial, ToolError> {
    let oidc_attestation = match oidc_path {
        Some(p) => Some(read_bounded_json_object(
            p,
            "OIDC attestation",
            crate::oidc::MAX_OIDC_FILE_LEN as u64,
        )?),
        None => None,
    };
    let tlog_proof = match tlog_path {
        Some(p) => Some(read_bounded_json_object(
            p,
            "transparency log proof",
            128 * 1024,
        )?),
        None => None,
    };
    let revocation_manifest = match revocation_path {
        Some(p) => Some(read_bounded_json_object(
            p,
            "revocation manifest",
            256 * 1024,
        )?),
        None => None,
    };
    let rfc3161_timestamp_b64 = match timestamp_path {
        Some(p) => Some(read_timestamp_token_b64(p)?),
        None => None,
    };
    Ok(BundleVerificationMaterial {
        oidc_attestation,
        tlog_proof,
        rfc3161_timestamp_b64,
        revocation_manifest,
    })
}

/// Atomically writes a `.pqbundle` JSON document to `out_path`.
pub(crate) fn write_bundle_atomic(
    out_path: &Path,
    json_text: &str,
    force: bool,
) -> Result<(), ToolError> {
    if !force && fs::symlink_metadata(out_path).is_ok() {
        return Err(ToolError::OutputExists(out_path.to_path_buf()));
    }
    let dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = OsString::from(".");
    prefix.push(out_path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(json_text.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);

    let place_res = if force {
        pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, out_path).map_err(|source| {
            ToolError::Io {
                path: out_path.to_path_buf(),
                source,
            }
        })
    } else {
        match fs::hard_link(&tmp, out_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(ToolError::OutputExists(out_path.to_path_buf()))
            }
            Err(_) => Err(ToolError::NoHardLinks(out_path.to_path_buf())),
        }
    };
    let _ = fs::remove_file(&tmp);
    place_res?;
    sync_dir(dir).map_err(|source| ToolError::PublicationUncertain {
        path: out_path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Validates and optionally verifies an embedded `rfc3161_timestamp_b64` token
/// inside a `.pqbundle` against `expected_timestamped_data`.
///
/// - Always validates ASN.1 DER structure and checks `TSTInfo.messageImprint`
///   against `expected_timestamped_data` when an embedded token is present.
/// - When `tsa_keys` is `Some`, verifies the CMS signature against the trusted
///   TSA keys and returns `Ok(Some(gen_time_secs))`.
/// - When no embedded timestamp is present and `tsa_keys` is `Some` for a
///   non-OIDC bundle (`!oidc_mode`), fails closed.
pub(crate) fn verify_bundle_rfc3161_timestamp(
    bundle: &PqBundle,
    bundle_path: &Path,
    expected_timestamped_data: &[u8],
    tsa_keys: Option<&TrustedTsaKeys>,
    oidc_mode: bool,
) -> Result<Option<u64>, ToolError> {
    let embedded_der = bundle.rfc3161_timestamp_der().map_err(|reason| {
        ToolError::Bundle(format!(
            "invalid bundle {}: {reason}",
            bundle_path.display()
        ))
    })?;
    let Some(der) = embedded_der else {
        if tsa_keys.is_some() && !oidc_mode {
            return Err(ToolError::Bundle(format!(
                "--tsa-cert was specified, but bundle {} contains no embedded RFC 3161 timestamp token",
                bundle_path.display()
            )));
        }
        return Ok(None);
    };
    let parsed = validate_rfc3161_der(&der).map_err(|reason| {
        ToolError::Bundle(format!(
            "invalid embedded RFC 3161 timestamp in {}: {reason}",
            bundle_path.display()
        ))
    })?;
    check_rfc3161_imprint(&parsed, expected_timestamped_data).map_err(|reason| {
        ToolError::Bundle(format!(
            "invalid embedded RFC 3161 timestamp in {}: {reason}",
            bundle_path.display()
        ))
    })?;
    if let Some(keys) = tsa_keys {
        let verified = verify_parsed_rfc3161_timestamp(&parsed, expected_timestamped_data, keys)
            .map_err(|reason| {
                ToolError::Bundle(format!(
                    "RFC 3161 timestamp verification failed for {}: {reason}",
                    bundle_path.display()
                ))
            })?;
        return Ok(Some(verified.gen_time_secs));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_sig_bundle(vm_field: &str, extra_root: &str) -> String {
        format!(
            r#"{{"schema":"{BUNDLE_SCHEMA}","media_type":"{BUNDLE_MEDIA_TYPE}","kind":"signature","signature_b64":"AAAA"{vm_field}{extra_root}}}"#
        )
    }

    fn minimal_dsse_bundle(vm_field: &str, extra_root: &str) -> String {
        format!(
            r#"{{"schema":"{BUNDLE_SCHEMA}","media_type":"{BUNDLE_MEDIA_TYPE}","kind":"dsse_attestation","dsse_envelope":{{}}{vm_field}{extra_root}}}"#
        )
    }

    #[test]
    fn parse_bundle_accepts_empty_verification_material_and_null_optional_fields() {
        let sig_empty =
            parse_bundle_json(&minimal_sig_bundle(r#","verification_material":{}"#, ""))
                .expect("empty verification_material must be valid for signature bundle");
        assert!(matches!(sig_empty.content, BundleContent::Signature(_)));
        assert!(sig_empty.verification_material.oidc_attestation.is_none());
        assert!(sig_empty.verification_material.tlog_proof.is_none());
        assert!(sig_empty
            .verification_material
            .rfc3161_timestamp_b64
            .is_none());
        assert!(sig_empty
            .verification_material
            .revocation_manifest
            .is_none());

        let dsse_empty =
            parse_bundle_json(&minimal_dsse_bundle(r#","verification_material":{}"#, ""))
                .expect("empty verification_material must be valid for DSSE bundle");
        assert!(matches!(dsse_empty.content, BundleContent::DsseEnvelope(_)));

        let nulls = parse_bundle_json(&minimal_sig_bundle(
            r#","verification_material":{"oidc_attestation":null,"tlog_proof":null,"rfc3161_timestamp_b64":null,"revocation_manifest":null}"#,
            "",
        ))
        .expect("null optional verification_material fields must remain valid");
        assert!(nulls.verification_material.oidc_attestation.is_none());
        assert!(nulls.verification_material.tlog_proof.is_none());
        assert!(nulls.verification_material.rfc3161_timestamp_b64.is_none());
        assert!(nulls.verification_material.revocation_manifest.is_none());
    }

    #[test]
    fn parse_bundle_rejects_missing_or_non_object_verification_material() {
        let missing_sig = parse_bundle_json(&minimal_sig_bundle("", "")).unwrap_err();
        assert!(
            missing_sig.contains("verification_material"),
            "unexpected error: {missing_sig}"
        );

        let missing_dsse = parse_bundle_json(&minimal_dsse_bundle("", "")).unwrap_err();
        assert!(
            missing_dsse.contains("verification_material"),
            "unexpected error: {missing_dsse}"
        );

        let null_vm =
            parse_bundle_json(&minimal_sig_bundle(r#","verification_material":null"#, ""))
                .unwrap_err();
        assert!(
            null_vm.contains("verification_material must be a JSON object"),
            "unexpected error: {null_vm}"
        );
    }

    #[test]
    fn parse_bundle_rejects_unknown_root_and_verification_material_keys() {
        let unknown_root_sig = parse_bundle_json(&minimal_sig_bundle(
            r#","verification_material":{}"#,
            r#","extra_root":1"#,
        ))
        .unwrap_err();
        assert!(
            unknown_root_sig.contains("unknown bundle field 'extra_root'"),
            "unexpected error: {unknown_root_sig}"
        );

        let unknown_root_dsse = parse_bundle_json(&minimal_dsse_bundle(
            r#","verification_material":{}"#,
            r#","extra_dsse":true"#,
        ))
        .unwrap_err();
        assert!(
            unknown_root_dsse.contains("unknown bundle field 'extra_dsse'"),
            "unexpected error: {unknown_root_dsse}"
        );

        let unknown_vm = parse_bundle_json(&minimal_sig_bundle(
            r#","verification_material":{"unexpected_nested":"value"}"#,
            "",
        ))
        .unwrap_err();
        assert!(
            unknown_vm.contains("unknown verification_material field 'unexpected_nested'"),
            "unexpected error: {unknown_vm}"
        );
    }
}
