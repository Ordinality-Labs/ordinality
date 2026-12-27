//! Shared JSON extraction, validation, and file-loading helpers for adapter modules.

use std::fmt;
use std::io::Read;
use std::path::Path;

use pqvcs_server_qualification::contract_vector_checkpoint::{
    IndependentProducer, VectorFamilyCoverage,
};
use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use serde_json::Value;

use crate::AdapterError;

/// Maximum accepted JSON packet or artifact file size (16 MiB).
pub(crate) const MAX_JSON_PACKET_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum accepted JSON nesting depth for packet and artifact files.
pub(crate) const MAX_JSON_PACKET_DEPTH: usize = 64;

pub(crate) fn input(path: &Path, error: impl fmt::Display) -> AdapterError {
    AdapterError::Input(format!("{}: {error}", path.display()))
}

pub(crate) fn shape(path: &str, message: impl fmt::Display) -> AdapterError {
    AdapterError::Shape(format!("{path}: {message}"))
}

pub(crate) fn text<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a str, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(path, format!("missing string field {key}")))
}

pub(crate) fn count(value: &Value, path: &str, key: &str) -> Result<usize, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}

pub(crate) fn count_u64(value: &Value, path: &str, key: &str) -> Result<u64, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}

pub(crate) fn boolean(value: &Value, path: &str, key: &str) -> Result<bool, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| shape(path, format!("missing boolean field {key}")))
}

pub(crate) fn array<'a>(
    value: &'a Value,
    path: &str,
    key: &str,
) -> Result<&'a [Value], AdapterError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| shape(path, format!("missing array field {key}")))
}

pub(crate) fn object<'a>(
    value: &'a Value,
    path: &str,
    key: &str,
) -> Result<&'a Value, AdapterError> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| shape(path, format!("missing object field {key}")))
}

pub(crate) fn require_keys(value: &Value, path: &str, keys: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    for key in object.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(shape(path, format!("unexpected field {key}")));
        }
    }
    Ok(())
}

pub(crate) fn parse_freeze<'a>(
    value: &'a Value,
    path: &str,
) -> Result<FreezeTree<'a>, AdapterError> {
    require_keys(value, path, &["commit", "tree"])?;
    Ok(FreezeTree {
        commit: text(value, path, "commit")?,
        tree: text(value, path, "tree")?,
    })
}

pub(crate) fn parse_host_platform(value: &Value, path: &str) -> Result<HostPlatform, AdapterError> {
    match text(value, path, "platform")? {
        "linux" => Ok(HostPlatform::Linux),
        "windows" => Ok(HostPlatform::Windows),
        other => Err(shape(path, format!("unsupported platform {other}"))),
    }
}

pub(crate) fn parse_producer<'a>(
    value: &'a Value,
    path: &str,
) -> Result<IndependentProducer<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "identity",
            "version",
            "implementation_sha256",
            "input_manifest_sha256",
            "independence_verified",
            "no_production_parser_reuse_verified",
            "no_production_encoder_reuse_verified",
        ],
    )?;
    Ok(IndependentProducer {
        identity: text(value, path, "identity")?,
        version: text(value, path, "version")?,
        implementation_sha256: text(value, path, "implementation_sha256")?,
        input_manifest_sha256: text(value, path, "input_manifest_sha256")?,
        independence_verified: boolean(value, path, "independence_verified")?,
        no_production_parser_reuse_verified: boolean(
            value,
            path,
            "no_production_parser_reuse_verified",
        )?,
        no_production_encoder_reuse_verified: boolean(
            value,
            path,
            "no_production_encoder_reuse_verified",
        )?,
    })
}

pub(crate) fn parse_vector_family<'a>(
    value: &'a Value,
    path: &str,
) -> Result<VectorFamilyCoverage<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "family",
            "positive_cases",
            "negative_cases",
            "single_field_mutations",
            "valid_prefix_truncations",
            "artifact_sha256",
        ],
    )?;
    Ok(VectorFamilyCoverage {
        family: text(value, path, "family")?,
        positive_cases: count(value, path, "positive_cases")?,
        negative_cases: count(value, path, "negative_cases")?,
        single_field_mutations: count(value, path, "single_field_mutations")?,
        valid_prefix_truncations: count(value, path, "valid_prefix_truncations")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}

pub(crate) fn read_json_file(path: &Path) -> Result<Value, AdapterError> {
    read_json_file_with_limit(path, MAX_JSON_PACKET_BYTES)
}

fn read_json_file_with_limit(path: &Path, max_bytes: u64) -> Result<Value, AdapterError> {
    let file =
        pqvcs_kernel::regular_file::open_read_only(path).map_err(|error| input(path, error))?;
    let metadata = file.metadata().map_err(|error| input(path, error))?;
    if !metadata.is_file() {
        return Err(input(path, "expected a regular file"));
    }
    if metadata.len() > max_bytes {
        return Err(input(
            path,
            format!("file exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| input(path, error))?;
    if !u64::try_from(bytes.len()).is_ok_and(|len| len <= max_bytes) {
        return Err(input(
            path,
            format!("file exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    crate::strict_json::parse_strict_json(&bytes, MAX_JSON_PACKET_DEPTH)
        .map_err(|error| input(path, error))
}

#[cfg(test)]
mod tests;
