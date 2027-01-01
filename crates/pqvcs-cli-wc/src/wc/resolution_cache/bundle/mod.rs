//! Shareable, digest-verified resolution cache bundles (`pqvcs/resolution-cache-bundle/v1`).
//!
//! Exports valid, non-expired entries from `.ord/resolution-cache/` together
//! with the full transitive closure of canonical object bytes (`Blob`,
//! `FileManifest` + `Chunk`s, nested `Tree`s, and `GitLink`s) into a versioned
//! local JSON exchange format.
//!
//! Never introduces a new `DomainTag`, signed record, `pqvcs/localop/v1` op
//! code, `EntryKind`, View version, or Conflict version (M8 freeze rule R2).

mod export;
mod import;
#[cfg(test)]
mod tests;

use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::json::JsonWriter;
use pqvcs_kernel::store::MAX_OBJECT_LEN;

use super::CachedEntryInfo;

pub use self::export::export_bundle;
pub use self::import::{import_bundle, BundleImportOptions, BundleImportReport};

/// Versioned schema identifier for shareable resolution cache bundles.
pub const BUNDLE_SCHEMA: &str = "pqvcs/resolution-cache-bundle/v1";

/// Maximum size in bytes of a resolution cache bundle read from disk.
pub(crate) const MAX_BUNDLE_FILE_BYTES: u64 = MAX_OBJECT_LEN;

/// Maximum number of cache entries accepted in a single bundle.
pub(crate) const MAX_BUNDLE_ENTRIES: usize = 4096;

/// Maximum number of canonical objects accepted in a single bundle.
pub(crate) const MAX_BUNDLE_OBJECTS: usize = 65_536;

/// Maximum decoded byte length of a single bundled object.
pub(crate) const MAX_BUNDLE_OBJECT_BYTES: u64 = MAX_OBJECT_LEN;

/// Maximum decoded byte length of a single entry's `path_hex` hint.
pub(crate) const MAX_PATH_HINT_BYTES: usize = 4096;

/// Domain separation prefix for the top-level SHA-384 bundle digest.
const BUNDLE_DIGEST_DOMAIN: &[u8] = b"pqvcs/resolution-cache-bundle/v1\0";

/// Optional path and cache-key filters for [`export_bundle`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BundleFilter {
    /// Export only entries whose `path_hint` matches one of these repository-relative paths.
    pub paths: Vec<Vec<u8>>,
    /// Export only entries whose canonical hex key matches (exact or prefix) one of these keys.
    pub keys: Vec<String>,
}

impl BundleFilter {
    /// Returns `true` when no path or key filters are configured.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.keys.is_empty()
    }

    pub(crate) fn matches(&self, entry: &CachedEntryInfo) -> bool {
        if self.is_empty() {
            return true;
        }
        let path_ok = self.paths.is_empty()
            || entry
                .path_hint
                .as_ref()
                .is_some_and(|hint| self.paths.iter().any(|p| p == hint));
        let key_ok = self.keys.is_empty()
            || self
                .keys
                .iter()
                .any(|k| !k.is_empty() && entry.key.starts_with(k.as_str()));
        path_ok && key_ok
    }
}

/// One canonical object serialized inside a resolution cache bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BundledObject {
    pub id: ObjectId,
    pub bytes: Vec<u8>,
}

/// Result of exporting `.ord/resolution-cache/` to a serialized bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedBundle {
    /// Minified, deterministic JSON bytes for the bundle file.
    pub json: String,
    /// Top-level SHA-384 digest over canonical bundle contents (`sha384:<hex>`).
    pub digest: String,
    /// SHA-384 digest of the final serialized bundle file bytes (`sha384:<hex>`).
    pub file_sha384: String,
    /// Number of resolution cache entries included in the bundle.
    pub entries: usize,
    /// Number of canonical objects included in the bundle.
    pub objects: usize,
    /// Number of dangling cache entries skipped because a referenced object was missing locally.
    pub skipped: usize,
}

/// Atomically writes serialized bundle JSON bytes to `path`.
pub fn write_bundle_file(path: &Path, json: &str) -> Result<(), CliError> {
    atomic_publish_file(
        path,
        json.as_bytes(),
        AtomicPublishOptions::default()
            .with_temp_prefix("resbundle.tmp")
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: err.path,
        source: err.source,
    })
}

/// Computes the canonical SHA-384 digest (`sha384:<hex>`) over `(schema, entries, objects)`.
pub(crate) fn compute_bundle_digest(
    schema: &str,
    entries: &[CachedEntryInfo],
    objects: &[BundledObject],
) -> String {
    let payload = render_canonical_payload(schema, entries, objects);
    let mut input = Vec::with_capacity(BUNDLE_DIGEST_DOMAIN.len().saturating_add(payload.len()));
    input.extend_from_slice(BUNDLE_DIGEST_DOMAIN);
    input.extend_from_slice(payload.as_bytes());
    let digest = HashAlgorithm::Sha384.digest(&input);
    format!("{}:{}", HashAlgorithm::Sha384.name(), hex::encode(digest))
}

/// Computes the SHA-384 digest (`sha384:<hex>`) of raw bundle file bytes.
pub(crate) fn sha384_of_bytes(bytes: &[u8]) -> String {
    format!(
        "{}:{}",
        HashAlgorithm::Sha384.name(),
        hex::encode(HashAlgorithm::Sha384.digest(bytes))
    )
}

fn render_canonical_payload(
    schema: &str,
    entries: &[CachedEntryInfo],
    objects: &[BundledObject],
) -> String {
    let est = 128usize
        .saturating_add(entries.len().saturating_mul(256))
        .saturating_add(objects.len().saturating_mul(256));
    let mut writer = JsonWriter::with_capacity(est);
    writer.object(|obj| {
        obj.field_str("schema", schema);
        write_entries_field(obj, entries);
        write_objects_field(obj, objects);
    });
    writer.into_string()
}

/// Renders the complete deterministic bundle JSON including top-level `digest`.
pub(crate) fn render_bundle_json(
    entries: &[CachedEntryInfo],
    objects: &[BundledObject],
    digest: &str,
) -> String {
    let est = 256usize
        .saturating_add(entries.len().saturating_mul(256))
        .saturating_add(objects.len().saturating_mul(256));
    let mut writer = JsonWriter::with_capacity(est);
    writer.object(|obj| {
        obj.field_str("schema", BUNDLE_SCHEMA);
        obj.field_str("digest", digest);
        write_entries_field(obj, entries);
        write_objects_field(obj, objects);
    });
    let mut out = writer.into_string();
    out.push('\n');
    out
}

fn write_entries_field(
    obj: &mut pqvcs_kernel::json::JsonObject<'_, String>,
    entries: &[CachedEntryInfo],
) {
    obj.field_array("entries", |arr| {
        for item in entries {
            arr.object(|e| {
                e.field_str("key", &item.key);
                e.field_u64("created_at", item.created_at);
                e.field_str("kind", item.resolution.kind_label());
                match item.resolution.target() {
                    Some(target) => e.field_str("target", &target.render()),
                    None => e.field_null("target"),
                }
                match item.path_hint.as_deref() {
                    Some(path) if !path.is_empty() => {
                        e.field_str("path_hex", &hex::encode(path));
                    }
                    _ => e.field_null("path_hex"),
                }
            });
        }
    });
}

fn write_objects_field(
    obj: &mut pqvcs_kernel::json::JsonObject<'_, String>,
    objects: &[BundledObject],
) {
    obj.field_array("objects", |arr| {
        for item in objects {
            arr.object(|o| {
                o.field_str("id", &item.id.render());
                o.field_str("bytes_hex", &hex::encode(&item.bytes));
            });
        }
    });
}
