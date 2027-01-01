//! Fail-closed verification and atomic import for resolution cache bundles.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::object::{inspect_object, InspectedObject};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

use super::{
    compute_bundle_digest, BundledObject, BUNDLE_SCHEMA, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES,
    MAX_BUNDLE_OBJECTS, MAX_BUNDLE_OBJECT_BYTES, MAX_PATH_HINT_BYTES,
};
use crate::wc::resolution_cache::{
    is_valid_cache_key, parse_entry_kind, CachedEntryInfo, CachedResolution, ResolutionCache,
};

const BUNDLE_PARSE_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 32,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::U64Only,
};

/// Options controlling [`import_bundle`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BundleImportOptions {
    /// Preview import counts and validation without writing to the object store or cache.
    pub dry_run: bool,
    /// Overwrite existing local cache entries instead of skipping them.
    pub overwrite: bool,
}

/// Summary returned by [`import_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleImportReport {
    /// Verified top-level bundle digest (`sha384:<hex>`).
    pub digest: String,
    /// Total entries present in the bundle.
    pub entries: usize,
    /// Entries imported (or that would be imported under `dry_run`), including overwrites.
    pub imported: usize,
    /// Existing local entries overwritten (or that would be overwritten under `dry_run`).
    pub overwritten: usize,
    /// Existing local entries skipped because `overwrite` was false.
    pub skipped: usize,
    /// Bundle entries skipped because they are expired relative to `now`.
    pub expired: usize,
    /// Canonical objects staged into the local `ObjectStore` (or that would be staged under `dry_run`).
    pub objects_staged: usize,
}

struct ParsedBundle {
    digest: String,
    entries: Vec<CachedEntryInfo>,
    objects: Vec<BundledObject>,
}

/// Parses, verifies, and imports a `pqvcs/resolution-cache-bundle/v1` file into
/// `store` and `cache`.
///
/// All schema, digest, `PreparedObject::prepare`, `EntryKind`, and transitive
/// completeness checks complete BEFORE any object or `.cache` file is written.
pub fn import_bundle(
    cache: &ResolutionCache,
    store: &dyn ObjectStore,
    store_hash_alg: HashAlgorithm,
    path: &Path,
    options: BundleImportOptions,
    now: u64,
) -> Result<BundleImportReport, CliError> {
    let bytes = read_bounded_bundle(path)?;
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::Resolve(format!(
            "resolution cache bundle '{}' is not valid UTF-8",
            escape(path.as_os_str().as_encoded_bytes())
        ))
    })?;
    let parsed = parse_bundle_json(&text)?;

    // 1. Verify top-level SHA-384 bundle digest over canonical bundle contents.
    let computed_digest = compute_bundle_digest(BUNDLE_SCHEMA, &parsed.entries, &parsed.objects);
    if computed_digest != parsed.digest {
        return Err(CliError::Resolve(format!(
            "resolution cache bundle digest mismatch: declared '{}', computed '{computed_digest}'",
            parsed.digest
        )));
    }

    // 2. Validate every bundled object through PreparedObject::prepare and inspect its kind.
    let mut verified_objects: BTreeMap<String, (PreparedObject, InspectedObject)> = BTreeMap::new();
    for obj in parsed.objects {
        if obj.id.alg() != store_hash_alg {
            return Err(CliError::Resolve(format!(
                "bundle object '{}' uses hash algorithm '{}', but this repository uses '{}'",
                obj.id.render(),
                obj.id.alg().name(),
                store_hash_alg.name(),
            )));
        }
        let prepared = PreparedObject::prepare(store_hash_alg, obj.bytes).map_err(|err| {
            CliError::Resolve(format!(
                "bundle object '{}' failed canonical validation: {err}",
                obj.id.render()
            ))
        })?;
        if prepared.id() != &obj.id {
            return Err(CliError::Resolve(format!(
                "bundle object digest mismatch: declared '{}', computed '{}'",
                obj.id.render(),
                prepared.id().render()
            )));
        }
        let inspected = inspect_object(prepared.as_bytes()).map_err(|err| {
            CliError::Resolve(format!(
                "bundle object '{}' failed inspection: {err}",
                obj.id.render()
            ))
        })?;
        match &inspected {
            InspectedObject::Blob { .. }
            | InspectedObject::Chunk { .. }
            | InspectedObject::FileManifest(_)
            | InspectedObject::GitLink(_) => {}
            InspectedObject::Tree(tree) => {
                for child in tree.entries() {
                    if child.kind == EntryKind::Conflict {
                        return Err(CliError::Resolve(format!(
                            "bundle tree '{}' contains a forbidden conflict entry",
                            obj.id.render()
                        )));
                    }
                }
            }
            _ => {
                return Err(CliError::Resolve(format!(
                    "bundle object '{}' has unsupported object kind {:?}",
                    obj.id.render(),
                    inspected.kind()
                )));
            }
        }
        verified_objects.insert(obj.id.render(), (prepared, inspected));
    }

    // 3. Verify transitive closure of every entry against {bundle_objects ∪ local store}.
    for entry in &parsed.entries {
        if let CachedResolution::Entry(resolved) = &entry.resolution {
            verify_entry_closure(resolved.kind, &resolved.target, &verified_objects, store)?;
        }
    }

    // 4. Plan per-entry import/skip/overwrite/expired actions.
    let mut to_write: Vec<&CachedEntryInfo> = Vec::new();
    let mut overwritten: usize = 0;
    let mut skipped: usize = 0;
    let mut expired: usize = 0;

    for entry in &parsed.entries {
        if cache.is_expired_at(entry.created_at, now) {
            expired = expired.saturating_add(1);
            continue;
        }
        let exists = cache.entry_path(&entry.key).exists();
        if exists && !options.overwrite {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if exists {
            overwritten = overwritten.saturating_add(1);
        }
        to_write.push(entry);
    }

    // Determine which verified objects need to be staged into the local store
    // for the entries that will actually be written.
    let needed_ids = collect_needed_bundle_objects(&to_write, &verified_objects, store)?;
    let mut objects_to_stage: Vec<PreparedObject> = Vec::new();
    for id_str in &needed_ids {
        if let Some((prepared, _)) = verified_objects.remove(id_str)
            && !store.contains(prepared.id())?
        {
            objects_to_stage.push(prepared);
        }
    }
    let objects_staged = objects_to_stage.len();

    if !options.dry_run {
        // 5. Stage verified objects into the local ObjectStore in a single batch.
        if !objects_to_stage.is_empty() {
            let expected_ids: Vec<ObjectId> =
                objects_to_stage.iter().map(|p| p.id().clone()).collect();
            if let Some(batch) = store.begin_write_batch() {
                let stored_ids = batch.put_prepared_batch(objects_to_stage)?;
                verify_staged_ids(&stored_ids, &expected_ids)?;
                batch.finish()?;
            } else {
                let stored_ids = store.put_prepared_batch(objects_to_stage)?;
                verify_staged_ids(&stored_ids, &expected_ids)?;
            }
        }

        // 6. Write validated .cache files atomically into `.ord/resolution-cache/`.
        if !to_write.is_empty() {
            cache.write_entries_batch(&to_write)?;
        }
    }

    Ok(BundleImportReport {
        digest: parsed.digest,
        entries: parsed.entries.len(),
        imported: to_write.len(),
        overwritten,
        skipped,
        expired,
        objects_staged,
    })
}

fn verify_staged_ids(stored_ids: &[ObjectId], expected_ids: &[ObjectId]) -> Result<(), CliError> {
    if stored_ids.len() != expected_ids.len() {
        return Err(CliError::Resolve(format!(
            "object store returned {} object ids for {} staged objects",
            stored_ids.len(),
            expected_ids.len()
        )));
    }
    for (stored_id, expected_id) in stored_ids.iter().zip(expected_ids.iter()) {
        if stored_id != expected_id {
            return Err(CliError::Resolve(format!(
                "object store returned unexpected id '{}' for '{}'",
                stored_id.render(),
                expected_id.render()
            )));
        }
    }
    Ok(())
}

fn read_bounded_bundle(path: &Path) -> Result<Vec<u8>, CliError> {
    match regular_file::read_bounded_following_symlinks(path, MAX_BUNDLE_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::TooLarge) => Err(CliError::Resolve(format!(
            "resolution cache bundle '{}' exceeds maximum size of {} bytes",
            escape(path.as_os_str().as_encoded_bytes()),
            MAX_BUNDLE_FILE_BYTES
        ))),
        Ok(BoundedFile::NotRegular) => Err(CliError::Resolve(format!(
            "resolution cache bundle '{}' is not a regular file",
            escape(path.as_os_str().as_encoded_bytes())
        ))),
        Ok(BoundedFile::NotFound) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "resolution cache bundle not found",
            ),
        }),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn parse_bundle_json(text: &str) -> Result<ParsedBundle, CliError> {
    let root = parse_with_options(text, BUNDLE_PARSE_OPTIONS)
        .map_err(|err| CliError::Resolve(format!("invalid resolution cache bundle JSON: {err}")))?;
    let obj = root.as_object().ok_or_else(|| {
        CliError::Resolve("invalid resolution cache bundle JSON: root must be an object".to_owned())
    })?;

    for key in obj.keys() {
        if !matches!(key.as_str(), "schema" | "digest" | "entries" | "objects") {
            return Err(CliError::Resolve(format!(
                "invalid resolution cache bundle JSON: unknown top-level field '{key}'"
            )));
        }
    }

    let schema = req_str(obj, "schema", "bundle")?;
    if schema != BUNDLE_SCHEMA {
        return Err(CliError::Resolve(format!(
            "unsupported resolution cache bundle schema '{schema}' (expected '{BUNDLE_SCHEMA}')"
        )));
    }
    let digest = req_str(obj, "digest", "bundle")?.to_owned();
    let raw_entries = req_array(obj, "entries", "bundle")?;
    let raw_objects = req_array(obj, "objects", "bundle")?;

    if raw_entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(CliError::Resolve(format!(
            "resolution cache bundle exceeds maximum entry count ({} > {MAX_BUNDLE_ENTRIES})",
            raw_entries.len()
        )));
    }
    if raw_objects.len() > MAX_BUNDLE_OBJECTS {
        return Err(CliError::Resolve(format!(
            "resolution cache bundle exceeds maximum object count ({} > {MAX_BUNDLE_OBJECTS})",
            raw_objects.len()
        )));
    }

    let mut seen_keys = BTreeSet::new();
    let mut entries = Vec::with_capacity(raw_entries.len());
    for (idx, val) in raw_entries.iter().enumerate() {
        let ctx = format!("entries[{idx}]");
        let e = val.as_object().ok_or_else(|| {
            CliError::Resolve(format!(
                "invalid resolution cache bundle: {ctx} must be an object"
            ))
        })?;
        for k in e.keys() {
            if !matches!(
                k.as_str(),
                "key" | "created_at" | "kind" | "target" | "path_hex"
            ) {
                return Err(CliError::Resolve(format!(
                    "invalid resolution cache bundle: unknown field '{k}' in {ctx}"
                )));
            }
        }
        let key = req_str(e, "key", &ctx)?;
        if !is_valid_cache_key(key) {
            return Err(CliError::Resolve(format!(
                "invalid resolution cache bundle: {ctx}.key '{key}' is not a valid 96-char hex cache key"
            )));
        }
        if !seen_keys.insert(key.to_owned()) {
            return Err(CliError::Resolve(format!(
                "invalid resolution cache bundle: duplicate cache key '{key}'"
            )));
        }
        let created_at = req_u64(e, "created_at", &ctx)?;
        let kind_str = req_str(e, "kind", &ctx)?;
        let target_opt = req_opt_str(e, "target", &ctx)?;
        let resolution = match (kind_str, target_opt) {
            ("absent", None) => CachedResolution::Absent,
            ("absent", Some(_)) => {
                return Err(CliError::Resolve(format!(
                    "invalid resolution cache bundle: {ctx}.target must be null when kind is 'absent'"
                )));
            }
            ("conflict", _) => {
                return Err(CliError::Resolve(format!(
                    "refusing to import conflict entry in {ctx}: EntryKind::Conflict is forbidden"
                )));
            }
            (other, Some(target_raw)) => {
                let kind = parse_entry_kind(other).ok_or_else(|| {
                    CliError::Resolve(format!(
                        "invalid resolution cache bundle: unsupported kind '{other}' in {ctx}"
                    ))
                })?;
                let target = ObjectId::parse(target_raw).map_err(|err| {
                    CliError::Resolve(format!(
                        "invalid resolution cache bundle: invalid target '{target_raw}' in {ctx}: {err}"
                    ))
                })?;
                CachedResolution::Entry(Entry { kind, target })
            }
            (other, None) => {
                return Err(CliError::Resolve(format!(
                    "invalid resolution cache bundle: {ctx}.target is required for kind '{other}'"
                )));
            }
        };
        let path_hint = match req_opt_str(e, "path_hex", &ctx)? {
            Some(hex_str) => {
                if hex_str.len() > MAX_PATH_HINT_BYTES.saturating_mul(2) {
                    return Err(CliError::Resolve(format!(
                        "invalid resolution cache bundle: {ctx}.path_hex exceeds maximum length"
                    )));
                }
                let decoded = hex::decode(hex_str).map_err(|err| {
                    CliError::Resolve(format!(
                        "invalid resolution cache bundle: invalid {ctx}.path_hex: {err}"
                    ))
                })?;
                if decoded.is_empty() {
                    None
                } else {
                    Some(decoded)
                }
            }
            None => None,
        };
        entries.push(CachedEntryInfo {
            key: key.to_owned(),
            created_at,
            resolution,
            path_hint,
        });
    }

    let mut seen_ids = BTreeSet::new();
    let mut objects = Vec::with_capacity(raw_objects.len());
    let max_hex_len = usize::try_from(MAX_BUNDLE_OBJECT_BYTES)
        .unwrap_or(usize::MAX)
        .saturating_mul(2);
    for (idx, val) in raw_objects.iter().enumerate() {
        let ctx = format!("objects[{idx}]");
        let o = val.as_object().ok_or_else(|| {
            CliError::Resolve(format!(
                "invalid resolution cache bundle: {ctx} must be an object"
            ))
        })?;
        for k in o.keys() {
            if !matches!(k.as_str(), "id" | "bytes_hex") {
                return Err(CliError::Resolve(format!(
                    "invalid resolution cache bundle: unknown field '{k}' in {ctx}"
                )));
            }
        }
        let id_str = req_str(o, "id", &ctx)?;
        let id = ObjectId::parse(id_str).map_err(|err| {
            CliError::Resolve(format!(
                "invalid resolution cache bundle: invalid {ctx}.id '{id_str}': {err}"
            ))
        })?;
        let canonical_id = id.render();
        if !seen_ids.insert(canonical_id) {
            return Err(CliError::Resolve(format!(
                "invalid resolution cache bundle: duplicate object id '{id_str}'"
            )));
        }
        let bytes_hex = req_str(o, "bytes_hex", &ctx)?;
        if bytes_hex.len() > max_hex_len {
            return Err(CliError::Resolve(format!(
                "invalid resolution cache bundle: {ctx}.bytes_hex exceeds maximum object size"
            )));
        }
        let bytes = hex::decode(bytes_hex).map_err(|err| {
            CliError::Resolve(format!(
                "invalid resolution cache bundle: invalid {ctx}.bytes_hex: {err}"
            ))
        })?;
        objects.push(BundledObject { id, bytes });
    }

    Ok(ParsedBundle {
        digest,
        entries,
        objects,
    })
}

fn verify_entry_closure(
    kind: EntryKind,
    target: &ObjectId,
    bundle_objects: &BTreeMap<String, (PreparedObject, InspectedObject)>,
    store: &dyn ObjectStore,
) -> Result<(), CliError> {
    if kind == EntryKind::Conflict {
        return Err(CliError::Resolve(
            "refusing to import EntryKind::Conflict entry".to_owned(),
        ));
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<(EntryKind, ObjectId)> = vec![(kind, target.clone())];

    while let Some((cur_kind, cur_id)) = stack.pop() {
        let id_str = cur_id.render();
        if !visited.insert(id_str.clone()) {
            continue;
        }

        let inspected_owned;
        let inspected: &InspectedObject = if let Some((_, insp)) = bundle_objects.get(&id_str) {
            insp
        } else {
            let local_bytes = match store.get(&cur_id) {
                Ok(b) => b,
                Err(KernelError::NotFound(_)) => {
                    return Err(CliError::Resolve(format!(
                        "bundle entry references missing object '{id_str}' (absent from both bundle and local store)"
                    )));
                }
                Err(err) => return Err(CliError::from(err)),
            };
            inspected_owned = inspect_object(&local_bytes).map_err(KernelError::from)?;
            &inspected_owned
        };

        match (cur_kind, inspected) {
            (
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink,
                InspectedObject::Blob { .. },
            ) => {}
            (
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink,
                InspectedObject::FileManifest(manifest),
            ) => {
                let mut local_chunk_ids: Vec<&ObjectId> = Vec::new();
                let mut local_chunk_keys: Vec<String> = Vec::new();
                let mut seen_local: BTreeSet<String> = BTreeSet::new();
                for (chunk_id, _) in &manifest.chunks {
                    let chunk_id_str = chunk_id.render();
                    if !bundle_objects.contains_key(&chunk_id_str)
                        && seen_local.insert(chunk_id_str.clone())
                    {
                        local_chunk_ids.push(chunk_id);
                        local_chunk_keys.push(chunk_id_str);
                    }
                }

                let mut local_chunks: BTreeMap<String, InspectedObject> = BTreeMap::new();
                if !local_chunk_ids.is_empty() {
                    let fetched = match store.get_batch(&local_chunk_ids) {
                        Ok(bytes_list) => bytes_list,
                        Err(KernelError::NotFound(missing_id)) => {
                            return Err(CliError::Resolve(format!(
                                "manifest '{id_str}' references missing chunk '{}'",
                                missing_id.render()
                            )));
                        }
                        Err(err) => return Err(CliError::from(err)),
                    };
                    if fetched.len() != local_chunk_keys.len() {
                        return Err(CliError::Resolve(format!(
                            "object store returned {} chunks for {} requested chunks in manifest '{id_str}'",
                            fetched.len(),
                            local_chunk_keys.len()
                        )));
                    }
                    for (chunk_id_str, local_bytes) in local_chunk_keys.into_iter().zip(fetched) {
                        let inspected_chunk =
                            inspect_object(&local_bytes).map_err(KernelError::from)?;
                        local_chunks.insert(chunk_id_str, inspected_chunk);
                    }
                }

                for (chunk_id, expected_len) in &manifest.chunks {
                    let chunk_id_str = chunk_id.render();
                    let chunk_insp: &InspectedObject =
                        if let Some((_, insp)) = bundle_objects.get(&chunk_id_str) {
                            insp
                        } else if let Some(insp) = local_chunks.get(&chunk_id_str) {
                            insp
                        } else {
                            return Err(CliError::Resolve(format!(
                                "manifest '{id_str}' references missing chunk '{chunk_id_str}'"
                            )));
                        };
                    match chunk_insp {
                        InspectedObject::Chunk { len } if len == expected_len => {}
                        _ => {
                            return Err(CliError::Resolve(format!(
                                "manifest '{id_str}' references invalid chunk '{chunk_id_str}'"
                            )));
                        }
                    }
                }
            }
            (EntryKind::Directory, InspectedObject::Tree(tree)) => {
                for child in tree.entries() {
                    if child.kind == EntryKind::Conflict {
                        return Err(CliError::Resolve(format!(
                            "tree '{id_str}' contains a forbidden conflict entry"
                        )));
                    }
                    stack.push((child.kind, child.target.clone()));
                }
            }
            (EntryKind::Submodule, InspectedObject::GitLink(_)) => {}
            _ => {
                return Err(CliError::Resolve(format!(
                    "object '{id_str}' has incompatible kind {:?} for entry kind {:?}",
                    inspected.kind(),
                    cur_kind
                )));
            }
        }
    }

    Ok(())
}

fn collect_needed_bundle_objects(
    entries: &[&CachedEntryInfo],
    bundle_objects: &BTreeMap<String, (PreparedObject, InspectedObject)>,
    store: &dyn ObjectStore,
) -> Result<BTreeSet<String>, CliError> {
    let mut needed = BTreeSet::new();
    let mut stack: Vec<ObjectId> = Vec::new();
    for entry in entries {
        if let CachedResolution::Entry(resolved) = &entry.resolution {
            stack.push(resolved.target.clone());
        }
    }

    let mut visited = BTreeSet::new();
    while let Some(id) = stack.pop() {
        let id_str = id.render();
        if !visited.insert(id_str.clone()) {
            continue;
        }
        if let Some((_, insp)) = bundle_objects.get(&id_str) {
            needed.insert(id_str);
            for child in insp.child_refs() {
                stack.push(child.id);
            }
        } else if store.contains(&id)? {
            // Already present in the local store.
        }
    }
    Ok(needed)
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonValue, CliError> {
    obj.get(key).ok_or_else(|| {
        CliError::Resolve(format!(
            "invalid resolution cache bundle JSON: missing {ctx}.{key}"
        ))
    })
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, CliError> {
    req_field(obj, key, ctx)?.as_str().ok_or_else(|| {
        CliError::Resolve(format!(
            "invalid resolution cache bundle JSON: {ctx}.{key} must be a string"
        ))
    })
}

fn req_opt_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    ctx: &str,
) -> Result<Option<&'a str>, CliError> {
    req_field(obj, key, ctx)?.as_opt_str().ok_or_else(|| {
        CliError::Resolve(format!(
            "invalid resolution cache bundle JSON: {ctx}.{key} must be a string or null"
        ))
    })
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str, ctx: &str) -> Result<u64, CliError> {
    req_field(obj, key, ctx)?.as_u64().ok_or_else(|| {
        CliError::Resolve(format!(
            "invalid resolution cache bundle JSON: {ctx}.{key} must be a non-negative integer"
        ))
    })
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a [JsonValue], CliError> {
    req_field(obj, key, ctx)?.as_array().ok_or_else(|| {
        CliError::Resolve(format!(
            "invalid resolution cache bundle JSON: {ctx}.{key} must be an array"
        ))
    })
}
