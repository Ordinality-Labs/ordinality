//! Transitive closure collection and deterministic export for resolution cache bundles.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{inspect_object, InspectedObject};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{
    compute_bundle_digest, render_bundle_json, sha384_of_bytes, BundleFilter, BundledObject,
    ExportedBundle, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_OBJECTS,
};
use crate::wc::resolution_cache::{CachedEntryInfo, CachedResolution, ResolutionCache};

/// Exports valid, non-expired entries from `cache` together with the full
/// transitive closure of canonical object bytes from `store`.
///
/// Strictly read-only: writes nothing to `.ord/` or `store`.
pub fn export_bundle(
    cache: &ResolutionCache,
    store: &dyn ObjectStore,
    filter: &BundleFilter,
    now: u64,
) -> Result<ExportedBundle, CliError> {
    let mut candidates: Vec<CachedEntryInfo> = cache
        .list(now)
        .into_iter()
        .filter(|item| filter.matches(item))
        .collect();
    // Deterministic ordering by canonical cache key ascending.
    candidates.sort_by(|a, b| a.key.cmp(&b.key));

    let mut exported_entries: Vec<CachedEntryInfo> = Vec::with_capacity(candidates.len());
    let mut objects_by_id: BTreeMap<String, BundledObject> = BTreeMap::new();
    let mut skipped: usize = 0;

    for entry in candidates {
        if exported_entries.len() >= MAX_BUNDLE_ENTRIES {
            return Err(CliError::Resolve(format!(
                "resolution cache export exceeds maximum entry bound of {MAX_BUNDLE_ENTRIES}"
            )));
        }
        match &entry.resolution {
            CachedResolution::Absent => {
                exported_entries.push(entry);
            }
            CachedResolution::Entry(resolved) => {
                if resolved.kind == EntryKind::Conflict {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                let mut staged: BTreeMap<String, BundledObject> = BTreeMap::new();
                match collect_entry_closure(
                    store,
                    resolved.kind,
                    &resolved.target,
                    &objects_by_id,
                    &mut staged,
                ) {
                    Ok(true) => {
                        let new_total = objects_by_id.len().saturating_add(staged.len());
                        if new_total > MAX_BUNDLE_OBJECTS {
                            return Err(CliError::Resolve(format!(
                                "resolution cache export exceeds maximum object bound of {MAX_BUNDLE_OBJECTS}"
                            )));
                        }
                        objects_by_id.extend(staged);
                        exported_entries.push(entry);
                    }
                    Ok(false) => {
                        // Dangling cache entry (missing local object); skip cleanly.
                        skipped = skipped.saturating_add(1);
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    let objects: Vec<BundledObject> = objects_by_id.into_values().collect();
    let digest = compute_bundle_digest(super::BUNDLE_SCHEMA, &exported_entries, &objects);
    let json = render_bundle_json(&exported_entries, &objects, &digest);
    let file_sha384 = sha384_of_bytes(json.as_bytes());

    Ok(ExportedBundle {
        json,
        digest,
        file_sha384,
        entries: exported_entries.len(),
        objects: objects.len(),
        skipped,
    })
}

/// Collects the full transitive closure of canonical objects reachable from
/// `(kind, target)`. Returns `Ok(false)` if any required object is missing from
/// `store` (`KernelError::NotFound`) or if an unsupported/conflict nested entry
/// is encountered.
fn collect_entry_closure(
    store: &dyn ObjectStore,
    kind: EntryKind,
    target: &ObjectId,
    existing: &BTreeMap<String, BundledObject>,
    staged: &mut BTreeMap<String, BundledObject>,
) -> Result<bool, CliError> {
    if kind == EntryKind::Conflict {
        return Ok(false);
    }

    let mut stack: Vec<(EntryKind, ObjectId)> = vec![(kind, target.clone())];
    while let Some((cur_kind, cur_id)) = stack.pop() {
        let id_str = cur_id.render();
        if existing.contains_key(&id_str) || staged.contains_key(&id_str) {
            continue;
        }
        if existing.len().saturating_add(staged.len()) >= MAX_BUNDLE_OBJECTS {
            return Err(CliError::Resolve(format!(
                "resolution cache export exceeds maximum object bound of {MAX_BUNDLE_OBJECTS}"
            )));
        }

        let bytes = match store.get(&cur_id) {
            Ok(bytes) => bytes,
            Err(KernelError::NotFound(_)) => return Ok(false),
            Err(err) => return Err(CliError::from(err)),
        };

        let inspected = inspect_object(&bytes).map_err(KernelError::from)?;
        match (cur_kind, &inspected) {
            (
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink,
                InspectedObject::Blob { .. },
            ) => {
                staged.insert(id_str, BundledObject { id: cur_id, bytes });
            }
            (
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink,
                InspectedObject::FileManifest(manifest),
            ) => {
                let mut missing_ids: Vec<&ObjectId> = Vec::new();
                let mut missing_keys: Vec<(String, &ObjectId)> = Vec::new();
                let mut seen_missing: BTreeSet<String> = BTreeSet::new();
                for (chunk_id, _) in &manifest.chunks {
                    let chunk_id_str = chunk_id.render();
                    if !existing.contains_key(&chunk_id_str)
                        && !staged.contains_key(&chunk_id_str)
                        && seen_missing.insert(chunk_id_str.clone())
                    {
                        missing_ids.push(chunk_id);
                        missing_keys.push((chunk_id_str, chunk_id));
                    }
                }

                let mut fetched_chunks: BTreeMap<String, (ObjectId, Vec<u8>, u64)> =
                    BTreeMap::new();
                if !missing_ids.is_empty() {
                    let fetched = match store.get_batch(&missing_ids) {
                        Ok(bytes_list) => bytes_list,
                        Err(KernelError::NotFound(_)) => return Ok(false),
                        Err(err) => return Err(CliError::from(err)),
                    };
                    if fetched.len() != missing_keys.len() {
                        return Err(CliError::Resolve(format!(
                            "object store returned {} chunks for {} requested chunks in manifest {}",
                            fetched.len(),
                            missing_keys.len(),
                            cur_id.render()
                        )));
                    }
                    for ((chunk_id_str, chunk_id), chunk_bytes) in
                        missing_keys.into_iter().zip(fetched)
                    {
                        match inspect_object(&chunk_bytes).map_err(KernelError::from)? {
                            InspectedObject::Chunk { len } => {
                                fetched_chunks
                                    .insert(chunk_id_str, (chunk_id.clone(), chunk_bytes, len));
                            }
                            _ => {
                                return Err(CliError::Resolve(format!(
                                    "manifest {} references invalid chunk {}",
                                    cur_id.render(),
                                    chunk_id.render()
                                )));
                            }
                        }
                    }
                }

                for (chunk_id, expected_len) in &manifest.chunks {
                    let chunk_id_str = chunk_id.render();
                    if let Some((_, _, len)) = fetched_chunks.get(&chunk_id_str)
                        && len != expected_len
                    {
                        return Err(CliError::Resolve(format!(
                            "manifest {} references invalid chunk {}",
                            cur_id.render(),
                            chunk_id.render()
                        )));
                    }
                }

                for (chunk_id_str, (id, chunk_bytes, _)) in fetched_chunks {
                    staged.insert(
                        chunk_id_str,
                        BundledObject {
                            id,
                            bytes: chunk_bytes,
                        },
                    );
                }
                staged.insert(id_str, BundledObject { id: cur_id, bytes });
            }
            (EntryKind::Directory, InspectedObject::Tree(tree)) => {
                for child in tree.entries() {
                    if child.kind == EntryKind::Conflict {
                        return Ok(false);
                    }
                    stack.push((child.kind, child.target.clone()));
                }
                staged.insert(id_str, BundledObject { id: cur_id, bytes });
            }
            (EntryKind::Submodule, InspectedObject::GitLink(_)) => {
                staged.insert(id_str, BundledObject { id: cur_id, bytes });
            }
            _ => return Ok(false),
        }
    }

    Ok(true)
}
