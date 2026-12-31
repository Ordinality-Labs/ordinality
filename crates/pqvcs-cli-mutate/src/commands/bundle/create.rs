//! `ord bundle create <REVSET> -o <PATH>`: exports a self-contained, signed
//! revision range with matching branch and tag ref tables to an
//! `ordinality-bundle/v2` (`.ordb`) file.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::object::{inspect_object, InspectedObject};
use pqvcs_kernel::record::{op_type, DelegationRecord, PublicKeyFile, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;
use pqvcs_kernel::KernelError;

use super::format::{
    encode_container, object_id_sort_key, BundlePayload, BUNDLE_VERSION_V2, MAX_REVSET_LEN,
};
use super::BundleCreateArgs;
use crate::commands::save::write_stdout;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_view, read_bounded};
use crate::json::{self, Json};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::revset;

/// Largest signer file read (16 KiB).
const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;
/// Largest delegation file read (64 KiB).
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

pub(super) fn create(args: &BundleCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.revset.len() > MAX_REVSET_LEN {
        return Err(CliError::Bundle(format!(
            "revset expression exceeds maximum length ({MAX_REVSET_LEN} bytes)"
        )));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let hash_alg = repo.config().hash;
    let profile = repo.config().profile;
    let store = repo.store();

    // 1. Resolve the revset to the exact set of Change ObjectIds.
    let mut revset_ctx = revset::NoAuthorContext;
    let selected = revset::resolve_set(&repo, &idx, &args.revset, &mut revset_ctx)?;
    if selected.is_empty() {
        return Err(CliError::Bundle(format!(
            "revset '{}' matched no revisions",
            escape(args.revset.as_bytes())
        )));
    }

    // Load all selected Change objects to compute prerequisite bases and range tips.
    let selected_ids: Vec<&ObjectId> = selected.iter().collect();
    let selected_raw = store.get_batch(&selected_ids)?;
    let mut selected_changes: HashMap<ObjectId, Change> = HashMap::with_capacity(selected.len());
    for (rev_id, raw) in selected_ids.into_iter().zip(selected_raw) {
        let change = Change::decode(&raw).map_err(KernelError::from)?;
        selected_changes.insert(rev_id.clone(), change);
    }

    let mut base_set: HashSet<ObjectId> = HashSet::new();
    let mut has_child_in_selected: HashSet<ObjectId> = HashSet::new();
    for change in selected_changes.values() {
        for parent in &change.parents {
            if selected.contains(parent) {
                has_child_in_selected.insert(parent.clone());
            } else {
                base_set.insert(parent.clone());
            }
        }
    }

    let mut bases: Vec<ObjectId> = base_set.iter().cloned().collect();
    bases.sort_by(|a, b| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    let mut tips: Vec<ObjectId> = selected
        .iter()
        .filter(|id| !has_child_in_selected.contains(*id))
        .cloned()
        .collect();
    tips.sort_by(|a, b| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    let mut revisions: Vec<ObjectId> = selected.iter().cloned().collect();
    revisions.sort_by(|a, b| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    // 2. Compute base ancestor closure (Change objects already implied by bases).
    let base_ancestors = collect_change_ancestors(store, &bases)?;

    // 3. Walk complete content-addressed object closure above those bases.
    let mut objects_map = collect_object_closure(store, &revisions, &base_ancestors)?;

    // 4. Collect creating LocalOperationRecord prefix chains, signer PublicKeyFiles,
    //    and agent DelegationRecords.
    let mut max_pos_by_signer: HashMap<KeyId, usize> = HashMap::new();
    for rev_id in &revisions {
        let Some(creator) = idx.creator(rev_id) else {
            return Err(CliError::Bundle(format!(
                "revision {} has no creating operation in the local operation log",
                rev_id.render()
            )));
        };
        max_pos_by_signer
            .entry(creator.signer)
            .and_modify(|p| *p = (*p).max(creator.position))
            .or_insert(creator.position);

        // If a revision was imported via Git sync, also embed its GitSyncRecord
        // so offline verification can tie the op output to the revision.
        if matches!(creator.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            let rec = idx.operation(creator.position)?;
            if let Some(sync_id) = rec.outputs.get(1)
                && !objects_map.contains_key(sync_id)
            {
                let sync_raw = store.get(sync_id)?;
                // Confirm it decodes cleanly as GitSyncRecord.
                let _ = GitSyncRecord::decode(&sync_raw).map_err(KernelError::from)?;
                objects_map.insert(sync_id.clone(), sync_raw);
            }
        }
    }

    let mut operations: Vec<Vec<u8>> = Vec::new();
    let mut needed_signers: BTreeSet<KeyId> = BTreeSet::new();
    let mut delegations_map: BTreeMap<[u8; 16], Vec<u8>> = BTreeMap::new();

    for op in idx.ops() {
        let Some(&max_pos) = max_pos_by_signer.get(&op.signer) else {
            continue;
        };
        if op.position > max_pos {
            continue;
        }
        let stored = idx.record(op.position)?;
        operations.push(stored.encode()?);

        if let Some(run_bytes) = &op.run {
            let run_id: [u8; 16] = run_bytes.as_slice().try_into().map_err(|_| {
                CliError::Bundle(format!(
                    "operation {} has invalid agent run ID length",
                    op.position
                ))
            })?;
            if let std::collections::btree_map::Entry::Vacant(entry) = delegations_map.entry(run_id)
            {
                let del_bytes = load_delegation_bytes(&repo, run_id)?;
                let stored_del = StoredRecord::decode(&del_bytes).map_err(KernelError::from)?;
                let signed_del = stored_del
                    .to_signed::<DelegationRecord>()
                    .map_err(KernelError::from)?;
                let del_rec = signed_del.decode_record().map_err(KernelError::from)?;
                needed_signers.insert(del_rec.delegator);
                entry.insert(del_bytes);
            }
        } else {
            needed_signers.insert(op.signer);
        }
    }

    // 4b. Collect matching branches, tags, and annotated/signed Tag objects from the current View.
    let mut branches: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    let mut tags: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    let mut tag_objects: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    if !args.no_refs
        && let Some(view_id) = idx.current_view()
    {
        let view = load_view(store, view_id)?;
        for (name, target) in view.branches() {
            if selected.contains(target) {
                branches.push((name.clone(), target.clone()));
            }
        }
        if !args.no_tags {
            let mut included_tags: HashMap<&[u8], &ObjectId> = HashMap::new();
            for (name, target) in view.tags() {
                if selected.contains(target) {
                    tags.push((name.clone(), target.clone()));
                    included_tags.insert(name.as_slice(), target);
                }
            }
            for (name, tag_obj_id) in view.tag_objects() {
                let Some(&expected_target) = included_tags.get(name.as_slice()) else {
                    continue;
                };
                let raw = store.get(tag_obj_id)?;
                let tag = Tag::decode(&raw).map_err(KernelError::from)?;
                if tag.target != *expected_target {
                    return Err(CliError::Bundle(format!(
                        "tag '{}' object {} target {} does not match View target {}",
                        escape(name),
                        tag_obj_id.render(),
                        tag.target.render(),
                        expected_target.render(),
                    )));
                }
                if let Some(sig) = &tag.signature {
                    needed_signers.insert(sig.signer);
                }
                objects_map.entry(tag_obj_id.clone()).or_insert(raw);
                tag_objects.push((name.clone(), tag_obj_id.clone()));
            }
        }
    }

    let mut signers: Vec<Vec<u8>> = Vec::with_capacity(needed_signers.len());
    for key_id in &needed_signers {
        signers.push(load_signer_file_bytes(&repo, *key_id)?);
    }

    let mut objects: Vec<(ObjectId, Vec<u8>)> = objects_map.into_iter().collect();
    objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    let delegations: Vec<([u8; 16], Vec<u8>)> = delegations_map.into_iter().collect();

    let payload = BundlePayload {
        hash_alg,
        profile,
        source_repo: repo.config().repository,
        revset: args.revset.clone(),
        bases: bases.clone(),
        tips: tips.clone(),
        revisions: revisions.clone(),
        objects,
        operations,
        signers,
        delegations,
        branches,
        tags,
        tag_objects,
    };

    let payload_bytes = payload.encode()?;

    // 5. Sign the payload with the exporter's active key using ArtifactStatement + SignatureFile.
    let now = SystemClock.now();
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, now)?;
    let exporter_key = signer.resolve()?.key();
    let exporter_key_id = exporter_key.public().key_id();

    let digest = ArtifactDigest::new(hash_alg, &hash_alg.digest(&payload_bytes))?;
    let payload_len = u64::try_from(payload_bytes.len())
        .map_err(|_| CliError::Bundle("bundle payload length overflow".into()))?;
    let claims = Claims::new(now)
        .with_name(BUNDLE_VERSION_V2.as_bytes())
        .with_source_repository(hex::encode(repo.config().repository).into_bytes());
    let sig_file = SignatureFile::sign(exporter_key, digest.clone(), payload_len, claims)?;
    let sig_file_bytes = sig_file.encode()?;

    let container_bytes = encode_container(&payload_bytes, &sig_file_bytes)?;
    let output_path = ctx.resolve_external(&args.output);
    write_bundle_atomic(&output_path, &container_bytes)?;

    // 6. Render output.
    if ctx.is_json() {
        let out = json::success(
            "bundle create",
            Json::Object(vec![
                ("version", Json::text(BUNDLE_VERSION_V2)),
                (
                    "path",
                    Json::text(escape(output_path.as_os_str().as_encoded_bytes())),
                ),
                ("digest", Json::text(digest.render())),
                (
                    "bytes",
                    Json::Number(u64::try_from(container_bytes.len()).unwrap_or(u64::MAX)),
                ),
                ("hash", Json::text(hash_alg.name())),
                (
                    "profile",
                    Json::text(String::from_utf8_lossy(profile.id()).into_owned()),
                ),
                (
                    "exporter_key_id",
                    Json::text(hex::encode(exporter_key_id.as_bytes())),
                ),
                (
                    "bases",
                    Json::Array(bases.iter().map(|id| Json::text(id.render())).collect()),
                ),
                (
                    "tips",
                    Json::Array(tips.iter().map(|id| Json::text(id.render())).collect()),
                ),
                (
                    "revisions",
                    Json::Number(u64::try_from(revisions.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "objects",
                    Json::Number(u64::try_from(payload.objects.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "operations",
                    Json::Number(u64::try_from(payload.operations.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "signers",
                    Json::Number(u64::try_from(payload.signers.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "delegations",
                    Json::Number(u64::try_from(payload.delegations.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "branches",
                    Json::Number(u64::try_from(payload.branches.len()).unwrap_or(u64::MAX)),
                ),
                (
                    "tags",
                    Json::Number(u64::try_from(payload.tags.len()).unwrap_or(u64::MAX)),
                ),
            ]),
        );
        write_stdout(ctx, &out)
    } else {
        let style = ctx.presentation().style();
        let shown_path = escape(output_path.as_os_str().as_encoded_bytes());
        let msg = format!(
            "{} bundle {} ({} revision(s), {} branch(es), {} tag(s), {} object(s), {} base(s), {} byte(s), digest {})\n",
            style.ok("created"),
            shown_path,
            revisions.len(),
            payload.branches.len(),
            payload.tags.len(),
            payload.objects.len(),
            bases.len(),
            container_bytes.len(),
            digest.render(),
        );
        ctx.print_human(&msg)
    }
}

pub(super) fn collect_object_closure(
    store: &dyn ObjectStore,
    revisions: &[ObjectId],
    base_ancestors: &HashSet<ObjectId>,
) -> Result<HashMap<ObjectId, Vec<u8>>, CliError> {
    let mut objects_map: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut frontier: Vec<ObjectId> = Vec::new();
    for rev_id in revisions {
        if !base_ancestors.contains(rev_id) && seen.insert(rev_id.clone()) {
            frontier.push(rev_id.clone());
        }
    }

    while !frontier.is_empty() {
        let batch_ids: Vec<&ObjectId> = frontier.iter().collect();
        let raw_objects = store.get_batch(&batch_ids)?;
        let mut next_frontier = Vec::new();

        for (id, raw) in frontier.into_iter().zip(raw_objects) {
            let inspected = inspect_object(&raw).map_err(KernelError::from)?;
            match &inspected {
                InspectedObject::Change(change) => {
                    if !base_ancestors.contains(&change.tree) && seen.insert(change.tree.clone()) {
                        next_frontier.push(change.tree.clone());
                    }
                    for parent in &change.parents {
                        if !base_ancestors.contains(parent) && seen.insert(parent.clone()) {
                            next_frontier.push(parent.clone());
                        }
                    }
                    for pred in &change.predecessors {
                        if !base_ancestors.contains(pred) && seen.insert(pred.clone()) {
                            next_frontier.push(pred.clone());
                        }
                    }
                }
                InspectedObject::Tree(_)
                | InspectedObject::FileManifest(_)
                | InspectedObject::Conflict(_)
                | InspectedObject::MultiConflict(_)
                | InspectedObject::Blob { .. }
                | InspectedObject::Chunk { .. }
                | InspectedObject::GitLink(_)
                | InspectedObject::GitPromisorRef(_) => {
                    for child in inspected.child_refs() {
                        if !base_ancestors.contains(&child.id) && seen.insert(child.id.clone()) {
                            next_frontier.push(child.id);
                        }
                    }
                }
                _ => {
                    return Err(CliError::Bundle(format!(
                        "unexpected object kind {} reachable from revision closure ({})",
                        inspected.kind(),
                        id.render()
                    )));
                }
            }
            objects_map.insert(id, raw);
        }

        frontier = next_frontier;
    }

    Ok(objects_map)
}

pub(super) fn collect_change_ancestors(
    store: &dyn ObjectStore,
    bases: &[ObjectId],
) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut frontier: Vec<ObjectId> = Vec::new();
    for base in bases {
        if visited.insert(base.clone()) {
            frontier.push(base.clone());
        }
    }
    while !frontier.is_empty() {
        let batch_ids: Vec<&ObjectId> = frontier.iter().collect();
        let raw_objects = store.get_batch(&batch_ids)?;
        let mut next_frontier = Vec::new();
        for raw in raw_objects {
            let change = Change::decode(&raw).map_err(KernelError::from)?;
            for parent in &change.parents {
                if visited.insert(parent.clone()) {
                    next_frontier.push(parent.clone());
                }
            }
            for pred in &change.predecessors {
                if visited.insert(pred.clone()) {
                    next_frontier.push(pred.clone());
                }
            }
        }
        frontier = next_frontier;
    }
    Ok(visited)
}

fn load_signer_file_bytes(repo: &Repo, key_id: KeyId) -> Result<Vec<u8>, CliError> {
    let hex_id = hex::encode(key_id.as_bytes());
    let path = repo.dir().join("signers").join(&hex_id);
    let bytes = read_bounded(&path, MAX_SIGNER_FILE_LEN).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::Bundle(format!("missing signer file for key {hex_id}"))
        } else {
            CliError::io(path.as_path(), e)
        }
    })?;
    let parsed = PublicKeyFile::decode(&bytes).map_err(KernelError::from)?;
    if parsed.key.key_id() != key_id {
        return Err(CliError::Bundle(format!(
            "signer file {hex_id} holds a key with a mismatched Key_ID"
        )));
    }
    Ok(bytes)
}

fn load_delegation_bytes(repo: &Repo, run_id: [u8; 16]) -> Result<Vec<u8>, CliError> {
    let hex_run = hex::encode(run_id);
    let path = repo.dir().join("runs").join(&hex_run).join("delegation");
    let bytes = read_bounded(&path, MAX_DELEGATION_FILE_LEN).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::Bundle(format!("missing delegation file for agent run {hex_run}"))
        } else {
            CliError::io(path.as_path(), e)
        }
    })?;
    Ok(bytes)
}

fn write_bundle_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    atomic_publish_file(
        path,
        bytes,
        AtomicPublishOptions {
            temp_prefix: Some("bundle"),
            sync_parent_dir: true,
            ..AtomicPublishOptions::default()
        },
    )
    .map_err(|e| CliError::io(path, e.into()))?;
    flush_dir(parent)?;
    Ok(())
}
