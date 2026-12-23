//! `ord bundle export <REVSET> -o <PATH> [--json]`: export a revision or revset
//! and its complete signed ancestor closure into a draft `.ordb` bundle.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{inspect_object, InspectedObject};
use pqvcs_kernel::record::{op_type, DelegationRecord, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire::change_bundle::{
    decode_change_bundle, encode_change_bundle, BundleDelegation, BundleObject, BundleSigner,
    ChangeBundle, ChangeBundleBudget, EncodeOptions, DEFAULT_MAX_BUNDLE_BYTES,
};

use super::verify::{kernel_to_wire_profile, object_id_to_bundle_id};
use super::{write_file_atomic, BundleExportArgs};
use crate::commands::log::{print, warn_unreadable_key, Listing};
use crate::commands::{open_index_read_only, RunContext};
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json::{self, Json};
use crate::keys::delegation_path;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;

const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// Runs `ord bundle export <REVSET> -o <PATH> [--json]`.
pub fn export(args: &BundleExportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let config = repo.config();

    let requested = resolve_export_revisions(&repo, &idx, &args.revset)?;
    if requested.is_empty() {
        return Err(CliError::Bundle(format!(
            "revset '{}' resolved to zero revisions",
            args.revset
        )));
    }

    // Step 1: Collect full ancestor closure of requested revisions.
    let mut object_map: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut closure_revisions: HashSet<ObjectId> = HashSet::new();
    collect_object_closure(&repo, &requested, &mut object_map, &mut closure_revisions)?;

    // Step 2: Collect complete creating signed operation chains for all revisions
    // in the closure (both from local `.ord/oplog` and, for transitively imported
    // revisions, from `.ord/bundles/*.ordb`).
    let (operations, needed_signers, needed_runs, agent_view_ids) =
        collect_operation_chains(&repo, &idx, &closure_revisions)?;

    // Step 3: For agent-signed operations, also include their input/output View
    // objects and working-copy Change + Tree closures so offline path-scope
    // verification always has the needed trees.
    for view_id in agent_view_ids {
        include_view_and_wc_tree(&repo, &view_id, &mut object_map)?;
    }

    // Step 4: Collect referenced `.ord/runs/<run>/delegation` records and their
    // authorizing device delegators.
    let mut delegations: Vec<BundleDelegation> = Vec::new();
    let mut all_device_signers: HashSet<KeyId> = needed_signers;
    let mut sorted_runs: Vec<[u8; 16]> = needed_runs.into_iter().collect();
    sorted_runs.sort();

    for run_id in sorted_runs {
        let path = delegation_path(&repo, &run_id);
        let bytes =
            read_bounded(&path, MAX_DELEGATION_FILE_LEN).map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
        let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
        let signed = stored
            .to_signed::<DelegationRecord>()
            .map_err(KernelError::from)?;
        let rec = signed.decode_record().map_err(KernelError::from)?;
        all_device_signers.insert(rec.delegator);
        delegations.push(BundleDelegation {
            run_id,
            stored_record: bytes,
        });
    }

    // Step 5: Collect referenced `pqvcs/publickey/v1` signer files.
    let mut sorted_signers: Vec<KeyId> = all_device_signers.into_iter().collect();
    sorted_signers.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut signers: Vec<BundleSigner> = Vec::with_capacity(sorted_signers.len());
    for key_id in sorted_signers {
        let path = repo
            .dir()
            .join("signers")
            .join(hex::encode(key_id.as_bytes()));
        let bytes = read_bounded(&path, MAX_SIGNER_FILE_LEN).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        signers.push(BundleSigner {
            key_id: *key_id.as_bytes(),
            public_key_file: bytes,
        });
    }

    let mut objects: Vec<BundleObject> = object_map
        .into_iter()
        .map(|(id, bytes)| BundleObject {
            id: object_id_to_bundle_id(&id),
            bytes,
        })
        .collect();
    objects.sort_by(|a, b| {
        a.id.alg
            .cmp(&b.id.alg)
            .then_with(|| a.id.digest.cmp(&b.id.digest))
    });

    let bundle = ChangeBundle {
        profile: kernel_to_wire_profile(config.profile),
        hash_alg: config.hash.name().as_bytes().to_vec(),
        source_repository: config.repository,
        requested_revisions: requested.iter().map(object_id_to_bundle_id).collect(),
        objects,
        signers,
        delegations,
        operations,
    };

    let (encoded, transport_digest) = encode_change_bundle(&bundle, EncodeOptions::default())
        .map_err(|err| CliError::Bundle(err.to_string()))?;

    let output_path = ctx.resolve_external(&args.output);
    write_file_atomic(&output_path, &encoded)?;

    let digest_hex = hex::encode(transport_digest);
    if args.json {
        let data = Json::Object(vec![
            ("format", Json::text("pqvcs/change-bundle/v1")),
            ("draft", Json::Bool(true)),
            (
                "path",
                Json::text(output_path.to_string_lossy().into_owned()),
            ),
            (
                "bytes",
                Json::Number(u64::try_from(encoded.len()).unwrap_or(u64::MAX)),
            ),
            ("transport_digest", Json::text(digest_hex)),
            (
                "requested_revisions",
                Json::Array(requested.iter().map(|id| Json::text(id.render())).collect()),
            ),
            (
                "revisions",
                Json::Number(u64::try_from(closure_revisions.len()).unwrap_or(u64::MAX)),
            ),
            (
                "objects",
                Json::Number(u64::try_from(bundle.objects.len()).unwrap_or(u64::MAX)),
            ),
            (
                "signers",
                Json::Number(u64::try_from(bundle.signers.len()).unwrap_or(u64::MAX)),
            ),
            (
                "delegations",
                Json::Number(u64::try_from(bundle.delegations.len()).unwrap_or(u64::MAX)),
            ),
            (
                "operations",
                Json::Number(u64::try_from(bundle.operations.len()).unwrap_or(u64::MAX)),
            ),
        ]);
        print(&json::success("bundle export", data))
    } else {
        let text = format!(
            "Exported draft .ordb change bundle to {} ({} bytes, {} revision(s), {} object(s), {} signer(s), {} delegation(s), sha384:{})\n",
            output_path.display(),
            encoded.len(),
            closure_revisions.len(),
            bundle.objects.len(),
            bundle.signers.len(),
            bundle.delegations.len(),
            digest_hex,
        );
        print(&text)
    }
}

fn resolve_export_revisions(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
) -> Result<Vec<ObjectId>, CliError> {
    if let Ok(single) = revset::resolve(repo, idx, expr) {
        return Ok(vec![single]);
    }
    let you = warn_unreadable_key(repo);
    let mut listing = Listing::open(repo, idx, |_| you)?;
    let set = revset::resolve_set(repo, idx, expr, &mut listing)?;
    let mut out: Vec<ObjectId> = set.into_iter().collect();
    out.sort_by_key(ObjectId::render);
    Ok(out)
}

fn collect_object_closure(
    repo: &Repo,
    roots: &[ObjectId],
    object_map: &mut HashMap<ObjectId, Vec<u8>>,
    closure_revisions: &mut HashSet<ObjectId>,
) -> Result<(), CliError> {
    let store = repo.store();
    let mut stack: Vec<ObjectId> = roots.to_vec();
    while let Some(id) = stack.pop() {
        if object_map.contains_key(&id) {
            continue;
        }
        let bytes = store.get(&id)?;
        let inspected = inspect_object(&bytes).map_err(KernelError::from)?;
        match inspected {
            InspectedObject::Change(change) => {
                closure_revisions.insert(id.clone());
                stack.extend(change.parents);
                stack.extend(change.predecessors);
                stack.push(change.tree);
            }
            InspectedObject::Tree(tree) => {
                for entry in tree.entries() {
                    stack.push(entry.target.clone());
                }
            }
            InspectedObject::FileManifest(manifest) => {
                for (chunk_id, _) in manifest.chunks {
                    stack.push(chunk_id);
                }
            }
            InspectedObject::Conflict(c) => {
                for side in [c.base, c.current, c.other] {
                    if let Some(target) = side.target {
                        stack.push(target);
                    }
                }
            }
            InspectedObject::MultiConflict(c) => {
                for side in c.bases.into_iter().chain(c.adds) {
                    if let Some(target) = side.target {
                        stack.push(target);
                    }
                }
            }
            InspectedObject::Blob { .. }
            | InspectedObject::Chunk { .. }
            | InspectedObject::GitLink(_)
            | InspectedObject::View(_)
            | InspectedObject::GitSync(_)
            | InspectedObject::GitCommit(_)
            | InspectedObject::AgentChangeWarrant(_) => {}
        }
        object_map.insert(id, bytes);
    }
    Ok(())
}

fn include_view_and_wc_tree(
    repo: &Repo,
    view_id: &ObjectId,
    object_map: &mut HashMap<ObjectId, Vec<u8>>,
) -> Result<(), CliError> {
    let store = repo.store();
    let view_bytes = if let Some(existing) = object_map.get(view_id) {
        existing.clone()
    } else {
        let bytes = store.get(view_id)?;
        object_map.insert(view_id.clone(), bytes.clone());
        bytes
    };
    let InspectedObject::View(view) = inspect_object(&view_bytes).map_err(KernelError::from)?
    else {
        return Ok(());
    };
    let wc_id = view.working_copy;
    let wc_bytes = if let Some(existing) = object_map.get(&wc_id) {
        existing.clone()
    } else {
        let bytes = store.get(&wc_id)?;
        object_map.insert(wc_id.clone(), bytes.clone());
        bytes
    };
    let InspectedObject::Change(wc_change) =
        inspect_object(&wc_bytes).map_err(KernelError::from)?
    else {
        return Ok(());
    };
    let mut tree_stack = vec![wc_change.tree];
    while let Some(tree_id) = tree_stack.pop() {
        if object_map.contains_key(&tree_id) {
            continue;
        }
        let bytes = store.get(&tree_id)?;
        if let Ok(InspectedObject::Tree(tree)) = inspect_object(&bytes) {
            for entry in tree.entries() {
                if entry.kind == pqvcs_kernel::history::EntryKind::Directory {
                    tree_stack.push(entry.target.clone());
                }
            }
        }
        object_map.insert(tree_id, bytes);
    }
    Ok(())
}

type CollectedChains = (
    Vec<Vec<u8>>,
    HashSet<KeyId>,
    HashSet<[u8; 16]>,
    Vec<ObjectId>,
);

fn collect_operation_chains(
    repo: &Repo,
    idx: &OpIndex,
    closure_revisions: &HashSet<ObjectId>,
) -> Result<CollectedChains, CliError> {
    // Track highest log position needed for each local signer so we include the
    // full prefix of every referenced signer's chain (required by verify_local_ops).
    let mut max_pos_by_signer: HashMap<KeyId, usize> = HashMap::new();
    let mut uncovered: HashSet<ObjectId> = closure_revisions.clone();

    for rev in closure_revisions {
        if let Some(op) = idx.creator(rev) {
            if op.op_type != op_type::BUNDLE_IMPORT {
                let entry = max_pos_by_signer.entry(op.signer).or_insert(op.position);
                if op.position > *entry {
                    *entry = op.position;
                }
                uncovered.remove(rev);
            }
        }
    }

    let mut operations: Vec<Vec<u8>> = Vec::new();
    let mut device_signers: HashSet<KeyId> = HashSet::new();
    let mut agent_runs: HashSet<[u8; 16]> = HashSet::new();
    let mut agent_views: Vec<ObjectId> = Vec::new();
    let mut seen_views: HashSet<ObjectId> = HashSet::new();

    for (pos, (stored, indexed)) in idx.records().iter().zip(idx.ops()).enumerate() {
        let Some(&max_pos) = max_pos_by_signer.get(&indexed.signer) else {
            continue;
        };
        if pos > max_pos {
            continue;
        }
        let encoded = stored.encode()?;
        operations.push(encoded);
        if let Some(run_vec) = &indexed.run {
            let run16 = <[u8; 16]>::try_from(run_vec.as_slice()).map_err(|_| {
                CliError::Bundle("agent run ID in operation log is not 16 bytes".to_owned())
            })?;
            agent_runs.insert(run16);
            if let Some(in_view) = &indexed.input_view {
                if seen_views.insert(in_view.clone()) {
                    agent_views.push(in_view.clone());
                }
            }
            if seen_views.insert(indexed.output_view.clone()) {
                agent_views.push(indexed.output_view.clone());
            }
        } else {
            device_signers.insert(indexed.signer);
        }
    }

    // If any revisions in the closure were originally imported from `.ord/bundles/*.ordb`,
    // check whether we have their original chains in `.ord/bundles/` (note: if all
    // operations came from a different source repository, a single bundle header has one
    // source_repository, so we reject mixing different source repositories in one bundle).
    if !uncovered.is_empty() {
        collect_from_imported_bundles(
            repo,
            &mut uncovered,
            &mut operations,
            &mut device_signers,
            &mut agent_runs,
            &mut agent_views,
            &mut seen_views,
        )?;
    }

    if !uncovered.is_empty() {
        let missing: Vec<String> = uncovered.iter().map(ObjectId::render).collect();
        return Err(CliError::Bundle(format!(
            "cannot export revisions without creating signed operations: {}",
            missing.join(", ")
        )));
    }

    Ok((operations, device_signers, agent_runs, agent_views))
}

fn collect_from_imported_bundles(
    repo: &Repo,
    uncovered: &mut HashSet<ObjectId>,
    operations: &mut Vec<Vec<u8>>,
    device_signers: &mut HashSet<KeyId>,
    agent_runs: &mut HashSet<[u8; 16]>,
    agent_views: &mut Vec<ObjectId>,
    seen_views: &mut HashSet<ObjectId>,
) -> Result<(), CliError> {
    let dir = repo.dir().join("bundles");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(CliError::Io { path: dir, source }),
    };
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ordb"))
        .collect();
    paths.sort();

    let max_bytes = u64::try_from(DEFAULT_MAX_BUNDLE_BYTES).unwrap_or(u64::MAX);
    let budget = ChangeBundleBudget::default();

    for path in paths {
        let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded(&path, max_bytes) else {
            continue;
        };
        let Ok(decoded) = decode_change_bundle(&bytes, budget) else {
            continue;
        };
        if decoded.bundle.source_repository != repo.config().repository {
            continue;
        }
        let mut needed_signers = HashSet::new();
        let mut parsed = Vec::new();
        for raw_op in &decoded.bundle.operations {
            let Ok(stored) = StoredRecord::decode(raw_op) else {
                continue;
            };
            let Ok(signed) = stored.to_signed::<LocalOperationRecord>() else {
                continue;
            };
            let Ok(rec) = signed.decode_record() else {
                continue;
            };
            for rev in rec.outputs.iter().skip(1) {
                if uncovered.contains(rev) {
                    needed_signers.insert(rec.signer);
                }
            }
            parsed.push((raw_op, rec));
        }
        for (raw_op, rec) in parsed {
            if !needed_signers.contains(&rec.signer) {
                continue;
            }
            operations.push(raw_op.clone());
            for rev in rec.outputs.iter().skip(1) {
                uncovered.remove(rev);
            }
            if let Some(run_vec) = &rec.agent_run {
                if let Ok(run16) = <[u8; 16]>::try_from(run_vec.as_slice()) {
                    agent_runs.insert(run16);
                }
                if let Some(in_view) = rec.inputs.first() {
                    if seen_views.insert(in_view.clone()) {
                        agent_views.push(in_view.clone());
                    }
                }
                if let Some(out_view) = rec.outputs.first() {
                    if seen_views.insert(out_view.clone()) {
                        agent_views.push(out_view.clone());
                    }
                }
            } else {
                device_signers.insert(rec.signer);
            }
        }
    }
    Ok(())
}
