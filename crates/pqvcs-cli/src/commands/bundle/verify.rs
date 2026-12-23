//! Full offline cryptographic verification for draft `.ordb` change bundles.
//!
//! Verifies, completely read-only and offline:
//! 1. Bounded file read and canonical `pqvcs/change-bundle/v1` framing,
//!    resource budgets, LZ4 decompression-ratio limits, and SHA-384 transport
//!    integrity digest.
//! 2. Content-addressed hash integrity (`ObjectId::of_encoded`) and canonical
//!    decoding (`inspect_object`) for every object in the bundle, plus complete
//!    ancestor closure reachability from `requested_revisions`.
//! 3. `pqvcs/publickey/v1` signer files (`file.key.key_id() == key_id`).
//! 4. Agent delegations (`verify_delegation` against device keys, non-agent
//!    delegators, repository scope match against `source_repository`, run ID).
//! 5. Per-signer signed operation chains (`Verifier::verify_local_ops`),
//!    delegation window checks, and agent path-scope rules (`delegation_covers`
//!    via `TreeCache` over an in-memory store).
//! 6. Local `TrustStore` evaluation for every verified device signer and agent
//!    delegator.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::{KeyId, Profile as KernelProfile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::identity::{delegation_covers, verify_delegation};
use pqvcs_kernel::object::{inspect_object, InspectedObject, ObjectKind};
use pqvcs_kernel::record::{
    op_type, ActionRecord, ActionScope, ActionType, DelegationRecord, LocalOperationRecord,
    PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::verify::Verifier;
use pqvcs_kernel::DelegationError;
use pqvcs_wire::change_bundle::{
    decode_change_bundle, BundleObjectId, ChangeBundle, ChangeBundleBudget, DecodedChangeBundle,
    DEFAULT_MAX_BUNDLE_BYTES,
};
use pqvcs_wire::config::Profile as WireProfile;

use crate::commands::agent::uncovered_paths;
use crate::commands::verify::{SignerKind, VerifiedSigner};
use crate::commands::verify_output::ObjectKindCounts;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::trust::TrustStore;
use crate::wc::tree::TreeCache;

/// Verified summary of one revision in a `.ordb` change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundleRevision {
    /// Content-addressed Revision `Object_ID`.
    pub revision_id: ObjectId,
    /// Stable Change_ID rendered in `k..=z` alphabet.
    pub change_id: String,
    /// Description bytes.
    pub description: Vec<u8>,
    /// Client timestamp (ms since Unix epoch).
    pub time: u64,
    /// Original verified signer `Key_ID`.
    pub signer: KeyId,
    /// Original agent run ID, if created by an agent.
    pub agent_run: Option<Vec<u8>>,
    /// Whether this revision was listed in `requested_revisions`.
    pub requested: bool,
}

/// Verified summary of one agent run in a `.ordb` change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundleRun {
    /// 16-byte `Run_ID`.
    pub run_id: [u8; 16],
    /// Agent `Key_ID`.
    pub agent_key_id: KeyId,
    /// Authorizing device `Key_ID`.
    pub delegator: KeyId,
    /// Workload bytes from the signed delegation.
    pub workload: Vec<u8>,
    /// Delegation `not_before` timestamp (ms).
    pub not_before: u64,
    /// Delegation `expiry` timestamp (ms).
    pub expiry: u64,
    /// Whether the delegator is locally trusted in `TrustStore`.
    pub trusted: bool,
}

/// Complete verified result of decoding and cryptographically checking a `.ordb` bundle.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    /// Raw decoded wire bundle.
    pub decoded: DecodedChangeBundle,
    /// Kernel cryptographic profile.
    pub profile: KernelProfile,
    /// Kernel hash algorithm.
    pub hash: HashAlgorithm,
    /// Requested tip revision `Object_ID`s.
    pub requested_revisions: Vec<ObjectId>,
    /// All revisions in the ancestor closure, topological/deterministic order.
    pub revisions: Vec<VerifiedBundleRevision>,
    /// Decoded signer public keys keyed by `Key_ID`.
    pub signer_keys: HashMap<KeyId, PublicKey>,
    /// Verified signed delegations keyed by `Run_ID`.
    pub delegations: HashMap<[u8; 16], SignedRecord<DelegationRecord>>,
    /// Verified device and agent signers with `TrustStore` status.
    pub signers: Vec<VerifiedSigner>,
    /// Verified agent runs with delegation metadata.
    pub agent_runs: Vec<VerifiedBundleRun>,
    /// Verified per-kind object counts across all objects in the bundle.
    pub object_counts: ObjectKindCounts,
}

impl VerifiedBundle {
    /// Returns the hex-encoded `Key_ID`s of any untrusted device signers or
    /// agent delegators in deterministic order.
    pub fn untrusted_key_ids(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        for signer in &self.signers {
            if signer.trusted {
                continue;
            }
            let id = match signer.kind {
                SignerKind::Device => signer.key_id,
                SignerKind::Agent { .. } => signer.delegator.unwrap_or(signer.key_id),
            };
            seen.insert(hex::encode(id.as_bytes()));
        }
        seen.into_iter().collect()
    }
}

/// Converts a wire `Profile` to a kernel `Profile`.
pub fn wire_to_kernel_profile(profile: WireProfile) -> KernelProfile {
    match profile {
        WireProfile::Default => KernelProfile::Default,
        WireProfile::Strict => KernelProfile::Strict,
    }
}

/// Converts a kernel `Profile` to a wire `Profile`.
pub fn kernel_to_wire_profile(profile: KernelProfile) -> WireProfile {
    match profile {
        KernelProfile::Default => WireProfile::Default,
        KernelProfile::Strict => WireProfile::Strict,
    }
}

/// Parses a `BundleObjectId` into a kernel `ObjectId`.
pub fn bundle_id_to_object_id(id: &BundleObjectId) -> Result<ObjectId, CliError> {
    let alg = parse_hash_alg(&id.alg)?;
    ObjectId::from_digest(alg, &id.digest)
        .map_err(|err| CliError::Bundle(format!("invalid object ID in bundle: {err}")))
}

/// Converts a kernel `ObjectId` into a `BundleObjectId`.
pub fn object_id_to_bundle_id(id: &ObjectId) -> BundleObjectId {
    BundleObjectId {
        alg: id.alg().name().as_bytes().to_vec(),
        digest: id.digest().to_vec(),
    }
}

fn parse_hash_alg(raw: &[u8]) -> Result<HashAlgorithm, CliError> {
    if raw == b"sha384" {
        Ok(HashAlgorithm::Sha384)
    } else if raw == b"sha512" {
        Ok(HashAlgorithm::Sha512)
    } else {
        Err(CliError::Bundle(format!(
            "unsupported hash algorithm '{}'",
            escape(raw)
        )))
    }
}

/// Reads a `.ordb` file with strict size bounds and verifies it completely offline.
pub fn verify_bundle_file(
    path: &Path,
    trust: &TrustStore,
) -> Result<(Vec<u8>, VerifiedBundle), CliError> {
    let max_bytes = u64::try_from(DEFAULT_MAX_BUNDLE_BYTES).unwrap_or(u64::MAX);
    let bytes = match regular_file::read_bounded(path, max_bytes) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Bundle(format!(
                "{} is not a regular file",
                escape(path.as_os_str().as_encoded_bytes())
            )));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Bundle(
                "bundle file exceeds maximum allowed byte limit".to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let verified = verify_bundle_bytes(&bytes, trust)?;
    Ok((bytes, verified))
}

/// Decodes and fully verifies `.ordb` bytes completely offline.
pub fn verify_bundle_bytes(bytes: &[u8], trust: &TrustStore) -> Result<VerifiedBundle, CliError> {
    let decoded = decode_change_bundle(bytes, ChangeBundleBudget::default())
        .map_err(|err| CliError::Bundle(err.to_string()))?;
    verify_decoded_bundle(decoded, trust)
}

/// Fully verifies an already-framed [`DecodedChangeBundle`] offline.
pub fn verify_decoded_bundle(
    decoded: DecodedChangeBundle,
    trust: &TrustStore,
) -> Result<VerifiedBundle, CliError> {
    let bundle = &decoded.bundle;
    let profile = wire_to_kernel_profile(bundle.profile);
    let hash = parse_hash_alg(&bundle.hash_alg)?;

    let mut requested_revisions = Vec::with_capacity(bundle.requested_revisions.len());
    let mut requested_set = HashSet::with_capacity(bundle.requested_revisions.len());
    for raw_id in &bundle.requested_revisions {
        let id = bundle_id_to_object_id(raw_id)?;
        if id.alg() != hash {
            return Err(CliError::Bundle(format!(
                "requested revision {} uses hash algorithm {} instead of {}",
                id.render(),
                id.alg().name(),
                hash.name()
            )));
        }
        if requested_set.insert(id.clone()) {
            requested_revisions.push(id);
        }
    }

    // Step 1: Verify object hashes, canonical decoding, and build an in-memory store.
    let mem_store = MemoryStore::new(hash);
    let mut raw_objects: HashMap<ObjectId, &[u8]> = HashMap::with_capacity(bundle.objects.len());
    let mut kinds: HashMap<ObjectId, ObjectKind> = HashMap::with_capacity(bundle.objects.len());
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut views: HashMap<ObjectId, View> = HashMap::new();
    let mut children_map: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(bundle.objects.len());
    let mut chunk_lens: HashMap<ObjectId, u64> = HashMap::new();
    struct ManifestCheck {
        id: ObjectId,
        chunks: Vec<(ObjectId, u64)>,
        total_len: u64,
    }
    let mut manifest_checks: Vec<ManifestCheck> = Vec::new();

    for obj in &bundle.objects {
        let declared_id = bundle_id_to_object_id(&obj.id)?;
        if declared_id.alg() != hash {
            return Err(CliError::Bundle(format!(
                "object {} uses hash algorithm {} instead of {}",
                declared_id.render(),
                declared_id.alg().name(),
                hash.name()
            )));
        }
        let actual_id = ObjectId::of_encoded(hash, &obj.bytes);
        if actual_id != declared_id {
            return Err(CliError::Bundle(format!(
                "object {} failed hash verification (computed {})",
                declared_id.render(),
                actual_id.render()
            )));
        }
        let inspected = inspect_object(&obj.bytes).map_err(|err| {
            CliError::Bundle(format!(
                "object {} failed canonical decode: {err}",
                declared_id.render()
            ))
        })?;
        let kind = inspected.kind();
        let mut children = Vec::new();
        match inspected {
            InspectedObject::Change(change) => {
                children.extend(change.parents.iter().cloned());
                children.extend(change.predecessors.iter().cloned());
                children.push(change.tree.clone());
                changes.insert(declared_id.clone(), change);
            }
            InspectedObject::Tree(tree) => {
                for entry in tree.entries() {
                    children.push(entry.target.clone());
                }
            }
            InspectedObject::Blob { .. } | InspectedObject::GitLink(_) => {}
            InspectedObject::Chunk { len } => {
                chunk_lens.insert(declared_id.clone(), len);
            }
            InspectedObject::FileManifest(manifest) => {
                for (cid, _) in &manifest.chunks {
                    children.push(cid.clone());
                }
                manifest_checks.push(ManifestCheck {
                    id: declared_id.clone(),
                    chunks: manifest.chunks,
                    total_len: manifest.total_length,
                });
            }
            InspectedObject::Conflict(c) => {
                for side in [c.base, c.current, c.other] {
                    if let Some(target) = side.target {
                        children.push(target);
                    }
                }
            }
            InspectedObject::MultiConflict(c) => {
                for side in c.bases.into_iter().chain(c.adds) {
                    if let Some(target) = side.target {
                        children.push(target);
                    }
                }
            }
            InspectedObject::View(view) => {
                views.insert(declared_id.clone(), view);
            }
            InspectedObject::GitSync(_)
            | InspectedObject::GitCommit(_)
            | InspectedObject::AgentChangeWarrant(_) => {}
        }
        mem_store.put(&obj.bytes).map_err(|err| {
            CliError::Bundle(format!(
                "failed to index object {}: {err}",
                declared_id.render()
            ))
        })?;
        raw_objects.insert(declared_id.clone(), obj.bytes.as_slice());
        kinds.insert(declared_id.clone(), kind);
        children_map.insert(declared_id, children);
    }

    // Verify FileManifest chunk totals and lengths.
    for ManifestCheck {
        id: manifest_id,
        chunks,
        total_len,
    } in manifest_checks
    {
        let sum = chunks
            .iter()
            .try_fold(0u64, |acc, (_, len)| acc.checked_add(*len));
        if sum != Some(total_len) {
            return Err(CliError::Bundle(format!(
                "file manifest {} chunk lengths do not sum to total length",
                manifest_id.render()
            )));
        }
        for (chunk_id, expected_len) in chunks {
            if chunk_lens.get(&chunk_id).copied() != Some(expected_len) {
                return Err(CliError::Bundle(format!(
                    "chunk {} length mismatch for manifest {}",
                    chunk_id.render(),
                    manifest_id.render()
                )));
            }
        }
    }

    // Step 2: Walk full ancestor closure from requested_revisions and ensure completeness.
    let mut closure_revisions: Vec<ObjectId> = Vec::new();
    let mut closure_rev_set: HashSet<ObjectId> = HashSet::new();
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<ObjectId> = requested_revisions.clone();
    while let Some(id) = stack.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let Some(&kind) = kinds.get(&id) else {
            return Err(CliError::Bundle(format!(
                "incomplete bundle closure: missing object {}",
                id.render()
            )));
        };
        if requested_set.contains(&id) && kind != ObjectKind::Change {
            return Err(CliError::Bundle(format!(
                "requested revision {} is not a Change object",
                id.render()
            )));
        }
        if kind == ObjectKind::Change && closure_rev_set.insert(id.clone()) {
            closure_revisions.push(id.clone());
        }
        if let Some(children) = children_map.get(&id) {
            for child in children {
                if !raw_objects.contains_key(child) {
                    return Err(CliError::Bundle(format!(
                        "incomplete bundle closure: missing referenced object {}",
                        child.render()
                    )));
                }
                stack.push(child.clone());
            }
        }
    }

    // Step 3: Decode and verify signer public key files.
    let mut signer_keys: HashMap<KeyId, PublicKey> = HashMap::with_capacity(bundle.signers.len());
    for entry in &bundle.signers {
        let declared_id = KeyId(entry.key_id);
        let pk_file = PublicKeyFile::decode(&entry.public_key_file).map_err(|err| {
            CliError::Bundle(format!(
                "signer {} public key file failed to decode: {err}",
                hex::encode(declared_id.as_bytes())
            ))
        })?;
        if pk_file.key.key_id() != declared_id {
            return Err(CliError::Bundle(format!(
                "signer {} public key file Key_ID mismatch",
                hex::encode(declared_id.as_bytes())
            )));
        }
        signer_keys.insert(declared_id, pk_file.key);
    }

    // Step 4: Decode operations and group by signer.
    let mut decoded_ops: Vec<(SignedRecord<LocalOperationRecord>, LocalOperationRecord)> =
        Vec::with_capacity(bundle.operations.len());
    for (idx, raw_op) in bundle.operations.iter().enumerate() {
        let stored = StoredRecord::decode(raw_op).map_err(|err| {
            CliError::Bundle(format!(
                "operation {idx} stored record failed to decode: {err}"
            ))
        })?;
        let signed = stored.to_signed::<LocalOperationRecord>().map_err(|err| {
            CliError::Bundle(format!(
                "operation {idx} signed record failed to decode: {err}"
            ))
        })?;
        let rec = signed.decode_record().map_err(|err| {
            CliError::Bundle(format!("operation {idx} payload failed to decode: {err}"))
        })?;
        if rec.repository != bundle.source_repository {
            return Err(CliError::Bundle(format!(
                "operation {idx} names a different repository than the bundle header"
            )));
        }
        decoded_ops.push((signed, rec));
    }

    let mut signer_order: Vec<KeyId> = Vec::new();
    let mut groups: HashMap<KeyId, Vec<usize>> = HashMap::new();
    for (idx, (_, rec)) in decoded_ops.iter().enumerate() {
        let group = groups.entry(rec.signer).or_insert_with(|| {
            signer_order.push(rec.signer);
            Vec::new()
        });
        group.push(idx);
    }

    let agent_signers: HashSet<KeyId> = groups
        .iter()
        .filter(|(_, g)| {
            g.first()
                .and_then(|&i| decoded_ops.get(i))
                .is_some_and(|(_, rec)| rec.delegation.is_some() || rec.agent_run.is_some())
        })
        .map(|(k, _)| *k)
        .collect();

    // Step 5: Decode and verify agent delegations.
    let mut raw_delegations: HashMap<[u8; 16], &[u8]> =
        HashMap::with_capacity(bundle.delegations.len());
    for entry in &bundle.delegations {
        raw_delegations.insert(entry.run_id, entry.stored_record.as_slice());
    }

    let mut verified_delegations: HashMap<[u8; 16], SignedRecord<DelegationRecord>> =
        HashMap::with_capacity(bundle.delegations.len());
    let mut delegation_records: HashMap<[u8; 16], DelegationRecord> =
        HashMap::with_capacity(bundle.delegations.len());

    for (&run_id, &raw_bytes) in &raw_delegations {
        let shown = hex::encode(run_id);
        let stored = StoredRecord::decode(raw_bytes).map_err(|err| {
            CliError::Bundle(format!(
                "delegation for run {shown} failed to decode: {err}"
            ))
        })?;
        let signed = stored.to_signed::<DelegationRecord>().map_err(|err| {
            CliError::Bundle(format!(
                "delegation for run {shown} signed record invalid: {err}"
            ))
        })?;
        let record = signed.decode_record().map_err(|err| {
            CliError::Bundle(format!("delegation for run {shown} payload invalid: {err}"))
        })?;
        if agent_signers.contains(&record.delegator) {
            return Err(CliError::Bundle(format!(
                "delegation for run {shown} is signed by an agent key instead of a device key"
            )));
        }
        let Some(delegator_key) = signer_keys.get(&record.delegator) else {
            return Err(CliError::Bundle(format!(
                "delegation for run {shown} references missing delegator key {}",
                hex::encode(record.delegator.as_bytes())
            )));
        };
        verify_delegation(&signed, profile, delegator_key).map_err(|err| {
            CliError::Bundle(format!(
                "delegation for run {shown} failed verification: {err}"
            ))
        })?;
        if record.agent_run != run_id {
            return Err(CliError::Bundle(format!(
                "delegation for run {shown} names a different run ID"
            )));
        }
        if !record
            .scopes
            .iter()
            .any(|s| s.repository == bundle.source_repository)
        {
            return Err(CliError::Bundle(format!(
                "delegation for run {shown} does not cover the bundle's source repository"
            )));
        }
        verified_delegations.insert(run_id, signed);
        delegation_records.insert(run_id, record);
    }

    // Step 6: Verify each signer's operation chain via Verifier::verify_local_ops
    // and verify agent operations against their delegation window.
    let verifier = Verifier::new(profile, hash);
    let mut verified_signers: Vec<VerifiedSigner> = Vec::with_capacity(signer_order.len());
    let mut agent_delegations_by_signer: HashMap<KeyId, DelegationRecord> = HashMap::new();
    let mut verified_runs_map: BTreeMap<[u8; 16], VerifiedBundleRun> = BTreeMap::new();

    for signer_id in signer_order {
        let Some(group) = groups.get(&signer_id) else {
            continue;
        };
        let Some((_, first_rec)) = group.first().and_then(|&i| decoded_ops.get(i)) else {
            continue;
        };
        let is_agent = first_rec.delegation.is_some() || first_rec.agent_run.is_some();
        let (verify_key, kind, delegator) = if is_agent {
            let Some(run_vec) = first_rec.agent_run.as_ref() else {
                return Err(CliError::Bundle(
                    "agent operation names a delegation without an agent run ID".to_owned(),
                ));
            };
            let run16 = <[u8; 16]>::try_from(run_vec.as_slice()).map_err(|_| {
                CliError::Bundle("agent run ID in bundle is not 16 bytes".to_owned())
            })?;
            let shown = hex::encode(run16);
            let Some(signed_del) = verified_delegations.get(&run16) else {
                return Err(CliError::Bundle(format!(
                    "missing delegation record for agent run {shown}"
                )));
            };
            let Some(del_rec) = delegation_records.get(&run16) else {
                return Err(CliError::Bundle(format!(
                    "missing delegation record for agent run {shown}"
                )));
            };
            let expected_del_id = signed_del.entry_id(hash);
            for &op_idx in group {
                let Some((_, rec)) = decoded_ops.get(op_idx) else {
                    continue;
                };
                if rec.signer != del_rec.agent_public_key.key_id() {
                    return Err(CliError::Bundle(format!(
                        "operation {op_idx} signer does not match delegation agent key for run {shown}"
                    )));
                }
                if rec.delegation.as_ref() != Some(&expected_del_id) {
                    return Err(CliError::Bundle(format!(
                        "operation {op_idx} does not reference run {shown}'s delegation Entry_ID"
                    )));
                }
                if rec.agent_run.as_deref() != Some(run16.as_slice()) {
                    return Err(CliError::Bundle(format!(
                        "operation {op_idx} does not match agent run {shown}"
                    )));
                }
                if rec.client_time < del_rec.not_before || rec.client_time >= del_rec.expiry {
                    return Err(CliError::Bundle(format!(
                        "operation {op_idx} timestamp {} is outside delegation window [{}..{}) for run {shown}",
                        rec.client_time, del_rec.not_before, del_rec.expiry
                    )));
                }
            }
            let delegator_id = del_rec.delegator;
            let trusted = trust.is_trusted(&delegator_id);
            verified_runs_map
                .entry(run16)
                .or_insert_with(|| VerifiedBundleRun {
                    run_id: run16,
                    agent_key_id: signer_id,
                    delegator: delegator_id,
                    workload: del_rec.workload.clone(),
                    not_before: del_rec.not_before,
                    expiry: del_rec.expiry,
                    trusted,
                });
            agent_delegations_by_signer.insert(signer_id, del_rec.clone());
            (
                del_rec.agent_public_key.clone(),
                SignerKind::Agent {
                    run: run16.to_vec(),
                },
                Some(delegator_id),
            )
        } else {
            for &op_idx in group {
                if decoded_ops
                    .get(op_idx)
                    .is_some_and(|(_, r)| r.delegation.is_some() || r.agent_run.is_some())
                {
                    return Err(CliError::Bundle(format!(
                        "device key {} signed an operation with agent delegation fields",
                        hex::encode(signer_id.as_bytes())
                    )));
                }
            }
            let Some(key) = signer_keys.get(&signer_id) else {
                return Err(CliError::Bundle(format!(
                    "missing signer public key file for device key {}",
                    hex::encode(signer_id.as_bytes())
                )));
            };
            (key.clone(), SignerKind::Device, None)
        };

        let chain: Vec<SignedRecord<LocalOperationRecord>> = group
            .iter()
            .filter_map(|&i| decoded_ops.get(i).map(|(s, _)| s.clone()))
            .collect();
        verifier
            .verify_local_ops(&chain, &verify_key)
            .map_err(|err| {
                CliError::Bundle(format!(
                    "operation chain for signer {} failed verification: {err}",
                    hex::encode(signer_id.as_bytes())
                ))
            })?;

        let trust_key = match kind {
            SignerKind::Device => signer_id,
            SignerKind::Agent { .. } => delegator.unwrap_or(signer_id),
        };
        verified_signers.push(VerifiedSigner {
            key_id: signer_id,
            kind,
            delegator,
            label: trust
                .label(&signer_id)
                .or_else(|| delegator.and_then(|d| trust.label(&d)))
                .map(str::to_owned),
            trusted: trust.is_trusted(&trust_key),
        });
    }

    // Step 7: Verify agent path-scope rules against verified objects in the bundle.
    verify_bundle_agent_scopes(
        bundle,
        hash,
        &mem_store,
        &views,
        &changes,
        &decoded_ops,
        &agent_delegations_by_signer,
    )?;

    // Step 8: Map each revision in the ancestor closure to its creating verified operation.
    let mut rev_creators: HashMap<ObjectId, (KeyId, Option<Vec<u8>>)> = HashMap::new();
    for (_, rec) in &decoded_ops {
        if matches!(
            rec.operation_type,
            op_type::GIT_IMPORT | op_type::GIT_EXPORT
        ) {
            continue;
        }
        for rev in rec.outputs.iter().skip(1) {
            rev_creators
                .entry(rev.clone())
                .or_insert_with(|| (rec.signer, rec.agent_run.clone()));
        }
    }

    let mut revisions = Vec::with_capacity(closure_revisions.len());
    for rev_id in closure_revisions {
        let Some((signer, agent_run)) = rev_creators.get(&rev_id) else {
            return Err(CliError::Bundle(format!(
                "revision {} has no creating signed operation in the bundle",
                rev_id.render()
            )));
        };
        let Some(change) = changes.get(&rev_id) else {
            return Err(CliError::Bundle(format!(
                "missing Change object for revision {}",
                rev_id.render()
            )));
        };
        revisions.push(VerifiedBundleRevision {
            revision_id: rev_id.clone(),
            change_id: change.id.render(),
            description: change.description.clone(),
            time: change.time,
            signer: *signer,
            agent_run: agent_run.clone(),
            requested: requested_set.contains(&rev_id),
        });
    }
    revisions.sort_by(|a, b| {
        b.requested
            .cmp(&a.requested)
            .then_with(|| b.time.cmp(&a.time))
            .then_with(|| a.revision_id.render().cmp(&b.revision_id.render()))
    });

    let object_counts = ObjectKindCounts::from_kinds(kinds.values().copied().map(Some));

    Ok(VerifiedBundle {
        decoded,
        profile,
        hash,
        requested_revisions,
        revisions,
        signer_keys,
        delegations: verified_delegations,
        signers: verified_signers,
        agent_runs: verified_runs_map.into_values().collect(),
        object_counts,
    })
}

fn verify_bundle_agent_scopes(
    bundle: &ChangeBundle,
    hash: HashAlgorithm,
    mem_store: &MemoryStore,
    views: &HashMap<ObjectId, View>,
    changes: &HashMap<ObjectId, Change>,
    decoded_ops: &[(SignedRecord<LocalOperationRecord>, LocalOperationRecord)],
    agent_delegations: &HashMap<KeyId, DelegationRecord>,
) -> Result<(), CliError> {
    if agent_delegations.is_empty() {
        return Ok(());
    }
    let empty_tree_bytes = Tree::empty().encode()?;
    let empty_tree_id = ObjectId::of_encoded(hash, &empty_tree_bytes);
    let _ = mem_store.put(&empty_tree_bytes);
    let mut tree_cache = TreeCache::new(mem_store);

    for (op_idx, (_, rec)) in decoded_ops.iter().enumerate() {
        let Some(delegation) = agent_delegations.get(&rec.signer) else {
            continue;
        };
        let mut changed: BTreeSet<Vec<u8>> = BTreeSet::new();

        if let (Some(in_view_id), Some(out_view_id)) = (rec.inputs.first(), rec.outputs.first()) {
            if let (Some(in_view), Some(out_view)) = (views.get(in_view_id), views.get(out_view_id))
            {
                if let (Some(in_change), Some(out_change)) = (
                    changes.get(&in_view.working_copy),
                    changes.get(&out_view.working_copy),
                ) {
                    tree_cache.diff_paths_into(&in_change.tree, &out_change.tree, &mut changed)?;
                }
            }
        }

        // Also check any created Change outputs directly against their first parent.
        for created_id in rec.outputs.iter().skip(1) {
            if let Some(created) = changes.get(created_id) {
                let parent_tree = match created.parents.first() {
                    Some(parent_id) => match changes.get(parent_id) {
                        Some(parent) => parent.tree.clone(),
                        None => empty_tree_id.clone(),
                    },
                    None => empty_tree_id.clone(),
                };
                tree_cache.diff_paths_into(&parent_tree, &created.tree, &mut changed)?;
            }
        }

        let paths: Vec<Vec<u8>> = changed.into_iter().collect();
        let action = ActionRecord {
            action_type: ActionType::Land,
            actor: rec.signer,
            device: delegation.workload.clone(),
            delegation: rec.delegation.clone(),
            agent_run: rec.agent_run.clone(),
            scope: ActionScope {
                repository: bundle.source_repository.to_vec(),
                paths: paths.clone(),
            },
            base: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            intent: None,
            client_time: rec.client_time,
        };
        match delegation_covers(delegation, &action, rec.client_time) {
            Ok(()) => {}
            Err(DelegationError::NotCovered { reason: "paths" }) => {
                let offending: Vec<String> = uncovered_paths(
                    delegation,
                    &bundle.source_repository,
                    ActionType::Land,
                    &paths,
                )
                .iter()
                .map(|path| escape(path))
                .collect();
                return Err(CliError::Bundle(format!(
                    "agent operation {op_idx} touches path(s) outside its delegation scope: {}",
                    offending.join(", ")
                )));
            }
            Err(err) => {
                return Err(CliError::Bundle(format!(
                    "agent operation {op_idx} is not covered by its delegation: {err}"
                )));
            }
        }
    }
    Ok(())
}

/// Verifies `.ord/bundles/*.ordb` provenance archives whenever the log
/// contains `BUNDLE_IMPORT` operations or bundle archives exist on disk.
///
/// Records the first verification failure into `first_err` (keeping the
/// earliest operation position) and returns all verified imported signers.
pub(crate) fn verify_repo_bundles<'a>(
    repo: &Repo,
    ops: impl Iterator<Item = (usize, &'a LocalOperationRecord)>,
    first_err: &mut Option<(usize, String)>,
) -> Result<Vec<VerifiedSigner>, CliError> {
    let ops: Vec<(usize, &LocalOperationRecord)> = ops.collect();
    let record_err = |first: &mut Option<(usize, String)>, pos: usize, reason: String| {
        if first.as_ref().is_none_or(|(p, _)| pos < *p) {
            *first = Some((pos, reason));
        }
    };
    let bundle_ops: Vec<(usize, &LocalOperationRecord)> = ops
        .iter()
        .copied()
        .filter(|(_, rec)| rec.operation_type == op_type::BUNDLE_IMPORT)
        .collect();
    let dir = repo.dir().join("bundles");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some((pos, _)) = bundle_ops.first() {
                record_err(
                    first_err,
                    *pos,
                    "bundle import operation has no provenance archive in .ord/bundles".to_owned(),
                );
            }
            return Ok(Vec::new());
        }
        Err(err) => return Err(io_err(&dir, err)),
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ordb"))
        .collect();
    paths.sort();

    if paths.is_empty() {
        if let Some((pos, _)) = bundle_ops.first() {
            record_err(
                first_err,
                *pos,
                "bundle import operation has no provenance archive in .ord/bundles".to_owned(),
            );
        }
        return Ok(Vec::new());
    }

    let empty_trust = TrustStore::default();
    let mut covered_revs: HashSet<ObjectId> = HashSet::new();
    let mut imported_signers: Vec<VerifiedSigner> = Vec::new();
    let first_bundle_pos = bundle_ops.first().map_or(ops.len(), |(p, _)| *p);

    for path in &paths {
        match verify_bundle_file(path, &empty_trust) {
            Ok((_, verified)) => {
                for rev in &verified.revisions {
                    covered_revs.insert(rev.revision_id.clone());
                }
                imported_signers.extend(verified.signers);
            }
            Err(err) => {
                record_err(
                    first_err,
                    first_bundle_pos,
                    format!("imported bundle provenance failed verification: {err}"),
                );
                return Ok(Vec::new());
            }
        }
    }

    // Track locally-created revisions before each BUNDLE_IMPORT op.
    let mut local_revs: HashSet<ObjectId> = HashSet::new();
    for &(pos, rec) in &ops {
        if rec.operation_type == op_type::BUNDLE_IMPORT {
            for rev in rec.outputs.iter().skip(1) {
                if !local_revs.contains(rev) && !covered_revs.contains(rev) {
                    record_err(
                        first_err,
                        pos,
                        format!(
                            "imported revision {} is not covered by a verified bundle archive",
                            rev.render()
                        ),
                    );
                    return Ok(Vec::new());
                }
            }
        } else if !matches!(
            rec.operation_type,
            op_type::GIT_IMPORT | op_type::GIT_EXPORT
        ) {
            for rev in rec.outputs.iter().skip(1) {
                local_revs.insert(rev.clone());
            }
        }
    }

    Ok(imported_signers)
}

/// Appends unique imported bundle signers into the repository's verified signer list.
pub(crate) fn merge_imported_signers(
    signers: &mut Vec<VerifiedSigner>,
    imported: Vec<VerifiedSigner>,
) {
    for signer in imported {
        if !signers
            .iter()
            .any(|s| s.key_id == signer.key_id && s.kind == signer.kind)
        {
            signers.push(signer);
        }
    }
}

pub(crate) fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: PathBuf::from(path),
        source,
    }
}
