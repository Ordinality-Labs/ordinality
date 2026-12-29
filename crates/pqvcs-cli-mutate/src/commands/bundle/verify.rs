//! Read-only offline verification for `ordinality-bundle/v1` (`.ordb`) files.
//!
//! Works both inside a repository (under `LockMode::Read`, never taking a
//! working-copy snapshot) and outside any repository.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Cursor};
use std::path::Path;

use pqvcs_kernel::artifact::{verify_artifact, ArtifactDigest, SignatureFile, VerifyOptions};
use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{inspect_object, ChildExpect, InspectedObject, ObjectKind};
use pqvcs_kernel::record::{
    op_type, DelegationRecord, LocalOperationRecord, PublicKeyFile, SignedHeader, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::verify::{BorrowedLocalOp, Verifier};

use super::format::{
    decode_container, object_id_sort_key, BundlePayload, BUNDLE_VERSION, MAX_BUNDLE_BYTES,
};
use super::BundleVerifyArgs;
use crate::commands::save::write_stdout;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::trust::TrustStore;

/// Role of a verified signer in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BundleSignerRole {
    /// Device key that signed the outer bundle `ArtifactStatement`.
    Exporter,
    /// Device key that signed embedded `LocalOperationRecord`s.
    Device,
    /// Ephemeral agent key authorized by a device `DelegationRecord`.
    Agent { run_id: [u8; 16] },
}

/// Trust and revocation evaluation for one verified signer in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BundleSignerStatus {
    pub(super) key_id: KeyId,
    pub(super) role: BundleSignerRole,
    pub(super) delegator: Option<KeyId>,
    pub(super) label: Option<String>,
    pub(super) trusted: bool,
    pub(super) revoked: bool,
    pub(super) revocation_reason: Option<String>,
}

/// Complete verified bundle returned by [`verify_bundle_file`].
#[derive(Debug, Clone)]
pub(super) struct VerifiedBundle {
    pub(super) payload: BundlePayload,
    pub(super) payload_digest: ArtifactDigest,
    pub(super) exporter_key_id: KeyId,
    pub(super) signing_time: u64,
    pub(super) signers: Vec<BundleSignerStatus>,
}

impl VerifiedBundle {
    /// Returns formatted entries for all revoked signers (deduplicated by trust key).
    pub(super) fn revoked_entries(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for s in &self.signers {
            if !s.revoked {
                continue;
            }
            let trust_key = s.delegator.unwrap_or(s.key_id);
            if !seen.insert(trust_key) {
                continue;
            }
            let hex_id = hex::encode(trust_key.as_bytes());
            match &s.revocation_reason {
                Some(reason) => out.push(format!("{hex_id} ({})", escape(reason.as_bytes()))),
                None => out.push(hex_id),
            }
        }
        out
    }

    /// Returns hex Key_IDs for all untrusted (and non-revoked) signers (deduplicated by trust key).
    pub(super) fn untrusted_key_ids(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for s in &self.signers {
            if s.revoked || s.trusted {
                continue;
            }
            let trust_key = s.delegator.unwrap_or(s.key_id);
            if seen.insert(trust_key) {
                out.push(hex::encode(trust_key.as_bytes()));
            }
        }
        out
    }
}

struct DecodedOp {
    signed: SignedRecord<LocalOperationRecord>,
    header: SignedHeader,
    rec: LocalOperationRecord,
}

impl DecodedOp {
    fn is_agent(&self) -> bool {
        self.rec.delegation.is_some() || self.rec.agent_run.is_some()
    }
}

pub(super) fn verify(args: &BundleVerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let bundle_path = ctx.resolve_external(&args.path);
    // Open repository read-only if inside one; allow standalone verification outside any repo.
    let repo_opt = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let verified = verify_bundle_file(&bundle_path, repo_opt.as_ref(), args.local_trust_only)?;

    // Fail closed on any revoked signer (always) or untrusted signer (under --trusted-only).
    let revoked = verified.revoked_entries();
    if !revoked.is_empty() {
        return Err(CliError::RevokedSigner { entries: revoked });
    }
    if args.trusted_only {
        let untrusted = verified.untrusted_key_ids();
        if !untrusted.is_empty() {
            return Err(CliError::UntrustedSigner { key_ids: untrusted });
        }
    }

    if ctx.is_json() {
        let out = json::success(
            "bundle verify",
            verified_bundle_json(&bundle_path, &verified),
        );
        write_stdout(ctx, &out)
    } else {
        let msg = render_verified_human(&bundle_path, &verified, ctx.presentation().style());
        ctx.print_human(&msg)
    }
}

/// Performs complete offline cryptographic and structural verification of an
/// `.ordb` bundle file without mutating the repository.
pub(super) fn verify_bundle_file(
    path: &Path,
    repo: Option<&Repo>,
    local_trust_only: bool,
) -> Result<VerifiedBundle, CliError> {
    // 1. Bounded read and container framing decode.
    let raw_bytes = read_bounded(path, MAX_BUNDLE_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData {
            CliError::Bundle(format!(
                "bundle {} exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)",
                escape(path.as_os_str().as_encoded_bytes())
            ))
        } else {
            CliError::io(path, e)
        }
    })?;
    let decoded = decode_container(&raw_bytes)?;
    let payload = decoded.payload;
    let hash_alg = payload.hash_alg;
    let profile = payload.profile;

    // 2. Verify exporter ArtifactStatement signature over exact payload bytes.
    let sig_file = SignatureFile::decode(&decoded.signature_file_bytes)
        .map_err(|e| CliError::Bundle(format!("bundle signature file does not decode: {e}")))?;
    let statement = sig_file
        .statement()
        .map_err(|e| CliError::Bundle(format!("bundle artifact statement does not decode: {e}")))?;
    let exporter_key_id = statement.record.signer.key_id();
    if statement.record.digest.alg() != hash_alg {
        return Err(CliError::Bundle(format!(
            "bundle signature digest algorithm ({}) does not match bundle header ({})",
            statement.record.digest.alg().name(),
            hash_alg.name()
        )));
    }
    let expected_digest = ArtifactDigest::new(hash_alg, &hash_alg.digest(&decoded.payload_bytes))?;
    let verify_opts = VerifyOptions {
        pins: &[exporter_key_id],
        profile: Some(profile),
        digest_pin: Some(&expected_digest),
        expected_name: BUNDLE_VERSION.as_bytes(),
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };
    let verified_artifact = verify_artifact(
        &decoded.signature_file_bytes,
        &mut Cursor::new(&decoded.payload_bytes),
        &verify_opts,
    )
    .map_err(|e| {
        CliError::Bundle(format!(
            "bundle exporter signature failed verification: {e}"
        ))
    })?;

    // 3. Validate list ordering, uniqueness, and range invariants.
    check_sorted_unique(&payload.bases, "bases")?;
    check_sorted_unique(&payload.tips, "tips")?;
    check_sorted_unique(&payload.revisions, "revisions")?;
    if payload.revisions.is_empty() {
        return Err(CliError::Bundle(
            "bundle contains zero exported revisions".into(),
        ));
    }
    let base_set: HashSet<&ObjectId> = payload.bases.iter().collect();
    let rev_set: HashSet<&ObjectId> = payload.revisions.iter().collect();
    for tip in &payload.tips {
        if !rev_set.contains(tip) {
            return Err(CliError::Bundle(format!(
                "bundle tip {} is not listed in exported revisions",
                tip.render()
            )));
        }
    }
    for base in &payload.bases {
        if rev_set.contains(base) {
            return Err(CliError::Bundle(format!(
                "bundle base {} also appears in exported revisions",
                base.render()
            )));
        }
    }

    // 4. Verify every object's cryptographic hash, canonical decoding, and internal closure.
    let mut prev_obj_key: Option<(&'static str, &[u8])> = None;
    let mut inspected_objects: HashMap<&ObjectId, InspectedObject> =
        HashMap::with_capacity(payload.objects.len());
    for (id, raw) in &payload.objects {
        let key = object_id_sort_key(id);
        if let Some(prev) = prev_obj_key
            && key <= prev
        {
            return Err(CliError::Bundle(
                "bundle objects list is not strictly sorted and unique".into(),
            ));
        }
        prev_obj_key = Some(key);

        let actual_id = ObjectId::of_encoded(hash_alg, raw);
        if actual_id != *id {
            return Err(CliError::Bundle(format!(
                "object {} failed hash verification (actual {})",
                id.render(),
                actual_id.render()
            )));
        }
        let inspected = inspect_object(raw).map_err(|e| {
            CliError::Bundle(format!("object {} does not decode: {e}", id.render()))
        })?;
        inspected_objects.insert(id, inspected);
    }

    // Verify all declared revisions exist as Change objects and all non-base references resolve.
    for rev_id in &payload.revisions {
        match inspected_objects.get(rev_id) {
            Some(InspectedObject::Change(_)) => {}
            Some(other) => {
                return Err(CliError::Bundle(format!(
                    "exported revision {} has unexpected object kind {:?}",
                    rev_id.render(),
                    other.kind()
                )));
            }
            None => {
                return Err(CliError::Bundle(format!(
                    "exported revision {} is missing from bundle objects",
                    rev_id.render()
                )));
            }
        }
    }

    for (id, inspected) in &inspected_objects {
        for child in inspected.child_refs() {
            if child.id.alg() != hash_alg {
                return Err(CliError::Bundle(format!(
                    "object {} references child {} with wrong hash algorithm",
                    id.render(),
                    child.id.render()
                )));
            }
            // Change parents/predecessors may terminate at prerequisite bases (or base ancestors).
            if matches!(inspected, InspectedObject::Change(_))
                && matches!(child.expect, ChildExpect::Change)
                && !inspected_objects.contains_key(&child.id)
            {
                // Direct parents of exported revisions must be in bases if not in bundle objects.
                if rev_set.contains(id) && !base_set.contains(&child.id) {
                    // Check whether this is a direct parent vs a predecessor.
                    if let InspectedObject::Change(ch) = inspected
                        && ch.parents.contains(&child.id)
                    {
                        return Err(CliError::Bundle(format!(
                            "revision {} references missing parent {} not listed in bundle bases",
                            id.render(),
                            child.id.render()
                        )));
                    }
                }
                continue;
            }
            if matches!(inspected, InspectedObject::GitSync(_)) {
                continue;
            }
            let Some(target) = inspected_objects.get(&child.id) else {
                return Err(CliError::Bundle(format!(
                    "object {} references missing child object {}",
                    id.render(),
                    child.id.render()
                )));
            };
            match child.expect {
                ChildExpect::Change if target.kind() != ObjectKind::Change => {
                    return Err(CliError::Bundle(format!(
                        "object {} expected Change child {}, found {:?}",
                        id.render(),
                        child.id.render(),
                        target.kind()
                    )));
                }
                ChildExpect::Tree if target.kind() != ObjectKind::Tree => {
                    return Err(CliError::Bundle(format!(
                        "object {} expected Tree child {}, found {:?}",
                        id.render(),
                        child.id.render(),
                        target.kind()
                    )));
                }
                ChildExpect::Chunk { len } => match target {
                    InspectedObject::Chunk { len: actual_len } if *actual_len == len => {}
                    InspectedObject::Chunk { len: actual_len } => {
                        return Err(CliError::Bundle(format!(
                            "chunk {} length mismatch: manifest declares {len}, actual {actual_len}",
                            child.id.render()
                        )));
                    }
                    other => {
                        return Err(CliError::Bundle(format!(
                            "object {} expected Chunk child {}, found {:?}",
                            id.render(),
                            child.id.render(),
                            other.kind()
                        )));
                    }
                },
                ChildExpect::GitCommit if target.kind() != ObjectKind::GitCommit => {
                    return Err(CliError::Bundle(format!(
                        "object {} expected GitCommit child {}, found {:?}",
                        id.render(),
                        child.id.render(),
                        target.kind()
                    )));
                }
                _ => {}
            }
        }
    }

    // 5. Decode and verify embedded signers, agent delegations, and LocalOperationRecord chains.
    let mut signer_keys: HashMap<KeyId, PublicKey> = HashMap::with_capacity(payload.signers.len());
    for raw_signer in &payload.signers {
        let pk_file = PublicKeyFile::decode(raw_signer).map_err(|e| {
            CliError::Bundle(format!("embedded signer key file does not decode: {e}"))
        })?;
        let key_id = pk_file.key.key_id();
        if signer_keys.insert(key_id, pk_file.key).is_some() {
            return Err(CliError::Bundle(format!(
                "duplicate embedded signer key {}",
                hex::encode(key_id.as_bytes())
            )));
        }
    }

    let mut delegation_map: HashMap<[u8; 16], SignedRecord<DelegationRecord>> =
        HashMap::with_capacity(payload.delegations.len());
    for (run_id, raw_del) in &payload.delegations {
        let stored = StoredRecord::decode(raw_del).map_err(|e| {
            CliError::Bundle(format!(
                "embedded delegation for run {} does not decode: {e}",
                hex::encode(run_id)
            ))
        })?;
        let signed = stored.to_signed::<DelegationRecord>().map_err(|e| {
            CliError::Bundle(format!(
                "embedded delegation for run {} is invalid: {e}",
                hex::encode(run_id)
            ))
        })?;
        if delegation_map.insert(*run_id, signed).is_some() {
            return Err(CliError::Bundle(format!(
                "duplicate embedded delegation for run {}",
                hex::encode(run_id)
            )));
        }
    }

    let mut decoded_ops: Vec<DecodedOp> = Vec::with_capacity(payload.operations.len());
    for (idx, raw_op) in payload.operations.iter().enumerate() {
        let stored = StoredRecord::decode(raw_op).map_err(|e| {
            CliError::Bundle(format!("embedded operation {idx} does not decode: {e}"))
        })?;
        let signed = stored.to_signed::<LocalOperationRecord>().map_err(|e| {
            CliError::Bundle(format!(
                "embedded operation {idx} is not a LocalOperationRecord: {e}"
            ))
        })?;
        let decoded_payload = signed.decode_payload().map_err(|e| {
            CliError::Bundle(format!("embedded operation {idx} payload is invalid: {e}"))
        })?;
        if decoded_payload.record.repository != payload.source_repo {
            return Err(CliError::Bundle(format!(
                "embedded operation {idx} names a different repository than the bundle header"
            )));
        }
        decoded_ops.push(DecodedOp {
            signed,
            header: decoded_payload.header,
            rec: decoded_payload.record,
        });
    }

    let mut signer_order: Vec<KeyId> = Vec::new();
    let mut groups: HashMap<KeyId, Vec<usize>> = HashMap::new();
    for (pos, op) in decoded_ops.iter().enumerate() {
        let group = groups.entry(op.rec.signer).or_insert_with(|| {
            signer_order.push(op.rec.signer);
            Vec::new()
        });
        group.push(pos);
    }

    let agent_signers: HashSet<KeyId> = groups
        .iter()
        .filter(|(_, positions)| {
            positions
                .first()
                .and_then(|&p| decoded_ops.get(p))
                .is_some_and(DecodedOp::is_agent)
        })
        .map(|(k, _)| *k)
        .collect();

    let verifier = Verifier::new(profile, hash_alg);
    let mut chain_keys: Vec<(KeyId, PublicKey, Vec<BorrowedLocalOp<'_>>)> =
        Vec::with_capacity(signer_order.len());
    let mut raw_signers: Vec<(KeyId, BundleSignerRole, Option<KeyId>)> = Vec::new();
    raw_signers.push((exporter_key_id, BundleSignerRole::Exporter, None));

    for &signer_id in &signer_order {
        let Some(group) = groups.get(&signer_id) else {
            continue;
        };
        let Some(first_op) = group.first().and_then(|&p| decoded_ops.get(p)) else {
            continue;
        };
        if first_op.is_agent() {
            let Some(run_bytes) = first_op.rec.agent_run.as_ref() else {
                return Err(CliError::Bundle(
                    "embedded agent operation names a delegation without an agent run ID".into(),
                ));
            };
            let run_id: [u8; 16] = run_bytes.as_slice().try_into().map_err(|_| {
                CliError::Bundle("embedded agent operation has invalid run ID length".into())
            })?;
            let shown_run = hex::encode(run_id);
            let Some(signed_del) = delegation_map.get(&run_id) else {
                return Err(CliError::Bundle(format!(
                    "embedded agent run {shown_run} is missing its delegation record"
                )));
            };
            let del_preview = signed_del.decode_record().map_err(|e| {
                CliError::Bundle(format!(
                    "embedded delegation for run {shown_run} does not decode: {e}"
                ))
            })?;
            if agent_signers.contains(&del_preview.delegator) {
                return Err(CliError::Bundle(format!(
                    "embedded delegation for run {shown_run} is signed by an agent key"
                )));
            }
            let Some(delegator_key) = signer_keys.get(&del_preview.delegator) else {
                return Err(CliError::Bundle(format!(
                    "embedded delegation for run {shown_run} references missing delegator key {}",
                    hex::encode(del_preview.delegator.as_bytes())
                )));
            };
            let verified_del = verifier
                .verify_delegations_batch(&[(signed_del, delegator_key)])
                .into_iter()
                .next()
                .ok_or_else(|| {
                    CliError::Bundle("delegation verification returned no result".into())
                })?
                .map_err(|e| {
                    CliError::Bundle(format!(
                        "embedded delegation for run {shown_run} failed verification: {e}"
                    ))
                })?;

            if verified_del.agent_run != run_id.as_slice() {
                return Err(CliError::Bundle(format!(
                    "embedded delegation for run {shown_run} is for another run"
                )));
            }
            if !verified_del
                .scopes
                .iter()
                .any(|s| s.repository == payload.source_repo)
            {
                return Err(CliError::Bundle(format!(
                    "embedded delegation for run {shown_run} does not cover the source repository"
                )));
            }

            let del_entry_id = signed_del.entry_id(hash_alg);
            let agent_key = verified_del.agent_public_key.clone();
            for &p in group {
                let Some(op) = decoded_ops.get(p) else {
                    continue;
                };
                if op.rec.signer != agent_key.key_id() {
                    return Err(CliError::Bundle(format!(
                        "embedded operation {p} signer does not match delegation agent key"
                    )));
                }
                if op.rec.delegation.as_ref() != Some(&del_entry_id) {
                    return Err(CliError::Bundle(format!(
                        "embedded operation {p} does not name its run's delegation"
                    )));
                }
                if op.rec.agent_run.as_deref() != Some(run_id.as_slice()) {
                    return Err(CliError::Bundle(format!(
                        "embedded operation {p} does not name its agent run"
                    )));
                }
                if op.rec.client_time < verified_del.not_before
                    || op.rec.client_time >= verified_del.expiry
                {
                    return Err(CliError::Bundle(format!(
                        "embedded operation {p} timestamp is outside its delegation window"
                    )));
                }
            }

            let borrowed = collect_borrowed_ops(&decoded_ops, group);
            chain_keys.push((signer_id, agent_key, borrowed));
            raw_signers.push((
                signer_id,
                BundleSignerRole::Agent { run_id },
                Some(verified_del.delegator),
            ));
        } else {
            for &p in group {
                if decoded_ops.get(p).is_some_and(DecodedOp::is_agent) {
                    return Err(CliError::Bundle(format!(
                        "embedded device key {} signed an operation with agent fields",
                        hex::encode(signer_id.as_bytes())
                    )));
                }
            }
            let Some(pk) = signer_keys.get(&signer_id) else {
                return Err(CliError::Bundle(format!(
                    "embedded operation signer {} has no embedded PublicKeyFile",
                    hex::encode(signer_id.as_bytes())
                )));
            };
            let borrowed = collect_borrowed_ops(&decoded_ops, group);
            chain_keys.push((signer_id, pk.clone(), borrowed));
            raw_signers.push((signer_id, BundleSignerRole::Device, None));
        }
    }

    let op_batches: Vec<(&[BorrowedLocalOp<'_>], &PublicKey)> = chain_keys
        .iter()
        .map(|(_, key, ops)| (ops.as_slice(), key))
        .collect();
    for ((signer_id, _, _), res) in chain_keys
        .iter()
        .zip(verifier.verify_local_ops_batches_decoded(&op_batches))
    {
        if let Err((pos, err)) = res {
            return Err(CliError::Bundle(format!(
                "embedded operation chain for signer {} failed verification at chain index {pos}: {err}",
                hex::encode(signer_id.as_bytes())
            )));
        }
    }

    // Confirm every exported revision is attested by at least one verified embedded operation.
    let mut attested_revisions: HashSet<&ObjectId> = HashSet::new();
    for op in &decoded_ops {
        if matches!(
            op.rec.operation_type,
            op_type::GIT_IMPORT | op_type::GIT_EXPORT
        ) {
            if let Some(sync_id) = op.rec.outputs.get(1)
                && let Some(InspectedObject::GitSync(sync)) = inspected_objects.get(sync_id)
            {
                for rev in &sync.revisions {
                    attested_revisions.insert(rev);
                }
            }
        } else if let Some(created) = op.rec.outputs.get(1..) {
            for rev in created {
                attested_revisions.insert(rev);
            }
        }
    }
    for rev_id in &payload.revisions {
        if !attested_revisions.contains(rev_id) {
            return Err(CliError::Bundle(format!(
                "exported revision {} is not attested by any verified embedded operation",
                rev_id.render()
            )));
        }
    }

    // 6. Evaluate local TrustStore status for every signer (works inside or outside a repo).
    let global_store = if local_trust_only {
        None
    } else {
        match crate::keys::device_key_store() {
            Ok(store) => Some(store),
            Err(pqvcs_keystore::KeyStoreError::NoLocation) if repo.is_none() => None,
            Err(err) => return Err(err.into()),
        }
    };
    let trust = TrustStore::load_merged(repo, global_store.as_ref())?;
    let signers = raw_signers
        .into_iter()
        .map(|(key_id, role, delegator)| {
            let trust_key = delegator.unwrap_or(key_id);
            let revoked = trust.is_revoked(&trust_key);
            let revocation_reason = trust.revocation_reason(&trust_key).map(str::to_owned);
            let trusted = !revoked && trust.is_trusted(&trust_key);
            let label = trust
                .label(&key_id)
                .or_else(|| delegator.and_then(|d| trust.label(&d)))
                .map(str::to_owned);
            BundleSignerStatus {
                key_id,
                role,
                delegator,
                label,
                trusted,
                revoked,
                revocation_reason,
            }
        })
        .collect();

    Ok(VerifiedBundle {
        payload,
        payload_digest: verified_artifact.digest,
        exporter_key_id,
        signing_time: verified_artifact.claims.signing_time,
        signers,
    })
}

fn collect_borrowed_ops<'a>(ops: &'a [DecodedOp], group: &[usize]) -> Vec<BorrowedLocalOp<'a>> {
    group
        .iter()
        .filter_map(|&p| {
            ops.get(p).map(|op| BorrowedLocalOp {
                signed: &op.signed,
                header: &op.header,
                record: &op.rec,
            })
        })
        .collect()
}

fn check_sorted_unique(ids: &[ObjectId], field: &'static str) -> Result<(), CliError> {
    let mut prev: Option<(&'static str, &[u8])> = None;
    for id in ids {
        let key = object_id_sort_key(id);
        if let Some(p) = prev
            && key <= p
        {
            return Err(CliError::Bundle(format!(
                "bundle {field} list is not strictly sorted and unique"
            )));
        }
        prev = Some(key);
    }
    Ok(())
}

pub(super) fn signers_to_json(signers: &[BundleSignerStatus]) -> Json {
    Json::Array(
        signers
            .iter()
            .map(|s| {
                let (role_str, run_json) = match s.role {
                    BundleSignerRole::Exporter => ("exporter", Json::Null),
                    BundleSignerRole::Device => ("device", Json::Null),
                    BundleSignerRole::Agent { run_id } => {
                        ("agent", Json::text(hex::encode(run_id)))
                    }
                };
                Json::Object(vec![
                    ("key_id", Json::text(hex::encode(s.key_id.as_bytes()))),
                    ("role", Json::text(role_str)),
                    ("agent_run", run_json),
                    (
                        "delegator",
                        s.delegator
                            .map_or(Json::Null, |d| Json::text(hex::encode(d.as_bytes()))),
                    ),
                    (
                        "label",
                        s.label
                            .as_ref()
                            .map_or(Json::Null, |l| Json::text(l.clone())),
                    ),
                    ("trusted", Json::Bool(s.trusted)),
                    ("revoked", Json::Bool(s.revoked)),
                    (
                        "revocation_reason",
                        s.revocation_reason
                            .as_ref()
                            .map_or(Json::Null, |r| Json::text(r.clone())),
                    ),
                ])
            })
            .collect(),
    )
}

fn verified_bundle_json(path: &Path, verified: &VerifiedBundle) -> Json {
    Json::Object(vec![
        ("version", Json::text(BUNDLE_VERSION)),
        (
            "path",
            Json::text(escape(path.as_os_str().as_encoded_bytes())),
        ),
        ("digest", Json::text(verified.payload_digest.render())),
        ("hash", Json::text(verified.payload.hash_alg.name())),
        (
            "profile",
            Json::text(String::from_utf8_lossy(verified.payload.profile.id()).into_owned()),
        ),
        (
            "source_repository",
            Json::text(hex::encode(verified.payload.source_repo)),
        ),
        (
            "revset",
            Json::text(escape(verified.payload.revset.as_bytes())),
        ),
        (
            "exporter_key_id",
            Json::text(hex::encode(verified.exporter_key_id.as_bytes())),
        ),
        ("signing_time", Json::Number(verified.signing_time)),
        (
            "bases",
            Json::Array(
                verified
                    .payload
                    .bases
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        (
            "tips",
            Json::Array(
                verified
                    .payload
                    .tips
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        (
            "revisions",
            Json::Number(u64::try_from(verified.payload.revisions.len()).unwrap_or(u64::MAX)),
        ),
        (
            "objects",
            Json::Number(u64::try_from(verified.payload.objects.len()).unwrap_or(u64::MAX)),
        ),
        (
            "operations",
            Json::Number(u64::try_from(verified.payload.operations.len()).unwrap_or(u64::MAX)),
        ),
        ("signers", signers_to_json(&verified.signers)),
    ])
}

fn render_verified_human(
    path: &Path,
    verified: &VerifiedBundle,
    style: crate::term::Style,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} bundle {} ({}, {}, {})",
        style.ok("verified"),
        escape(path.as_os_str().as_encoded_bytes()),
        BUNDLE_VERSION,
        verified.payload.hash_alg.name(),
        verified.payload_digest.render(),
    );
    let _ = writeln!(
        out,
        "  revisions: {}  objects: {}  operations: {}  bases: {}  tips: {}",
        verified.payload.revisions.len(),
        verified.payload.objects.len(),
        verified.payload.operations.len(),
        verified.payload.bases.len(),
        verified.payload.tips.len(),
    );
    for s in &verified.signers {
        let role = match s.role {
            BundleSignerRole::Exporter => "exporter",
            BundleSignerRole::Device => "device",
            BundleSignerRole::Agent { .. } => "agent",
        };
        let status = if s.revoked {
            style.conflict("revoked")
        } else if s.trusted {
            style.ok("trusted")
        } else {
            style.warning("untrusted")
        };
        let key_hex = hex::encode(s.key_id.as_bytes());
        let short_key = key_hex.get(..16).unwrap_or(&key_hex);
        let label_suffix = s
            .label
            .as_deref()
            .map(|l| format!(" ({})", escape(l.as_bytes())))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  signer [{role}]: {short_key}{label_suffix} [{status}]"
        );
    }
    out
}
