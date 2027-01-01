//! Shared ref validation, tag verification, and presentation helpers for
//! `ordinality-bundle/v2` branch and tag ref tables.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_git::git::refs::txn::fold_ref_key;
use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::json::{JsonArray, JsonObject, JsonSink};
use pqvcs_kernel::object::InspectedObject;
use pqvcs_kernel::tag::Tag;

use super::format::BundlePayload;
use super::verify::{write_signers_json, BundleSignerRole, VerifiedBundle};
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::git::tag::detect_git_tag_signature_kind;

/// Maximum byte length accepted for any branch or tag name in a bundle.
pub(super) const MAX_REF_NAME_LEN: usize = 1024;

/// Classification of a packaged tag in a verified bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BundleTagKind {
    /// Lightweight tag pointing directly to a Change without a `Tag` object.
    Lightweight,
    /// Annotated tag backed by an unsigned `Tag` (`pqvcs/tag/v1`) object.
    Annotated,
    /// Signed tag backed by a `Tag` object carrying a verified native PQ
    /// signature or a signed raw Git tag body.
    Signed,
}

impl BundleTagKind {
    /// Canonical lowercase string label for JSON and human output.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Lightweight => "lightweight",
            Self::Annotated => "annotated",
            Self::Signed => "signed",
        }
    }
}

/// Verified metadata for a single packaged tag in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedBundleTag {
    pub(super) name: Vec<u8>,
    pub(super) target: ObjectId,
    pub(super) kind: BundleTagKind,
    pub(super) tag_object: Option<ObjectId>,
    pub(super) signer_key_id: Option<KeyId>,
}

/// Validates a branch name byte slice against Git ref rules and bundle limits.
pub(super) fn validate_branch_name_bytes(bytes: &[u8]) -> Result<(), CliError> {
    if bytes.is_empty()
        || bytes.len() > MAX_REF_NAME_LEN
        || bytes.first() == Some(&b'-')
        || bytes == b"HEAD"
        || bytes == b"@"
    {
        return Err(CliError::Bundle(format!(
            "invalid branch name '{}' in bundle",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/heads/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Bundle(format!(
            "invalid branch name '{}' in bundle: must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

/// Validates a tag name byte slice against Git ref rules and bundle limits.
pub(super) fn validate_tag_name_bytes(bytes: &[u8]) -> Result<(), CliError> {
    if bytes.is_empty() || bytes.len() > MAX_REF_NAME_LEN || bytes.first() == Some(&b'-') {
        return Err(CliError::Bundle(format!(
            "invalid tag name '{}' in bundle",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/tags/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Bundle(format!(
            "invalid tag name '{}' in bundle: must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

/// Returns true if two ref names have a path-prefix collision (`a` vs `a/b`).
pub(super) fn ref_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

/// Finds an existing ref in `refs` whose name collides with `candidate` under
/// `folding`: either an exact-case `/` path-prefix collision, or (when
/// `folding.any()` is true) a folded spelling collision (`Main` vs `main`) or
/// folded directory-file prefix collision (`Foo` vs `foo/bar`).
pub(super) fn find_ref_conflict<'a>(
    refs: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
    folding: NameFolding,
) -> Option<&'a [u8]> {
    if !folding.any() {
        return refs
            .iter()
            .find(|(existing, _)| ref_path_collides(existing.as_slice(), candidate))
            .map(|(existing, _)| existing.as_slice());
    }
    let candidate_folded = fold_ref_key(folding, candidate);
    refs.iter()
        .find(|(existing, _)| {
            let existing = existing.as_slice();
            if existing == candidate {
                return false;
            }
            let existing_folded = fold_ref_key(folding, existing);
            existing_folded == candidate_folded
                || ref_path_collides(&existing_folded, &candidate_folded)
        })
        .map(|(existing, _)| existing.as_slice())
}

/// Finds an existing tag in `tags` whose name collides with `candidate` under `folding`.
pub(super) fn find_tag_conflict<'a>(
    tags: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
    folding: NameFolding,
) -> Option<&'a [u8]> {
    find_ref_conflict(tags, candidate, folding)
}

/// Validates that a ref table (`branches`, `tags`, or `tag_objects`) is strictly
/// sorted by name bytes, has unique valid names, and (for branches/tags) has no
/// internal path-prefix collisions.
pub(super) fn validate_ref_table(
    entries: &[(Vec<u8>, ObjectId)],
    field: &'static str,
    is_branch: bool,
) -> Result<(), CliError> {
    let mut prev: Option<&[u8]> = None;
    for (name, _) in entries {
        if is_branch {
            validate_branch_name_bytes(name)?;
        } else {
            validate_tag_name_bytes(name)?;
        }
        if let Some(p) = prev
            && name.as_slice() <= p
        {
            return Err(CliError::Bundle(format!(
                "bundle {field} list is not strictly sorted and unique"
            )));
        }
        prev = Some(name.as_slice());
    }
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(entries.len());
    for (name, _) in entries {
        let name_bytes = name.as_slice();
        for (slash_idx, &byte) in name_bytes.iter().enumerate() {
            if byte == b'/'
                && let Some(prefix) = name_bytes.get(..slash_idx)
                && seen.contains(prefix)
            {
                return Err(CliError::Bundle(format!(
                    "bundle {field} contains conflicting ref hierarchy: '{}' and '{}'",
                    escape(prefix),
                    escape(name_bytes),
                )));
            }
        }
        seen.insert(name_bytes);
    }
    Ok(())
}

/// Validates that every tag name in `tag_objects` exists in `tags` (both sorted).
pub(super) fn validate_tag_objects_subset(
    tags: &[(Vec<u8>, ObjectId)],
    tag_objects: &[(Vec<u8>, ObjectId)],
) -> Result<(), CliError> {
    for (name, _) in tag_objects {
        if tags
            .binary_search_by(|(n, _)| n.as_slice().cmp(name.as_slice()))
            .is_err()
        {
            return Err(CliError::Bundle(format!(
                "bundle tag_objects references unknown tag '{}'",
                escape(name)
            )));
        }
    }
    Ok(())
}

/// Writes packaged branches into a JSON array.
pub(super) fn write_branches_json<S: JsonSink>(
    arr: &mut JsonArray<'_, S>,
    branches: &[(Vec<u8>, ObjectId)],
) {
    for (name, target) in branches {
        arr.object(|o| {
            o.field_str("name", &escape(name));
            o.field_str("target", &target.render());
        });
    }
}

/// Writes verified packaged tags into a JSON array.
pub(super) fn write_tags_json<S: JsonSink>(arr: &mut JsonArray<'_, S>, tags: &[VerifiedBundleTag]) {
    for tag in tags {
        let tag_object_str = tag.tag_object.as_ref().map(ObjectId::render);
        let signer_key_str = tag.signer_key_id.map(|k| hex::encode(k.as_bytes()));
        arr.object(|o| {
            o.field_str("name", &escape(&tag.name));
            o.field_str("target", &tag.target.render());
            o.field_str("kind", tag.kind.as_str());
            o.field_opt_str("tag_object", tag_object_str.as_deref());
            o.field_opt_str("signer_key_id", signer_key_str.as_deref());
        });
    }
}

fn flush_pending_tag_signatures(pending: &[(&[u8], &Tag, &PublicKey)]) -> Result<(), CliError> {
    if pending.is_empty() {
        return Ok(());
    }
    let items: Vec<(&Tag, &PublicKey)> = pending.iter().map(|&(_, tag, pk)| (tag, pk)).collect();
    for ((tag_name, _, _), res) in pending.iter().zip(Tag::verify_signatures_batch(&items)) {
        res.map_err(|e| {
            CliError::Bundle(format!(
                "bundle tag '{}' native signature failed verification: {e}",
                escape(tag_name),
            ))
        })?;
    }
    Ok(())
}

/// Verifies packaged `Tag` objects, target matching, and native PQ tag
/// signatures, returning verified tag metadata and unique native tag signers.
pub(super) fn verify_packaged_tags(
    payload: &BundlePayload,
    inspected_objects: &HashMap<&ObjectId, InspectedObject>,
    signer_keys: &HashMap<KeyId, PublicKey>,
    agent_signers: &HashSet<KeyId>,
) -> Result<(Vec<VerifiedBundleTag>, Vec<KeyId>), CliError> {
    let tag_objects_map: HashMap<&[u8], &ObjectId> = payload
        .tag_objects
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut verified_tags: Vec<VerifiedBundleTag> = Vec::with_capacity(payload.tags.len());
    let mut seen_tag_signers: HashSet<KeyId> = HashSet::new();
    let mut tag_signers: Vec<KeyId> = Vec::new();
    let mut pending_sigs: Vec<(&[u8], &Tag, &PublicKey)> = Vec::new();
    for (tag_name, tag_target) in &payload.tags {
        if let Some(&tag_obj_id) = tag_objects_map.get(tag_name.as_slice()) {
            let tag = match inspected_objects.get(&tag_obj_id) {
                Some(InspectedObject::Tag(tag)) => tag,
                Some(other) => {
                    flush_pending_tag_signatures(&pending_sigs)?;
                    return Err(CliError::Bundle(format!(
                        "bundle tag '{}' object {} has unexpected kind {}",
                        escape(tag_name),
                        tag_obj_id.render(),
                        other.kind(),
                    )));
                }
                None => {
                    flush_pending_tag_signatures(&pending_sigs)?;
                    return Err(CliError::Bundle(format!(
                        "bundle tag '{}' references missing Tag object {}",
                        escape(tag_name),
                        tag_obj_id.render(),
                    )));
                }
            };
            if tag.target != *tag_target {
                flush_pending_tag_signatures(&pending_sigs)?;
                return Err(CliError::Bundle(format!(
                    "bundle tag '{}' object {} target {} does not match tag table target {}",
                    escape(tag_name),
                    tag_obj_id.render(),
                    tag.target.render(),
                    tag_target.render(),
                )));
            }
            let (kind, signer_key_id) = if let Some(sig) = &tag.signature {
                if agent_signers.contains(&sig.signer) {
                    flush_pending_tag_signatures(&pending_sigs)?;
                    return Err(CliError::Bundle(format!(
                        "bundle tag '{}' native signature is signed by an agent key",
                        escape(tag_name),
                    )));
                }
                let Some(pk) = signer_keys.get(&sig.signer) else {
                    flush_pending_tag_signatures(&pending_sigs)?;
                    return Err(CliError::Bundle(format!(
                        "bundle tag '{}' signer {} has no embedded PublicKeyFile",
                        escape(tag_name),
                        hex::encode(sig.signer.as_bytes()),
                    )));
                };
                pending_sigs.push((tag_name.as_slice(), tag, pk));
                if seen_tag_signers.insert(sig.signer) {
                    tag_signers.push(sig.signer);
                }
                (BundleTagKind::Signed, Some(sig.signer))
            } else if tag
                .git_tag_body
                .as_deref()
                .and_then(detect_git_tag_signature_kind)
                .is_some()
            {
                (BundleTagKind::Signed, None)
            } else {
                (BundleTagKind::Annotated, None)
            };
            verified_tags.push(VerifiedBundleTag {
                name: tag_name.clone(),
                target: tag_target.clone(),
                kind,
                tag_object: Some(tag_obj_id.clone()),
                signer_key_id,
            });
        } else {
            verified_tags.push(VerifiedBundleTag {
                name: tag_name.clone(),
                target: tag_target.clone(),
                kind: BundleTagKind::Lightweight,
                tag_object: None,
                signer_key_id: None,
            });
        }
    }
    flush_pending_tag_signatures(&pending_sigs)?;
    Ok((verified_tags, tag_signers))
}

/// Writes a verified bundle summary as JSON fields for `ord bundle verify --json`.
pub(super) fn write_verified_bundle_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    path: &Path,
    verified: &VerifiedBundle,
) {
    obj.field_str("version", verified.version.as_str());
    obj.field_str("path", &escape(path.as_os_str().as_encoded_bytes()));
    obj.field_str("digest", &verified.payload_digest.render());
    obj.field_str("hash", verified.payload.hash_alg.name());
    obj.field_str(
        "profile",
        &String::from_utf8_lossy(verified.payload.profile.id()),
    );
    obj.field_str(
        "source_repository",
        &hex::encode(verified.payload.source_repo),
    );
    obj.field_str("revset", &escape(verified.payload.revset.as_bytes()));
    obj.field_str(
        "exporter_key_id",
        &hex::encode(verified.exporter_key_id.as_bytes()),
    );
    obj.field_u64("signing_time", verified.signing_time);
    obj.field_array("bases", |a| {
        for id in &verified.payload.bases {
            a.str(&id.render());
        }
    });
    obj.field_array("tips", |a| {
        for id in &verified.payload.tips {
            a.str(&id.render());
        }
    });
    obj.field_array("branches", |a| {
        write_branches_json(a, &verified.payload.branches)
    });
    obj.field_array("tags", |a| write_tags_json(a, &verified.verified_tags));
    obj.field_u64(
        "revisions",
        u64::try_from(verified.payload.revisions.len()).unwrap_or(u64::MAX),
    );
    obj.field_u64(
        "objects",
        u64::try_from(verified.payload.objects.len()).unwrap_or(u64::MAX),
    );
    obj.field_u64(
        "operations",
        u64::try_from(verified.payload.operations.len()).unwrap_or(u64::MAX),
    );
    obj.field_array("signers", |a| write_signers_json(a, &verified.signers));
}

/// Renders a verified bundle summary for human terminal output.
pub(super) fn render_verified_human(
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
        verified.version.as_str(),
        verified.payload.hash_alg.name(),
        verified.payload_digest.render(),
    );
    let _ = writeln!(
        out,
        "  revisions: {}  objects: {}  operations: {}  bases: {}  tips: {}  branches: {}  tags: {}",
        verified.payload.revisions.len(),
        verified.payload.objects.len(),
        verified.payload.operations.len(),
        verified.payload.bases.len(),
        verified.payload.tips.len(),
        verified.payload.branches.len(),
        verified.verified_tags.len(),
    );
    for (name, target) in &verified.payload.branches {
        let _ = writeln!(
            out,
            "  branch: {} -> {}",
            style.branch_badge(&escape(name)),
            target.render(),
        );
    }
    for tag in &verified.verified_tags {
        let _ = writeln!(
            out,
            "  tag [{}]: {} -> {}",
            tag.kind.as_str(),
            escape(&tag.name),
            tag.target.render(),
        );
    }
    for s in &verified.signers {
        let role = match s.role {
            BundleSignerRole::Exporter => "exporter",
            BundleSignerRole::Device => "device",
            BundleSignerRole::Agent { .. } => "agent",
            BundleSignerRole::Tag => "tag",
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
