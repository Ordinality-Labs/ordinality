//! Explicitly versioned `ordinality-bundle/v1` and `ordinality-bundle/v2`
//! binary container codec.
//!
//! Framing (no new kernel `DomainTag` values):
//! - `magic_version`: `b"ordinality-bundle/v1\0"` or `b"ordinality-bundle/v2\0"` (21 bytes)
//! - `payload_len`: 4-byte big-endian u32
//! - `payload_bytes`: deterministic payload covered by `ArtifactStatement`
//! - `sig_file_len`: 4-byte big-endian u32 (`<= MAX_SIGNATURE_FILE_LEN`)
//! - `sig_file_bytes`: canonical `SignatureFile` (`pqvcs/artifactsigfile/v1`)
//!
//! `ordinality-bundle/v2` extends the payload with sorted canonical `branches`,
//! `tags`, and `tag_objects` tables mirroring `pqvcs_kernel::history::View`.
//!
//! Every length and list count is checked against remaining input bytes before
//! allocating, matching `pqvcs-kernel`'s `Decoder` and `pqvcs-wire`'s
//! `MAX_CAPSULE_BYTES` limits.

use pqvcs_kernel::artifact::MAX_SIGNATURE_FILE_LEN;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::refs::{validate_ref_table, validate_tag_objects_subset, MAX_REF_NAME_LEN};
use crate::error::CliError;

/// Explicit container format version identifier for legacy v1 bundles.
pub(super) const BUNDLE_VERSION_V1: &str = "ordinality-bundle/v1";
/// Exact NUL-terminated container magic header bytes for v1 bundles.
pub(super) const BUNDLE_MAGIC_V1: &[u8] = b"ordinality-bundle/v1\0";
/// Explicit container format version identifier for v2 bundles (also used as `ArtifactStatement` name claim).
pub(super) const BUNDLE_VERSION_V2: &str = "ordinality-bundle/v2";
/// Exact NUL-terminated container magic header bytes for v2 bundles.
pub(super) const BUNDLE_MAGIC_V2: &[u8] = b"ordinality-bundle/v2\0";
/// Largest accepted bundle file: 256 MiB (matching `pqvcs_wire::capsule::MAX_CAPSULE_BYTES`).
pub(super) const MAX_BUNDLE_BYTES: u64 = 268_435_456;
/// Maximum stored revset expression length in bytes.
pub(super) const MAX_REVSET_LEN: usize = 4096;
/// Maximum number of items in any single bundle section list.
const MAX_LIST_ITEMS: usize = 1_000_000;

/// Supported `.ordb` container format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BundleVersion {
    /// Legacy `ordinality-bundle/v1` (anonymous tips, no ref tables).
    V1,
    /// `ordinality-bundle/v2` with canonical branch, tag, and tag-object tables.
    V2,
}

impl BundleVersion {
    /// Canonical version string (also bound as the `ArtifactStatement` name claim).
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => BUNDLE_VERSION_V1,
            Self::V2 => BUNDLE_VERSION_V2,
        }
    }

    /// Exact NUL-terminated magic header bytes for this version.
    pub(super) const fn magic(self) -> &'static [u8] {
        match self {
            Self::V1 => BUNDLE_MAGIC_V1,
            Self::V2 => BUNDLE_MAGIC_V2,
        }
    }
}

/// Decoded outer container frame: format version, raw payload bytes (for exact
/// `ArtifactDigest` verification), decoded payload, and raw `SignatureFile` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DecodedBundle {
    pub(super) version: BundleVersion,
    pub(super) payload_bytes: Vec<u8>,
    pub(super) payload: BundlePayload,
    pub(super) signature_file_bytes: Vec<u8>,
}

/// Deterministic content of an `ordinality-bundle/v1` or `ordinality-bundle/v2` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BundlePayload {
    pub(super) hash_alg: HashAlgorithm,
    pub(super) profile: Profile,
    pub(super) source_repo: [u8; 16],
    pub(super) revset: String,
    pub(super) bases: Vec<ObjectId>,
    pub(super) tips: Vec<ObjectId>,
    pub(super) revisions: Vec<ObjectId>,
    pub(super) objects: Vec<(ObjectId, Vec<u8>)>,
    pub(super) operations: Vec<Vec<u8>>,
    pub(super) signers: Vec<Vec<u8>>,
    pub(super) delegations: Vec<([u8; 16], Vec<u8>)>,
    /// Packaged branches sorted by name bytes (empty for v1).
    pub(super) branches: Vec<(Vec<u8>, ObjectId)>,
    /// Packaged tags (lightweight, annotated, and signed) sorted by name bytes (empty for v1).
    pub(super) tags: Vec<(Vec<u8>, ObjectId)>,
    /// Annotated/signed `Tag` object IDs sorted by tag name bytes (empty for v1).
    pub(super) tag_objects: Vec<(Vec<u8>, ObjectId)>,
}

impl BundlePayload {
    /// Encodes the payload deterministically into canonical v2 bytes.
    pub(super) fn encode(&self) -> Result<Vec<u8>, CliError> {
        self.encode_version(BundleVersion::V2)
    }

    /// Encodes the payload deterministically for a specific [`BundleVersion`].
    pub(super) fn encode_version(&self, version: BundleVersion) -> Result<Vec<u8>, CliError> {
        if version == BundleVersion::V1
            && (!self.branches.is_empty() || !self.tags.is_empty() || !self.tag_objects.is_empty())
        {
            return Err(CliError::Bundle(
                "ordinality-bundle/v1 cannot encode branch or tag ref tables".into(),
            ));
        }

        let mut out = Vec::new();
        put_bytes(&mut out, self.hash_alg.name().as_bytes())?;
        put_bytes(&mut out, self.profile.id())?;
        out.extend_from_slice(&self.source_repo);
        if self.revset.len() > MAX_REVSET_LEN {
            return Err(CliError::Bundle(format!(
                "revset expression exceeds maximum length of {MAX_REVSET_LEN} bytes"
            )));
        }
        put_bytes(&mut out, self.revset.as_bytes())?;

        put_id_list(&mut out, &self.bases)?;
        put_id_list(&mut out, &self.tips)?;
        put_id_list(&mut out, &self.revisions)?;

        put_u32_len(&mut out, self.objects.len())?;
        for (id, bytes) in &self.objects {
            put_object_id(&mut out, id)?;
            put_bytes(&mut out, bytes)?;
        }

        put_u32_len(&mut out, self.operations.len())?;
        for op_bytes in &self.operations {
            put_bytes(&mut out, op_bytes)?;
        }

        put_u32_len(&mut out, self.signers.len())?;
        for signer_bytes in &self.signers {
            put_bytes(&mut out, signer_bytes)?;
        }

        put_u32_len(&mut out, self.delegations.len())?;
        for (run_id, del_bytes) in &self.delegations {
            out.extend_from_slice(run_id);
            put_bytes(&mut out, del_bytes)?;
        }

        if version == BundleVersion::V2 {
            validate_ref_table(&self.branches, "branches", true)?;
            validate_ref_table(&self.tags, "tags", false)?;
            validate_ref_table(&self.tag_objects, "tag_objects", false)?;
            validate_tag_objects_subset(&self.tags, &self.tag_objects)?;

            put_ref_list(&mut out, &self.branches)?;
            put_ref_list(&mut out, &self.tags)?;
            put_ref_list(&mut out, &self.tag_objects)?;
        }

        Ok(out)
    }

    /// Decodes a payload for `version` with strict remaining-input bounds before allocation.
    pub(super) fn decode_version(bytes: &[u8], version: BundleVersion) -> Result<Self, CliError> {
        let mut r = BoundedReader::new(bytes);

        let alg_bytes = r.read_bytes("hash algorithm")?;
        let hash_alg = HashAlgorithm::from_name(alg_bytes).ok_or_else(|| {
            CliError::Bundle(format!(
                "unsupported bundle hash algorithm '{}'",
                crate::display::escape(alg_bytes)
            ))
        })?;

        let profile_bytes = r.read_bytes("signature profile")?;
        let profile = Profile::from_id(profile_bytes).ok_or_else(|| {
            CliError::Bundle(format!(
                "unsupported bundle signature profile '{}'",
                crate::display::escape(profile_bytes)
            ))
        })?;

        let source_repo = r.read_fixed_16("source repository id")?;

        let revset_bytes = r.read_bytes("revset expression")?;
        if revset_bytes.len() > MAX_REVSET_LEN {
            return Err(CliError::Bundle(format!(
                "bundle revset expression exceeds maximum length ({MAX_REVSET_LEN} bytes)"
            )));
        }
        let revset = std::str::from_utf8(revset_bytes)
            .map_err(|_| CliError::Bundle("bundle revset expression is not valid UTF-8".into()))?
            .to_owned();

        let bases = read_id_list(&mut r, hash_alg, "base revisions")?;
        let tips = read_id_list(&mut r, hash_alg, "tip revisions")?;
        let revisions = read_id_list(&mut r, hash_alg, "exported revisions")?;

        let object_count = r.read_list_count(4, "objects")?;
        let mut objects = Vec::with_capacity(object_count);
        for _ in 0..object_count {
            let id = read_object_id(&mut r, hash_alg, "object id")?;
            let raw = r.read_bytes("object payload")?.to_vec();
            objects.push((id, raw));
        }

        let op_count = r.read_list_count(4, "operations")?;
        let mut operations = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            operations.push(r.read_bytes("operation record")?.to_vec());
        }

        let signer_count = r.read_list_count(4, "signers")?;
        let mut signers = Vec::with_capacity(signer_count);
        for _ in 0..signer_count {
            signers.push(r.read_bytes("signer public key")?.to_vec());
        }

        let del_count = r.read_list_count(20, "delegations")?;
        let mut delegations = Vec::with_capacity(del_count);
        for _ in 0..del_count {
            let run_id = r.read_fixed_16("delegation run id")?;
            let raw = r.read_bytes("delegation record")?.to_vec();
            delegations.push((run_id, raw));
        }

        let (branches, tags, tag_objects) = match version {
            BundleVersion::V1 => (Vec::new(), Vec::new(), Vec::new()),
            BundleVersion::V2 => {
                let branches = read_ref_list(&mut r, hash_alg, "branches")?;
                let tags = read_ref_list(&mut r, hash_alg, "tags")?;
                let tag_objects = read_ref_list(&mut r, hash_alg, "tag_objects")?;
                validate_ref_table(&branches, "branches", true)?;
                validate_ref_table(&tags, "tags", false)?;
                validate_ref_table(&tag_objects, "tag_objects", false)?;
                validate_tag_objects_subset(&tags, &tag_objects)?;
                (branches, tags, tag_objects)
            }
        };

        r.finish()?;

        Ok(Self {
            hash_alg,
            profile,
            source_repo,
            revset,
            bases,
            tips,
            revisions,
            objects,
            operations,
            signers,
            delegations,
            branches,
            tags,
            tag_objects,
        })
    }
}

/// Wraps encoded payload bytes and canonical `SignatureFile` bytes in an
/// explicitly versioned container (`ordinality-bundle/v1` or `ordinality-bundle/v2`).
pub(super) fn encode_container_version(
    version: BundleVersion,
    payload_bytes: &[u8],
    sig_file_bytes: &[u8],
) -> Result<Vec<u8>, CliError> {
    if sig_file_bytes.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(CliError::Bundle(format!(
            "bundle signature file exceeds maximum size ({MAX_SIGNATURE_FILE_LEN} bytes)"
        )));
    }
    let magic = version.magic();
    let total = magic
        .len()
        .checked_add(4)
        .and_then(|n| n.checked_add(payload_bytes.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(sig_file_bytes.len()))
        .ok_or_else(|| CliError::Bundle("bundle size overflow".into()))?;
    if u64::try_from(total).map_or(true, |n| n > MAX_BUNDLE_BYTES) {
        return Err(CliError::Bundle(format!(
            "bundle exceeds maximum container size ({MAX_BUNDLE_BYTES} bytes)"
        )));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(magic);
    put_bytes(&mut out, payload_bytes)?;
    put_bytes(&mut out, sig_file_bytes)?;
    Ok(out)
}

/// Wraps encoded payload bytes and canonical `SignatureFile` bytes in the
/// current `ordinality-bundle/v2` container.
pub(super) fn encode_container(
    payload_bytes: &[u8],
    sig_file_bytes: &[u8],
) -> Result<Vec<u8>, CliError> {
    encode_container_version(BundleVersion::V2, payload_bytes, sig_file_bytes)
}

/// Decodes and validates the outer `ordinality-bundle/v1` or `ordinality-bundle/v2`
/// container framing and its inner [`BundlePayload`] with strict fail-closed bounds.
pub(super) fn decode_container(bytes: &[u8]) -> Result<DecodedBundle, CliError> {
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_BUNDLE_BYTES) {
        return Err(CliError::Bundle(format!(
            "bundle exceeds maximum container size ({MAX_BUNDLE_BYTES} bytes)"
        )));
    }
    let (version, rest) = if let Some(rest) = bytes.strip_prefix(BUNDLE_MAGIC_V2) {
        (BundleVersion::V2, rest)
    } else if let Some(rest) = bytes.strip_prefix(BUNDLE_MAGIC_V1) {
        (BundleVersion::V1, rest)
    } else {
        // Extract up to 32 printable bytes before NUL for a helpful version diagnostic.
        let end = bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(bytes.len())
            .min(32);
        let found = bytes.get(..end).unwrap_or(&[]);
        return Err(CliError::Bundle(format!(
            "unsupported or unrecognized bundle container version (expected '{BUNDLE_VERSION_V1}' or '{BUNDLE_VERSION_V2}', found '{}')",
            crate::display::escape(found)
        )));
    };
    let mut r = BoundedReader::new(rest);
    let payload_slice = r.read_bytes("bundle payload")?;
    let sig_slice = r.read_bytes("bundle signature file")?;
    if sig_slice.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(CliError::Bundle(format!(
            "bundle signature file exceeds maximum size ({MAX_SIGNATURE_FILE_LEN} bytes)"
        )));
    }
    r.finish()?;

    let payload = BundlePayload::decode_version(payload_slice, version)?;
    Ok(DecodedBundle {
        version,
        payload_bytes: payload_slice.to_vec(),
        payload,
        signature_file_bytes: sig_slice.to_vec(),
    })
}

/// Canonical byte-key ordering for `ObjectId` so bundle lists are deterministic.
pub(super) fn object_id_sort_key(id: &ObjectId) -> (&'static str, &[u8]) {
    (id.alg().name(), id.digest())
}

fn put_u32_len(out: &mut Vec<u8>, len: usize) -> Result<(), CliError> {
    let n = u32::try_from(len)
        .map_err(|_| CliError::Bundle("bundle field length exceeds u32::MAX".into()))?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), CliError> {
    put_u32_len(out, data.len())?;
    out.extend_from_slice(data);
    Ok(())
}

fn put_object_id(out: &mut Vec<u8>, id: &ObjectId) -> Result<(), CliError> {
    put_bytes(out, id.alg().name().as_bytes())?;
    put_bytes(out, id.digest())
}

fn put_id_list(out: &mut Vec<u8>, ids: &[ObjectId]) -> Result<(), CliError> {
    put_u32_len(out, ids.len())?;
    for id in ids {
        put_object_id(out, id)?;
    }
    Ok(())
}

fn put_ref_list(out: &mut Vec<u8>, refs: &[(Vec<u8>, ObjectId)]) -> Result<(), CliError> {
    put_u32_len(out, refs.len())?;
    for (name, id) in refs {
        if name.len() > MAX_REF_NAME_LEN {
            return Err(CliError::Bundle(format!(
                "ref name '{}' exceeds maximum length of {MAX_REF_NAME_LEN} bytes",
                crate::display::escape(name)
            )));
        }
        put_bytes(out, name)?;
        put_object_id(out, id)?;
    }
    Ok(())
}

fn read_ref_list(
    r: &mut BoundedReader<'_>,
    expected_alg: HashAlgorithm,
    field: &'static str,
) -> Result<Vec<(Vec<u8>, ObjectId)>, CliError> {
    // Each ref entry encodes at least 4 (name len) + 1 (name) + 16 (min ObjectId).
    let count = r.read_list_count(21, field)?;
    let mut refs = Vec::with_capacity(count);
    for _ in 0..count {
        let name = r.read_bytes(field)?;
        if name.len() > MAX_REF_NAME_LEN {
            return Err(CliError::Bundle(format!(
                "ref name in {field} exceeds maximum length ({MAX_REF_NAME_LEN} bytes)"
            )));
        }
        let id = read_object_id(r, expected_alg, field)?;
        refs.push((name.to_vec(), id));
    }
    Ok(refs)
}

fn read_object_id(
    r: &mut BoundedReader<'_>,
    expected_alg: HashAlgorithm,
    field: &'static str,
) -> Result<ObjectId, CliError> {
    let alg_bytes = r.read_bytes(field)?;
    let alg = HashAlgorithm::from_name(alg_bytes)
        .ok_or_else(|| CliError::Bundle(format!("invalid hash algorithm in {field}")))?;
    if alg != expected_alg {
        return Err(CliError::Bundle(format!(
            "mismatched hash algorithm in {field}: expected {}, found {}",
            expected_alg.name(),
            alg.name()
        )));
    }
    let digest = r.read_bytes(field)?;
    ObjectId::from_digest(alg, digest)
        .map_err(|e| CliError::Bundle(format!("invalid object id in {field}: {e}")))
}

fn read_id_list(
    r: &mut BoundedReader<'_>,
    expected_alg: HashAlgorithm,
    field: &'static str,
) -> Result<Vec<ObjectId>, CliError> {
    // Each ObjectId encodes at least 4 (alg len) + 6 ("sha384") + 4 (digest len) + 48 = 62 bytes.
    let count = r.read_list_count(16, field)?;
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(read_object_id(r, expected_alg, field)?);
    }
    Ok(ids)
}

/// Bounds-checked binary slice reader that verifies every declared length and
/// list count against remaining input before returning slices or capacities.
struct BoundedReader<'a> {
    rem: &'a [u8],
}

impl<'a> BoundedReader<'a> {
    fn new(rem: &'a [u8]) -> Self {
        Self { rem }
    }

    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], CliError> {
        let Some((head, tail)) = self.rem.split_at_checked(n) else {
            return Err(CliError::Bundle(format!(
                "truncated bundle while reading {field}"
            )));
        };
        self.rem = tail;
        Ok(head)
    }

    fn read_u32(&mut self, field: &'static str) -> Result<u32, CliError> {
        let raw = self.take(4, field)?;
        let arr: [u8; 4] = raw
            .try_into()
            .map_err(|_| CliError::Bundle(format!("truncated u32 in {field}")))?;
        Ok(u32::from_be_bytes(arr))
    }

    fn read_bytes(&mut self, field: &'static str) -> Result<&'a [u8], CliError> {
        let len = usize::try_from(self.read_u32(field)?)
            .map_err(|_| CliError::Bundle(format!("length overflow in {field}")))?;
        if len > self.rem.len() {
            return Err(CliError::Bundle(format!(
                "declared length in {field} ({len} bytes) exceeds remaining bundle input"
            )));
        }
        self.take(len, field)
    }

    fn read_fixed_16(&mut self, field: &'static str) -> Result<[u8; 16], CliError> {
        let raw = self.take(16, field)?;
        raw.try_into()
            .map_err(|_| CliError::Bundle(format!("truncated 16-byte value in {field}")))
    }

    fn read_list_count(
        &mut self,
        min_item_bytes: usize,
        field: &'static str,
    ) -> Result<usize, CliError> {
        let count = usize::try_from(self.read_u32(field)?)
            .map_err(|_| CliError::Bundle(format!("list count overflow in {field}")))?;
        if count > MAX_LIST_ITEMS {
            return Err(CliError::Bundle(format!(
                "list count in {field} ({count}) exceeds maximum ({MAX_LIST_ITEMS})"
            )));
        }
        let min_needed = count
            .checked_mul(min_item_bytes)
            .ok_or_else(|| CliError::Bundle(format!("list size overflow in {field}")))?;
        if min_needed > self.rem.len() {
            return Err(CliError::Bundle(format!(
                "declared item count in {field} ({count}) exceeds remaining bundle input"
            )));
        }
        Ok(count)
    }

    fn finish(self) -> Result<(), CliError> {
        if !self.rem.is_empty() {
            return Err(CliError::Bundle(format!(
                "unexpected trailing data in bundle ({} bytes)",
                self.rem.len()
            )));
        }
        Ok(())
    }
}
