use pqvcs_wire::capsule::{
    decode_manifest, SubjectKind, KIND_PROVENANCE_RECEIPT, SECTION_COUNT, TAG,
};
use pqvcs_wire::config::Profile;
use pqvcs_wire::error::StorageFailure;
use pqvcs_wire::wire::WireErrorKind;

use super::{
    sha384, strict_section_error, OfflineBundleBudget, OfflineBundleError,
    OfflineBundleItemLocation, OfflineBundleSectionIndex, OfflineCapsuleIndex, STRICT_HEAD_SECTION,
};

struct SliceCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn position(&self) -> u64 {
        u64::try_from(self.pos).unwrap_or(u64::MAX)
    }

    fn read_slice(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], OfflineBundleError> {
        let start = self.pos;
        let end = start
            .checked_add(len)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let Some(slice) = self.bytes.get(start..end) else {
            return Err(OfflineBundleError::truncated(
                field,
                u64::try_from(self.bytes.len()).unwrap_or(u64::MAX),
            ));
        };
        self.pos = end;
        Ok(slice)
    }

    fn skip_exact(&mut self, len: u64, field: &'static str) -> Result<(), OfflineBundleError> {
        let len = usize::try_from(len).map_err(|_| StorageFailure::BoundsExceeded)?;
        let _ = self.read_slice(len, field)?;
        Ok(())
    }

    fn read_array<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], OfflineBundleError> {
        let slice = self.read_slice(N, field)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u32(&mut self, field: &'static str) -> Result<u32, OfflineBundleError> {
        Ok(u32::from_be_bytes(self.read_array::<4>(field)?))
    }

    fn read_u64(&mut self, field: &'static str) -> Result<u64, OfflineBundleError> {
        Ok(u64::from_be_bytes(self.read_array::<8>(field)?))
    }

    fn read_fixed_bytes<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], OfflineBundleError> {
        let len_at = self.position();
        let len = self.read_u32(field)?;
        if usize::try_from(len).map_err(|_| StorageFailure::BoundsExceeded)? != N {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                field,
                len_at,
            ));
        }
        self.read_array::<N>(field)
    }
}

#[doc(hidden)]
pub use pqvcs_wire::capsule::capsule_decode_count;

#[doc(hidden)]
pub fn artifact_hex(bytes: &[u8]) -> String {
    fn digit(nibble: u8) -> char {
        let byte = if nibble < 10 {
            b'0'.saturating_add(nibble)
        } else {
            b'a'.saturating_add(nibble.saturating_sub(10))
        };
        char::from(byte)
    }
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(digit(byte >> 4));
        out.push(digit(byte & 0x0f));
    }
    out
}

pub(super) fn read_offline_capsule_slice(
    slice: &[u8],
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<OfflineCapsuleIndex, OfflineBundleError> {
    let object_len = u64::try_from(slice.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    if object_len == 0 {
        return Err(OfflineBundleError::truncated("tag", 0));
    }
    let max_len = u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?;
    if object_len > max_len {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "capsule bytes",
            limit: max_len,
            actual: object_len,
        });
    }
    let mut r = SliceCursor::new(slice);
    let tag = r.read_array::<17>("tag")?;
    if tag.as_slice() != TAG {
        return Err(OfflineBundleError::wire(
            WireErrorKind::UnknownRecord,
            "tag",
            0,
        ));
    }
    let kind = r.read_u64("kind")?;
    if kind != KIND_PROVENANCE_RECEIPT {
        return Err(OfflineBundleError::wire(
            WireErrorKind::InvalidValue,
            "kind",
            r.position().saturating_sub(1),
        ));
    }

    let manifest_len_at = r.position();
    let manifest_len_u32 = r.read_u32("manifest")?;
    let manifest_len =
        usize::try_from(manifest_len_u32).map_err(|_| StorageFailure::BoundsExceeded)?;
    let max_manifest =
        u64::try_from(budget.max_manifest_bytes).map_err(|_| StorageFailure::BoundsExceeded)?;
    if u64::from(manifest_len_u32) > max_manifest {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "manifest bytes",
            limit: max_manifest,
            actual: u64::from(manifest_len_u32),
        });
    }
    let remaining = object_len.saturating_sub(r.position());
    if u64::from(manifest_len_u32) > remaining {
        return Err(OfflineBundleError::wire(
            WireErrorKind::Malformed,
            "manifest",
            manifest_len_at,
        ));
    }
    let manifest_content_at = r.position();
    let manifest_slice = r.read_slice(manifest_len, "manifest")?;
    let manifest_base = usize::try_from(manifest_content_at).unwrap_or(usize::MAX);
    let manifest =
        decode_manifest(manifest_slice, manifest_base).map_err(OfflineBundleError::Wire)?;
    let computed_manifest_hash = sha384(manifest_slice);

    let manifest_hash = r.read_fixed_bytes::<48>("manifestHash")?;
    if manifest_hash != computed_manifest_hash {
        return Err(OfflineBundleError::wire(
            WireErrorKind::ScopeMismatch,
            "manifestHash",
            r.position().saturating_sub(48),
        ));
    }

    let section_count_at = r.position();
    let section_count = r.read_u32("sections")?;
    let expected_count =
        u32::try_from(SECTION_COUNT).map_err(|_| StorageFailure::BoundsExceeded)?;
    if section_count != expected_count {
        return Err(OfflineBundleError::wire(
            WireErrorKind::InvalidValue,
            "sections",
            section_count_at,
        ));
    }

    let mut sections = Vec::with_capacity(SECTION_COUNT);
    let mut total_items = 0usize;
    for expected in 1..=SECTION_COUNT {
        let expected_u64 = u64::try_from(expected).map_err(|_| StorageFailure::BoundsExceeded)?;
        let kind = r.read_u64("sectionType")?;
        if kind != expected_u64 {
            return Err(OfflineBundleError::wire(
                WireErrorKind::InvalidValue,
                "sectionType",
                r.position().saturating_sub(1),
            ));
        }

        let body_len_at = r.position();
        let body_len_u32 = r.read_u32("sectionBody")?;
        let body_len = u64::from(body_len_u32);
        if body_len < 4 || body_len > object_len.saturating_sub(r.position()) {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                "sectionBody",
                body_len_at,
            ));
        }
        let body_offset = r.position();
        let item_count_at = r.position();
        let item_count_u32 = r.read_u32("items")?;
        let item_count =
            usize::try_from(item_count_u32).map_err(|_| StorageFailure::BoundsExceeded)?;
        let minimum_item_bytes = u64::from(item_count_u32).saturating_mul(4);
        if item_count > pqvcs_wire::wire::MAX_LIST_ITEMS
            || minimum_item_bytes > body_len.saturating_sub(4)
        {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                "items",
                item_count_at,
            ));
        }
        total_items = total_items
            .checked_add(item_count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        if total_items > budget.max_items {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "capsule items",
                limit: u64::try_from(budget.max_items)
                    .map_err(|_| StorageFailure::BoundsExceeded)?,
                actual: u64::try_from(total_items).map_err(|_| StorageFailure::BoundsExceeded)?,
            });
        }

        let body_end = body_offset
            .checked_add(body_len)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut items = Vec::with_capacity(item_count);
        for index in 0..item_count {
            if r.position()
                .checked_add(4)
                .ok_or(StorageFailure::BoundsExceeded)?
                > body_end
            {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::Malformed,
                    "item",
                    r.position(),
                ));
            }
            let item_len_at = r.position();
            let item_len_u32 = r.read_u32("item")?;
            let item_len = u64::from(item_len_u32);
            let item_content_at = r.position();
            let item_end = item_content_at
                .checked_add(item_len)
                .ok_or(StorageFailure::BoundsExceeded)?;
            if item_end > body_end {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::Malformed,
                    "item",
                    item_len_at,
                ));
            }
            r.skip_exact(item_len, "item")?;
            items.push(OfflineBundleItemLocation {
                section: expected_u64,
                index,
                offset: item_content_at,
                len: item_len,
            });
        }
        if r.position() != body_end {
            return Err(OfflineBundleError::wire(
                WireErrorKind::TrailingBytes,
                "sectionBody",
                r.position(),
            ));
        }
        if expected_u64 == 1 {
            let wanted = match manifest.subject_kind {
                SubjectKind::Land => 1,
                SubjectKind::Artifact => 0,
            };
            if item_count != wanted {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::InvalidValue,
                    "items",
                    item_count_at,
                ));
            }
        }
        sections.push(OfflineBundleSectionIndex {
            kind: expected_u64,
            body_offset,
            body_len,
            item_count_at,
            items,
        });
    }

    let strict_count_at = sections
        .iter()
        .find(|section| section.kind == STRICT_HEAD_SECTION)
        .map(|section| section.item_count_at)
        .unwrap_or(0);
    let strict_items = sections
        .iter()
        .find(|section| section.kind == STRICT_HEAD_SECTION)
        .map_or(0, |section| section.items.len());
    if let Some(error) = strict_section_error(profile, strict_items, strict_count_at) {
        return Err(error);
    }
    if r.position() != object_len {
        return Err(OfflineBundleError::wire(
            WireErrorKind::TrailingBytes,
            "trailing",
            r.position(),
        ));
    }

    Ok(OfflineCapsuleIndex {
        byte_len: object_len,
        manifest_bytes: manifest_slice.to_vec(),
        manifest,
        manifest_hash,
        bundle_digest: sha384(slice),
        sections,
    })
}

thread_local! {
    static CHANGE_PROOF_BUNDLE_READ_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static OFFLINE_CAPSULE_READ_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(super) fn record_offline_capsule_read() {
    OFFLINE_CAPSULE_READ_COUNT.with(|count| count.set(count.get().saturating_add(1)));
}

/// Total number of `read_offline_capsule` invocations on the current thread.
/// Used by regression tests to ensure offline bundle verifiers do not scan
/// embedded capsules redundantly.
#[doc(hidden)]
pub fn offline_capsule_read_count() -> u64 {
    OFFLINE_CAPSULE_READ_COUNT.with(std::cell::Cell::get)
}

/// Total number of `read_change_proof_bundle` invocations on the current
/// thread. Used by regression tests and benchmarks to verify that cached
/// archive reads and exports avoid redundant full bundle decoding.
#[doc(hidden)]
pub fn change_proof_bundle_read_count() -> u64 {
    CHANGE_PROOF_BUNDLE_READ_COUNT.with(std::cell::Cell::get)
}

/// Alias for [`change_proof_bundle_read_count`] used by lifecycle decode-count tests.
pub fn change_proof_bundle_decode_count() -> u64 {
    change_proof_bundle_read_count()
}

/// Reads and checks a complete M5 proof bundle from explicit caller-owned
/// bytes. The PCC envelope is checked first, then its exact inner capsule is
/// independently scanned. No store or network lookup is performed. Successful
/// decoding is not an acceptance verdict: callers must run the independent PCC
/// verifier with explicit read-only evidence. The item budget also bounds outer
/// decoding work (fields and list items), independently of inner section items.
pub fn read_change_proof_bundle<R: super::OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    budget: &OfflineBundleBudget,
) -> Result<super::ChangeProofBundleIndex, OfflineBundleError> {
    CHANGE_PROOF_BUNDLE_READ_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    super::validate_budget(budget)?;
    let max_budget = u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?;
    let owned_bytes: Vec<u8>;
    let (byte_len, envelope_slice, needs_trailing_probe) = if let Some(slice) = bytes.as_slice() {
        let len = u64::try_from(slice.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
        if len > crate::change_proof::PCC_MAX_BYTES as u64 || len > max_budget {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "change-proof bytes",
                limit: max_budget,
                actual: len,
            });
        }
        (len, slice, false)
    } else {
        let len = bytes.byte_len()?;
        if len > crate::change_proof::PCC_MAX_BYTES as u64 || len > max_budget {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "change-proof bytes",
                limit: max_budget,
                actual: len,
            });
        }
        let length = usize::try_from(len).map_err(|_| StorageFailure::BoundsExceeded)?;
        let mut buf = vec![0; length];
        let mut offset = 0usize;
        while offset < length {
            let end = offset.saturating_add(budget.chunk_bytes).min(length);
            let slot = buf.get_mut(offset..end).ok_or(StorageFailure::Corrupted)?;
            let read = bytes.read_at(
                u64::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?,
                slot,
            );
            let count = match read {
                Ok(0) | Err(StorageFailure::OutOfRange) => {
                    return Err(OfflineBundleError::Proof(
                        crate::change_proof::PccRefusal::at_offset(
                            crate::change_proof::RefusalCode::PccTruncated,
                            "envelope.bytes",
                            offset,
                        ),
                    ));
                }
                Ok(count) => count,
                Err(failure) => return Err(OfflineBundleError::Storage(failure)),
            };
            if count > slot.len() {
                return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
            }
            offset = offset
                .checked_add(count)
                .ok_or(StorageFailure::BoundsExceeded)?;
        }
        owned_bytes = buf;
        (len, owned_bytes.as_slice(), true)
    };
    let crate::change_proof::DecodedEnvelopeWithDigests {
        envelope,
        envelope_digest,
        projected_envelope_digest,
    } = crate::change_proof::decode_with_work_limit_and_digests(envelope_slice, budget.max_items)
        .map_err(OfflineBundleError::Proof)?;
    let capsule_record = envelope
        .record(crate::change_proof::RecordKind::Capsule)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule record"))?;
    let capsule_bytes = capsule_record
        .bytes(4)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule bytes"))?;
    let mut capsule_source = super::SliceBundleBytes::new(capsule_bytes);
    let capsule = super::read_offline_capsule(&mut capsule_source, Profile::Strict, budget)?;
    let result = envelope.record(crate::change_proof::RecordKind::Result);
    for (matches, field) in [
        (
            capsule_record.uint(1) == Some(KIND_PROVENANCE_RECEIPT),
            "capsule.kind",
        ),
        (
            capsule_record.bytes(2) == Some(capsule.manifest_bytes.as_slice()),
            "capsule.manifestBytes",
        ),
        (
            capsule_record.bytes(3) == Some(capsule.manifest_hash.as_slice()),
            "capsule.manifestHash",
        ),
        (
            capsule_record.bytes(5) == Some(capsule.bundle_digest.as_slice()),
            "capsule.capsuleDigest",
        ),
        (
            capsule_record.bytes(6) == Some(crate::change_proof::STRICT_PROFILE),
            "capsule.requestedProfile",
        ),
        (
            result.and_then(|record| record.bytes(6)) == Some(projected_envelope_digest.as_slice()),
            "result.digests.changeProofEnvelopeDigest",
        ),
        (
            result.and_then(|record| record.bytes(14)) == Some(capsule.bundle_digest.as_slice()),
            "result.digests.capsuleDigest",
        ),
    ] {
        if !matches {
            return Err(OfflineBundleError::Proof(
                crate::change_proof::PccRefusal::new(
                    crate::change_proof::RefusalCode::PccCapsuleMismatch,
                    field,
                ),
            ));
        }
    }
    if needs_trailing_probe {
        // byte_len comes from the caller's local-byte adapter. Probe one byte
        // past it so a stale or dishonest length cannot hide trailing bytes.
        let mut probe = [0u8; 1];
        match bytes.read_at(byte_len, &mut probe) {
            Ok(0) | Err(StorageFailure::OutOfRange) => {}
            Ok(_) => {
                return Err(OfflineBundleError::Proof(
                    crate::change_proof::PccRefusal::new(
                        crate::change_proof::RefusalCode::PccTrailingBytes,
                        "envelope.trailingBytes",
                    ),
                ));
            }
            Err(failure) => return Err(OfflineBundleError::Storage(failure)),
        }
    }
    Ok(super::ChangeProofBundleIndex {
        byte_len,
        envelope_digest,
        envelope,
        capsule,
    })
}
