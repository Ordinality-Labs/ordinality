//! Direct borrowed archive package encoding without intermediate payload clones.

use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, RecordError, RecordErrorKind};
use pqvcs_wire::hosted_enrollment::EvidenceClass;

use super::package_codec::PreparedProofSetMetadata;
use super::types::{ArchiveObjectKind, HostedArchiveError, ProofSetInput};
use super::{ARCHIVE_PACKAGE_TAG, EXPORT_PACKAGE_TAG};

pub(super) fn encode_borrowed_object(
    out: &mut Vec<u8>,
    kind: ArchiveObjectKind,
    class: EvidenceClass,
    object_id: &[u8; 48],
    name: &str,
    bytes: &[u8],
) -> Result<(), RecordError> {
    put_u64(out, kind.code());
    put_u64(out, class.code());
    put_b(out, object_id)?;
    put_b(out, name.as_bytes())?;
    put_b(out, bytes)?;
    Ok(())
}

fn encoded_object_len(name_len: usize, bytes_len: usize) -> usize {
    // kind(8) + class(8) + object_id(4 + 48) + name(4 + name_len) + bytes(4 + bytes_len)
    8usize
        .saturating_add(8)
        .saturating_add(4)
        .saturating_add(48)
        .saturating_add(4)
        .saturating_add(name_len)
        .saturating_add(4)
        .saturating_add(bytes_len)
}

/// Directly encodes `&ProofSetInput` and computed retention metadata into a
/// pre-sized archive package buffer without cloning payloads into an
/// intermediate `ArchivedProofSet`.
pub(super) fn encode_archive_package_direct(
    input: &ProofSetInput,
    metadata: &PreparedProofSetMetadata,
    inventory_revision: u64,
) -> Result<Vec<u8>, HostedArchiveError> {
    let mut scope_bytes = Vec::with_capacity(256);
    input.scope.encode(&mut scope_bytes)?;

    let mut total_len = ARCHIVE_PACKAGE_TAG
        .len()
        .saturating_add(scope_bytes.len())
        .saturating_add(4)
        .saturating_add(input.target.len())
        .saturating_add(4 + 48) // proof_id
        .saturating_add(4 + 48) // proof_digest
        .saturating_add(8) // inventory_revision
        .saturating_add(8) // evaluation_time_ms.is_some()
        .saturating_add(8) // evaluation_time_ms.unwrap_or(0)
        .saturating_add(4) // object_roots count
        .saturating_add(8) // intake_time_ms
        .saturating_add(8) // expires_at_ms
        .saturating_add(4); // objects count
    for root in &input.object_roots {
        total_len = total_len.saturating_add(4).saturating_add(root.len());
    }
    total_len = total_len.saturating_add(encoded_object_len(
        input.proof_name.len(),
        input.proof_bytes.len(),
    ));
    for object in &input.objects {
        total_len =
            total_len.saturating_add(encoded_object_len(object.name.len(), object.bytes.len()));
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(ARCHIVE_PACKAGE_TAG);
    out.extend_from_slice(&scope_bytes);
    put_b(&mut out, &input.target)?;
    put_b(&mut out, &metadata.proof_id)?;
    put_b(&mut out, &metadata.proof_digest)?;
    put_u64(&mut out, inventory_revision);
    put_u64(&mut out, metadata.evaluation_time_ms.is_some() as u64);
    put_u64(&mut out, metadata.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len())?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes())?;
    }
    put_u64(&mut out, metadata.intake_time_ms);
    put_u64(&mut out, metadata.expires_at_ms);

    let total_objects = input
        .objects
        .len()
        .checked_add(1)
        .ok_or(HostedArchiveError::ResourceLimit("archive object count"))?;
    put_n(&mut out, total_objects)?;

    // `input.objects` is strictly ascending by name (validated by `validate_names_sorted`).
    // Insert the proof object at its exact lexicographic position to match
    // `objects.sort_by(|left, right| left.name.cmp(&right.name))`.
    let proof_insert_at = input
        .objects
        .partition_point(|object| object.name.as_str() < input.proof_name.as_str());
    for object in input.objects.iter().take(proof_insert_at) {
        encode_borrowed_object(
            &mut out,
            object.kind,
            object.class,
            &object.object_id,
            &object.name,
            &object.bytes,
        )?;
    }
    encode_borrowed_object(
        &mut out,
        ArchiveObjectKind::Proof,
        EvidenceClass::AcceptedProofBytes,
        &metadata.proof_id,
        &input.proof_name,
        &input.proof_bytes,
    )?;
    for object in input.objects.iter().skip(proof_insert_at) {
        encode_borrowed_object(
            &mut out,
            object.kind,
            object.class,
            &object.object_id,
            &object.name,
            &object.bytes,
        )?;
    }
    Ok(out)
}

/// Splices pre-validated archive `(prefix_slice, objects_slice)` pairs into a
/// single pre-sized export package buffer while streaming the SHA-384 export
/// digest in the same pass.
pub(super) fn encode_export_package_from_slices(
    revision: u64,
    slices: &[(&[u8], &[u8])],
) -> Result<(Vec<u8>, [u8; 48]), HostedArchiveError> {
    let count =
        u32::try_from(slices.len()).map_err(|_| RecordError::new(RecordErrorKind::Malformed, 0))?;
    let mut exact_len = EXPORT_PACKAGE_TAG
        .len()
        .checked_add(8)
        .and_then(|len| len.checked_add(4))
        .ok_or(HostedArchiveError::ResourceLimit("export aggregate bytes"))?;
    for &(prefix_slice, objects_slice) in slices {
        exact_len = exact_len
            .checked_add(prefix_slice.len())
            .and_then(|len| len.checked_add(objects_slice.len()))
            .ok_or(HostedArchiveError::ResourceLimit("export aggregate bytes"))?;
    }

    let mut out = Vec::with_capacity(exact_len);
    let mut ctx = digest::Context::new(&digest::SHA384);

    out.extend_from_slice(EXPORT_PACKAGE_TAG);
    ctx.update(EXPORT_PACKAGE_TAG);

    let revision_bytes = revision.to_be_bytes();
    out.extend_from_slice(&revision_bytes);
    ctx.update(&revision_bytes);

    let count_bytes = count.to_be_bytes();
    out.extend_from_slice(&count_bytes);
    ctx.update(&count_bytes);

    for &(prefix_slice, objects_slice) in slices {
        out.extend_from_slice(prefix_slice);
        ctx.update(prefix_slice);
        out.extend_from_slice(objects_slice);
        ctx.update(objects_slice);
    }

    let finished = ctx.finish();
    let mut export_digest = [0u8; 48];
    export_digest.copy_from_slice(finished.as_ref());
    Ok((out, export_digest))
}
