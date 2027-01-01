use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::package_codec::{decode_archive_package, decode_export_package, encode_archive_package};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader, RecordError};
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use super::types::{
    checked_u64_add, u64_len, ArchiveEntry, ArchiveReceipt, CancellationState, DeletionMarker,
    EntryState, ExportReceipt, ExportRecord, HostedArchiveError, HostedArchiveService,
    IntakeRecord,
};
use super::{
    MAX_EXPORT_AGGREGATE_BYTES, MAX_EXPORT_OBJECTS, MAX_SELECTED_PROOFS_PER_EXPORT,
    STATE_SNAPSHOT_DECODE_COUNT, STATE_SNAPSHOT_TAG, STATE_SNAPSHOT_V2_TAG,
};

pub(super) fn snapshot_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    resource: &'static str,
) -> Result<usize, HostedArchiveError> {
    let count =
        usize::try_from(reader.n()?).map_err(|_| HostedArchiveError::ResourceLimit(resource))?;
    if count > maximum {
        return Err(HostedArchiveError::ResourceLimit(resource));
    }
    Ok(count)
}

pub(super) fn snapshot_request_id(reader: &mut Reader<'_>) -> Result<Vec<u8>, HostedArchiveError> {
    let bytes = reader
        .b_max(crate::hosted_scope::MAX_HOSTED_REQUEST_ID_BYTES)?
        .bytes;
    if bytes.is_empty() {
        return Err(HostedArchiveError::MalformedInput("request identifier"));
    }
    Ok(bytes.to_vec())
}

pub(super) fn snapshot_encode_receipt(
    out: &mut Vec<u8>,
    receipt: &ArchiveReceipt,
) -> Result<(), RecordError> {
    put_b(out, &receipt.proof_id)?;
    put_b(out, &receipt.proof_digest)?;
    put_u64(out, receipt.inventory_revision);
    put_b(out, &receipt.package_digest)?;
    put_u64(out, receipt.expires_at_ms);
    Ok(())
}

pub(super) fn snapshot_decode_receipt(
    reader: &mut Reader<'_>,
) -> Result<ArchiveReceipt, HostedArchiveError> {
    Ok(ArchiveReceipt {
        proof_id: reader.k()?,
        proof_digest: reader.k()?,
        inventory_revision: reader.u64()?,
        package_digest: reader.k()?,
        expires_at_ms: reader.u64()?,
    })
}

#[doc(hidden)]
pub fn encode_state_snapshot(
    service: &HostedArchiveService,
) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(STATE_SNAPSHOT_V2_TAG);

    let entry_count: usize = service.entries.values().map(BTreeMap::len).sum();
    put_n(&mut out, entry_count)?;
    for (scope, scope_entries) in &service.entries {
        for (proof_id, entry) in scope_entries {
            scope.encode(&mut out)?;
            put_b(&mut out, proof_id)?;
            put_u64(
                &mut out,
                match entry.state {
                    EntryState::Pending => 1,
                    EntryState::Stored => 2,
                },
            );
            put_b(&mut out, &entry.input_digest)?;
            put_b(&mut out, &entry.package_digest)?;
            put_u64(&mut out, entry.package_len);
            put_u64(&mut out, entry.intake_time_ms);
            put_u64(&mut out, entry.expires_at_ms);
            snapshot_encode_receipt(&mut out, &entry.receipt)?;
        }
    }

    let export_count: usize = service.exports.values().map(BTreeMap::len).sum();
    put_n(&mut out, export_count)?;
    for (scope, scope_exports) in &service.exports {
        for (request_id, record) in scope_exports {
            scope.encode(&mut out)?;
            put_b(&mut out, request_id)?;
            put_b(&mut out, &record.input_digest)?;
            let receipt = &record.receipt;
            put_u64(&mut out, receipt.export_revision);
            put_n(&mut out, receipt.proof_ids.len())?;
            for proof_id in &receipt.proof_ids {
                put_b(&mut out, proof_id)?;
            }
            put_u64(&mut out, receipt.aggregate_bytes);
            put_u64(
                &mut out,
                u64::try_from(receipt.object_count)
                    .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?,
            );
            put_b(&mut out, &receipt.export_digest)?;
        }
    }

    let intake_count: usize = service.intakes.values().map(BTreeMap::len).sum();
    put_n(&mut out, intake_count)?;
    for (scope, scope_intakes) in &service.intakes {
        for (request_id, record) in scope_intakes {
            scope.encode(&mut out)?;
            put_b(&mut out, request_id)?;
            match record {
                IntakeRecord::Pending {
                    input_digest,
                    proof_id,
                } => {
                    put_u64(&mut out, 1);
                    put_b(&mut out, input_digest)?;
                    put_b(&mut out, proof_id)?;
                }
                IntakeRecord::Completed {
                    input_digest,
                    receipt,
                } => {
                    put_u64(&mut out, 2);
                    put_b(&mut out, input_digest)?;
                    snapshot_encode_receipt(&mut out, receipt)?;
                }
            }
        }
    }

    put_n(&mut out, service.cancellations.len())?;
    for (scope, cancellation) in &service.cancellations {
        scope.encode(&mut out)?;
        put_u64(&mut out, cancellation.cancelled_at_ms);
        put_u64(&mut out, cancellation.export_cutoff_ms);
    }

    put_n(&mut out, service.deletion_markers.len())?;
    for ((scope, proof_id), marker) in &service.deletion_markers {
        scope.encode(&mut out)?;
        put_b(&mut out, proof_id)?;
        put_u64(&mut out, marker.expires_at_ms);
        put_u64(&mut out, marker.deleted_at_ms);
    }

    put_n(&mut out, service.inventory_revisions.len())?;
    for (scope, revision) in &service.inventory_revisions {
        scope.encode(&mut out)?;
        put_u64(&mut out, *revision);
    }

    put_n(&mut out, service.mutation_counts.len())?;
    for (scope, count) in &service.mutation_counts {
        scope.encode(&mut out)?;
        put_u64(&mut out, *count);
    }

    put_n(&mut out, service.audit.len())?;
    for operation in &service.audit {
        if operation.is_empty() || operation.len() > 64 || !operation.is_ascii() {
            return Err(HostedArchiveError::MalformedInput("audit operation"));
        }
        put_b(&mut out, operation.as_bytes())?;
    }
    Ok(out)
}

#[doc(hidden)]
pub fn decode_state_snapshot(bytes: &[u8]) -> Result<HostedArchiveService, HostedArchiveError> {
    STATE_SNAPSHOT_DECODE_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    if bytes.starts_with(STATE_SNAPSHOT_V2_TAG) {
        decode_state_snapshot_v2(bytes)
    } else if bytes.starts_with(STATE_SNAPSHOT_TAG) {
        decode_state_snapshot_v1(bytes)
    } else {
        let mut reader = Reader::new(bytes);
        reader.tag(STATE_SNAPSHOT_V2_TAG)?;
        unreachable!("Reader::tag already rejected non-matching prefix")
    }
}

fn decode_state_snapshot_v2(bytes: &[u8]) -> Result<HostedArchiveService, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(STATE_SNAPSHOT_V2_TAG)?;
    let mut service = HostedArchiveService::new();

    let entry_count = snapshot_count(&mut reader, 65_536, "archive entries")?;
    for _ in 0..entry_count {
        let scope = HostedScope::decode(&mut reader)?;
        let proof_id = reader.k()?;
        let state = match reader.u64()? {
            1 => EntryState::Pending,
            2 => EntryState::Stored,
            _ => return Err(HostedArchiveError::MalformedInput("archive entry state")),
        };
        let input_digest = reader.k()?;
        let package_digest = reader.k()?;
        let package_len = reader.u64()?;
        let intake_time_ms = reader.u64()?;
        let expires_at_ms = reader.u64()?;
        if expires_at_ms < intake_time_ms {
            return Err(HostedArchiveError::MalformedInput(
                "archive retention ordering",
            ));
        }
        let receipt = snapshot_decode_receipt(&mut reader)?;
        if receipt.proof_id != proof_id
            || receipt.package_digest != package_digest
            || receipt.expires_at_ms != expires_at_ms
        {
            return Err(HostedArchiveError::MalformedInput(
                "archive receipt binding",
            ));
        }
        let is_pending = state == EntryState::Pending;
        if service
            .entries
            .entry(scope.clone())
            .or_default()
            .insert(
                proof_id,
                ArchiveEntry {
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms,
                    expires_at_ms,
                    receipt,
                    state,
                    closure_roots: OnceLock::new(),
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate archive entry",
            ));
        }
        if is_pending {
            service
                .pending_entries
                .entry(scope.clone())
                .or_default()
                .insert(proof_id);
        }
        service.index_entry(&scope, proof_id, expires_at_ms);
    }

    let export_count = snapshot_count(&mut reader, 65_536, "archive exports")?;
    for _ in 0..export_count {
        let scope = HostedScope::decode(&mut reader)?;
        let request_id = snapshot_request_id(&mut reader)?;
        let input_digest = reader.k()?;
        let export_revision = reader.u64()?;
        let proof_count = snapshot_count(
            &mut reader,
            MAX_SELECTED_PROOFS_PER_EXPORT,
            "selected proofs per export",
        )?;
        if proof_count == 0 {
            return Err(HostedArchiveError::ResourceLimit(
                "selected proofs per export",
            ));
        }
        let mut proof_ids = Vec::with_capacity(proof_count);
        for _ in 0..proof_count {
            proof_ids.push(reader.k()?);
        }
        let aggregate_bytes = reader.u64()?;
        if aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
            return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
        }
        let object_count = usize::try_from(reader.u64()?)
            .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
        if object_count > MAX_EXPORT_OBJECTS {
            return Err(HostedArchiveError::ResourceLimit("export object count"));
        }
        let export_digest = reader.k()?;
        let receipt = ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        };
        service.index_export(&scope, &request_id, &receipt.proof_ids);
        if service
            .exports
            .entry(scope)
            .or_default()
            .insert(
                request_id,
                ExportRecord {
                    input_digest,
                    receipt,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate export record",
            ));
        }
    }

    decode_state_snapshot_tail(&mut reader, &mut service)?;
    reader.finish()?;
    Ok(service)
}

fn decode_state_snapshot_v1(bytes: &[u8]) -> Result<HostedArchiveService, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(STATE_SNAPSHOT_TAG)?;
    let mut service = HostedArchiveService::new();

    let entry_count = snapshot_count(&mut reader, 65_536, "archive entries")?;
    for _ in 0..entry_count {
        let scope = HostedScope::decode(&mut reader)?;
        let proof_id = reader.k()?;
        let state = match reader.u64()? {
            1 => EntryState::Pending,
            2 => EntryState::Stored,
            _ => return Err(HostedArchiveError::MalformedInput("archive entry state")),
        };
        let input_digest = reader.k()?;
        let package = reader.b()?.bytes.to_vec();
        let proof = decode_archive_package(&package)?;
        if proof.scope != scope || proof.proof_id != proof_id {
            return Err(HostedArchiveError::MalformedInput("archive entry binding"));
        }
        let package_digest = sha384(&package);
        let receipt = ArchiveReceipt {
            proof_id,
            proof_digest: proof.proof_digest,
            inventory_revision: proof.inventory_revision,
            package_digest,
            expires_at_ms: proof.expires_at_ms,
        };
        if encode_archive_package(&proof)? != package {
            return Err(HostedArchiveError::MalformedInput(
                "archive package canonical form",
            ));
        }
        let encoded_receipt = snapshot_decode_receipt(&mut reader)?;
        if encoded_receipt != receipt {
            return Err(HostedArchiveError::MalformedInput(
                "archive receipt binding",
            ));
        }
        let is_pending = state == EntryState::Pending;
        if service
            .entries
            .entry(scope.clone())
            .or_default()
            .insert(
                proof_id,
                ArchiveEntry {
                    input_digest,
                    package_digest,
                    package_len: u64_len(package.len())?,
                    intake_time_ms: proof.intake_time_ms,
                    expires_at_ms: proof.expires_at_ms,
                    receipt,
                    state,
                    closure_roots: OnceLock::new(),
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate archive entry",
            ));
        }
        if is_pending {
            service
                .pending_entries
                .entry(scope.clone())
                .or_default()
                .insert(proof_id);
        }
        service.index_entry(&scope, proof_id, proof.expires_at_ms);
    }

    let export_count = snapshot_count(&mut reader, 65_536, "archive exports")?;
    for _ in 0..export_count {
        let scope = HostedScope::decode(&mut reader)?;
        let request_id = snapshot_request_id(&mut reader)?;
        let input_digest = reader.k()?;
        let export_revision = reader.u64()?;
        let proof_count = snapshot_count(
            &mut reader,
            MAX_SELECTED_PROOFS_PER_EXPORT,
            "selected proofs per export",
        )?;
        if proof_count == 0 {
            return Err(HostedArchiveError::ResourceLimit(
                "selected proofs per export",
            ));
        }
        let mut proof_ids = Vec::new();
        for _ in 0..proof_count {
            proof_ids.push(reader.k()?);
        }
        let aggregate_bytes = reader.u64()?;
        let object_count = usize::try_from(reader.u64()?)
            .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
        let export_digest = reader.k()?;
        let package = reader.b()?.bytes.to_vec();
        let decoded = decode_export_package(&package)?;
        if decoded.export_revision != export_revision
            || decoded.proof_ids != proof_ids
            || sha384(&package) != export_digest
        {
            return Err(HostedArchiveError::MalformedInput("export package binding"));
        }
        let mut computed_aggregate = 0_u64;
        let mut computed_objects = 0_usize;
        for proof in &decoded.proof_sets {
            if proof.scope != scope {
                return Err(HostedArchiveError::MalformedInput("export scope binding"));
            }
            computed_objects = computed_objects
                .checked_add(proof.objects.len())
                .ok_or(HostedArchiveError::ResourceLimit("export object count"))?;
            for object in &proof.objects {
                computed_aggregate = checked_u64_add(
                    computed_aggregate,
                    u64_len(object.bytes.len())?,
                    "export aggregate bytes",
                )?;
            }
        }
        if computed_aggregate != aggregate_bytes || computed_objects != object_count {
            return Err(HostedArchiveError::MalformedInput("export inventory"));
        }
        let receipt = ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        };
        service
            .legacy_v1_exports
            .insert((scope.clone(), export_digest), package);
        service.index_export(&scope, &request_id, &receipt.proof_ids);
        if service
            .exports
            .entry(scope)
            .or_default()
            .insert(
                request_id,
                ExportRecord {
                    input_digest,
                    receipt,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate export record",
            ));
        }
    }

    decode_state_snapshot_tail(&mut reader, &mut service)?;
    reader.finish()?;
    Ok(service)
}

fn decode_state_snapshot_tail(
    reader: &mut Reader<'_>,
    service: &mut HostedArchiveService,
) -> Result<(), HostedArchiveError> {
    let intake_count = snapshot_count(reader, 65_536, "archive intake records")?;
    for _ in 0..intake_count {
        let scope = HostedScope::decode(reader)?;
        let request_id = snapshot_request_id(reader)?;
        let status = reader.u64()?;
        let input_digest = reader.k()?;
        let record = match status {
            1 => {
                let proof_id = reader.k()?;
                let Some(entry) = service
                    .entries
                    .get(&scope)
                    .and_then(|entries| entries.get(&proof_id))
                else {
                    return Err(HostedArchiveError::MalformedInput("pending intake subject"));
                };
                if entry.input_digest != input_digest || entry.state != EntryState::Pending {
                    return Err(HostedArchiveError::MalformedInput("pending intake binding"));
                }
                IntakeRecord::Pending {
                    input_digest,
                    proof_id,
                }
            }
            2 => {
                let receipt = snapshot_decode_receipt(reader)?;
                let proof_id = receipt.proof_id;
                if let Some(entry) = service
                    .entries
                    .get(&scope)
                    .and_then(|entries| entries.get(&proof_id))
                    && (entry.input_digest != input_digest
                        || entry.state != EntryState::Stored
                        || entry.receipt != receipt)
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "completed intake binding",
                    ));
                }
                IntakeRecord::Completed {
                    input_digest,
                    receipt,
                }
            }
            _ => return Err(HostedArchiveError::MalformedInput("intake record state")),
        };
        let pending_proof_id = match &record {
            IntakeRecord::Pending { proof_id, .. } => Some(*proof_id),
            IntakeRecord::Completed { .. } => None,
        };
        if let Some(proof_id) = pending_proof_id {
            service
                .pending_intakes
                .entry((scope.clone(), proof_id))
                .or_default()
                .insert(request_id.clone());
        }
        if service
            .intakes
            .entry(scope)
            .or_default()
            .insert(request_id, record)
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate intake record",
            ));
        }
    }

    let cancellation_count = snapshot_count(reader, 65_536, "cancellation records")?;
    for _ in 0..cancellation_count {
        let scope = HostedScope::decode(reader)?;
        let cancelled_at_ms = reader.u64()?;
        let export_cutoff_ms = reader.u64()?;
        if export_cutoff_ms < cancelled_at_ms {
            return Err(HostedArchiveError::MalformedInput("cancellation ordering"));
        }
        if service
            .cancellations
            .insert(
                scope,
                CancellationState {
                    cancelled_at_ms,
                    export_cutoff_ms,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput("duplicate cancellation"));
        }
    }

    let marker_count = snapshot_count(reader, 65_536, "deletion markers")?;
    for _ in 0..marker_count {
        let scope = HostedScope::decode(reader)?;
        let proof_id = reader.k()?;
        let expires_at_ms = reader.u64()?;
        let deleted_at_ms = reader.u64()?;
        if deleted_at_ms <= expires_at_ms {
            return Err(HostedArchiveError::MalformedInput(
                "deletion marker ordering",
            ));
        }
        if service
            .entries
            .get(&scope)
            .is_some_and(|entries| entries.contains_key(&proof_id))
        {
            return Err(HostedArchiveError::MalformedInput(
                "deletion marker resurrection",
            ));
        }
        if service
            .deletion_markers
            .insert(
                (scope, proof_id),
                DeletionMarker {
                    expires_at_ms,
                    deleted_at_ms,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate deletion marker",
            ));
        }
    }

    let revision_count = snapshot_count(reader, 65_536, "inventory revisions")?;
    for _ in 0..revision_count {
        let scope = HostedScope::decode(reader)?;
        let revision = reader.u64()?;
        if revision == 0
            || service
                .inventory_revisions
                .insert(scope, revision)
                .is_some()
        {
            return Err(HostedArchiveError::MalformedInput("inventory revision"));
        }
    }

    let mutation_count = snapshot_count(reader, 65_536, "mutation counts")?;
    for _ in 0..mutation_count {
        let scope = HostedScope::decode(reader)?;
        let count = reader.u64()?;
        if service.mutation_counts.insert(scope, count).is_some() {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate mutation count",
            ));
        }
    }

    let audit_count = snapshot_count(reader, 65_536, "audit operations")?;
    for _ in 0..audit_count {
        let operation_bytes = reader.b_max(64)?.bytes;
        if operation_bytes.is_empty() || !operation_bytes.is_ascii() {
            return Err(HostedArchiveError::MalformedInput("audit operation"));
        }
        let operation = std::str::from_utf8(operation_bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("audit operation"))?
            .to_owned();
        service.audit.push(operation);
    }

    for (scope, scope_entries) in &service.entries {
        let Some(revision) = service.inventory_revisions.get(scope) else {
            return Err(HostedArchiveError::MalformedInput(
                "entry inventory revision",
            ));
        };
        for (proof_id, entry) in scope_entries {
            if entry.receipt.inventory_revision == 0 || entry.receipt.inventory_revision > *revision
            {
                return Err(HostedArchiveError::MalformedInput(
                    "entry inventory revision",
                ));
            }
            if *proof_id != entry.receipt.proof_id {
                return Err(HostedArchiveError::MalformedInput("entry proof binding"));
            }
        }
    }
    for (scope, scope_exports) in &service.exports {
        let Some(revision) = service.inventory_revisions.get(scope) else {
            return Err(HostedArchiveError::MalformedInput(
                "export inventory revision",
            ));
        };
        for record in scope_exports.values() {
            if record.receipt.export_revision == 0 || record.receipt.export_revision > *revision {
                return Err(HostedArchiveError::MalformedInput(
                    "export inventory revision",
                ));
            }
        }
    }

    for (scope, scope_intakes) in &service.intakes {
        let scope_entries = service.entries.get(scope);
        for record in scope_intakes.values() {
            if let IntakeRecord::Completed { receipt, .. } = record {
                let has_entry =
                    scope_entries.is_some_and(|entries| entries.contains_key(&receipt.proof_id));
                let has_marker = service
                    .deletion_markers
                    .contains_key(&(scope.clone(), receipt.proof_id));
                if !has_entry && !has_marker {
                    return Err(HostedArchiveError::MalformedInput(
                        "completed intake subject",
                    ));
                }
            }
        }
    }
    Ok(())
}
