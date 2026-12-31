use crate::projected_carrier::{self, CarrierRow, PrimarySlot};
use crate::proof_preimage::{
    ClosurePayload, DependencyCensus, NativeHasher, PreimageForm, PreimageItem,
    ProofPreimageDictionary,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, Reader, TypedId};
use pqvcs_server_identity::authority_event::{EventType, ProjectionBody};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_ops_core::envelope_v2::{self, EnvelopeV2};

use super::codec::{
    auth_context, authorize_occurrence, current_policy, decode_policy, encode_id_list,
    envelope_hash_kind, evidence_preimage, exactly_one, hash, items_at, policy_state,
    preimage_kind, record_kind, subject_tag, wire_kind,
};
use super::types::{err, HistoryError, HistoryErrorKind, HistoryInput, ReplayState, SuffixRow};

#[doc(hidden)]
pub fn check_primary_slot(
    row_spec: &CarrierRow,
    item: &PreimageItem,
    envelope: &EnvelopeV2,
    pb: &ProjectionBody,
    hasher: &dyn NativeHasher,
    native: HashAlg,
    seq: u64,
) -> Result<(), HistoryError> {
    let generated = pb.actor.iter().all(|byte| *byte == 0);
    let role1 = item
        .packages
        .iter()
        .filter(|package| package.role == Role::OriginalSubject)
        .count();
    let role9 = item
        .packages
        .iter()
        .filter(|package| package.role == Role::ScopedArtifactPromotion)
        .count();
    let bad = match row_spec.slot {
        PrimarySlot::Generated => {
            !generated || !item.packages.is_empty() || !envelope.signature_hash.is_empty()
        }
        PrimarySlot::Role1Signer => generated || role1 != 1 || envelope.signature_hash.is_empty(),
        PrimarySlot::Role1PlusRole9 => {
            generated || role1 != 1 || role9 != 1 || envelope.signature_hash.is_empty()
        }
    };
    if bad {
        return Err(err(
            HistoryErrorKind::InvalidValue,
            "projection.primary-slot",
            Some(seq),
        ));
    }
    if row_spec.slot != PrimarySlot::Generated {
        let primary = item
            .packages
            .iter()
            .find(|package| package.role == Role::OriginalSubject)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "projection.primary-slot",
                    Some(seq),
                )
            })?;
        if primary.signer.as_bytes() != &pb.actor {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.primary-signer",
                Some(seq),
            ));
        }
        if hash(
            hasher,
            native,
            &primary.sig,
            "projection.signatureHash",
            Some(seq),
        )? != envelope.signature_hash
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.signatureHash",
                Some(seq),
            ));
        }
        if row_spec.slot == PrimarySlot::Role1PlusRole9
            && item.packages.iter().any(|package| {
                package.role == Role::ScopedArtifactPromotion && package.signer != primary.signer
            })
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.promotion-signer",
                Some(seq),
            ));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn check_projection_evidence(
    spec: &CarrierRow,
    item: &PreimageItem,
    dictionary: &ProofPreimageDictionary,
    native: HashAlg,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = item.seq;
    let minimum = spec
        .evidence
        .iter()
        .filter(|role| !role.conditional())
        .count();
    if item.evidence.len() < minimum {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "projection.required-evidence",
            Some(seq),
        ));
    }
    let mut required = Vec::new();
    let decoded = (|| -> Result<(), pqvcs_server_foundation::rec_codec::RecordError> {
        if spec.tag == pqvcs_server_ops_core::review_verdict::TAG {
            required.push(
                pqvcs_server_ops_core::review_verdict::ReviewVerdict::decode(&item.payload)?
                    .candidate,
            );
        } else if spec.tag == pqvcs_server_ops_core::hold_approval::TAG {
            required.push(
                pqvcs_server_ops_core::hold_approval::HoldApproval::decode(&item.payload)?.subject,
            );
        } else if spec.tag == pqvcs_server_ops_core::policy_receipt::TAG {
            let receipt =
                pqvcs_server_ops_core::policy_receipt::PolicyReceipt::decode(&item.payload)?;
            required.push(receipt.candidate);
            if !receipt.decision.hold_subject.is_empty() {
                required.push(TypedId {
                    alg: native,
                    digest: receipt.decision.hold_subject,
                });
            }
            required.extend(receipt.decision.used_votes);
        } else if spec.tag == pqvcs_server_ops_core::release_manifest::TAG {
            required.extend(
                pqvcs_server_ops_core::release_manifest::ReleaseManifest::decode(&item.payload)?
                    .evidence,
            );
        }
        Ok(())
    })();
    decoded.map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "projection.evidence-subject",
            e.offset,
            Some(seq),
        )
    })?;
    for id in required {
        if item.evidence.binary_search(&id).is_err() {
            return Err(err(
                HistoryErrorKind::Incomplete,
                "projection.required-evidence",
                Some(seq),
            ));
        }
        let occurrences = items_at(dictionary, seq, PreimageForm::Evidence);
        let at = occurrences
            .binary_search_by(|e| e.subject.cmp(&id))
            .map_err(|_| {
                err(
                    HistoryErrorKind::Incomplete,
                    "projection.required-evidence",
                    Some(seq),
                )
            })?;
        let evidence = occurrences.get(at).ok_or_else(|| {
            err(
                HistoryErrorKind::Incomplete,
                "projection.required-evidence",
                Some(seq),
            )
        })?;
        census.evidence.insert(evidence.key());
    }
    Ok(())
}

fn decode_time_material(bytes: &[u8], seq: u64) -> Result<(u64, u64, u64, TypedId), HistoryError> {
    let mut reader = Reader::new(bytes);
    let previous_ms = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.prevMs",
            e.offset,
            Some(seq),
        )
    })?;
    let close_ms = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.closeMs",
            e.offset,
            Some(seq),
        )
    })?;
    let epoch = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.policyEpoch",
            e.offset,
            Some(seq),
        )
    })?;
    let policy = reader.id().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.policy",
            e.offset,
            Some(seq),
        )
    })?;
    reader.finish().map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::TrailingBytes,
            "closure.timeMaterial",
            e.offset,
            Some(seq),
        )
    })?;
    if close_ms < previous_ms {
        return Err(err(
            HistoryErrorKind::MonotonicityViolation,
            "closure.timeMaterial.closeMs",
            Some(seq),
        ));
    }
    Ok((previous_ms, close_ms, epoch, policy))
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn validate_projection(
    row: &SuffixRow,
    pb: &ProjectionBody,
    dictionary: &ProofPreimageDictionary,
    state: &mut ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if pb.journal_log != state.journal {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.journalLog",
            Some(seq),
        ));
    }
    if state.identity_size != pb.identity_size || state.identity_root != pb.identity_root {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.identity-position",
            Some(seq),
        ));
    }
    if row.event.event_type == EventType::IdentityCommitted && pb.repo_index != state.identity_size
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.identity-index",
            Some(seq),
        ));
    }
    let item = exactly_one(
        dictionary,
        seq,
        PreimageForm::ProjectedEntry,
        "preimage.projected-entry",
    )?;
    let closure_item = exactly_one(
        dictionary,
        seq,
        PreimageForm::PbClosure,
        "preimage.pb-closure",
    )?;

    let payload_digest = hash(
        input.hasher,
        state.native,
        &item.payload,
        "preimage.subject",
        Some(seq),
    )?;
    if item.subject.alg != state.native
        || item.subject.digest != payload_digest
        || item.subject.digest != pb.candidate
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.candidate",
            Some(seq),
        ));
    }
    let envelope_digest = hash(
        input.hasher,
        state.native,
        &item.envelope,
        "preimage.envelope",
        Some(seq),
    )?;
    if item.envelope.is_empty() || envelope_digest != pb.envelope_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.envelopeDigest",
            Some(seq),
        ));
    }
    let envelope = envelope_v2::decode(&item.envelope, envelope_hash_kind(state.native))
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;

    let row_spec = projected_carrier::dispatch(row.event.event_type, subject_tag(&item.payload))
        .map_err(|_| {
            err(
                HistoryErrorKind::InvalidValue,
                "projection.subject-tag",
                Some(seq),
            )
        })?;
    check_primary_slot(
        row_spec,
        item,
        &envelope,
        pb,
        input.hasher,
        state.native,
        seq,
    )?;
    check_projection_evidence(row_spec, item, dictionary, state.native, census)?;
    if (pb.expected_head == pb.new_head) == row_spec.moves_main {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.head-movement",
            Some(seq),
        ));
    }
    if (row_spec.carrier == projected_carrier::CarrierKind::Identity) != (pb.repo == [0; 16]) {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.repo-scope",
            Some(seq),
        ));
    }
    if row_spec.carrier != projected_carrier::CarrierKind::Identity
        && !state.bindings.contains_key(&pb.repo)
    {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "projection.repo-binding",
            Some(seq),
        ));
    }
    if envelope.index != pb.repo_index
        || envelope.seq != seq
        || envelope.domain != row.event.domain
        || envelope.journal != state.journal
        || envelope.repo != pb.repo
        || envelope.entry_id != payload_digest
        || envelope.server_time_ms != pb.stamp
        || envelope.identity_size != pb.identity_size
        || envelope.identity_root != pb.identity_root
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.envelope-position",
            Some(seq),
        ));
    }

    let closure = ClosurePayload::decode(&closure_item.payload).map_err(|e| {
        HistoryError::new(
            preimage_kind(e.kind),
            "preimage.pb-closure",
            e.offset,
            Some(seq),
        )
    })?;
    let closure_subject = hash(
        input.hasher,
        state.native,
        &closure_item.payload,
        "preimage.pb-closure.subject",
        Some(seq),
    )?;
    if closure_item.subject.alg != state.native || closure_item.subject.digest != closure_subject {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "preimage.pb-closure.subject",
            Some(seq),
        ));
    }
    let decision_digest = hash(
        input.hasher,
        state.native,
        &closure.decision_tuple,
        "closure.decisionTuple",
        Some(seq),
    )?;
    let time_digest = hash(
        input.hasher,
        state.native,
        &closure.time_material,
        "closure.timeMaterial",
        Some(seq),
    )?;
    if decision_digest != pb.decision || envelope.time_ref != time_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.closure-reference",
            Some(seq),
        ));
    }

    let policy = current_policy(state, pb.repo, seq)?.clone();
    if pb.policy != policy.digest || closure.policy_payload != policy.payload {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.old-policy",
            Some(seq),
        ));
    }
    let (_open_ms, close_ms, time_epoch, time_policy) =
        decode_time_material(&closure.time_material, seq)?;
    if time_epoch != policy.decoded.epoch
        || time_policy.alg != state.native
        || time_policy.digest != policy.digest
        || close_ms != pb.stamp
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "closure.time-policy",
            Some(seq),
        ));
    }
    let object_digest = hash(
        input.hasher,
        state.native,
        &encode_id_list(&closure.objects),
        "closure.objects",
        Some(seq),
    )?;
    if object_digest != pb.object_closure {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "closure.objects",
            Some(seq),
        ));
    }
    let evidence_digest = hash(
        input.hasher,
        state.native,
        &evidence_preimage(&item.evidence, &item.packages),
        "preimage.evidence-set",
        Some(seq),
    )?;
    if evidence_digest != pb.evidence_set
        || envelope.evidence_ref != evidence_digest
        || envelope.policy_ref != policy.digest
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "preimage.evidence-set",
            Some(seq),
        ));
    }

    let context = auth_context(row, Some(&pb.repo), &item.payload, &policy, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;

    if row.event.event_type == EventType::PolicyCommitted {
        let next = decode_policy(&item.payload, input.profiles, Some(seq))?;
        let mut prior = policy.decoded.clone();
        if prior.repo.is_none() && state.bindings.contains_key(&pb.repo) {
            prior.repo = Some(pb.repo);
        }
        next.check_successor(&prior, &policy.digest).map_err(|e| {
            HistoryError::new(
                record_kind(e.kind),
                "policy/v1.successor",
                e.offset,
                Some(seq),
            )
        })?;
        let next_state = policy_state(
            item.payload.clone(),
            input.profiles,
            input.hasher,
            state.native,
            Some(seq),
        )?;
        state.policies.insert(Some(pb.repo), next_state);
    }

    census.projected_entries.insert(item.key());
    census.closures.insert(closure_item.key());
    if row.event.event_type == EventType::ArtifactAccepted {
        census.statements.insert(item.subject.clone());
    }
    if row.event.event_type == EventType::IdentityCommitted {
        let next_size = state.identity_size.checked_add(1).ok_or_else(|| {
            err(
                HistoryErrorKind::MonotonicityViolation,
                "projection.identity-size",
                Some(seq),
            )
        })?;
        let (authenticated_size, authenticated_root) = input
            .authorization
            .advance_identity(
                &state.journal,
                seq,
                state.identity_size,
                &state.identity_root,
                &item.envelope,
            )
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::NotEnabled,
                    "projection.identity-append-proof",
                    Some(seq),
                )
            })?;
        if authenticated_size != next_size || authenticated_root.len() != state.native.width() {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.identity-append-state",
                Some(seq),
            ));
        }
        state.identity_size = authenticated_size;
        state.identity_root = authenticated_root;
    }
    Ok(())
}
