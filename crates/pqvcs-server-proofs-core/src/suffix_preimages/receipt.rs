use crate::proof_preimage::{
    DependencyCensus, PreimageForm, PreimageItem, ProofPreimageDictionary,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, Reader};
use pqvcs_server_identity::authority_event::Body;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_ops_core::envelope_v2;

use super::codec::{
    auth_context, authorize_occurrence, decode_policy, encode_package_list, envelope_hash_kind,
    exactly_one, hash, policy_state, record_kind, wire_kind,
};
use super::types::{err, HistoryError, HistoryErrorKind, HistoryInput, ReplayState, SuffixRow};

pub(super) fn unsigned_sidecar(header: &[u8]) -> &[u8] {
    header
        .len()
        .checked_sub(52)
        .and_then(|end| header.get(..end))
        .unwrap_or(&[])
}

#[doc(hidden)]
pub fn validate_sidecar_shape<'a>(
    row: &SuffixRow,
    payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &'a ProofPreimageDictionary,
    _state: &ReplayState,
    input: &HistoryInput<'_>,
) -> Result<&'a PreimageItem, HistoryError> {
    let seq = row.seq;
    let item = exactly_one(
        dictionary,
        seq,
        PreimageForm::JournalSidecar,
        "preimage.journal-sidecar",
    )?;
    if item.payload != payload {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "journal-sidecar.payload",
            Some(seq),
        ));
    }
    let commitment = if let Body::RootActivated(body) = &row.event.body {
        let old =
            pqvcs_server_identity::root_transition::root_package_bytes(&body.old_root_package)
                .map_err(|_| {
                    err(
                        HistoryErrorKind::InvalidValue,
                        "root-activation.old-package",
                        Some(seq),
                    )
                })?;
        let new =
            pqvcs_server_identity::root_transition::root_package_bytes(&body.new_root_package)
                .map_err(|_| {
                    err(
                        HistoryErrorKind::InvalidValue,
                        "root-activation.new-package",
                        Some(seq),
                    )
                })?;
        pqvcs_server_identity::root_transition::package_list_bytes(&old, &new)
    } else {
        encode_package_list(&item.packages)
    };
    let digest = hash(
        input.hasher,
        HashAlg::Sha384,
        &commitment,
        "journal-sidecar.auth",
        Some(seq),
    )?;
    if digest != auth_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "journal-sidecar.authDigest",
            Some(seq),
        ));
    }
    Ok(item)
}

#[doc(hidden)]
pub fn validate_sidecar(
    row: &SuffixRow,
    payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    let item = validate_sidecar_shape(row, payload, auth_digest, dictionary, state, input)?;
    let policy = state
        .policies
        .get(&None)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?;
    let context = auth_context(row, None, payload, policy, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;
    census.journal_sidecars.insert(item.key());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_domain_policy(
    row: &SuffixRow,
    journal: [u8; 16],
    policy_payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &ProofPreimageDictionary,
    state: &mut ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if journal != state.journal {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "policy.journal",
            Some(seq),
        ));
    }
    let item = validate_sidecar_shape(row, policy_payload, auth_digest, dictionary, state, input)?;
    let old = state
        .policies
        .get(&None)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?
        .clone();
    let context = auth_context(row, None, policy_payload, &old, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;
    let next = decode_policy(policy_payload, input.profiles, Some(seq))?;
    next.check_successor(&old.decoded, &old.digest)
        .map_err(|e| {
            HistoryError::new(
                record_kind(e.kind),
                "policy/v1.successor",
                e.offset,
                Some(seq),
            )
        })?;
    let next_state = policy_state(
        policy_payload.to_vec(),
        input.profiles,
        input.hasher,
        state.native,
        Some(seq),
    )?;
    state.policies.insert(None, next_state);
    census.journal_sidecars.insert(item.key());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn validate_receipt(
    row: &SuffixRow,
    land_seq: u64,
    receipt_envelope: &[u8],
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
    manifest_seq: u64,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if land_seq.checked_add(1) != Some(seq) {
        return Err(err(
            HistoryErrorKind::MonotonicityViolation,
            "issuance-seal.landSeq",
            Some(seq),
        ));
    }
    if receipt_envelope.is_empty() {
        return Err(err(
            HistoryErrorKind::InvalidValue,
            "issuance-seal.receiptEnvelope",
            Some(seq),
        ));
    }
    if manifest_seq.checked_add(1) != Some(seq) {
        let item = exactly_one(
            dictionary,
            seq,
            PreimageForm::NonTargetReceipt,
            "preimage.non-target-receipt",
        )?;
        let role1 = item
            .packages
            .iter()
            .filter(|package| package.role == Role::OriginalSubject)
            .count();
        if role1 != 1 {
            return Err(err(
                HistoryErrorKind::InvalidValue,
                "non-target-receipt.role1",
                Some(seq),
            ));
        }
        let primary = item
            .packages
            .iter()
            .find(|package| package.role == Role::OriginalSubject)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "non-target-receipt.role1",
                    Some(seq),
                )
            })?;
        let payload_hash = hash(
            input.hasher,
            state.native,
            &item.payload,
            "receipt.payload",
            Some(seq),
        )?;
        let signature_hash = hash(
            input.hasher,
            state.native,
            &primary.sig,
            "receipt.signature",
            Some(seq),
        )?;
        let envelope = envelope_v2::decode(receipt_envelope, envelope_hash_kind(state.native))
            .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        if envelope.entry_id != payload_hash
            || envelope.signature_hash != signature_hash
            || item.subject.alg != state.native
            || item.subject.digest != payload_hash
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "non-target-receipt.envelope",
                Some(seq),
            ));
        }
        let prefix = input
            .authorization
            .receipt_prefix(&state.domain, &state.journal, land_seq)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "non-target-receipt.prefix",
                    Some(seq),
                )
            })?;
        let land = envelope_v2::decode(&prefix.land_envelope, envelope_hash_kind(state.native))
            .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        let land_hash = hash(
            input.hasher,
            state.native,
            &prefix.land_envelope,
            "receipt.land",
            Some(seq),
        )?;
        let Body::Projection(pb) = &prefix.land_event.body else {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "receipt.land",
                Some(seq),
            ));
        };
        if prefix.land_event.domain != state.domain
            || pb.journal_log != state.journal
            || pb.envelope_digest != land_hash
            || pb.candidate != land.entry_id
            || pb.repo != land.repo
            || prefix.land_event.seq != land_seq
            || prefix.prefix_root.len() != state.native.width()
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "receipt.land",
                Some(seq),
            ));
        }
        let repo_log = state.bindings.get(&land.repo).ok_or_else(|| {
            err(
                HistoryErrorKind::Incomplete,
                "receipt.repo-binding",
                Some(seq),
            )
        })?;
        let receipt = pqvcs_server_ops_core::land_receipt::decode(
            &item.payload,
            input.profiles,
            &pqvcs_server_ops_core::land_receipt::ReceiptPin {
                domain: state.domain,
                journal_log: state.journal,
                repo: land.repo,
                repo_log: *repo_log,
            },
        )
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        crate::issuance_seal::check_seal(&crate::issuance_seal::SealCheck {
            land_event: &prefix.land_event,
            land_envelope: &land,
            land_hash: &land_hash,
            seal: Some(&row.event),
            receipt: &receipt,
            native: envelope_hash_kind(state.native),
            receipt_payload_hash: &payload_hash,
            receipt_signature_hash: &signature_hash,
            prefix_root: &prefix.prefix_root,
        })
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        let policy = state
            .policies
            .get(&None)
            .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?;
        let context = auth_context(row, None, &item.payload, policy, &state.journal);
        authorize_occurrence(row, item, dictionary, input, &context)?;
        census.non_target_receipts.insert(item.key());
    }
    Ok(())
}

#[doc(hidden)]
pub fn install_bound_repo_policy(
    binding_payload: &[u8],
    row: &SuffixRow,
    state: &mut ReplayState,
    _input: &HistoryInput<'_>,
) -> Result<(), HistoryError> {
    use pqvcs_server_identity::repo_binding::{Ctx, Expect, HashAlgorithm, PayloadId, RepoBinding};
    let seq = Some(row.seq);
    // Read only the routing fields; the pinned decoder validates the full record.
    let mut reader = Reader::new(binding_payload);
    let routing = (|| -> Result<_, pqvcs_server_foundation::rec_codec::RecordError> {
        reader.tag(pqvcs_server_identity::repo_binding::TAG)?;
        reader.b_exact(16)?;
        reader.b_exact(16)?;
        let repo: [u8; 16] = reader.b_exact(16)?.bytes.try_into().map_err(|_| {
            pqvcs_server_foundation::rec_codec::RecordError::new(
                pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                0,
            )
        })?;
        let log: [u8; 16] = reader.b_exact(16)?.bytes.try_into().map_err(|_| {
            pqvcs_server_foundation::rec_codec::RecordError::new(
                pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                0,
            )
        })?;
        Ok((repo, log))
    })()
    .map_err(|e| HistoryError::new(record_kind(e.kind), "repo-binding.ctx", e.offset, seq))?;
    let (repo, target_log) = routing;
    let expect = Expect {
        ctx: Ctx {
            domain: state.domain,
            journal: state.journal,
            repo,
            target_log,
            policy_epoch: state.genesis_policy.decoded.epoch,
        },
        genesis_template: PayloadId {
            algorithm: match state.native {
                HashAlg::Sha384 => HashAlgorithm::Sha384,
                HashAlg::Sha512 => HashAlgorithm::Sha512,
            },
            digest: state.genesis_policy.digest.clone(),
        },
        genesis_region: state.genesis_region.clone(),
        repo_already_bound: state.bindings.contains_key(&repo),
        target_log_already_bound: state.bindings.values().any(|log| *log == target_log),
    };
    RepoBinding::decode(binding_payload, &expect).map_err(|e| {
        use pqvcs_server_identity::repo_binding::ErrorLabel as K;
        let kind = match e.label {
            K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
            K::Truncated => HistoryErrorKind::Truncated,
            K::TrailingBytes => HistoryErrorKind::TrailingBytes,
            K::Malformed => HistoryErrorKind::Malformed,
            K::NotEnabled => HistoryErrorKind::NotEnabled,
            _ => HistoryErrorKind::InvalidValue,
        };
        HistoryError::new(kind, e.field, e.offset, seq)
    })?;
    if repo == [0; 16] || state.policies.contains_key(&Some(repo)) {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "repo-binding.repo",
            seq,
        ));
    }
    // Inheritance retains the exact epoch-zero template bytes and digest.
    // The binding, rather than a synthesized policy payload, supplies the scope.
    state
        .policies
        .insert(Some(repo), state.genesis_policy.clone());
    state.bindings.insert(repo, target_log);
    Ok(())
}
