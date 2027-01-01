//! Multi-timestamp verified evaluation with borrowed object lookup.

use crate::change_proof::{
    bool_field, check_protected_v2_witness_time, evaluate_decoded_with_object_lookup, refusal,
    uint_field, ObjectLookup, PccRefusal, ProofEnvelope, ProofVerdict, ProofVersion, RecordKind,
    RefusalCode, W_EXPIRY, W_NOT_BEFORE, W_PRESENT,
};
use crate::change_proof_verify::{
    prepare_envelope_cryptography, verify_deferred_witness_only, DeferredWitnessSignature,
    PreparedEnvelopeSignatures, ProofTrustAnchors, SignatureVerificationRequest,
};

fn check_warrant_window_at(
    envelope: &ProofEnvelope,
    evaluation_time: u64,
) -> Result<(), PccRefusal> {
    if !bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")? {
        return Ok(());
    }
    let not_before = uint_field(
        envelope,
        RecordKind::Warrant,
        W_NOT_BEFORE,
        "warrant.notBefore",
    )?;
    let expiry = uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry")?;
    if evaluation_time < not_before {
        return Err(refusal(RefusalCode::AcwNotYetValid, "warrant.notBefore"));
    }
    if evaluation_time > expiry {
        return Err(refusal(RefusalCode::AcwExpired, "warrant.expiry"));
    }
    Ok(())
}

fn check_delegation_window(
    prepared: &PreparedEnvelopeSignatures<'_>,
    evaluation_time: u64,
) -> Result<(), PccRefusal> {
    if let PreparedEnvelopeSignatures::Warranted {
        delegation_not_before,
        delegation_expiry,
        ..
    } = prepared
        && (*delegation_not_before > *delegation_expiry
            || evaluation_time < *delegation_not_before
            || evaluation_time > *delegation_expiry)
    {
        return Err(refusal(
            RefusalCode::AcwDelegationRejected,
            "authorization.delegationBytes",
        ));
    }
    Ok(())
}

fn check_additional_evaluation_time(
    envelope: &ProofEnvelope,
    caller_time: u64,
    prepared: &PreparedEnvelopeSignatures<'_>,
) -> Result<(), PccRefusal> {
    check_warrant_window_at(envelope, caller_time)?;
    check_protected_v2_witness_time(envelope, caller_time)?;
    check_delegation_window(prepared, caller_time)
}

/// Evaluates an already-decoded canonical envelope with borrowed object lookup
/// and trust-anchored cryptographic signature verification, executing
/// `trust_anchors.verify_signatures_batch` once while validating time-dependent
/// warrant, V2 witness intake reconciliation, and delegation windows at both
/// `evaluation_time` and optional `additional_evaluation_time`.
///
/// Exact refusal precedence is preserved: witness signature refusals, envelope
/// signature refusals, and `evaluation_time` refusals all take precedence over
/// `additional_evaluation_time` refusals.
pub fn evaluate_decoded_verified_with_object_lookup_and_times(
    envelope: &ProofEnvelope,
    evaluation_time: u64,
    additional_evaluation_time: Option<u64>,
    objects: &dyn ObjectLookup,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let deferred_witness_cell = std::sync::Mutex::new(Vec::<DeferredWitnessSignature>::new());
    let verdict = match envelope.version {
        ProofVersion::V1 => evaluate_decoded_with_object_lookup(
            envelope,
            Some(evaluation_time),
            Some(objects),
            None,
        ),
        ProofVersion::V2 => {
            let Some(witness_anchors) = trust_anchors.witness_anchors() else {
                return ProofVerdict::Refused(refusal(
                    RefusalCode::PccWitnessMismatch,
                    "publication.evidenceDescriptor.trustAnchors",
                ));
            };
            let collect_cb = |error: crate::protected_proof::ProtectedEvidenceError,
                              alg: &[u8],
                              pk: &[u8],
                              payload: &[u8],
                              sig: &[u8]| {
                let mut guard = match deferred_witness_cell.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.push(DeferredWitnessSignature {
                    error,
                    algorithm: alg.to_vec(),
                    public_key: pk.to_vec(),
                    payload: payload.to_vec(),
                    signature: sig.to_vec(),
                });
            };
            let witness_verifiers =
                crate::protected_proof::AwsLcWitnessVerifiers::new(witness_anchors)
                    .with_deferred_signature_collector(&collect_cb);
            let witness_context = witness_verifiers.context();
            evaluate_decoded_with_object_lookup(
                envelope,
                Some(evaluation_time),
                Some(objects),
                Some(&witness_context),
            )
        }
    };
    let deferred_witness = match deferred_witness_cell.into_inner() {
        Ok(vec) => vec,
        Err(poisoned) => poisoned.into_inner(),
    };

    if let ProofVerdict::Refused(error) = verdict {
        // Preserve exact precedence: any deferred witness signature collected
        // before `error` was reached would have failed first sequentially.
        if let Err(sig_error) = verify_deferred_witness_only(&deferred_witness, trust_anchors) {
            return ProofVerdict::Refused(sig_error);
        }
        return ProofVerdict::Refused(error);
    }

    let prepared = match prepare_envelope_cryptography(envelope, evaluation_time, trust_anchors) {
        Ok(prepared) => prepared,
        Err(env_error) => {
            if let Err(sig_error) = verify_deferred_witness_only(&deferred_witness, trust_anchors) {
                return ProofVerdict::Refused(sig_error);
            }
            return ProofVerdict::Refused(env_error);
        }
    };
    let mut requests = Vec::with_capacity(deferred_witness.len().saturating_add(3));
    let mut refusals = Vec::with_capacity(deferred_witness.len().saturating_add(3));
    // Witness signatures precede envelope signatures in refusal order.
    for entry in &deferred_witness {
        requests.push(SignatureVerificationRequest {
            algorithm: &entry.algorithm,
            public_key: &entry.public_key,
            payload: &entry.payload,
            signature: &entry.signature,
        });
        refusals.push(refusal(
            RefusalCode::PccWitnessMismatch,
            entry.error.field(),
        ));
    }
    prepared.push_requests_and_refusals(&mut requests, &mut refusals);
    let outcomes = trust_anchors.verify_signatures_batch(&requests);
    for (index, refusal_err) in refusals.into_iter().enumerate() {
        if !matches!(outcomes.get(index), Some(Ok(()))) {
            return ProofVerdict::Refused(refusal_err);
        }
    }

    if matches!(verdict, ProofVerdict::Accepted(_))
        && let Some(caller_time) = additional_evaluation_time
        && caller_time != evaluation_time
        && let Err(err) = check_additional_evaluation_time(envelope, caller_time, &prepared)
    {
        return ProofVerdict::Refused(err);
    }
    verdict
}
