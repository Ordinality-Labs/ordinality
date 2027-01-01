use std::collections::BTreeMap;

use crate::change_proof::{
    bool_field, evaluate_decoded_with_witness, refusal, uint_field, ProofEnvelope, ProofVerdict,
    ProofVersion, RecordKind, RefusalCode, W_EXPIRY, W_NOT_BEFORE, W_PRESENT,
};

use super::{
    prepare_envelope_cryptography, verify_deferred_witness_only, DeferredWitnessSignature,
    PreparedEnvelopeSignatures, ProofTrustAnchors, SignatureVerificationRequest,
};

/// Evaluates an already-decoded canonical envelope at `primary_time`, running
/// digest verification, deferred witness verification, and ML-DSA-87 or
/// composite batch signature verification once, and then enforces warrant,
/// V2 witness intake reconciliation, and delegation time-window bounds for
/// every timestamp in `additional_times` in identical refusal precedence order.
pub fn evaluate_decoded_verified_with_objects_at_times(
    envelope: &ProofEnvelope,
    primary_time: u64,
    additional_times: &[u64],
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let deferred_witness_cell = std::sync::Mutex::new(Vec::<DeferredWitnessSignature>::new());
    let verdict = match envelope.version {
        ProofVersion::V1 => {
            evaluate_decoded_with_witness(envelope, Some(primary_time), Some(objects), None)
        }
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
            evaluate_decoded_with_witness(
                envelope,
                Some(primary_time),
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

    let prepared = match prepare_envelope_cryptography(envelope, primary_time, trust_anchors) {
        Ok(prepared) => prepared,
        Err(env_error) => {
            if let Err(sig_error) = verify_deferred_witness_only(&deferred_witness, trust_anchors) {
                return ProofVerdict::Refused(sig_error);
            }
            return ProofVerdict::Refused(env_error);
        }
    };
    let delegation_window = match &prepared {
        PreparedEnvelopeSignatures::Warranted {
            delegation_not_before,
            delegation_expiry,
            ..
        } => Some((*delegation_not_before, *delegation_expiry)),
        PreparedEnvelopeSignatures::HumanDevice { .. } => None,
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
    if !matches!(verdict, ProofVerdict::Accepted(_)) || additional_times.is_empty() {
        return verdict;
    }

    let warrant_window =
        match bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present") {
            Ok(true) => {
                let not_before = match uint_field(
                    envelope,
                    RecordKind::Warrant,
                    W_NOT_BEFORE,
                    "warrant.notBefore",
                ) {
                    Ok(v) => v,
                    Err(error) => return ProofVerdict::Refused(error),
                };
                let expiry =
                    match uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry") {
                        Ok(v) => v,
                        Err(error) => return ProofVerdict::Refused(error),
                    };
                Some((not_before, expiry))
            }
            Ok(false) => None,
            Err(error) => return ProofVerdict::Refused(error),
        };

    for &extra_time in additional_times {
        if extra_time == primary_time {
            continue;
        }
        // 1. Warrant time window (matches evaluate.rs precedence).
        if let Some((not_before, expiry)) = warrant_window {
            if extra_time < not_before {
                return ProofVerdict::Refused(refusal(
                    RefusalCode::AcwNotYetValid,
                    "warrant.notBefore",
                ));
            }
            if extra_time > expiry {
                return ProofVerdict::Refused(refusal(RefusalCode::AcwExpired, "warrant.expiry"));
            }
        }
        // 2. V2 witness intake reconciliation time window (matches evaluate.rs precedence).
        if let Err(error) =
            crate::change_proof::check_protected_v2_witness_time(envelope, extra_time)
        {
            return ProofVerdict::Refused(error);
        }
        // 3. Delegation time window (matches prepare_envelope_cryptography precedence).
        if let Some((not_before, expiry)) = delegation_window
            && (not_before > expiry || extra_time < not_before || extra_time > expiry)
        {
            return ProofVerdict::Refused(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
    }

    verdict
}
