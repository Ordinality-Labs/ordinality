use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::evaluate::evaluate_inner_impl_with_lookup;
use super::object_lookup::ObjectLookup;
use super::{
    bool_field, bytes_field, decode, AcceptedProof, IncompleteProof, MissingDependency, PccRefusal,
    ProofEnvelope, ProofVerdict, RecordKind, A_DELEGATION_BYTES, P_AGENT_RUN_ID, P_DELEGATION_ID,
    W_PRESENT,
};

#[doc(hidden)]
pub fn evaluate_inner_impl(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    permit_explicit_human_warrant_absence: bool,
    policy_bytes_override: Option<&[u8]>,
    defer_integration_conflict: bool,
    evidence_objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<AcceptedProof, EvalFailure> {
    evaluate_inner_impl_with_witness(
        envelope,
        evaluation_time,
        permit_explicit_human_warrant_absence,
        policy_bytes_override,
        defer_integration_conflict,
        evidence_objects,
        None,
    )
}

#[doc(hidden)]
pub fn evaluate_inner_impl_with_witness(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    permit_explicit_human_warrant_absence: bool,
    policy_bytes_override: Option<&[u8]>,
    defer_integration_conflict: bool,
    evidence_objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> Result<AcceptedProof, EvalFailure> {
    let lookup = evidence_objects.map(|objects| objects as &dyn ObjectLookup);
    evaluate_inner_impl_with_lookup(
        envelope,
        evaluation_time,
        permit_explicit_human_warrant_absence,
        policy_bytes_override,
        defer_integration_conflict,
        lookup,
        witness,
    )
}

/// Evaluates an already-decoded PCC envelope without re-parsing wire bytes.
pub fn evaluate_decoded(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> ProofVerdict {
    evaluate_decoded_with_witness(envelope, evaluation_time, objects, None)
}

/// Evaluates an already-decoded PCC envelope with optional protected v2 witness
/// trust anchors and cryptographic verifiers.
pub fn evaluate_decoded_with_witness(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> ProofVerdict {
    let lookup = objects.map(|map| map as &dyn ObjectLookup);
    evaluate_decoded_with_object_lookup(envelope, evaluation_time, lookup, witness)
}

pub(crate) fn evaluate_decoded_with_object_lookup(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&dyn ObjectLookup>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> ProofVerdict {
    match evaluate_inner_impl_with_lookup(
        envelope,
        evaluation_time,
        explicit_human_warrant_absence(envelope),
        None,
        false,
        objects,
        witness,
    ) {
        Ok(accepted) => ProofVerdict::Accepted(Box::new(accepted)),
        Err(EvalFailure::Refusal(error)) => ProofVerdict::Refused(error),
        Err(EvalFailure::Incomplete(missing)) => {
            ProofVerdict::Incomplete(IncompleteProof { missing })
        }
    }
}

#[doc(hidden)]
#[derive(Debug)]
pub enum EvalFailure {
    #[doc(hidden)]
    Refusal(PccRefusal),
    Incomplete(BTreeSet<MissingDependency>),
}

impl From<PccRefusal> for EvalFailure {
    fn from(value: PccRefusal) -> Self {
        Self::Refusal(value)
    }
}

/// Returns whether the envelope carries the closed human/device shape: no
/// ACW, no agent run or delegation, and no delegation payload. This marker is
/// structural evidence only; typed PCC evaluation still requires the explicit
/// HumanWithoutWarrant decision.
#[doc(hidden)]
pub fn explicit_human_warrant_absence(envelope: &ProofEnvelope) -> bool {
    let Ok(present) = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")
    else {
        return false;
    };
    if present {
        return false;
    }
    let Ok(run) = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_AGENT_RUN_ID,
        "proposal.agentRunId",
    ) else {
        return false;
    };
    let Ok(delegation) = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_DELEGATION_ID,
        "proposal.delegationId",
    ) else {
        return false;
    };
    let Ok(delegation_bytes) = bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DELEGATION_BYTES,
        "authorization.delegationBytes",
    ) else {
        return false;
    };
    run.is_empty() && delegation == [0; 48] && delegation_bytes.is_empty()
}

/// Returns `true` when `items` is strictly ascending in lexicographic byte order.
pub fn is_strictly_ascending(items: &[Vec<u8>]) -> bool {
    items
        .iter()
        .zip(items.iter().skip(1))
        .all(|(left, right)| left < right)
}

/// Returns the first item in strictly ascending `required` not present in strictly ascending `allowed`.
pub fn first_uncovered_sorted<'a>(
    required: &'a [Vec<u8>],
    allowed: &[Vec<u8>],
) -> Option<&'a [u8]> {
    let mut allowed_iter = allowed.iter().peekable();
    for item in required {
        while allowed_iter
            .next_if(|candidate| *candidate < item)
            .is_some()
        {}
        if allowed_iter
            .next_if(|candidate| *candidate == item)
            .is_none()
        {
            return Some(item.as_slice());
        }
    }
    None
}

pub(super) fn first_uncovered_item<'a>(
    required: &'a [Vec<u8>],
    allowed: &[Vec<u8>],
) -> Option<&'a [u8]> {
    if is_strictly_ascending(required) && is_strictly_ascending(allowed) {
        first_uncovered_sorted(required, allowed)
    } else {
        let allowed_set: HashSet<&[u8]> = allowed.iter().map(Vec::as_slice).collect();
        required
            .iter()
            .map(Vec::as_slice)
            .filter(|item| !allowed_set.contains(item))
            .min()
    }
}

pub(super) fn all_items_covered(required: &[Vec<u8>], allowed: &[Vec<u8>]) -> bool {
    if is_strictly_ascending(required) && is_strictly_ascending(allowed) {
        first_uncovered_sorted(required, allowed).is_none()
    } else {
        let allowed_set: HashSet<&[u8]> = allowed.iter().map(Vec::as_slice).collect();
        required
            .iter()
            .all(|item| allowed_set.contains(item.as_slice()))
    }
}

/// Evaluates a canonical envelope without a supplied evaluation time.  The
/// producer result record is deliberately ignored as authority: it cannot
/// upgrade a refusal or incomplete proof into acceptance.
pub fn evaluate(bytes: &[u8]) -> ProofVerdict {
    evaluate_at(bytes, None)
}

/// Evaluates a canonical envelope at a caller-supplied logical evaluation
/// time.  Time is an input, never read from a clock by this sans-I/O core.
pub fn evaluate_at(bytes: &[u8], evaluation_time: Option<u64>) -> ProofVerdict {
    evaluate_at_with_objects(bytes, evaluation_time, &BTreeMap::new())
}

/// Evaluates a canonical envelope with an exact content-addressed object closure.
/// The map key is the SHA-384 object ID and the value is the exact object bytes.
pub fn evaluate_at_with_objects(
    bytes: &[u8],
    evaluation_time: Option<u64>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> ProofVerdict {
    evaluate_at_with_objects_and_witness(bytes, evaluation_time, objects, None)
}

/// Evaluates a canonical envelope with an exact content-addressed object closure
/// and optional protected v2 witness trust anchors and cryptographic verifiers.
pub fn evaluate_at_with_objects_and_witness(
    bytes: &[u8],
    evaluation_time: Option<u64>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> ProofVerdict {
    match decode(bytes) {
        Ok(envelope) => {
            evaluate_decoded_with_witness(&envelope, evaluation_time, Some(objects), witness)
        }
        Err(error) => ProofVerdict::Refused(error),
    }
}
