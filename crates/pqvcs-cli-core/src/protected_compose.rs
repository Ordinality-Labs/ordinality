//! Protected change-proof composition from a verified local v1 proof.
//!
//! Composition is offline and explicit: the caller supplies the canonical
//! witness-evidence descriptor, the canonical witness/intake reconciliation
//! state, and every content-addressed object needed to replay them.  The
//! composer never performs network I/O and never treats producer claims as
//! verifier facts; the resulting v2 proof is accepted locally before it is
//! returned.

use std::collections::BTreeMap;

use pqvcs_wire_proofs::change_proof::{
    self, canonical_digest_preimage, domain_digest, evaluate_verified_with_objects, DigestDomain,
    MissingDependency, PccValue, ProofEnvelope, ProofTrustAnchors, ProofVerdict, ProofVersion,
    RecordKind,
};
use pqvcs_wire_proofs::protected_proof::WitnessTrustAnchors;

/// Inputs needed to protect one already verified v1 proof.
#[derive(Debug, Clone, Copy)]
pub struct ProtectedComposeInput<'a> {
    /// Canonical `pqvcs/change-proof/v1` bytes.
    pub v1_proof: &'a [u8],
    /// Canonical `pqvcs/witnessevidence/v1` descriptor bytes.
    pub witness_descriptor: &'a [u8],
    /// Canonical `pqvcs/witness-intake-reconciliation/v1` state bytes.
    pub reconciliation: &'a [u8],
    /// Pinned witness trust anchors required to verify the composed v2 proof.
    pub witness_trust_anchors: Option<&'a WitnessTrustAnchors>,
    /// Explicit logical evaluation time used for reconciliation replay.
    pub evaluation_time: u64,
    /// Whether the active policy requires strict witness evidence.
    pub strict_witness: bool,
}

fn replace_field(
    envelope: &mut ProofEnvelope,
    kind: RecordKind,
    id: u64,
    value: PccValue,
) -> Result<(), String> {
    let Some(record) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
    else {
        return Err(format!("missing {} record", kind.as_str()));
    };
    let Some(field) = record.fields.iter_mut().find(|field| field.id == id) else {
        return Err(format!("missing {} field {id}", kind.as_str()));
    };
    field.value = value;
    Ok(())
}

fn format_missing_dependency(dependency: &MissingDependency) -> String {
    match dependency {
        MissingDependency::Object { field, object_id } => {
            if object_id.is_empty() {
                format!("{} for {field}", dependency.category())
            } else {
                format!(
                    "{} for {field} ({})",
                    dependency.category(),
                    hex::encode(object_id)
                )
            }
        }
        MissingDependency::CapsuleSection(section) => {
            format!("{} {section}", dependency.category())
        }
        MissingDependency::ProofComposition(dep) => {
            format!("{} ({})", dependency.category(), dep.as_str())
        }
        _ => dependency.category().to_owned(),
    }
}

fn verdict_error(prefix: &str, verdict: ProofVerdict) -> String {
    match verdict {
        ProofVerdict::Accepted(_) => format!("{prefix}: unexpected acceptance"),
        ProofVerdict::Refused(refusal) => {
            format!("{prefix}: {} at {}", refusal.code_str(), refusal.field)
        }
        ProofVerdict::Incomplete(incomplete) => {
            let missing = incomplete
                .missing
                .iter()
                .map(format_missing_dependency)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{prefix}: incomplete evidence ({missing})")
        }
    }
}

/// Composes and locally validates one canonical protected v2 proof.
///
/// The v1 input must already cryptographically verify against `trust_anchors`
/// with the supplied object closure at `input.evaluation_time`.  Git
/// publication facts are therefore carried only from a proof whose complete
/// evidence chain and signatures verified, including the first and subsequent
/// post-export Git rereads represented by the publication record.  The function
/// then performs the exact M8 v2 projection updates and rejects the result
/// unless the trust-anchored protected verifier accepts it at the explicit
/// evaluation time.
pub fn compose_protected_v2(
    input: ProtectedComposeInput<'_>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> Result<Vec<u8>, String> {
    if trust_anchors.is_empty() {
        return Err("missing or empty trust anchors".to_owned());
    }
    if input.witness_descriptor.is_empty() {
        return Err("empty witness evidence descriptor".to_owned());
    }
    if input.reconciliation.is_empty() {
        return Err("empty witness/intake reconciliation state".to_owned());
    }
    let source_verdict = evaluate_verified_with_objects(
        input.v1_proof,
        input.evaluation_time,
        objects,
        trust_anchors,
    );
    if !matches!(source_verdict, ProofVerdict::Accepted(_)) {
        return Err(verdict_error(
            "source proof is not verified",
            source_verdict,
        ));
    }
    let mut envelope = change_proof::decode(input.v1_proof).map_err(|error| {
        format!(
            "source proof decode: {} at {}",
            error.code_str(),
            error.field
        )
    })?;
    if envelope.version != ProofVersion::V1 {
        return Err("source proof is not change-proof/v1".to_owned());
    }

    replace_field(
        &mut envelope,
        RecordKind::Header,
        1,
        PccValue::Bytes(b"pqvcs/change-proof/v2".to_vec()),
    )?;
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        11,
        PccValue::Bool(true),
    )?;
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        12,
        PccValue::Bool(input.strict_witness),
    )?;
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        13,
        PccValue::Bytes(input.witness_descriptor.to_vec()),
    )?;
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        15,
        PccValue::Bytes(input.reconciliation.to_vec()),
    )?;
    envelope.version = ProofVersion::V2;

    let publication = envelope
        .record(RecordKind::Publication)
        .ok_or_else(|| "missing publication record".to_owned())?;
    let publication_preimage = canonical_digest_preimage(publication, 14).map_err(|error| {
        format!(
            "publication preimage: {} at {}",
            error.code_str(),
            error.field
        )
    })?;
    let publication_digest = domain_digest(DigestDomain::PublicationV2, &publication_preimage);
    replace_field(
        &mut envelope,
        RecordKind::Publication,
        14,
        PccValue::Bytes(publication_digest.to_vec()),
    )?;
    replace_field(
        &mut envelope,
        RecordKind::Result,
        13,
        PccValue::Bytes(publication_digest.to_vec()),
    )?;
    let envelope_digest = change_proof::projected_envelope_digest(&envelope)
        .map_err(|error| format!("envelope digest: {} at {}", error.code_str(), error.field))?;
    replace_field(
        &mut envelope,
        RecordKind::Result,
        6,
        PccValue::Bytes(envelope_digest.to_vec()),
    )?;
    let encoded = change_proof::encode(&envelope)
        .map_err(|error| format!("protected encode: {} at {}", error.code_str(), error.field))?;
    let v2_trust_anchors = match input.witness_trust_anchors {
        Some(anchors) => trust_anchors.clone().with_witness_anchors(anchors.clone()),
        None => trust_anchors.clone(),
    };
    let protected_verdict =
        evaluate_verified_with_objects(&encoded, input.evaluation_time, objects, &v2_trust_anchors);
    if !matches!(protected_verdict, ProofVerdict::Accepted(_)) {
        return Err(verdict_error(
            "protected proof did not verify",
            protected_verdict,
        ));
    }
    Ok(encoded)
}
