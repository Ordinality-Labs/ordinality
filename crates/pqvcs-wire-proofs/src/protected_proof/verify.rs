use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::signature::{
    ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ED25519, ML_DSA_87,
};

use pqvcs_wire::base64::decode_canonical;
use pqvcs_wire::config::Profile;
use pqvcs_wire::hosted_witness::HostedWitnessReceipt;
use pqvcs_wire::rec_codec::{Reader, SignedHeader, TypedId, MAX_RECORD_BYTES};
use pqvcs_wire::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterTransition,
    RosterTransitionCut, RosterTransitionVerifier,
};
use pqvcs_wire::sha384;
use pqvcs_wire::signer_roster::Roster;
use pqvcs_wire::wire::{ALG_COMPOSITE_INTERIM, ALG_STRICT};

use super::descriptor::{
    component_key_id, ProtectedEvidenceError, ED25519_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN, STRICT_WITNESS_TAG,
};
use super::replay::decode_policy_release_facts;
use super::trust::{
    last_blank_line_separator, parse_publication_note, NoteKeyAlg, ParsedWitnessNote,
    WitnessTrustAnchors,
};

/// Cryptographic verifier boundary for `PolicyRelease` packages.
pub trait PolicyReleaseSignatureVerifier: fmt::Debug {
    /// Returns true exactly when `signature` verifies over exact `payload` under `header`.
    fn verify_policy_release_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Cryptographic verifier boundary for C2SP signed publication notes.
pub trait WitnessNoteVerifier: fmt::Debug {
    /// Verifies signature lines in `signed_note` over exact `note_text`, returning
    /// the distinct verified signer key names. Returns `None` on malformed or invalid signatures.
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>>;
}

/// Cryptographic verifier boundary for strict-witness items.
pub trait StrictItemVerifier: fmt::Debug {
    /// Verifies that `items` structurally and cryptographically attest every head in
    /// `expected_strict_heads` with at least `roster.q` distinct operators from `roster`.
    fn verify_strict_items(
        &self,
        items: &[Vec<u8>],
        roster: &Roster,
        expected_strict_heads: &[TypedId],
        note: &ParsedWitnessNote,
        origin: &[u8],
    ) -> bool;
}

/// Bundle of sans-I/O cryptographic verifiers injected into witness replay.
pub struct WitnessReplayVerifiers<'a> {
    /// Policy-release signature verifier.
    pub policy_release: &'a dyn PolicyReleaseSignatureVerifier,
    /// Roster-transition signature and evidence verifier.
    pub transition: &'a dyn RosterTransitionVerifier,
    /// C2SP signed publication note verifier.
    pub notes: &'a dyn WitnessNoteVerifier,
    /// Strict native-head witness item verifier.
    pub strict_items: &'a dyn StrictItemVerifier,
}

impl fmt::Debug for WitnessReplayVerifiers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessReplayVerifiers")
            .field("policy_release", &self.policy_release)
            .field("notes", &self.notes)
            .field("strict_items", &self.strict_items)
            .finish_non_exhaustive()
    }
}

/// Complete sans-I/O trust-anchor and cryptographic-verifier context for v2 witness replay.
#[derive(Debug)]
pub struct WitnessReplayContext<'a> {
    /// Independently pinned witness trust anchors.
    pub anchors: &'a WitnessTrustAnchors,
    /// Injected cryptographic verifier callbacks.
    pub verifiers: WitnessReplayVerifiers<'a>,
}

/// Type alias for an optional custom signature-verification callback `(alg, pk, payload, sig) -> bool`.
pub type CustomSignatureVerifier<'a> =
    dyn Fn(&[u8], &[u8], &[u8], &[u8]) -> bool + Send + Sync + 'a;

/// Internal collector for deferring witness signature checks into a single batch
/// alongside envelope signatures while retaining exact refusal attribution.
pub(crate) type DeferredWitnessSignatureCollector<'a> =
    dyn Fn(ProtectedEvidenceError, &[u8], &[u8], &[u8], &[u8]) + Send + Sync + 'a;

/// Built-in `aws-lc-rs` cryptographic verifier implementation for protected v2 witness replay.
pub struct AwsLcWitnessVerifiers<'a> {
    anchors: &'a WitnessTrustAnchors,
    custom_sig: Option<&'a CustomSignatureVerifier<'a>>,
    deferred_sig: Option<&'a DeferredWitnessSignatureCollector<'a>>,
}

impl fmt::Debug for AwsLcWitnessVerifiers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsLcWitnessVerifiers")
            .field("anchors", &self.anchors)
            .field("has_custom_sig", &self.custom_sig.is_some())
            .field("has_deferred_sig", &self.deferred_sig.is_some())
            .finish()
    }
}

fn verify_aws_lc_signing_signature(
    algorithm: &[u8],
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> bool {
    if algorithm == ALG_STRICT {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN
            || signature.len() != ML_DSA_87_SIGNATURE_LEN
        {
            return false;
        }
        UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(payload, signature)
            .is_ok()
    } else if algorithm == ALG_COMPOSITE_INTERIM {
        let Some((ml_pk, ec_pk)) = public_key.split_at_checked(ML_DSA_87_PUBLIC_KEY_LEN) else {
            return false;
        };
        let Some((ml_sig, ec_sig)) = signature.split_at_checked(ML_DSA_87_SIGNATURE_LEN) else {
            return false;
        };
        if ec_sig.is_empty() {
            return false;
        }
        let Ok(parsed_ec) = ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ec_pk) else {
            return false;
        };
        UnparsedPublicKey::new(&ML_DSA_87, ml_pk)
            .verify(payload, ml_sig)
            .is_ok()
            && parsed_ec.verify_sig(payload, ec_sig).is_ok()
    } else {
        false
    }
}

impl<'a> AwsLcWitnessVerifiers<'a> {
    /// Creates a verifier backed by `aws-lc-rs` and `anchors`.
    pub fn new(anchors: &'a WitnessTrustAnchors) -> Self {
        Self {
            anchors,
            custom_sig: None,
            deferred_sig: None,
        }
    }

    /// Attaches a custom signature verifier (for example, RFC 10073 composite verification).
    pub fn with_signature_verifier(mut self, verifier: &'a CustomSignatureVerifier<'a>) -> Self {
        self.custom_sig = Some(verifier);
        self
    }

    /// Attaches a crate-internal deferred signature collector for batched verification.
    pub(crate) fn with_deferred_signature_collector(
        mut self,
        collector: &'a DeferredWitnessSignatureCollector<'a>,
    ) -> Self {
        self.deferred_sig = Some(collector);
        self
    }

    /// Builds a [`WitnessReplayContext`] borrowing this verifier and its anchors.
    pub fn context(&'a self) -> WitnessReplayContext<'a> {
        WitnessReplayContext {
            anchors: self.anchors,
            verifiers: WitnessReplayVerifiers {
                policy_release: self,
                transition: self,
                notes: self,
                strict_items: self,
            },
        }
    }

    fn verify_pinned_publisher(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
        deferred_error: ProtectedEvidenceError,
    ) -> bool {
        if header.algorithm != signature_algorithm {
            return false;
        }
        let Some(pinned) = self.anchors.find_policy_publisher_key(header) else {
            return false;
        };
        if let Some(collector) = self.deferred_sig {
            collector(
                deferred_error,
                signature_algorithm,
                &pinned.public_key,
                payload,
                signature,
            );
            return true;
        }
        if let Some(custom) = self.custom_sig {
            custom(signature_algorithm, &pinned.public_key, payload, signature)
        } else {
            verify_aws_lc_signing_signature(
                signature_algorithm,
                &pinned.public_key,
                payload,
                signature,
            )
        }
    }

    fn verify_note_signers_with_error(
        &self,
        note_text: &[u8],
        signed_note: &[u8],
        deferred_error: ProtectedEvidenceError,
    ) -> Option<Vec<Vec<u8>>> {
        let separator = last_blank_line_separator(signed_note)?;
        let sig_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(sig_bytes).ok()?;
        let mut verified = Vec::new();
        for line in text.split_inclusive('\n') {
            let line = line.strip_suffix('\n')?;
            let rest = line.strip_prefix("— ")?;
            let (label, b64_sig) = rest.split_once(' ')?;
            let raw = decode_canonical(b64_sig)?;
            let sig = raw.get(4..)?;
            let Some(pinned) = self.anchors.note_keys.get(label.as_bytes()) else {
                // Unknown signature lines are ignored per C2SP note rules.
                continue;
            };
            let ok = match pinned.algorithm {
                NoteKeyAlg::Ed25519 => {
                    sig.len() == ED25519_SIGNATURE_LEN
                        && UnparsedPublicKey::new(&ED25519, &pinned.public_key)
                            .verify(note_text, sig)
                            .is_ok()
                }
                NoteKeyAlg::MlDsa87 => {
                    if sig.len() != ML_DSA_87_SIGNATURE_LEN {
                        false
                    } else if let Some(collector) = self.deferred_sig {
                        collector(
                            deferred_error,
                            ALG_STRICT,
                            &pinned.public_key,
                            note_text,
                            sig,
                        );
                        true
                    } else {
                        UnparsedPublicKey::new(&ML_DSA_87, &pinned.public_key)
                            .verify(note_text, sig)
                            .is_ok()
                    }
                }
            };
            if !ok {
                return None;
            }
            verified.push(label.as_bytes().to_vec());
        }
        Some(verified)
    }
}

impl PolicyReleaseSignatureVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_policy_release_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.verify_pinned_publisher(
            header,
            payload,
            signature_algorithm,
            signature,
            ProtectedEvidenceError::InvalidSignature,
        )
    }
}

impl WitnessNoteVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.verify_note_signers_with_error(
            note_text,
            signed_note,
            ProtectedEvidenceError::InvalidSignature,
        )
    }
}

impl RosterTransitionVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.verify_pinned_publisher(
            header,
            payload,
            signature_algorithm,
            signature,
            ProtectedEvidenceError::InvalidSignature,
        )
    }

    fn authority_facts(
        &self,
        transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        if sha384(evidence) != transition.last_old_receipt {
            return None;
        }
        let receipt = HostedWitnessReceipt::decode_vec(evidence).ok()?;
        if receipt.roster.epoch != transition.from_epoch
            || receipt.roster.digest != transition.from_roster
            || receipt.policy.digest != transition.prior_policy_digest
            || receipt.publication.origin != transition.origin
            || receipt.publication.tree_size != transition.last_old_size
        {
            return None;
        }
        let note = parse_publication_note(&receipt.signed_note).ok()?;
        if note.origin != receipt.publication.origin
            || note.tree_size != receipt.publication.tree_size
            || note.root.as_slice() != receipt.publication.tree_root.as_slice()
        {
            return None;
        }
        let signers = self.verify_note_signers_with_error(
            &note.note_text,
            &receipt.signed_note,
            ProtectedEvidenceError::TransitionMismatch,
        )?;
        if !signers
            .iter()
            .any(|key| key == &self.anchors.witness_publisher_note_key)
        {
            return None;
        }
        let repository = transition.ctx.repo?;
        Some(PriorAuthorityFacts {
            scope: RosterEpochScope {
                authority_domain: transition.ctx.domain,
                journal: transition.ctx.journal,
                repository,
                team: transition.team,
                target: transition.target.clone(),
                publication_log: transition.publication_log,
                origin: transition.origin.clone(),
            },
            policy: RosterPolicyPin {
                policy_id: receipt.policy.policy_id,
                digest: receipt.policy.digest,
                epoch: receipt.policy.epoch,
            },
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            cut: RosterTransitionCut {
                last_old_size: transition.last_old_size,
                last_old_root: transition.last_old_root.clone(),
                last_old_receipt: transition.last_old_receipt,
            },
            signer_key_ids: transition.header.key_ids.clone(),
        })
    }

    fn policy_commit_facts(
        &self,
        transition: &RosterTransition,
        transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        let facts = decode_policy_release_facts(evidence).ok()?;
        if !self.verify_pinned_publisher(
            &facts.header,
            &facts.payload_bytes,
            &facts.signature_algorithm,
            &facts.signature,
            ProtectedEvidenceError::TransitionMismatch,
        ) {
            return None;
        }
        let repository: [u8; 16] = facts.repository.as_slice().try_into().ok()?;
        if facts.transition_id != *transition_id
            || facts.roster_digest != transition.to_roster
            || facts.predecessor_policy_digest != transition.prior_policy_digest
            || facts.effective_cut != transition.last_old_size
            || facts.epoch != transition.to_epoch
        {
            return None;
        }
        Some(PolicyCommitFacts {
            scope: RosterEpochScope {
                authority_domain: facts.domain,
                journal: facts.journal,
                repository,
                team: facts.team,
                target: facts.target,
                publication_log: facts.target_log,
                origin: transition.origin.clone(),
            },
            prior_policy: RosterPolicyPin {
                policy_id: facts.policy_id,
                digest: facts.predecessor_policy_digest,
                epoch: transition.from_epoch,
            },
            successor_policy: RosterPolicyPin {
                policy_id: facts.policy_id,
                digest: facts.policy_digest,
                epoch: facts.epoch,
            },
            transition_id: facts.transition_id,
            to_roster: facts.roster_digest,
            cut: RosterTransitionCut {
                last_old_size: facts.effective_cut,
                last_old_root: transition.last_old_root.clone(),
                last_old_receipt: transition.last_old_receipt,
            },
        })
    }
}

struct DecodedStrictItem {
    header: SignedHeader,
    operator: [u8; 16],
    roster_epoch: u64,
    native_head_payload: TypedId,
    origin: Vec<u8>,
    note_body_digest: Vec<u8>,
}

fn decode_strict_item_statement(payload: &[u8]) -> Option<DecodedStrictItem> {
    if payload.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut r = Reader::new(payload);
    r.tag(STRICT_WITNESS_TAG).ok()?;
    let header = r.signed_header().ok()?;
    if header.profile != Profile::Strict
        || header.algorithm != ALG_STRICT
        || header.key_ids.len() != 1
    {
        return None;
    }
    let operator = r.d().ok()?;
    let roster_epoch = r.u64().ok()?;
    let _domain = r.d().ok()?;
    let _log = r.d().ok()?;
    let kind = r.u64().ok()?;
    if !(1..=4).contains(&kind) {
        return None;
    }
    let _size = r.u64().ok()?;
    let _native_root = r.id().ok()?;
    let _cut_size = r.u64().ok()?;
    let _cut_root = r.id().ok()?;
    let native_head_payload = r.id().ok()?;
    let origin = r.b().ok()?.bytes.to_vec();
    let _publication_position = r.u64().ok()?;
    let note_body_digest = r.b().ok()?.bytes.to_vec();
    r.finish().ok()?;
    Some(DecodedStrictItem {
        header,
        operator,
        roster_epoch,
        native_head_payload,
        origin,
        note_body_digest,
    })
}

fn parse_strict_typed_pk(typed_pk: &[u8]) -> Option<([u8; 48], Vec<u8>)> {
    let mut r = Reader::new(typed_pk);
    let alg = r.b().ok()?.bytes;
    let public = r.b().ok()?.bytes;
    r.finish().ok()?;
    if alg != ALG_STRICT || public.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return None;
    }
    let key_id = component_key_id(ALG_STRICT, public).ok()?;
    Some((key_id, public.to_vec()))
}

impl StrictItemVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_strict_items(
        &self,
        items: &[Vec<u8>],
        roster: &Roster,
        expected_strict_heads: &[TypedId],
        note: &ParsedWitnessNote,
        origin: &[u8],
    ) -> bool {
        if items.is_empty() || expected_strict_heads.is_empty() {
            return false;
        }
        let note_digest_sha384 = sha384(&note.note_text);
        let expected_set: BTreeSet<&TypedId> = expected_strict_heads.iter().collect();
        let mut by_head: BTreeMap<TypedId, BTreeSet<[u8; 16]>> = BTreeMap::new();
        let mut used = BTreeSet::new();
        for item in items {
            if !used.insert(item.as_slice()) {
                return false;
            }
            let mut outer = Reader::new(item);
            let Ok(payload) = outer.b() else {
                return false;
            };
            let Ok(sig_alg) = outer.b() else {
                return false;
            };
            let Ok(signature) = outer.b() else {
                return false;
            };
            if outer.finish().is_err() || sig_alg.bytes != ALG_STRICT {
                return false;
            }
            let Some(decoded) = decode_strict_item_statement(payload.bytes) else {
                return false;
            };
            if decoded.roster_epoch != roster.epoch || decoded.origin != origin {
                return false;
            }
            if decoded.note_body_digest.as_slice() != note.digest32.as_slice()
                && decoded.note_body_digest.as_slice() != note_digest_sha384.as_slice()
            {
                return false;
            }
            if !expected_set.contains(&decoded.native_head_payload) {
                return false;
            }
            let Some(operator) = roster.operators.iter().find(|op| op.id == decoded.operator)
            else {
                return false;
            };
            let Some(strict_pk_bytes) = operator.strict_pk.as_deref() else {
                return false;
            };
            let Some((expected_key_id, raw_pk)) = parse_strict_typed_pk(strict_pk_bytes) else {
                return false;
            };
            if decoded.header.key_ids.first() != Some(&expected_key_id) {
                return false;
            }
            if let Some(collector) = self.deferred_sig {
                if signature.bytes.len() != ML_DSA_87_SIGNATURE_LEN {
                    return false;
                }
                collector(
                    ProtectedEvidenceError::InvalidSignature,
                    ALG_STRICT,
                    &raw_pk,
                    payload.bytes,
                    signature.bytes,
                );
            } else if !verify_aws_lc_signing_signature(
                ALG_STRICT,
                &raw_pk,
                payload.bytes,
                signature.bytes,
            ) {
                return false;
            }
            if !by_head
                .entry(decoded.native_head_payload)
                .or_default()
                .insert(decoded.operator)
            {
                return false;
            }
        }
        expected_strict_heads.iter().all(|head| {
            by_head
                .get(head)
                .is_some_and(|ops| u64::try_from(ops.len()).unwrap_or(u64::MAX) >= roster.q)
        })
    }
}
