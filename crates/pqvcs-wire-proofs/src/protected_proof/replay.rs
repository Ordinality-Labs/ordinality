use std::collections::{BTreeMap, BTreeSet};

use pqvcs_wire::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
use pqvcs_wire::rec_codec::{Reader, SignedHeader, MAX_RECORD_BYTES};
use pqvcs_wire::roster_transition::{
    RosterPolicyPin, RosterScopePins, VerifiedRosterEpoch, GENESIS_TRANSITION_ID,
};
use pqvcs_wire::sha384;
use pqvcs_wire::signer_roster::Roster;

use super::descriptor::{
    record_error, required_one, series, EvidenceKind, ProtectedEvidenceError,
    WitnessEvidenceDescriptor, MAX_SIGNATURE_BYTES, MAX_SIG_ALG_BYTES, POLICY_RELEASE_TAG,
};
use super::trust::{parse_publication_note, ParsedWitnessNote, WitnessTrustAnchors};
use super::verify::{WitnessNoteVerifier, WitnessReplayContext};

/// Facts decoded from a canonical policy-release package, including the exact
/// signed payload, header, signature algorithm, signature bytes, and scope pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReleaseFacts {
    /// Exact canonical signed payload bytes.
    pub payload_bytes: Vec<u8>,
    /// Decoded signed header (profile, algorithm, component Key_IDs).
    pub header: SignedHeader,
    /// Outer signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
    /// Outer signature bytes.
    pub signature: Vec<u8>,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Repository identifier bytes.
    pub repository: Vec<u8>,
    /// Target publication log identifier.
    pub target_log: [u8; 16],
    /// Hosted team identifier.
    pub team: [u8; 16],
    /// Target name bytes.
    pub target: Vec<u8>,
    /// Stable policy identifier.
    pub policy_id: [u8; 48],
    /// Canonical policy digest.
    pub policy_digest: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version.
    pub version: u64,
    /// Predecessor policy digest, zero at genesis.
    pub predecessor_policy_digest: [u8; 48],
    /// Authorized transition ID, zero at genesis.
    pub transition_id: [u8; 48],
    /// Roster digest selected by this release.
    pub roster_digest: [u8; 48],
    /// Effective publication cut tree size.
    pub effective_cut: u64,
}

pub(super) fn read_record_k(reader: &mut Reader<'_>) -> Result<[u8; 48], ProtectedEvidenceError> {
    reader
        .k()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

pub(super) fn read_record_u64(reader: &mut Reader<'_>) -> Result<u64, ProtectedEvidenceError> {
    reader
        .u64()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

pub(super) fn read_record_bytes(
    reader: &mut Reader<'_>,
) -> Result<Vec<u8>, ProtectedEvidenceError> {
    Ok(reader
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec())
}

fn read_record_d(reader: &mut Reader<'_>) -> Result<[u8; 16], ProtectedEvidenceError> {
    reader
        .d()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

/// Decodes the semantic pins and signature envelope of a canonical policy-release package.
pub fn decode_policy_release_facts(
    package: &[u8],
) -> Result<PolicyReleaseFacts, ProtectedEvidenceError> {
    let mut outer = Reader::new(package);
    let payload_bytes = outer
        .b_max(MAX_RECORD_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    let signature_algorithm = outer
        .b_max(MAX_SIG_ALG_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    let signature = outer
        .b_max(MAX_SIGNATURE_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    outer
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if signature_algorithm.is_empty() || signature.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }

    let mut reader = Reader::new(&payload_bytes);
    reader
        .tag(POLICY_RELEASE_TAG)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let header = reader
        .signed_header()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if header.algorithm != signature_algorithm {
        return Err(ProtectedEvidenceError::InvalidSignature);
    }
    let domain = read_record_d(&mut reader)?;
    let journal = read_record_d(&mut reader)?;
    let repository = read_record_bytes(&mut reader)?;
    let target_log = read_record_d(&mut reader)?;
    let ctx_epoch = read_record_u64(&mut reader)?;
    let team = read_record_d(&mut reader)?;
    let target = read_record_bytes(&mut reader)?;
    let policy_id = read_record_k(&mut reader)?;
    let policy_digest = read_record_k(&mut reader)?;
    let epoch = read_record_u64(&mut reader)?;
    let version = read_record_u64(&mut reader)?;
    let predecessor_policy_digest = read_record_k(&mut reader)?;
    let policy_bytes = read_record_bytes(&mut reader)?;
    let transition_id = read_record_k(&mut reader)?;
    let roster_digest = read_record_k(&mut reader)?;
    let effective_cut = read_record_u64(&mut reader)?;
    reader
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if ctx_epoch != epoch || epoch.checked_add(1) != Some(version) {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    let canonical = crate::change_proof::canonical_policy_digest(&policy_bytes);
    if canonical != policy_digest {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    Ok(PolicyReleaseFacts {
        payload_bytes,
        header,
        signature_algorithm,
        signature,
        domain,
        journal,
        repository,
        target_log,
        team,
        target,
        policy_id,
        policy_digest,
        epoch,
        version,
        predecessor_policy_digest,
        transition_id,
        roster_digest,
        effective_cut,
    })
}

/// Replayed, locally complete witness evidence facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedWitnessEvidence {
    /// Active roster epoch.
    pub epoch: u64,
    /// Required distinct operators.
    pub quorum: u64,
    /// Counted distinct operators in the receipt.
    pub counted_operators: u64,
    /// Exact active policy digest.
    pub policy_digest: [u8; 48],
    /// Exact active roster digest.
    pub roster_digest: [u8; 48],
    /// Exact transition ID.
    pub transition_id: [u8; 48],
}

fn verify_signed_note_against_roster(
    signed_note: &[u8],
    expected_origin: &[u8],
    expected_tree_size: u64,
    expected_tree_root: &[u8],
    roster: &Roster,
    anchors: &WitnessTrustAnchors,
    notes: &dyn WitnessNoteVerifier,
) -> Result<(ParsedWitnessNote, BTreeSet<[u8; 16]>), ProtectedEvidenceError> {
    let note = parse_publication_note(signed_note)?;
    if note.origin != expected_origin
        || note.tree_size != expected_tree_size
        || note.root.as_slice() != expected_tree_root
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let Some(verified_keys) = notes.verify_note_signers(&note.note_text, signed_note) else {
        return Err(ProtectedEvidenceError::InvalidSignature);
    };
    let mut seen_keys = BTreeSet::new();
    for key in verified_keys {
        if !seen_keys.insert(key.clone()) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        let known = key == anchors.witness_publisher_note_key
            || roster
                .operators
                .iter()
                .any(|operator| operator.note_keys.iter().any(|pinned| pinned == &key));
        if !known {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
    }
    if !seen_keys.contains(&anchors.witness_publisher_note_key) {
        return Err(ProtectedEvidenceError::InvalidSignature);
    }
    let mut verified_operators = BTreeSet::new();
    for operator in &roster.operators {
        if operator
            .note_keys
            .iter()
            .all(|pinned| seen_keys.contains(pinned))
        {
            verified_operators.insert(operator.id);
        }
    }
    if u64::try_from(verified_operators.len()).unwrap_or(u64::MAX) < roster.q {
        return Err(ProtectedEvidenceError::QuorumMismatch);
    }
    Ok((note, verified_operators))
}

/// Replays the descriptor closure against exact objects and cryptographically
/// verifies every policy release, roster transition, witness receipt note,
/// anchor, checkpoint, and strict-witness item against `context`.
pub fn replay_witness_evidence(
    descriptor: &WitnessEvidenceDescriptor,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
    context: &WitnessReplayContext<'_>,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let anchors = context.anchors;
    let verifiers = &context.verifiers;
    anchors.validate()?;

    let resolved = descriptor.resolve(objects)?;

    for (kind, minimum) in [
        (EvidenceKind::Anchor, 1usize),
        (
            EvidenceKind::PolicyChain,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Roster,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Transition,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
        (EvidenceKind::Request, 1),
        (EvidenceKind::Receipt, 1),
        (EvidenceKind::Checkpoint, 1),
        (EvidenceKind::GitMapping, 1),
        (EvidenceKind::LiveCheck, 1),
        (
            EvidenceKind::ChainLink,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
    ] {
        if descriptor.entries(kind).len() != minimum {
            return Err(ProtectedEvidenceError::MissingEvidence);
        }
    }
    if strict_native_heads && descriptor.entries(EvidenceKind::StrictItem).is_empty() {
        return Err(ProtectedEvidenceError::MissingEvidence);
    }
    for kind in [
        EvidenceKind::Checkpoint,
        EvidenceKind::StrictItem,
        EvidenceKind::GitMapping,
        EvidenceKind::LiveCheck,
        EvidenceKind::Anchor,
    ] {
        if descriptor.entries(kind).iter().any(|entry| {
            resolved
                .get(&(entry.kind.as_u64(), entry.index))
                .is_some_and(Vec::is_empty)
        }) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
    }

    // 1. Validate pinned Anchor evidence.
    let anchor_bytes = required_one(&resolved, EvidenceKind::Anchor, 0)?;
    if sha384(&anchor_bytes) != anchors.anchor_digest {
        return Err(ProtectedEvidenceError::UntrustedAnchor);
    }

    let policy_releases = series(&resolved, EvidenceKind::PolicyChain);
    let rosters = series(&resolved, EvidenceKind::Roster);
    let transitions = series(&resolved, EvidenceKind::Transition);
    let chain_links = series(&resolved, EvidenceKind::ChainLink);

    // 2. Decode and cryptographically verify every PolicyRelease in the chain.
    let mut previous_policy_digest = GENESIS_TRANSITION_ID;
    let mut policy_facts = Vec::with_capacity(policy_releases.len());
    for (index, package) in policy_releases.iter().enumerate() {
        let facts = decode_policy_release_facts(package)?;
        facts
            .header
            .admit(&anchors.profiles)
            .map_err(|_| ProtectedEvidenceError::InvalidSignature)?;
        if anchors.find_policy_publisher_key(&facts.header).is_none() {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        if !verifiers.policy_release.verify_policy_release_signature(
            &facts.header,
            &facts.payload_bytes,
            &facts.signature_algorithm,
            &facts.signature,
        ) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        let epoch = u64::try_from(index).unwrap_or(u64::MAX);
        if facts.epoch != epoch
            || facts.epoch > descriptor.epoch
            || facts.predecessor_policy_digest != previous_policy_digest
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
        if let Some(genesis_policy) = policy_facts.first() {
            let genesis_policy: &PolicyReleaseFacts = genesis_policy;
            if facts.domain != genesis_policy.domain
                || facts.journal != genesis_policy.journal
                || facts.repository != genesis_policy.repository
                || facts.target_log != genesis_policy.target_log
                || facts.team != genesis_policy.team
                || facts.target != genesis_policy.target
                || facts.policy_id != genesis_policy.policy_id
            {
                return Err(ProtectedEvidenceError::PolicyChainMismatch);
            }
        }
        previous_policy_digest = facts.policy_digest;
        if epoch == descriptor.epoch
            && (facts.policy_digest != descriptor.policy_digest
                || facts.roster_digest != descriptor.roster_digest
                || facts.transition_id != descriptor.transition_id)
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
        policy_facts.push(facts);
    }

    // 3. Pin genesis roster and verify epoch-0 via VerifiedRosterEpoch::genesis,
    //    then replay every transition via VerifiedRosterEpoch::verify_transition.
    let genesis_roster_bytes = rosters
        .first()
        .ok_or(ProtectedEvidenceError::MissingEvidence)?;
    if sha384(genesis_roster_bytes) != anchors.genesis_roster_digest {
        return Err(ProtectedEvidenceError::UntrustedAnchor);
    }
    let genesis_policy = policy_facts
        .first()
        .ok_or(ProtectedEvidenceError::MissingEvidence)?;
    let genesis_repo: [u8; 16] = genesis_policy
        .repository
        .as_slice()
        .try_into()
        .map_err(|_| ProtectedEvidenceError::PolicyChainMismatch)?;
    let decoded_genesis_roster = Roster::decode(genesis_roster_bytes).map_err(record_error)?;
    let genesis_pins = RosterScopePins {
        profiles: anchors.profiles.clone(),
        authority_domain: genesis_policy.domain,
        journal: genesis_policy.journal,
        repository: genesis_repo,
        team: genesis_policy.team,
        target: &genesis_policy.target,
        publication_log: genesis_policy.target_log,
        origin: &decoded_genesis_roster.origin,
        policy: RosterPolicyPin {
            policy_id: genesis_policy.policy_id,
            digest: genesis_policy.policy_digest,
            epoch: genesis_policy.epoch,
        },
        policy_signer_key_ids: &genesis_policy.header.key_ids,
        witness_publisher_note_key: &anchors.witness_publisher_note_key,
    };
    let mut verified_epochs = Vec::with_capacity(rosters.len());
    let mut current_epoch = VerifiedRosterEpoch::genesis(genesis_roster_bytes, &genesis_pins)
        .map_err(|_| ProtectedEvidenceError::TransitionMismatch)?;
    if genesis_policy.roster_digest != current_epoch.roster_digest()
        || genesis_policy.transition_id != GENESIS_TRANSITION_ID
    {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    verified_epochs.push(current_epoch.clone());

    for (index, package_bytes) in transitions.iter().enumerate() {
        let prior_policy = policy_facts
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let next_policy = policy_facts
            .get(index.saturating_add(1))
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let to_roster = rosters
            .get(index.saturating_add(1))
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let prev_receipt = chain_links
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let step_pins = RosterScopePins {
            profiles: anchors.profiles.clone(),
            authority_domain: prior_policy.domain,
            journal: prior_policy.journal,
            repository: genesis_repo,
            team: prior_policy.team,
            target: &prior_policy.target,
            publication_log: prior_policy.target_log,
            origin: current_epoch.scope().origin.as_slice(),
            policy: RosterPolicyPin {
                policy_id: prior_policy.policy_id,
                digest: prior_policy.policy_digest,
                epoch: prior_policy.epoch,
            },
            policy_signer_key_ids: &next_policy.header.key_ids,
            witness_publisher_note_key: &anchors.witness_publisher_note_key,
        };
        current_epoch = current_epoch
            .verify_transition(package_bytes, &step_pins, verifiers.transition)
            .map_err(|error| {
                if error.field == "S.signature" {
                    ProtectedEvidenceError::InvalidSignature
                } else {
                    ProtectedEvidenceError::TransitionMismatch
                }
            })?;
        if current_epoch.roster_bytes() != to_roster.as_slice()
            || current_epoch.roster_digest() != sha384(to_roster)
            || current_epoch.roster_digest() != next_policy.roster_digest
            || current_epoch.transition_id() != next_policy.transition_id
        {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        let Some(cut) = current_epoch.cut() else {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        };
        if cut.last_old_receipt != sha384(prev_receipt) {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        verified_epochs.push(current_epoch.clone());
    }
    if current_epoch.roster_digest() != descriptor.roster_digest
        || current_epoch.transition_id() != descriptor.transition_id
    {
        return Err(ProtectedEvidenceError::TransitionMismatch);
    }
    let active_roster = current_epoch.roster();

    // 4. Verify active Request and Receipt bindings + cryptographic signed_note quorum.
    let request_bytes = required_one(&resolved, EvidenceKind::Request, 0)?;
    let receipt_bytes = required_one(&resolved, EvidenceKind::Receipt, 0)?;
    if sha384(&request_bytes) != descriptor.request_digest
        || sha384(&receipt_bytes) != descriptor.receipt_digest
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let request = HostedWitnessRequest::decode_vec(&request_bytes).map_err(record_error)?;
    let receipt = HostedWitnessReceipt::decode_vec(&receipt_bytes).map_err(record_error)?;
    if receipt.request_digest != descriptor.request_digest
        || request.policy.digest != descriptor.policy_digest
        || request.roster.digest != descriptor.roster_digest
        || request.roster.epoch != descriptor.epoch
        || receipt.policy != request.policy
        || receipt.roster != request.roster
        || receipt.publication != request.publication
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    if receipt.roster.q != active_roster.q
        || receipt.roster.f != active_roster.f
        || receipt.roster.operators
            != active_roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect::<BTreeSet<_>>()
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    if current_epoch.continuity_floor() != 0
        && receipt.publication.tree_size <= current_epoch.continuity_floor()
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }

    let (active_note, verified_operators) = verify_signed_note_against_roster(
        &receipt.signed_note,
        &receipt.publication.origin,
        receipt.publication.tree_size,
        &receipt.publication.tree_root,
        active_roster,
        anchors,
        verifiers.notes,
    )?;
    let counted = u64::try_from(receipt.operators.len()).unwrap_or(u64::MAX);
    if counted < active_roster.q
        || !receipt
            .operators
            .iter()
            .all(|operator| verified_operators.contains(operator))
    {
        return Err(ProtectedEvidenceError::QuorumMismatch);
    }

    // 5. Verify chain-link receipts and their cryptographic signed_note quorums.
    let expected_immediate = chain_links.last().map(std::slice::from_ref).unwrap_or(&[]);
    if receipt.chain_link_evidence != chain_links
        && receipt.chain_link_evidence.as_slice() != expected_immediate
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    for (index, link) in chain_links.iter().enumerate() {
        let previous = HostedWitnessReceipt::decode_vec(link).map_err(record_error)?;
        let link_epoch = verified_epochs
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        if previous.roster.epoch != index as u64
            || previous.policy.epoch != index as u64
            || previous.roster.digest != link_epoch.roster_digest()
        {
            return Err(ProtectedEvidenceError::WitnessMismatch);
        }
        let (_, link_verified_ops) = verify_signed_note_against_roster(
            &previous.signed_note,
            &previous.publication.origin,
            previous.publication.tree_size,
            &previous.publication.tree_root,
            link_epoch.roster(),
            anchors,
            verifiers.notes,
        )?;
        if u64::try_from(previous.operators.len()).unwrap_or(u64::MAX) < link_epoch.roster().q
            || !previous
                .operators
                .iter()
                .all(|operator| link_verified_ops.contains(operator))
        {
            return Err(ProtectedEvidenceError::QuorumMismatch);
        }
    }

    // 6. Validate Checkpoint structurally and cryptographically against active_roster.
    let checkpoint_bytes = required_one(&resolved, EvidenceKind::Checkpoint, 0)?;
    let _ = verify_signed_note_against_roster(
        &checkpoint_bytes,
        &receipt.publication.origin,
        receipt.publication.tree_size,
        &receipt.publication.tree_root,
        active_roster,
        anchors,
        verifiers.notes,
    )?;

    // 7. Validate StrictItem evidence structurally and cryptographically when required.
    let descriptor_strict_items = series(&resolved, EvidenceKind::StrictItem);
    if strict_native_heads {
        if descriptor_strict_items.is_empty()
            || descriptor_strict_items != receipt.strict_items
            || receipt.publication.strict_heads.is_empty()
        {
            return Err(ProtectedEvidenceError::WitnessMismatch);
        }
        if !verifiers.strict_items.verify_strict_items(
            &receipt.strict_items,
            active_roster,
            &receipt.publication.strict_heads,
            &active_note,
            &receipt.publication.origin,
        ) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
    }

    Ok(ReplayedWitnessEvidence {
        epoch: descriptor.epoch,
        quorum: active_roster.q,
        counted_operators: counted,
        policy_digest: descriptor.policy_digest,
        roster_digest: descriptor.roster_digest,
        transition_id: descriptor.transition_id,
    })
}

/// Parses and replays exact descriptor bytes in one bounded operation.
pub fn verify_witness_evidence(
    descriptor_bytes: &[u8],
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
    context: &WitnessReplayContext<'_>,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let descriptor = WitnessEvidenceDescriptor::decode(descriptor_bytes)?;
    replay_witness_evidence(&descriptor, objects, strict_native_heads, context)
}
