use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::verify::TimeTier;
use pqvcs_server_ops_core::bound_time::BoundTimeError;

use super::codec::{
    decode_item, invalid, IntakeEvidence, PublicationNoteItem, PublicationNoteRole, Section8Item,
    TimeMaterial, TransitionNoteItem, NOTE_TIME_SECTION, TRANSITION_STAGE_COVERAGE,
    TRANSITION_STAGE_PREDECESSOR_CUT, VARIANT_COVERING_NOTE, VARIANT_PRIOR_NOTE, VARIANT_ROSTER,
    VARIANT_TRANSITION_NOTE,
};
use super::types::{
    NoteTimeError, NoteTimeInput, VerifiedNoteTime, VerifiedTimeMaterial, VerifiedTransitionNote,
};
use super::verify::{
    capsule_stage_binding, check_time_material, evaluate_freshness, native_digest, pin_hash_alg,
    quorum_is_met, require_native_id, scope, validate_roster, verify_note,
};

struct DecodedItems {
    publication_notes: Vec<PublicationNoteItem>,
    roster_items: Vec<Vec<u8>>,
    time_items: Vec<TimeMaterial>,
    intake_items: Vec<IntakeEvidence>,
    transition_items: Vec<TransitionNoteItem>,
}

fn decode_section_items(input: &NoteTimeInput<'_>) -> Result<DecodedItems, NoteTimeError> {
    let section = input
        .capsule
        .section(NOTE_TIME_SECTION)
        .ok_or(NoteTimeError::MissingItem { variant: 0 })?;
    let mut previous: Option<(u64, Vec<u8>)> = None;
    let mut out = DecodedItems {
        publication_notes: Vec::new(),
        roster_items: Vec::new(),
        time_items: Vec::new(),
        intake_items: Vec::new(),
        transition_items: Vec::new(),
    };
    for (index, raw) in section.items.iter().enumerate() {
        let item = decode_item(raw).map_err(NoteTimeError::Codec)?;
        let key = (item.variant(), item.body_bytes().to_vec());
        if previous.as_ref().is_some_and(|prev| *prev >= key) {
            return Err(NoteTimeError::Ordering { index });
        }
        previous = Some(key);
        match item {
            Section8Item::PublicationNote(note) => out.publication_notes.push(note),
            Section8Item::Roster(bytes) => out.roster_items.push(bytes),
            Section8Item::TimeMaterial(material) => out.time_items.push(material),
            Section8Item::IntakeEvidence(evidence) => out.intake_items.push(*evidence),
            Section8Item::TransitionNote(note) => out.transition_items.push(note),
        }
    }
    Ok(out)
}

fn take_singleton<T>(items: Vec<T>, variant: u64) -> Result<T, NoteTimeError> {
    let mut iter = items.into_iter();
    let Some(first) = iter.next() else {
        return Err(NoteTimeError::MissingItem { variant });
    };
    if iter.next().is_some() {
        return Err(NoteTimeError::UnexpectedItem { variant });
    }
    Ok(first)
}

/// Verifies capsule section 8 as an observer assessment.
///
/// The function is complete for structural and scope validation.  Insufficient
/// note quorum, absent time blobs and absent/insufficient freshness evidence
/// are reported in the returned orthogonal statuses rather than being silently
/// promoted: they can only keep [`TimeTier::Unknown`] or
/// [`FreshnessStatus::Unknown`], never raise them.  Conflicting bytes, bad
/// signatures, wrong pins, unused time blobs and unused evidence items remain
/// hard errors.
pub fn verify_note_time(input: &NoteTimeInput<'_>) -> Result<VerifiedNoteTime, NoteTimeError> {
    let algorithm = pin_hash_alg(input.pin)?;
    if input.capsule.manifest.domain != input.pin.domain {
        return Err(scope("manifest.domain", 0));
    }
    let capsule_binding = capsule_stage_binding(input.capsule, algorithm, input.native)?;
    let decoded = decode_section_items(input)?;

    let roster_bytes = take_singleton(decoded.roster_items, VARIANT_ROSTER)?;
    let roster = validate_roster(&roster_bytes, input)?;

    let mut prior_items = Vec::new();
    let mut covering_items = Vec::new();
    for note in decoded.publication_notes {
        match note.role {
            PublicationNoteRole::Prior => prior_items.push(note),
            PublicationNoteRole::Covering => covering_items.push(note),
        }
    }
    let covering_item = take_singleton(covering_items, VARIANT_COVERING_NOTE)?;
    let prior_item = match (input.prior_publication, prior_items.len()) {
        (Some(_), 1) => Some(take_singleton(prior_items, VARIANT_PRIOR_NOTE)?),
        (Some(_), 0) => {
            return Err(NoteTimeError::MissingItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
        (Some(_), _) => {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
        (None, 0) => None,
        (None, _) => {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
    };

    let covering_note = verify_note(
        PublicationNoteRole::Covering,
        &covering_item.origin,
        &covering_item.signed_note,
        &roster,
        input.pin,
        input.notes,
        covering_item.signed_note_at,
    )?;
    let prior_note = prior_item
        .map(|item| {
            verify_note(
                PublicationNoteRole::Prior,
                &item.origin,
                &item.signed_note,
                &roster,
                input.pin,
                input.notes,
                item.signed_note_at,
            )
        })
        .transpose()?;
    if let (Some(want), Some(note)) = (input.prior_publication, prior_note.as_ref())
        && note.note.digest32 != want
    {
        return Err(NoteTimeError::PriorPublicationMismatch);
    }
    if let Some(prior) = prior_note.as_ref() {
        if covering_note.note.tree_size < prior.note.tree_size {
            return Err(NoteTimeError::MonotonicityViolation { field: "treeSize" });
        }
        if covering_note.note.tree_size == prior.note.tree_size
            && covering_note.note.root != prior.note.root
        {
            return Err(scope("sameSizeRoot", 0));
        }
    }

    let mut by_digest: BTreeMap<Vec<u8>, (usize, &TimeMaterial)> = BTreeMap::new();
    for (index, material) in decoded.time_items.iter().enumerate() {
        let digest = native_digest(input.native, algorithm, &material.body_bytes)?;
        if let Some((_, previous)) = by_digest.get(&digest) {
            if previous.body_bytes != material.body_bytes {
                return Err(NoteTimeError::NativeHashMismatch);
            }
        } else {
            by_digest.insert(digest, (index, material));
        }
    }

    let mut missing_time_refs = Vec::new();
    let mut used: BTreeMap<Vec<u8>, (TimeIntervalMs, usize)> = BTreeMap::new();
    let mut last_ordered: Option<(&[u8], u64)> = None;
    for (binding_index, binding) in input.time_bindings.iter().enumerate() {
        require_native_id(&binding.policy, algorithm, "policy", binding_index)?;
        if binding.time_ref.len() != algorithm.width() {
            return Err(scope("timeRef", binding_index));
        }
        let Some((_, material)) = by_digest.get(&binding.time_ref) else {
            missing_time_refs.push(binding.time_ref.clone());
            continue;
        };
        let interval = check_time_material(binding_index, binding, material, &binding.time_ref)?;
        if last_ordered.is_some_and(|(prev_ref, prev_close)| {
            prev_ref != binding.time_ref.as_slice() && material.prev_ms < prev_close
        }) {
            return Err(NoteTimeError::BoundTime(BoundTimeError::Rollback));
        }
        last_ordered = Some((&binding.time_ref, material.close_ms));
        used.entry(binding.time_ref.clone())
            .and_modify(|(_, uses)| *uses = uses.saturating_add(1))
            .or_insert((interval, 1));
    }
    if by_digest.keys().any(|digest| !used.contains_key(digest)) {
        return Err(NoteTimeError::UnusedTimeMaterial);
    }
    let mut time_materials = Vec::new();
    for (digest, (interval, uses)) in &used {
        let Some((_, material)) = by_digest.get(digest) else {
            return Err(NoteTimeError::NativeHashMismatch);
        };
        time_materials.push(VerifiedTimeMaterial {
            time_ref: digest.clone(),
            material: (*material).clone(),
            interval: *interval,
            uses: *uses,
        });
    }

    let mut transition_needs = BTreeSet::new();
    for need in input.transition_needs {
        if !matches!(
            need.stage,
            TRANSITION_STAGE_PREDECESSOR_CUT | TRANSITION_STAGE_COVERAGE
        ) {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        transition_needs.insert((need.transition_seq, need.stage));
    }
    let mut transition_notes = Vec::new();
    let mut satisfied = BTreeSet::new();
    for item in decoded.transition_items {
        let key = (item.transition_seq, item.stage);
        if !transition_needs.contains(&key) || satisfied.contains(&key) {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_TRANSITION_NOTE,
            });
        }
        let note = verify_note(
            PublicationNoteRole::Covering,
            &item.origin,
            &item.signed_note,
            &roster,
            input.pin,
            input.notes,
            item.signed_note_at,
        )?;
        let expected = input
            .transition_needs
            .iter()
            .find(|need| need.transition_seq == item.transition_seq && need.stage == item.stage)
            .ok_or(NoteTimeError::UnexpectedItem {
                variant: VARIANT_TRANSITION_NOTE,
            })?;
        if note.note.tree_size != expected.tree_size || note.note.root != expected.root {
            return Err(scope("transitionCheckpoint", item.signed_note_at));
        }
        if !quorum_is_met(note.quorum) {
            return Err(NoteTimeError::WitnessQuorumNotMet);
        }
        satisfied.insert(key);
        transition_notes.push(VerifiedTransitionNote {
            transition_seq: item.transition_seq,
            stage: item.stage,
            note,
        });
    }
    if satisfied != transition_needs {
        return Err(NoteTimeError::MissingItem {
            variant: VARIANT_TRANSITION_NOTE,
        });
    }

    let intake_refs = decoded.intake_items.iter().collect::<Vec<_>>();
    let freshness = evaluate_freshness(
        &intake_refs,
        &roster,
        input,
        algorithm,
        covering_note.note.digest32,
    )?;

    let time_complete = !input.time_bindings.is_empty() && missing_time_refs.is_empty();
    let publication_covers_time = input.publication_coverage.is_some_and(|coverage| {
        coverage.covers_time_checkpoints(&covering_note.note, input.time_bindings)
    });
    let time_tier =
        if quorum_is_met(covering_note.quorum) && time_complete && publication_covers_time {
            TimeTier::OperatorBoundedTime
        } else {
            TimeTier::Unknown
        };
    Ok(VerifiedNoteTime {
        capsule_binding,
        roster,
        witness_quorum: covering_note.quorum,
        covering_note,
        prior_note,
        transition_notes,
        time_materials,
        missing_time_refs,
        freshness,
        time_tier,
    })
}
