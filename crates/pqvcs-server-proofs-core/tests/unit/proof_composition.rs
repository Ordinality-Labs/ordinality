use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierFlag, WitnessQuorumStatus,
};
use pqvcs_server_proofs_core::native_role_paths::NativeHeadRole;
use pqvcs_server_proofs_core::proof_preimage::{OccurrenceKey, PreimageForm};
use pqvcs_wire::capsule::SubjectKind;
use std::collections::{BTreeMap, BTreeSet};

// Feature: m4-server-core, Property AT-01/AT-06/AT-18/AT-21: proof result composition

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_proofs_core::proof_composition::{
    compose_proof, ProofCompletion, ProofComposition, ProofCompositionError,
    ProofCompositionErrorKind, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofDependency, ProofSection, ProofSubjectPin,
    ValidatedProofSection,
};

const DOMAIN: [u8; 16] = [0x11; 16];
const REPO: [u8; 16] = [0x22; 16];
const JOURNAL: [u8; 16] = [0x33; 16];
const TARGET: [u8; 16] = [0x44; 16];
const NOTE: [u8; 32] = [0x77; 32];

fn pin() -> ProofSubjectPin {
    ProofSubjectPin {
        kind: SubjectKind::Land,
        domain: DOMAIN,
        repo: REPO,
        journal_log: JOURNAL,
        target_log: TARGET,
        subject: TypedId::sha384_filled(0x41),
        result: TypedId::sha384_filled(0x42),
        seq: 7,
        index: 12,
        objects: [TypedId::sha384_filled(0x51), TypedId::sha384_filled(0x52)]
            .into_iter()
            .collect(),
        statements: [TypedId::sha384_filled(0x61)].into_iter().collect(),
    }
}

#[derive(Debug, Clone)]
struct Facts {
    section: ProofSection,
    domain: Option<[u8; 16]>,
    journal_log: Option<[u8; 16]>,
    target_log: Option<[u8; 16]>,
    capsule_binding: Option<TypedId>,
    subject_match: bool,
    occurrence: bool,
    registry_match: bool,
    coverage: Option<(u64, u64)>,
    witness: Option<WitnessQuorumStatus>,
    freshness: Option<FreshnessStatus>,
    time_tier: Option<TimeTier>,
    missing_time_refs: usize,
    note_digest: Option<[u8; 32]>,
    publication_digest: Option<[u8; 32]>,
    publication_size: Option<u64>,
    publication_max_cut: Option<u64>,
    native_head_payloads: Option<BTreeSet<TypedId>>,
    target_cover_payload: Option<TypedId>,
    journal_cover_payload: Option<TypedId>,
    strict: Option<StrictWitnessStatus>,
    strict_unsatisfied: usize,
    raw_objects: usize,
    redacted_objects: usize,
}

impl Facts {
    fn new(section: ProofSection) -> Self {
        Self {
            section,
            domain: None,
            journal_log: None,
            target_log: None,
            capsule_binding: None,
            subject_match: true,
            occurrence: false,
            registry_match: true,
            coverage: None,
            witness: None,
            freshness: None,
            time_tier: None,
            missing_time_refs: 0,
            note_digest: None,
            publication_digest: None,
            publication_size: None,
            publication_max_cut: None,
            native_head_payloads: None,
            target_cover_payload: None,
            journal_cover_payload: None,
            strict: None,
            strict_unsatisfied: 0,
            raw_objects: 0,
            redacted_objects: 0,
        }
    }
}

impl ValidatedProofSection for Facts {
    fn section(&self) -> ProofSection {
        self.section
    }
    fn domain(&self) -> Option<[u8; 16]> {
        self.domain
    }
    fn journal_log(&self) -> Option<[u8; 16]> {
        self.journal_log
    }
    fn target_log(&self) -> Option<[u8; 16]> {
        self.target_log
    }
    fn capsule_binding(&self) -> Option<TypedId> {
        self.capsule_binding.clone()
    }
    fn subject_matches(&self, _pin: &ProofSubjectPin) -> bool {
        self.subject_match
    }
    fn subject_occurrence_present(&self, _pin: &ProofSubjectPin) -> bool {
        self.occurrence
    }
    fn registry_matches(&self, _pin: &ProofSubjectPin) -> bool {
        self.registry_match
    }
    fn journal_coverage(&self) -> Option<(u64, u64)> {
        self.coverage
    }
    fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
        self.witness
    }
    fn freshness(&self) -> Option<FreshnessStatus> {
        self.freshness
    }
    fn time_tier(&self) -> Option<TimeTier> {
        self.time_tier
    }
    fn missing_time_ref_count(&self) -> usize {
        self.missing_time_refs
    }
    fn note_covering_digest(&self) -> Option<[u8; 32]> {
        self.note_digest
    }
    fn publication_covering_digest(&self) -> Option<[u8; 32]> {
        self.publication_digest
    }
    fn publication_covering_size(&self) -> Option<u64> {
        self.publication_size
    }
    fn publication_max_cut(&self) -> Option<u64> {
        self.publication_max_cut
    }
    fn native_head_payload_set(&self) -> Option<BTreeSet<TypedId>> {
        self.native_head_payloads.clone()
    }
    fn native_head_payload(&self, role: NativeHeadRole) -> Option<TypedId> {
        match role {
            NativeHeadRole::TargetCover => self.target_cover_payload.clone(),
            NativeHeadRole::JournalCover => self.journal_cover_payload.clone(),
            _ => None,
        }
    }

    fn strict_witness(&self) -> Option<StrictWitnessStatus> {
        self.strict
    }
    fn strict_unsatisfied_count(&self) -> usize {
        self.strict_unsatisfied
    }
    fn raw_object_count(&self) -> usize {
        self.raw_objects
    }
    fn redacted_object_count(&self) -> usize {
        self.redacted_objects
    }
}

fn valid_facts(pin: &ProofSubjectPin) -> Vec<Facts> {
    let binding = TypedId::sha384_filled(0x70);
    let native_payloads: BTreeSet<_> = [TypedId::sha384_filled(0x81), TypedId::sha384_filled(0x82)]
        .into_iter()
        .collect();
    let mut subject = Facts::new(ProofSection::SubjectReplay);
    subject.domain = Some(pin.domain);
    subject.journal_log = Some(pin.journal_log);
    subject.target_log = Some(pin.target_log);

    let mut native = Facts::new(ProofSection::NativeRolePaths);
    native.domain = Some(pin.domain);
    native.journal_log = Some(pin.journal_log);
    native.target_log = Some(pin.target_log);
    native.capsule_binding = Some(binding.clone());
    native.target_cover_payload = Some(TypedId::sha384_filled(0x81));
    native.journal_cover_payload = Some(TypedId::sha384_filled(0x82));
    native.native_head_payloads = Some(native_payloads.clone());

    let mut history = Facts::new(ProofSection::History);
    history.occurrence = true;
    history.coverage = Some((5, 9));

    let mut cold = Facts::new(ProofSection::ColdTrust);
    cold.domain = Some(pin.domain);
    cold.journal_log = Some(pin.journal_log);

    let mut note = Facts::new(ProofSection::NoteTime);
    note.capsule_binding = Some(binding.clone());
    note.witness = Some(WitnessQuorumStatus::Met {
        required: 2,
        seen: 3,
    });
    note.freshness = Some(FreshnessStatus::Fresh);
    note.time_tier = Some(TimeTier::OperatorBoundedTime);
    note.note_digest = Some(NOTE);

    let mut publication = Facts::new(ProofSection::PublicationRoles);
    publication.publication_digest = Some(NOTE);
    publication.publication_size = Some(18);
    publication.publication_max_cut = Some(9);
    publication.native_head_payloads = Some(native_payloads);

    let mut strict = Facts::new(ProofSection::StrictHeads);
    strict.strict = Some(StrictWitnessStatus::Verified);
    strict.capsule_binding = Some(binding);
    strict.target_cover_payload = Some(TypedId::sha384_filled(0x81));
    strict.journal_cover_payload = Some(TypedId::sha384_filled(0x82));

    let mut objects = Facts::new(ProofSection::ObjectClosure);
    objects.raw_objects = pin.objects.len();

    vec![
        subject,
        native,
        history,
        cold,
        note,
        publication,
        strict,
        objects,
    ]
}

fn compose(
    pin: &ProofSubjectPin,
    facts: &[Facts],
    requirements: ProofCompositionRequirements,
) -> Result<ProofComposition, ProofCompositionError> {
    let sections: Vec<_> = facts
        .iter()
        .map(|facts| facts as &dyn ValidatedProofSection)
        .collect();
    compose_proof(&ProofCompositionInput {
        subject: pin,
        sections: &sections,
        requirements,
        observations: ProofCompositionObservations::default(),
    })
}

fn fact_mut(facts: &mut [Facts], section: ProofSection) -> &mut Facts {
    facts
        .iter_mut()
        .find(|facts| facts.section == section)
        .expect("fixture section")
}

fn has_gap(result: &ProofComposition, dependency: ProofDependency) -> bool {
    result.missing_dependencies.contains(&dependency)
}

#[test]
fn at01_positive_complete_composition_is_pinned_and_affirmative() {
    let pin = pin();
    let facts = valid_facts(&pin);
    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("complete proof composes");

    assert_eq!(composed.completion, ProofCompletion::Complete);
    assert!(composed.missing_dependencies.is_empty());
    assert_eq!(composed.subject, pin);
    assert_eq!(composed.journal_coverage, Some((5, 9)));
    assert_eq!(composed.publication_covering_size, Some(18));
    assert_eq!(composed.publication_max_cut, Some(9));
    assert_eq!(composed.status.integrity, IntegrityStatus::Passed);
    assert_eq!(composed.status.order, OrderStatus::Ordered);
    assert_eq!(
        composed.status.authorization,
        AuthorizationStatus::Authorized
    );
    assert_eq!(
        composed.status.witness_quorum,
        WitnessQuorumStatus::Met {
            required: 2,
            seen: 3
        }
    );
    assert_eq!(
        composed.status.strict_witness,
        StrictWitnessStatus::Verified
    );
    assert_eq!(composed.status.freshness, FreshnessStatus::Fresh);
    assert_eq!(composed.status.time_tier, TimeTier::OperatorBoundedTime);
    assert_eq!(
        composed.status.redaction_status,
        RedactionStatus::NotRedacted
    );
    assert!(composed.affirmative());
}

#[test]
fn at01_mutant_missing_subject_history_is_incomplete_never_green() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::History).occurrence = false;

    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("absent occurrence is incomplete, not a hard failure");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::SubjectHistory));
    assert!(!composed.affirmative());
}

#[test]
fn at06_mutant_substituted_trust_scope_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::ColdTrust).domain = Some([0x99; 16]);

    let failure = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect_err("certificate evidence from another domain must not pin");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "domain");
    assert_eq!(failure.section, Some(ProofSection::ColdTrust));
}

#[test]
fn at06_mutant_substituted_journal_root_scope_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::ColdTrust).journal_log = Some([0x98; 16]);

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("a substituted journal trust root must not compose");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "journal-log");
    assert_eq!(failure.section, Some(ProofSection::ColdTrust));
}

#[test]
fn at18_mutant_cross_capsule_note_substitution_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::NoteTime).capsule_binding =
        Some(TypedId::sha384_filled(0x99));

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("a valid note for another capsule is not evidence for this one");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "capsule-binding");
    assert_eq!(failure.section, Some(ProofSection::NoteTime));
}

#[test]
fn at18_mutant_missing_freshness_dependency_is_incomplete_never_green() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::NoteTime).freshness = Some(FreshnessStatus::Unknown);

    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("missing freshness is an incomplete evidence result");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::FreshnessEvidence));
    assert_eq!(composed.status.freshness, FreshnessStatus::Unknown);
    assert!(!composed.affirmative());
}

#[test]
fn at21_mutant_journal_coverage_gap_is_incomplete() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::History).coverage = Some((8, 9));

    let composed = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect("coverage that starts after the subject is incomplete");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::SubjectHistory));
    assert!(!composed.affirmative());
}

#[test]
fn at21_mutant_publication_note_digest_mismatch_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::PublicationRoles).publication_digest = Some([0x55; 32]);

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("publication coverage must name the same covering note");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "publication.covering-note");
    assert_eq!(failure.section, Some(ProofSection::PublicationRoles));
}

#[test]
fn at18_mutant_publication_head_coverage_mismatch_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::PublicationRoles).native_head_payloads =
        Some([TypedId::sha384_filled(0x81)].into_iter().collect());

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("publication evidence must cover the supplied native heads");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "publication.native-heads");
    assert_eq!(failure.section, Some(ProofSection::PublicationRoles));
}

#[test]
fn at18_mutant_strict_capsule_binding_mismatch_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::StrictHeads).capsule_binding =
        Some(TypedId::sha384_filled(0x99));

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("strict evidence must bind the same capsule, note and roster context");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "strict.capsule-binding");
    assert_eq!(failure.section, Some(ProofSection::StrictHeads));
}

#[test]
fn historical_replay_freshness_override_is_a_dependency_gap_when_required() {
    let pin = pin();
    let facts = valid_facts(&pin);
    let sections: Vec<_> = facts
        .iter()
        .map(|facts| facts as &dyn ValidatedProofSection)
        .collect();
    let composed = compose_proof(&ProofCompositionInput {
        subject: &pin,
        sections: &sections,
        requirements: ProofCompositionRequirements::live_admission(false),
        observations: ProofCompositionObservations {
            historical_replay: true,
            ..ProofCompositionObservations::default()
        },
    })
    .expect("historical freshness downgrade is represented as missing evidence");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::FreshnessEvidence));
    assert_eq!(composed.status.freshness, FreshnessStatus::NotEvaluated);
    assert!(!composed.affirmative());
}

#[test]
fn one_missing_required_section_yields_incomplete_never_green() {
    for omitted in [
        ProofSection::SubjectReplay,
        ProofSection::NativeRolePaths,
        ProofSection::History,
        ProofSection::ColdTrust,
        ProofSection::NoteTime,
        ProofSection::PublicationRoles,
        ProofSection::ObjectClosure,
    ] {
        let pin = pin();
        let facts: Vec<_> = valid_facts(&pin)
            .into_iter()
            .filter(|facts| facts.section != omitted)
            .collect();
        let composed = compose(&pin, &facts, ProofCompositionRequirements::structural())
            .expect("one absent section is an incomplete result");

        assert_eq!(
            composed.completion,
            ProofCompletion::Incomplete,
            "{omitted}"
        );
        assert!(
            has_gap(&composed, ProofDependency::Section(omitted)),
            "{omitted}"
        );
        assert!(!composed.status.core_checks_passed(), "{omitted}");
        assert!(!composed.affirmative(), "{omitted}");
    }
}

#[test]
fn strict_head_dependency_is_incomplete_when_required() {
    let pin = pin();
    let facts: Vec<_> = valid_facts(&pin)
        .into_iter()
        .filter(|facts| facts.section != ProofSection::StrictHeads)
        .collect();
    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("required strict evidence is a dependency");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(
        &composed,
        ProofDependency::Section(ProofSection::StrictHeads)
    ));
    assert_eq!(composed.status.strict_witness, StrictWitnessStatus::Missing);
    assert!(!composed.affirmative());
}

#[test]
fn not_required_strict_output_does_not_satisfy_a_strict_requirement() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::StrictHeads).strict = Some(StrictWitnessStatus::NotRequired);

    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("not-required strict evidence is absent for a strict requirement");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::StrictWitness));
    assert!(!composed.affirmative());
}

#[test]
fn not_evaluated_freshness_does_not_satisfy_a_live_requirement() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::NoteTime).freshness = Some(FreshnessStatus::NotEvaluated);

    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("unevaluated freshness is absent for a live requirement");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::FreshnessEvidence));
    assert!(!composed.affirmative());
}

#[test]
fn missing_time_material_witness_and_strict_quorum_are_first_class_gaps() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    let note = fact_mut(&mut facts, ProofSection::NoteTime);
    note.missing_time_refs = 1;
    note.witness = Some(WitnessQuorumStatus::Unknown);
    let strict = fact_mut(&mut facts, ProofSection::StrictHeads);
    strict.strict = Some(StrictWitnessStatus::Missing);
    strict.strict_unsatisfied = 1;

    let composed = compose(
        &pin,
        &facts,
        ProofCompositionRequirements::live_admission(true),
    )
    .expect("withheld evidence is incomplete");

    assert_eq!(composed.completion, ProofCompletion::Incomplete);
    assert!(has_gap(&composed, ProofDependency::TimeMaterial));
    assert!(has_gap(&composed, ProofDependency::WitnessQuorum));
    assert!(has_gap(&composed, ProofDependency::StrictWitness));
    assert!(!composed.affirmative());
}

#[test]
fn at18_mutant_strict_head_payload_substitution_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::StrictHeads).target_cover_payload =
        Some(TypedId::sha384_filled(0x99));

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("strict evidence must witness the same native checkpoint");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "strict.native-head");
    assert_eq!(failure.section, Some(ProofSection::StrictHeads));
}

#[test]
fn duplicate_validated_section_is_refused() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    let duplicate = facts[0].clone();
    facts.push(duplicate);

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("duplicate section outputs are refused");

    assert_eq!(failure.kind, ProofCompositionErrorKind::DuplicateSection);
    assert_eq!(failure.section, Some(ProofSection::SubjectReplay));
}

#[test]
fn mismatched_subject_pin_is_a_scope_error_not_incomplete() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    facts[0].subject_match = false;

    let failure = compose(&pin, &facts, ProofCompositionRequirements::structural())
        .expect_err("evidence for another subject is a scope error");

    assert_eq!(failure.kind, ProofCompositionErrorKind::ScopeMismatch);
    assert_eq!(failure.field, "subject-pin");
    assert_eq!(failure.section, Some(ProofSection::SubjectReplay));
}

#[test]
fn redaction_approval_time_and_legacy_dimensions_remain_orthogonal() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::NoteTime).time_tier = Some(TimeTier::WitnessLagObserved);
    let objects = fact_mut(&mut facts, ProofSection::ObjectClosure);
    objects.raw_objects = 1;
    objects.redacted_objects = 1;

    let sections: Vec<_> = facts
        .iter()
        .map(|facts| facts as &dyn ValidatedProofSection)
        .collect();
    let composed = compose_proof(&ProofCompositionInput {
        subject: &pin,
        sections: &sections,
        requirements: ProofCompositionRequirements::structural(),
        observations: ProofCompositionObservations {
            approval_assurance: ApprovalAssurance::None,
            legacy_unbound: LegacyUnbound::Unbound,
            flags: [VerifierFlag::WitnessLagObserved].into_iter().collect(),
            historical_replay: false,
        },
    })
    .expect("orthogonal dimensions compose");

    assert_eq!(composed.completion, ProofCompletion::Complete);
    assert_eq!(composed.status.time_tier, TimeTier::WitnessLagObserved);
    assert_eq!(
        composed.status.redaction_status,
        RedactionStatus::PartiallyRedacted
    );
    assert_eq!(composed.status.approval_assurance, ApprovalAssurance::None);
    assert_eq!(composed.status.legacy_unbound, LegacyUnbound::Unbound);
    assert!(composed
        .status
        .flags
        .contains(&VerifierFlag::WitnessLagObserved));
    assert!(composed.affirmative());
}

#[test]
fn historical_replay_does_not_require_live_freshness() {
    let pin = pin();
    let mut facts = valid_facts(&pin);
    fact_mut(&mut facts, ProofSection::NoteTime).freshness = Some(FreshnessStatus::Unknown);

    let sections: Vec<_> = facts
        .iter()
        .map(|facts| facts as &dyn ValidatedProofSection)
        .collect();
    let composed = compose_proof(&ProofCompositionInput {
        subject: &pin,
        sections: &sections,
        requirements: ProofCompositionRequirements {
            strict_witnesses: true,
            freshness: false,
            operator_time: true,
        },
        observations: ProofCompositionObservations {
            historical_replay: true,
            ..ProofCompositionObservations::default()
        },
    })
    .expect("historical replay composes");

    assert_eq!(composed.completion, ProofCompletion::Complete);
    assert_eq!(composed.status.freshness, FreshnessStatus::NotEvaluated);
    assert!(composed.affirmative());
}

#[test]
fn concrete_history_output_exposes_exact_subject_occurrence_and_registry() {
    let pin = pin();
    let mut census = pqvcs_server_proofs_core::proof_preimage::DependencyCensus::default();
    census.projected_entries.insert(OccurrenceKey {
        seq: pin.seq,
        form: PreimageForm::ProjectedEntry,
        subject: pin.subject.clone(),
    });
    census.statements = pin.statements.clone();
    let history = pqvcs_server_proofs_core::suffix_preimages::VerifiedHistory {
        first_seq: 5,
        last_seq: 9,
        event_count: 5,
        dictionary: pqvcs_server_proofs_core::proof_preimage::ProofPreimageDictionary {
            preimages: Vec::new(),
            objects: Vec::new(),
        },
        census,
        final_policies: BTreeMap::new(),
        warm_start: None,
        end_start: pqvcs_server_proofs_core::suffix_preimages::WarmStart {
            domain: DOMAIN,
            journal: JOURNAL,
            genesis_policy_payload: b"policy".to_vec(),
            genesis_region: b"region".to_vec(),
            bindings: BTreeMap::new(),
            first_seq: 10,
            native_hash: HashAlg::Sha384,
            prior_header_digest: vec![0x31; 48],
            identity_size: 0,
            identity_root: vec![0x32; 48],
            policies: Vec::new(),
        },
    };

    assert!(history.subject_occurrence_present(&pin));
    assert!(history.registry_matches(&pin));
    assert_eq!(history.journal_coverage(), Some((5, 9)));

    let mut wrong = pin.clone();
    wrong.seq = 8;
    assert!(!history.subject_occurrence_present(&wrong));
}

#[test]
fn concrete_object_closure_output_exposes_registry_and_redaction_counts() {
    let pin = pin();
    let objects = pin
        .objects
        .iter()
        .map(
            |original| pqvcs_server_proofs_core::object_role_closure::VerifiedObject {
                original: original.clone(),
                role: pqvcs_server_proofs_core::object_role_closure::VerifiedObjectRole::RawContent,
                redaction_status: None,
                tombstone_generation: None,
            },
        )
        .collect();
    let closure = pqvcs_server_proofs_core::object_role_closure::VerifiedObjectClosure {
        objects,
        raw_count: pin.objects.len(),
        redacted_count: 0,
    };

    assert!(closure.registry_matches(&pin));
    assert_eq!(closure.raw_object_count(), pin.objects.len());
    assert_eq!(closure.redacted_object_count(), 0);

    let mut wrong = pin.clone();
    wrong.objects.insert(TypedId::sha384_filled(0x99));
    assert!(!closure.registry_matches(&wrong));
}

#[test]
fn concrete_strict_output_exposes_exact_native_head_payload() {
    let payload = TypedId::sha384_filled(0x81);
    let strict = pqvcs_server_proofs_core::strict_heads::VerifiedStrictHeads {
        capsule_binding: Some(TypedId::sha384_filled(0x70)),
        status: StrictWitnessStatus::Verified,
        heads: vec![pqvcs_server_proofs_core::strict_heads::VerifiedStrictHead {
            role: NativeHeadRole::TargetCover,
            payload: payload.clone(),
            required_operators: 1,
            operators: [[0x12; 16]].into_iter().collect(),
            witnesses: Vec::new(),
        }],
        unsatisfied: Vec::new(),
    };

    assert_eq!(
        strict.native_head_payload(NativeHeadRole::TargetCover),
        Some(payload)
    );
    assert_eq!(
        strict.native_head_payload(NativeHeadRole::JournalCover),
        None
    );
    assert_eq!(strict.strict_witness(), Some(StrictWitnessStatus::Verified));
}
