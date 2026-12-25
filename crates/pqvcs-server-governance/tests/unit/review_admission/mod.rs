use pqvcs_server_foundation::rec_codec::{Ctx, TypedId};
use pqvcs_server_identity::approval_basis::{ApprovalAssurance, AssuranceEvidence};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::hard_authorization::{
    AcceptanceWindow, AuthorizationErrorKind, DecisionEvaluationInput, DecisionPurpose,
    DecisionRequirement, DecisionWitness, Involvement, PolicyScope,
};
use pqvcs_server_identity::identity_replay::Prestate;
use pqvcs_server_ops::hold_approval::SignerClass;
use pqvcs_server_ops::review_verdict::{ReviewVerdict, Verdict};
use pqvcs_wire::policy::Policy;

// Feature: m4-server-core, Property AT-14/AT-15/AT-A-HUM: review admission
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordErrorKind, SignedHeader};
use pqvcs_server_governance::review_admission::{
    ReviewAdmission, ReviewAdmissionError, ReviewAdmissionInput, ReviewCarryRelation, ReviewEffect,
    ReviewEvaluationInput, ReviewEvaluationStatus, VerifiedReview,
};
use pqvcs_server_identity::governance_test_fixtures::{
    account, header_digest, identity_event, key, merkle, prestate, replay_fixture, roster_fixture,
    roster_fixture_with_voter1_expiry, voter, DOMAIN, JLOG, PROPOSER, REPO, SERVICE, VOTER1,
    VOTER2,
};
use pqvcs_server_identity::hard_authorization::{AssuranceLevel, DecisionAttribution};
use pqvcs_server_identity::identity_v2;
use pqvcs_server_ops::review_verdict::{Carry, Relation};
use pqvcs_wire::policy::Rule;
use pqvcs_wire_test_support::wire as e;

fn revocation_prestate() -> Prestate {
    let mut fixture = roster_fixture();
    let subject = [
        identity_v2::TAG.to_vec(),
        e::sh_strict(VOTER1),
        e::d(0xd0),
        e::d(0x1d),
        e::d(VOTER1),
        e::d(0x21),
        e::u(0),
        e::u(6),
        e::u(1),
        e::u(1),
        e::k(VOTER1),
        e::b(b""),
        e::u(0),
        e::u(0),
        e::u(0),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat();
    let leaf = vec![0x66; 13];
    let refs: Vec<&[u8]> = fixture.leaves.iter().map(Vec::as_slice).collect();
    let event = identity_event(
        fixture.events.len() as u64,
        &header_digest(fixture.events.last().expect("genesis")),
        &subject,
        &leaf,
        fixture.leaves.len() as u64,
        &merkle(&refs),
    );
    fixture.events.push(event);
    fixture.subjects.push(subject);
    fixture.leaves.push(leaf);
    replay_fixture(&fixture)
}

fn review_policy(threshold: u64, eligible: &[[u8; 16]], assurance: AssuranceLevel) -> Policy {
    Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 3,
        previous: vec![0x77; 48],
        proposer_account: account(PROPOSER),
        proposer_key: key(PROPOSER),
        update_threshold: 2,
        voters: vec![voter(VOTER1), voter(VOTER2)],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules: vec![
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 2,
            },
            Rule::Hold {
                trigger: 2,
                pattern: b"**".to_vec(),
                parameter: 0,
                threshold,
                eligible: eligible.to_vec(),
                assurance: assurance.as_u64(),
                ttl_ms: 500,
                review_required: true,
            },
        ],
    }
}

fn decision_requirement(
    threshold: u64,
    eligible: &[[u8; 16]],
    assurance: AssuranceLevel,
) -> DecisionRequirement {
    DecisionRequirement {
        threshold,
        eligible: eligible.to_vec(),
        assurance,
        purpose: DecisionPurpose::Review,
    }
}

fn scope() -> PolicyScope {
    PolicyScope {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 3,
    }
}

fn window() -> AcceptanceWindow {
    AcceptanceWindow {
        lower_ms: 10,
        upper_ms: 20,
    }
}

fn involvement() -> Involvement {
    Involvement {
        proposer_account: account(PROPOSER),
        author_account: account(PROPOSER),
        delegator_account: None,
    }
}

fn id(seed: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![seed; 48],
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: DOMAIN,
        journal: JLOG,
        repo: Some(REPO),
        target_log: REPO,
        policy_epoch: 3,
    }
}

fn header(seed: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key(seed)],
        profile_offset: 0,
    }
}

fn verdict(seed: u8, action: Verdict) -> ReviewVerdict {
    ReviewVerdict {
        header: header(seed),
        ctx: ctx(),
        candidate: id(0xc1),
        generation: 7,
        account: account(seed),
        verdict: action,
        carry: Carry::Exact,
        involvement: 0,
        expires_ms: 30,
    }
}

fn verified(seed: u8) -> VerifiedReview {
    VerifiedReview {
        key: key(seed),
        role: Role::OriginalSubject,
        signer_class: SignerClass::HumanDevice,
        attribution: DecisionAttribution::Human,
        decision_id: id(seed.wrapping_add(0x40)),
    }
}

fn admission_input<'a>(
    prestate: &'a Prestate,
    policy: &'a Policy,
    requirement: &'a DecisionRequirement,
    active: &'a ProfileSet,
) -> ReviewAdmissionInput<'a> {
    ReviewAdmissionInput {
        prestate,
        policy,
        scope: scope(),
        expected_ctx: ctx(),
        requirement,
        involvement: involvement(),
        window: window(),
        active,
        capability_enabled: true,
        review_vote_validity_ms: Some(1_000),
        no_code_change_enabled: false,
        trivial_rebase_enabled: false,
        team_policy: true,
        signed_at_ms: 10,
        open_generation: 7,
        relation: Relation::Exact,
    }
}

fn evaluation_input<'a>(
    prestate: &'a Prestate,
    policy: &'a Policy,
    requirement: &'a DecisionRequirement,
) -> ReviewEvaluationInput<'a> {
    ReviewEvaluationInput {
        expected_ctx: ctx(),
        carry_relations: &[],
        no_code_change_enabled: false,
        trivial_rebase_enabled: false,
        prestate,
        policy,
        scope: scope(),
        requirement,
        involvement: involvement(),
        window: window(),
        capability_enabled: true,
    }
}

fn isolation_evidence(seed: u8, subject_id: TypedId) -> Vec<AssuranceEvidence> {
    use pqvcs_server_identity::approval_basis::EvidenceBinding;
    let binding = EvidenceBinding {
        decision_id: verified(seed).decision_id,
        subject_id,
        account: account(seed),
        key: key(seed),
        key_role: Role::OriginalSubject,
        policy_epoch: 3,
    };
    vec![
        AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: id(seed.wrapping_add(0x30)),
            binding: binding.clone(),
        },
        AssuranceEvidence::TrustedConfirmation {
            evidence_id: id(seed.wrapping_add(0x20)),
            binding,
        },
    ]
}

mod part_1;
mod part_2;
