//! Evidence-bound approval-assurance basis (task 2.16).
//!
//! Numerical quorum and authorization are deliberately separate from human
//! assurance. A valid threshold of ordinary device signatures establishes only
//! cooperative device attribution and never independent human presence. Under
//! the branch-B independent-account rule, distinct eligible non-involved
//! accounts at the exact pre-state are structural evidence of
//! [`ApprovalAssurance::IndependentAccount`]; that label is still not human
//! presence and cannot satisfy an isolated-human floor. Isolated approval
//! requires explicit, authenticated provisioning and confirmation evidence
//! supplied by the caller and bound here to the exact decision, subject,
//! account, key, endorsement role and policy epoch.
//!
//! This module is sans-I/O and has no cryptographic backend. Its evidence types
//! are therefore facts projected from already authenticated evidence preimages,
//! in the same sense that a decision witness is a fact projected from an already
//! verified signature. The structural checks here are the authority boundary:
//! unrelated, wrong-subject, wrong-epoch, wrong-role, self-referential or
//! conflicting evidence is refused rather than ignored. There is intentionally
//! no boolean or environment-flag input that can be presented as isolation
//! evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::endorsement::Role;
use pqvcs_server_foundation::rec_codec::TypedId;

/// Half-open acceptance interval in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AcceptanceWindow {
    /// Lower bound.
    pub lower_ms: u64,
    /// Upper bound. A key whose `not_after` is less than or equal to this
    /// value does not cover the interval.
    pub upper_ms: u64,
}

/// Human-decision assurance required by signed policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssuranceLevel {
    /// Cooperative same-user device attribution.
    Cooperative,
    /// Structurally independent eligible accounts under the branch-B rule.
    /// This is not proof of human presence and never overrides the two-account
    /// floor for ordinary account evidence.
    IndependentAccount,
    /// Isolated human approval. In this edition the strongest reportable
    /// outcome is isolated-device approval with a separate trust basis.
    IsolatedHuman,
}

impl AssuranceLevel {
    /// Stable policy/v1 numeric encoding.
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Cooperative => 1,
            Self::IndependentAccount => 2,
            Self::IsolatedHuman => 3,
        }
    }

    /// Decodes the policy/v1 numeric encoding.
    pub const fn from_u64(value: u64) -> Option<Self> {
        Some(match value {
            1 => Self::Cooperative,
            2 => Self::IndependentAccount,
            3 => Self::IsolatedHuman,
            _ => return None,
        })
    }

    const fn required_rank(self) -> u8 {
        match self {
            Self::Cooperative => 1,
            Self::IndependentAccount => 2,
            Self::IsolatedHuman => 3,
        }
    }
}

/// Approval-assurance output dimension.
///
/// The positive values are evidence labels, not authorization results and not
/// counts of signatures. `IndependentAccount` means enough distinct eligible,
/// non-involved accounts signed under the branch-B independent-account rule;
/// it is still not isolated-human presence. `IsolatedDeviceApproval` means separately
/// provisioned isolated-key evidence and trusted-confirmation evidence were
/// both present for the exact decision; it is not a claim that the operating
/// system or administrator cannot be compromised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalAssurance {
    /// Approvals are not required for this object.
    NotRequired,
    /// Approval evidence was evaluated but gives no assurance.
    None,
    /// One or more ordinary same-user-capable device keys signed. This is not
    /// independent human presence, even when distinct accounts signed.
    CooperativeDeviceAttribution,
    /// Enough distinct eligible, non-involved accounts signed under the
    /// branch-B independent-account rule. This remains weaker than
    /// isolated-human assurance.
    IndependentAccount,
    /// Exact separately provisioned isolated-key and trusted-confirmation
    /// evidence was present for enough distinct eligible accounts.
    IsolatedDeviceApproval,
    /// Assurance cannot be established from the supplied evidence.
    Unknown,
}

impl ApprovalAssurance {
    #[doc(hidden)]
    pub const fn positive_rank(self) -> Option<u8> {
        match self {
            Self::CooperativeDeviceAttribution => Some(1),
            Self::IndependentAccount => Some(2),
            Self::IsolatedDeviceApproval => Some(3),
            Self::NotRequired | Self::None | Self::Unknown => None,
        }
    }

    const fn from_positive_rank(rank: u8) -> Option<Self> {
        Some(match rank {
            1 => Self::CooperativeDeviceAttribution,
            2 => Self::IndependentAccount,
            3 => Self::IsolatedDeviceApproval,
            _ => return None,
        })
    }
}

/// Exact binding every assurance evidence item must carry.
///
/// The caller must have authenticated the evidence preimage and projected these
/// fields from it. Supplying the approval credential itself as `evidence_id` is
/// invalid: an approval credential is never its own isolation evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvidenceBinding {
    /// Typed ID of the exact approval/decision payload.
    pub decision_id: TypedId,
    /// Typed ID of the exact decision subject.
    pub subject_id: TypedId,
    /// Account making the decision.
    pub account: [u8; 16],
    /// Key making the decision.
    pub key: [u8; 48],
    /// Endorsement role of the decision key.
    pub key_role: Role,
    /// Policy epoch at the exact pre-state.
    pub policy_epoch: u64,
}

/// Authenticated evidence supporting an assurance level stronger than
/// cooperative device attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssuranceEvidence {
    /// Enrollment/provisioning evidence for a separately provisioned isolated
    /// approver key.
    IsolatedKeyProvisioning {
        /// Typed ID of the isolated-key provisioning evidence preimage.
        evidence_id: TypedId,
        /// Exact decision/subject/key/epoch binding.
        binding: EvidenceBinding,
    },
    /// Trusted confirmation of the exact displayed approval by the isolated
    /// approver endpoint.
    TrustedConfirmation {
        /// Typed ID of the trusted-confirmation evidence preimage.
        evidence_id: TypedId,
        /// Exact decision/subject/key/epoch binding.
        binding: EvidenceBinding,
    },
}

impl AssuranceEvidence {
    fn evidence_id(&self) -> &TypedId {
        match self {
            Self::IsolatedKeyProvisioning { evidence_id, .. }
            | Self::TrustedConfirmation { evidence_id, .. } => evidence_id,
        }
    }

    fn binding(&self) -> &EvidenceBinding {
        match self {
            Self::IsolatedKeyProvisioning { binding, .. }
            | Self::TrustedConfirmation { binding, .. } => binding,
        }
    }

    const fn kind_rank(&self) -> u8 {
        match self {
            Self::IsolatedKeyProvisioning { .. } => 1,
            Self::TrustedConfirmation { .. } => 2,
        }
    }
}

/// One exact decision whose assurance basis is being evaluated.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DecisionBasis {
    /// Account making the decision.
    pub account: [u8; 16],
    /// Key making the decision.
    pub key: [u8; 48],
    /// Endorsement role of the decision key.
    pub key_role: Role,
    /// Typed ID of the exact approval/decision payload.
    pub decision_id: TypedId,
    /// Typed ID of the exact decision subject.
    pub subject_id: TypedId,
}

/// Input for deriving evidence-bound approval assurance.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalBasisInput<'a> {
    /// Exact subject all decisions and evidence must name.
    pub subject_id: &'a TypedId,
    /// Policy epoch at the exact pre-state.
    pub policy_epoch: u64,
    /// Distinct eligible-account threshold already required by signed policy.
    pub threshold: u64,
    /// Assurance required by signed policy.
    pub required: AssuranceLevel,
    /// Exact decisions being counted. Structural eligibility, key validity,
    /// authorship and self-approval exclusions are hard-authorization inputs
    /// and must already have been enforced.
    pub decisions: &'a [DecisionBasis],
    /// Exact authenticated assurance-evidence closure for these decisions.
    /// Supplying unrelated evidence is an error; callers must filter the
    /// closure to the exact subject before evaluation.
    pub evidence: &'a [AssuranceEvidence],
}

/// Per-account assurance evidence actually established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountApprovalBasis {
    /// Account making the decision.
    pub account: [u8; 16],
    /// Strongest exact evidence level established for this account.
    pub assurance: ApprovalAssurance,
    /// Matching isolated-key provisioning evidence ID, when present.
    pub provisioning_evidence: Option<TypedId>,
    /// Matching trusted-confirmation evidence ID, when present.
    pub confirmation_evidence: Option<TypedId>,
}

/// Whether the established assurance satisfies the signed policy requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssuranceSatisfaction {
    /// The established assurance is at least the required level.
    Satisfied,
    /// Required evidence is absent or insufficient. The enclosing hold must
    /// remain pending until expiry, then reject; it must not silently downgrade.
    MissingEvidence {
        /// Requirement from signed policy.
        required: AssuranceLevel,
        /// Strongest assurance actually established at the policy threshold.
        established: ApprovalAssurance,
        /// Distinct decision accounts below the required level.
        accounts_below_required: Vec<[u8; 16]>,
    },
}

impl AssuranceSatisfaction {
    /// Whether this result satisfies the policy requirement.
    pub const fn is_satisfied(&self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

/// Evidence-bound approval-assurance report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBasisReport {
    /// Strongest assurance established by enough distinct accounts to meet the
    /// numerical threshold. This is deliberately independent of authorization.
    pub established: ApprovalAssurance,
    /// Required assurance from signed policy.
    pub required: AssuranceLevel,
    /// Distinct-account threshold used for the derivation.
    pub threshold: u64,
    /// Per-account evidence levels, sorted by account.
    pub accounts: Vec<AccountApprovalBasis>,
    /// Whether the requirement is satisfied, and if not what is missing.
    pub satisfaction: AssuranceSatisfaction,
}

/// Why assurance evidence could not be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalBasisErrorKind {
    /// The input is structurally inconsistent, such as a zero threshold or an
    /// incorrectly shaped typed ID.
    InvalidInput,
    /// A decision does not name the exact subject, or one non-subject decision
    /// payload ID is reused with conflicting signer facts.
    DecisionBindingMismatch,
    /// Evidence is malformed, self-referential, duplicated with conflicting
    /// contents or names an unknown decision.
    MalformedEvidence,
    /// Evidence names a known decision but disagrees with its subject, account,
    /// key, role or policy epoch.
    EvidenceBindingMismatch,
}

impl ApprovalBasisErrorKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "ERR_APPROVAL_BASIS_INVALID_INPUT",
            Self::DecisionBindingMismatch => "ERR_APPROVAL_BASIS_DECISION_BINDING",
            Self::MalformedEvidence => "ERR_APPROVAL_BASIS_MALFORMED_EVIDENCE",
            Self::EvidenceBindingMismatch => "ERR_APPROVAL_BASIS_EVIDENCE_BINDING",
        }
    }
}

/// Exact assurance-basis refusal. `position` is the zero-based decision or
/// evidence index relevant to the refusal, or zero for an input-wide failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApprovalBasisError {
    /// Refusal kind.
    pub kind: ApprovalBasisErrorKind,
    /// Zero-based item index relevant to the refusal.
    pub position: usize,
}

impl ApprovalBasisError {
    const fn new(kind: ApprovalBasisErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for ApprovalBasisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at item {}", self.code(), self.position)
    }
}

impl std::error::Error for ApprovalBasisError {}

fn valid_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

fn usize_as_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

type DecisionKey = (TypedId, [u8; 16], [u8; 48], Role);

fn decision_key(decision: &DecisionBasis) -> DecisionKey {
    (
        decision.decision_id.clone(),
        decision.account,
        decision.key,
        decision.key_role,
    )
}

fn evidence_parts(item: &AssuranceEvidence) -> (u8, &TypedId, &EvidenceBinding) {
    (item.kind_rank(), item.evidence_id(), item.binding())
}

/// Derives approval assurance from exact evidence. Raw signer count alone is
/// never human independence; only the signed branch-B rule may use distinct
/// eligible non-involved accounts as structural `IndependentAccount` evidence.
/// The input decision set must already be signature-verified and
/// authority-filtered; this evaluator decides what the evidence may truthfully
/// be called.
pub fn evaluate_approval_basis(
    input: ApprovalBasisInput<'_>,
) -> Result<ApprovalBasisReport, ApprovalBasisError> {
    evaluate_approval_basis_impl(input, false)
}

// The journal review reducer has already verified each source-to-target relation.
// Evidence still binds to the original signed subject of each retained decision.
#[doc(hidden)]
pub fn evaluate_carried_review_basis(
    input: ApprovalBasisInput<'_>,
) -> Result<ApprovalBasisReport, ApprovalBasisError> {
    evaluate_approval_basis_impl(input, true)
}

fn evaluate_approval_basis_impl(
    input: ApprovalBasisInput<'_>,
    allow_carried_review: bool,
) -> Result<ApprovalBasisReport, ApprovalBasisError> {
    if input.threshold == 0 || !valid_id(input.subject_id) {
        return Err(ApprovalBasisError::new(
            ApprovalBasisErrorKind::InvalidInput,
            0,
        ));
    }

    let mut unique_decision_payloads: BTreeMap<TypedId, usize> = BTreeMap::new();
    let mut decision_indexes_by_id: BTreeMap<TypedId, Vec<usize>> = BTreeMap::new();
    let mut accounts = BTreeSet::new();
    for (index, decision) in input.decisions.iter().enumerate() {
        if !valid_id(&decision.decision_id)
            || !valid_id(&decision.subject_id)
            || (!allow_carried_review && decision.subject_id != *input.subject_id)
        {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::DecisionBindingMismatch,
                index,
            ));
        }
        if decision.decision_id != decision.subject_id {
            if let Some(first) = unique_decision_payloads.get(&decision.decision_id) {
                let prior = input.decisions.get(*first).ok_or_else(|| {
                    ApprovalBasisError::new(ApprovalBasisErrorKind::InvalidInput, 0)
                })?;
                if prior.account != decision.account
                    || prior.key != decision.key
                    || prior.key_role != decision.key_role
                    || prior.subject_id != decision.subject_id
                {
                    return Err(ApprovalBasisError::new(
                        ApprovalBasisErrorKind::DecisionBindingMismatch,
                        index,
                    ));
                }
            } else {
                unique_decision_payloads.insert(decision.decision_id.clone(), index);
            }
        }
        decision_indexes_by_id
            .entry(decision.decision_id.clone())
            .or_default()
            .push(index);
        accounts.insert((decision.account, decision.key));
    }

    let mut evidence_by_id: BTreeMap<TypedId, (u8, EvidenceBinding)> = BTreeMap::new();
    let mut provisioning: BTreeMap<DecisionKey, TypedId> = BTreeMap::new();
    let mut confirmation: BTreeMap<DecisionKey, TypedId> = BTreeMap::new();

    for (index, item) in input.evidence.iter().enumerate() {
        let (kind, evidence_id, binding) = evidence_parts(item);
        if !valid_id(evidence_id)
            || !valid_id(&binding.decision_id)
            || !valid_id(&binding.subject_id)
            || evidence_id == &binding.decision_id
            || evidence_id == &binding.subject_id
            || decision_indexes_by_id.contains_key(evidence_id)
        {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::MalformedEvidence,
                index,
            ));
        }
        if let Some((prior_kind, prior_binding)) = evidence_by_id.get(evidence_id) {
            if *prior_kind != kind || *prior_binding != *binding {
                return Err(ApprovalBasisError::new(
                    ApprovalBasisErrorKind::MalformedEvidence,
                    index,
                ));
            }
            continue;
        }
        let Some(candidate_indexes) = decision_indexes_by_id.get(&binding.decision_id) else {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::MalformedEvidence,
                index,
            ));
        };
        let mut matching_decision = None;
        for decision_index in candidate_indexes {
            let decision = input
                .decisions
                .get(*decision_index)
                .ok_or_else(|| ApprovalBasisError::new(ApprovalBasisErrorKind::InvalidInput, 0))?;
            if binding.account == decision.account
                && binding.key == decision.key
                && binding.key_role == decision.key_role
            {
                matching_decision = Some(decision);
                break;
            }
        }
        let Some(decision) = matching_decision else {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::EvidenceBindingMismatch,
                index,
            ));
        };
        let bound =
            binding.policy_epoch == input.policy_epoch && binding.subject_id == decision.subject_id;
        if !bound {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::EvidenceBindingMismatch,
                index,
            ));
        }
        evidence_by_id.insert(evidence_id.clone(), (kind, binding.clone()));
        let key = decision_key(decision);
        match item {
            AssuranceEvidence::IsolatedKeyProvisioning { .. } => {
                if provisioning
                    .insert(key.clone(), evidence_id.clone())
                    .is_some()
                {
                    return Err(ApprovalBasisError::new(
                        ApprovalBasisErrorKind::MalformedEvidence,
                        index,
                    ));
                }
            }
            AssuranceEvidence::TrustedConfirmation { .. } => {
                if confirmation.insert(key, evidence_id.clone()).is_some() {
                    return Err(ApprovalBasisError::new(
                        ApprovalBasisErrorKind::MalformedEvidence,
                        index,
                    ));
                }
            }
        }
    }

    let mut per_account: BTreeMap<[u8; 16], AccountApprovalBasis> = BTreeMap::new();
    for (account, _key) in accounts {
        per_account.insert(
            account,
            AccountApprovalBasis {
                account,
                assurance: ApprovalAssurance::CooperativeDeviceAttribution,
                provisioning_evidence: None,
                confirmation_evidence: None,
            },
        );
    }

    for (index, decision) in input.decisions.iter().enumerate() {
        let key = decision_key(decision);
        let provisioning_id = provisioning.get(&key).cloned();
        let confirmation_id = confirmation.get(&key).cloned();
        let isolated = provisioning_id.is_some() && confirmation_id.is_some();
        let (rank, assurance) = if isolated {
            (3, ApprovalAssurance::IsolatedDeviceApproval)
        } else {
            (1, ApprovalAssurance::CooperativeDeviceAttribution)
        };
        let Some(account_basis) = per_account.get_mut(&decision.account) else {
            return Err(ApprovalBasisError::new(
                ApprovalBasisErrorKind::InvalidInput,
                index,
            ));
        };
        let current_rank = account_basis.assurance.positive_rank().unwrap_or(0);
        if rank > current_rank {
            account_basis.assurance = assurance;
            account_basis.provisioning_evidence = provisioning_id;
            account_basis.confirmation_evidence = confirmation_id;
        }
    }

    let distinct_accounts = usize_as_u64(per_account.len());
    let isolated_accounts = usize_as_u64(
        per_account
            .values()
            .filter(|basis| basis.assurance == ApprovalAssurance::IsolatedDeviceApproval)
            .count(),
    );
    let independent_floor = input.threshold.max(2);
    let best_rank = if isolated_accounts >= input.threshold {
        3
    } else if input.required != AssuranceLevel::Cooperative
        && distinct_accounts >= independent_floor
    {
        2
    } else if distinct_accounts >= input.threshold {
        1
    } else {
        0
    };
    let established =
        ApprovalAssurance::from_positive_rank(best_rank).unwrap_or(ApprovalAssurance::None);
    let required_rank = input.required.required_rank();
    let established_rank = established.positive_rank().unwrap_or(0);
    let accounts_below_required: Vec<[u8; 16]> = per_account
        .values()
        .filter(|basis| basis.assurance.positive_rank().unwrap_or(0) < required_rank)
        .map(|basis| basis.account)
        .collect();
    let satisfaction = if established_rank >= required_rank {
        AssuranceSatisfaction::Satisfied
    } else {
        AssuranceSatisfaction::MissingEvidence {
            required: input.required,
            established,
            accounts_below_required,
        }
    };

    Ok(ApprovalBasisReport {
        established,
        required: input.required,
        threshold: input.threshold,
        accounts: per_account.into_values().collect(),
        satisfaction,
    })
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-A-HUM: evidence-bound approval basis
    use super::*;

    fn account(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn key(seed: u8) -> [u8; 48] {
        [seed; 48]
    }

    fn decision(seed: u8, subject: &TypedId) -> DecisionBasis {
        DecisionBasis {
            account: account(seed),
            key: key(seed),
            key_role: Role::OriginalSubject,
            decision_id: TypedId::sha384_filled(seed),
            subject_id: subject.clone(),
        }
    }

    fn binding(decision: &DecisionBasis, epoch: u64) -> EvidenceBinding {
        EvidenceBinding {
            decision_id: decision.decision_id.clone(),
            subject_id: decision.subject_id.clone(),
            account: decision.account,
            key: decision.key,
            key_role: decision.key_role,
            policy_epoch: epoch,
        }
    }

    fn provisioning(seed: u8, binding: EvidenceBinding) -> AssuranceEvidence {
        AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: TypedId::sha384_filled(seed),
            binding,
        }
    }

    fn confirmation(seed: u8, binding: EvidenceBinding) -> AssuranceEvidence {
        AssuranceEvidence::TrustedConfirmation {
            evidence_id: TypedId::sha384_filled(seed),
            binding,
        }
    }

    fn input<'a>(
        subject: &'a TypedId,
        threshold: u64,
        required: AssuranceLevel,
        decisions: &'a [DecisionBasis],
        evidence: &'a [AssuranceEvidence],
    ) -> ApprovalBasisInput<'a> {
        ApprovalBasisInput {
            subject_id: subject,
            policy_epoch: 7,
            threshold,
            required,
            decisions,
            evidence,
        }
    }

    fn err_kind(
        result: Result<ApprovalBasisReport, ApprovalBasisError>,
    ) -> (ApprovalBasisErrorKind, usize) {
        let error = result.expect_err("basis must refuse");
        (error.kind, error.position)
    }

    #[test]
    fn positive_cooperative_quorum_is_distinct_from_authorization() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject), decision(2, &subject)];
        let report = evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::Cooperative,
            &decisions,
            &[],
        ))
        .expect("cooperative quorum");
        assert_eq!(
            report.established,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert!(report.satisfaction.is_satisfied());
        assert_eq!(report.accounts.len(), 2);
    }

    #[test]
    fn branch_b_distinct_accounts_are_independent_account_never_human_presence() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject), decision(2, &subject)];
        let report = evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &[],
        ))
        .expect("branch-B independent-account quorum");
        assert_eq!(report.established, ApprovalAssurance::IndependentAccount);
        assert!(report.satisfaction.is_satisfied());
    }

    #[test]
    fn shared_subject_endorsements_are_identified_by_signer() {
        let subject = TypedId::sha384_filled(90);
        let mut first = decision(1, &subject);
        let mut second = decision(2, &subject);
        first.decision_id = subject.clone();
        second.decision_id = subject.clone();
        let decisions = vec![first, second];
        let evidence = vec![
            provisioning(41, binding(&decisions[1], 7)),
            confirmation(51, binding(&decisions[1], 7)),
        ];
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))
        .expect("shared-subject endorsements evaluate by signer");
        assert_eq!(
            report.established,
            ApprovalAssurance::IsolatedDeviceApproval
        );
        assert_eq!(
            report.accounts[0].assurance,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert_eq!(
            report.accounts[1].assurance,
            ApprovalAssurance::IsolatedDeviceApproval
        );
    }

    #[test]
    fn one_account_never_satisfies_independent_account_even_at_threshold_one() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &[],
        ))
        .expect("single account still produces a lower report");
        assert_eq!(
            report.established,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert_eq!(
            report.satisfaction,
            AssuranceSatisfaction::MissingEvidence {
                required: AssuranceLevel::IndependentAccount,
                established: ApprovalAssurance::CooperativeDeviceAttribution,
                accounts_below_required: vec![account(1)],
            }
        );
    }

    #[test]
    fn distinct_accounts_under_a_cooperative_rule_stay_cooperative() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject), decision(2, &subject)];
        let report = evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::Cooperative,
            &decisions,
            &[],
        ))
        .expect("cooperative branch-A report");
        assert_eq!(
            report.established,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert!(report.satisfaction.is_satisfied());
    }

    #[test]
    fn second_account_is_lower_supported_outcome_until_isolation_qualifies() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject), decision(2, &subject)];
        let report = evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &[],
        ))
        .expect("ordinary distinct accounts produce a lower report");
        assert_eq!(report.established, ApprovalAssurance::IndependentAccount);
        assert!(!report.satisfaction.is_satisfied());
    }

    #[test]
    fn positive_isolated_device_approval_requires_provisioning_and_confirmation() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject), decision(2, &subject)];
        let mut evidence = Vec::new();
        for (offset, item) in decisions.iter().enumerate() {
            let seed = u8::try_from(offset).expect("small fixture");
            evidence.push(provisioning(41 + seed, binding(item, 7)));
            evidence.push(confirmation(51 + seed, binding(item, 7)));
        }
        let report = evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))
        .expect("isolated approval evidence quorum");
        assert_eq!(
            report.established,
            ApprovalAssurance::IsolatedDeviceApproval
        );
        assert!(report.satisfaction.is_satisfied());
    }

    #[test]
    fn provisioning_or_confirmation_alone_is_not_isolated_evidence() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        for evidence in [
            vec![provisioning(41, binding(&decisions[0], 7))],
            vec![confirmation(51, binding(&decisions[0], 7))],
        ] {
            let report = evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IsolatedHuman,
                &decisions,
                &evidence,
            ))
            .expect("single-sided evidence reports lower outcome");
            assert_eq!(
                report.established,
                ApprovalAssurance::CooperativeDeviceAttribution
            );
            assert!(!report.satisfaction.is_satisfied());
        }
    }

    #[test]
    fn approval_credential_is_never_its_own_isolation_evidence() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        let evidence = vec![provisioning(1, binding(&decisions[0], 7))];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IndependentAccount,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 0)
        );
    }

    #[test]
    fn evidence_mutants_wrong_subject_epoch_account_key_and_role_fail_exactly() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        for position in [0, 1, 2, 3, 4] {
            let mut bound = binding(&decisions[0], 7);
            match position {
                0 => bound.subject_id = TypedId::sha384_filled(99),
                1 => bound.policy_epoch = 8,
                2 => bound.account = account(9),
                3 => bound.key = key(9),
                _ => bound.key_role = Role::AdminApprove,
            }
            let evidence = vec![provisioning(31, bound)];
            assert_eq!(
                err_kind(evaluate_approval_basis(input(
                    &subject,
                    1,
                    AssuranceLevel::IndependentAccount,
                    &decisions,
                    &evidence,
                ))),
                (ApprovalBasisErrorKind::EvidenceBindingMismatch, 0)
            );
        }
    }

    #[test]
    fn evidence_naming_an_unknown_decision_or_conflicting_duplicate_is_refused() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        let mut unknown = binding(&decisions[0], 7);
        unknown.decision_id = TypedId::sha384_filled(77);
        let evidence = vec![provisioning(31, unknown)];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IndependentAccount,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 0)
        );

        let first = provisioning(31, binding(&decisions[0], 7));
        let mut conflicting_binding = binding(&decisions[0], 7);
        conflicting_binding.policy_epoch = 8;
        let conflicting = provisioning(31, conflicting_binding);
        let evidence = vec![first, conflicting];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IndependentAccount,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 1)
        );
    }

    #[test]
    fn distinct_same_kind_evidence_for_one_decision_is_refused() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        for evidence in [
            vec![
                provisioning(41, binding(&decisions[0], 7)),
                provisioning(42, binding(&decisions[0], 7)),
            ],
            vec![
                confirmation(51, binding(&decisions[0], 7)),
                confirmation(52, binding(&decisions[0], 7)),
            ],
        ] {
            assert_eq!(
                err_kind(evaluate_approval_basis(input(
                    &subject,
                    1,
                    AssuranceLevel::IsolatedHuman,
                    &decisions,
                    &evidence,
                ))),
                (ApprovalBasisErrorKind::MalformedEvidence, 1)
            );
        }
    }

    #[test]
    fn exact_duplicate_evidence_is_idempotent_but_pair_collision_is_not() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        let exact_provisioning = provisioning(31, binding(&decisions[0], 7));
        let exact_confirmation = confirmation(51, binding(&decisions[0], 7));
        let evidence = vec![
            exact_provisioning.clone(),
            exact_confirmation,
            exact_provisioning,
        ];
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))
        .expect("exact redelivery is idempotent");
        assert_eq!(
            report.established,
            ApprovalAssurance::IsolatedDeviceApproval
        );

        let evidence = vec![
            provisioning(41, binding(&decisions[0], 7)),
            confirmation(41, binding(&decisions[0], 7)),
        ];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IsolatedHuman,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 1)
        );
    }

    #[test]
    fn decision_credentials_and_conflicting_duplicate_decisions_are_refused() {
        let subject = TypedId::sha384_filled(90);
        let mut decisions = vec![decision(1, &subject), decision(2, &subject)];
        let evidence = vec![AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: decisions[1].decision_id.clone(),
            binding: binding(&decisions[0], 7),
        }];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                2,
                AssuranceLevel::IndependentAccount,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 0)
        );

        decisions[1].decision_id = decisions[0].decision_id.clone();
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                2,
                AssuranceLevel::Cooperative,
                &decisions,
                &[],
            ))),
            (ApprovalBasisErrorKind::DecisionBindingMismatch, 1)
        );
    }

    #[test]
    fn isolated_evidence_cannot_be_combined_across_different_decisions() {
        let subject = TypedId::sha384_filled(90);
        let first = decision(1, &subject);
        let mut second = first.clone();
        second.decision_id = TypedId::sha384_filled(2);
        let decisions = vec![first, second];
        let evidence = vec![
            provisioning(41, binding(&decisions[0], 7)),
            confirmation(51, binding(&decisions[1], 7)),
        ];
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))
        .expect("split evidence still evaluates as a lower outcome");
        assert_eq!(
            report.established,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert!(!report.satisfaction.is_satisfied());
    }

    #[test]
    fn stronger_evidence_is_reported_even_when_policy_requires_only_cooperative() {
        let subject = TypedId::sha384_filled(90);
        let decisions = vec![decision(1, &subject)];
        let evidence = vec![
            provisioning(41, binding(&decisions[0], 7)),
            confirmation(51, binding(&decisions[0], 7)),
        ];
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::Cooperative,
            &decisions,
            &evidence,
        ))
        .expect("stronger evidence is reported truthfully");
        assert_eq!(
            report.established,
            ApprovalAssurance::IsolatedDeviceApproval
        );
        assert!(report.satisfaction.is_satisfied());
    }
}
