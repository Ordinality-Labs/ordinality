use std::fmt;

/// A stable PCC or ACW refusal code.
///
/// The spellings and next-action tokens are the Wave 1 contract.  More
/// specific evidence codes are distinct from generic structural codes so an
/// implementation can report the first failure without rewriting nested M4
/// causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusalCode {
    /// Outer or required record schema is unsupported.
    PccSchemaUnsupported,
    /// A strict PCC field is unknown or unexpected.
    PccUnknownField,
    /// A PCC canonical-form rule is violated.
    PccNoncanonical,
    /// Input ends inside the envelope or a length-delimited field.
    PccTruncated,
    /// Bytes remain after the exact envelope.
    PccTrailingBytes,
    /// A byte, count, path, object or work budget is exceeded.
    PccResourceLimit,
    /// A transport or digest-domain value mismatches with no more specific owner.
    PccDigestMismatch,
    /// A named content-addressed object was not supplied.
    PccMissingObject,
    /// The inner capsule cannot be canonically decoded.
    PccCapsuleMalformed,
    /// Required capsule evidence is absent.
    PccCapsuleIncomplete,
    /// Capsule bytes or pins contradict the envelope.
    PccCapsuleMismatch,
    /// Repository scope evidence belongs to another scope.
    PccRepositoryMismatch,
    /// Previous-state evidence is stale or contradictory.
    PccStalePrevious,
    /// Proposal evidence does not match the canonical proposal.
    PccProposalMismatch,
    /// Required policy evidence is absent.
    PccPolicyMissing,
    /// Policy bytes or policy pins are contradictory.
    PccPolicyMismatch,
    /// Correct policy replay denies the change.
    PccPolicyDenied,
    /// Required authorization evidence is absent.
    PccAuthorizationIncomplete,
    /// The signed action signature is invalid.
    PccActionSignatureInvalid,
    /// Authorization evidence contradicts the verified action or delegation.
    PccAuthorizationMismatch,
    /// Correct authorization semantics deny the action.
    PccAuthorizationDenied,
    /// Recorded merge engine identity is not the required engine.
    PccMergeEngineMismatch,
    /// Maximal merge bases are missing or ambiguous.
    PccMergeBaseAmbiguous,
    /// Deterministic integration reports a conflict.
    PccMergeConflict,
    /// Integration evidence does not reproduce or contradicts its pins.
    PccIntegrationMismatch,
    /// Required durability evidence is absent.
    PccDurabilityIncomplete,
    /// Durability evidence contradicts the durable operation.
    PccDurabilityMismatch,
    /// A writer lost the compare-and-publish generation race.
    PccStaleWriter,
    /// Required publication evidence is absent.
    PccPublicationMissing,
    /// Publication evidence contradicts the durable result.
    PccPublicationMismatch,
    /// Publication lost a no-replace race.
    PccPublicationRace,
    /// Publication completion is indeterminate pending reconciliation.
    PccPublicationIndeterminate,
    /// Required witness evidence is absent.
    PccWitnessRequired,
    /// Witness evidence does not establish quorum.
    PccWitnessQuorumInsufficient,
    /// Witness evidence is stale.
    PccWitnessStale,
    /// Witness evidence contradicts the bound publication.
    PccWitnessMismatch,
    /// Protected-write reconciliation found an insufficient quorum intersection.
    PccWitnessIntersectionInsufficient,
    /// Warrant schema is unsupported.
    AcwSchemaUnsupported,
    /// A strict warrant field is unknown or unexpected.
    AcwUnknownField,
    /// A warrant canonical-form rule is violated.
    AcwNoncanonical,
    /// Framed warrant bytes are malformed.
    AcwMalformed,
    /// The warrant device signature is invalid.
    AcwSignatureInvalid,
    /// The warrant uses the wrong signature profile.
    AcwProfileMismatch,
    /// The warrant repository differs from the PCC repository.
    AcwRepositoryMismatch,
    /// The warrant branch or target differs from the proof target.
    AcwBranchMismatch,
    /// The warrant run differs from the proposal or action run.
    AcwRunMismatch,
    /// The warrant delegation binding differs from the evidence.
    AcwDelegationMismatch,
    /// Delegation semantics reject the warranted action.
    AcwDelegationRejected,
    /// Warrant keys differ from the bound action or delegation keys.
    AcwKeyMismatch,
    /// The warrant action is not the exact allowed action.
    AcwActionMismatch,
    /// A proposed path is outside the warrant or delegation scope.
    AcwScope,
    /// The warrant path set is not exactly the proposed path set.
    AcwPathSetMismatch,
    /// The warrant previous-state binding differs from the prepared state.
    AcwPreviousMismatch,
    /// The warrant policy binding differs from policy evidence.
    AcwPolicyMismatch,
    /// The warrant proposed-result binding differs from the proposal.
    AcwResultMismatch,
    /// The warrant one-use key does not match its exact preimage.
    AcwUseKeyMismatch,
    /// The warrant validity window is internally invalid.
    AcwWindowInvalid,
    /// Evaluation is before the inclusive warrant not-before time.
    AcwNotYetValid,
    /// Evaluation is after the inclusive warrant expiry.
    AcwExpired,
    /// The warrant one-use key was already consumed.
    AcwAlreadyUsed,
    /// Policy requires a warrant and none is present.
    AcwRequired,
}

impl RefusalCode {
    /// Every stable Wave 1 refusal code.
    pub const ALL: [Self; 61] = [
        Self::PccSchemaUnsupported,
        Self::PccUnknownField,
        Self::PccNoncanonical,
        Self::PccTruncated,
        Self::PccTrailingBytes,
        Self::PccResourceLimit,
        Self::PccDigestMismatch,
        Self::PccMissingObject,
        Self::PccCapsuleMalformed,
        Self::PccCapsuleIncomplete,
        Self::PccCapsuleMismatch,
        Self::PccRepositoryMismatch,
        Self::PccStalePrevious,
        Self::PccProposalMismatch,
        Self::PccPolicyMissing,
        Self::PccPolicyMismatch,
        Self::PccPolicyDenied,
        Self::PccAuthorizationIncomplete,
        Self::PccActionSignatureInvalid,
        Self::PccAuthorizationMismatch,
        Self::PccAuthorizationDenied,
        Self::PccMergeEngineMismatch,
        Self::PccMergeBaseAmbiguous,
        Self::PccMergeConflict,
        Self::PccIntegrationMismatch,
        Self::PccDurabilityIncomplete,
        Self::PccDurabilityMismatch,
        Self::PccStaleWriter,
        Self::PccPublicationMissing,
        Self::PccPublicationMismatch,
        Self::PccPublicationRace,
        Self::PccPublicationIndeterminate,
        Self::PccWitnessRequired,
        Self::PccWitnessQuorumInsufficient,
        Self::PccWitnessStale,
        Self::PccWitnessMismatch,
        Self::PccWitnessIntersectionInsufficient,
        Self::AcwSchemaUnsupported,
        Self::AcwUnknownField,
        Self::AcwNoncanonical,
        Self::AcwMalformed,
        Self::AcwSignatureInvalid,
        Self::AcwProfileMismatch,
        Self::AcwRepositoryMismatch,
        Self::AcwBranchMismatch,
        Self::AcwRunMismatch,
        Self::AcwDelegationMismatch,
        Self::AcwDelegationRejected,
        Self::AcwKeyMismatch,
        Self::AcwActionMismatch,
        Self::AcwScope,
        Self::AcwPathSetMismatch,
        Self::AcwPreviousMismatch,
        Self::AcwPolicyMismatch,
        Self::AcwResultMismatch,
        Self::AcwUseKeyMismatch,
        Self::AcwWindowInvalid,
        Self::AcwNotYetValid,
        Self::AcwExpired,
        Self::AcwAlreadyUsed,
        Self::AcwRequired,
    ];

    /// Stable machine-readable spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PccSchemaUnsupported => "ERR_PCC_SCHEMA_UNSUPPORTED",
            Self::PccUnknownField => "ERR_PCC_UNKNOWN_FIELD",
            Self::PccNoncanonical => "ERR_PCC_NONCANONICAL",
            Self::PccTruncated => "ERR_PCC_TRUNCATED",
            Self::PccTrailingBytes => "ERR_PCC_TRAILING_BYTES",
            Self::PccResourceLimit => "ERR_PCC_RESOURCE_LIMIT",
            Self::PccDigestMismatch => "ERR_PCC_DIGEST_MISMATCH",
            Self::PccMissingObject => "ERR_PCC_MISSING_OBJECT",
            Self::PccCapsuleMalformed => "ERR_PCC_CAPSULE_MALFORMED",
            Self::PccCapsuleIncomplete => "ERR_PCC_CAPSULE_INCOMPLETE",
            Self::PccCapsuleMismatch => "ERR_PCC_CAPSULE_MISMATCH",
            Self::PccRepositoryMismatch => "ERR_PCC_REPOSITORY_MISMATCH",
            Self::PccStalePrevious => "ERR_PCC_STALE_PREVIOUS",
            Self::PccProposalMismatch => "ERR_PCC_PROPOSAL_MISMATCH",
            Self::PccPolicyMissing => "ERR_PCC_POLICY_MISSING",
            Self::PccPolicyMismatch => "ERR_PCC_POLICY_MISMATCH",
            Self::PccPolicyDenied => "ERR_PCC_POLICY_DENIED",
            Self::PccAuthorizationIncomplete => "ERR_PCC_AUTHORIZATION_INCOMPLETE",
            Self::PccActionSignatureInvalid => "ERR_PCC_ACTION_SIGNATURE_INVALID",
            Self::PccAuthorizationMismatch => "ERR_PCC_AUTHORIZATION_MISMATCH",
            Self::PccAuthorizationDenied => "ERR_PCC_AUTHORIZATION_DENIED",
            Self::PccMergeEngineMismatch => "ERR_PCC_MERGE_ENGINE_MISMATCH",
            Self::PccMergeBaseAmbiguous => "ERR_PCC_MERGE_BASE_AMBIGUOUS",
            Self::PccMergeConflict => "ERR_PCC_MERGE_CONFLICT",
            Self::PccIntegrationMismatch => "ERR_PCC_INTEGRATION_MISMATCH",
            Self::PccDurabilityIncomplete => "ERR_PCC_DURABILITY_INCOMPLETE",
            Self::PccDurabilityMismatch => "ERR_PCC_DURABILITY_MISMATCH",
            Self::PccStaleWriter => "ERR_PCC_STALE_WRITER",
            Self::PccPublicationMissing => "ERR_PCC_PUBLICATION_MISSING",
            Self::PccPublicationMismatch => "ERR_PCC_PUBLICATION_MISMATCH",
            Self::PccPublicationRace => "ERR_PCC_PUBLICATION_RACE",
            Self::PccPublicationIndeterminate => "ERR_PCC_PUBLICATION_INDETERMINATE",
            Self::PccWitnessRequired => "ERR_PCC_WITNESS_REQUIRED",
            Self::PccWitnessQuorumInsufficient => "ERR_PCC_WITNESS_QUORUM_INSUFFICIENT",
            Self::PccWitnessStale => "ERR_PCC_WITNESS_STALE",
            Self::PccWitnessMismatch => "ERR_PCC_WITNESS_MISMATCH",
            Self::PccWitnessIntersectionInsufficient => "ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT",
            Self::AcwSchemaUnsupported => "ERR_ACW_SCHEMA_UNSUPPORTED",
            Self::AcwUnknownField => "ERR_ACW_UNKNOWN_FIELD",
            Self::AcwNoncanonical => "ERR_ACW_NONCANONICAL",
            Self::AcwMalformed => "ERR_ACW_MALFORMED",
            Self::AcwSignatureInvalid => "ERR_ACW_SIGNATURE_INVALID",
            Self::AcwProfileMismatch => "ERR_ACW_PROFILE_MISMATCH",
            Self::AcwRepositoryMismatch => "ERR_ACW_REPOSITORY_MISMATCH",
            Self::AcwBranchMismatch => "ERR_ACW_BRANCH_MISMATCH",
            Self::AcwRunMismatch => "ERR_ACW_RUN_MISMATCH",
            Self::AcwDelegationMismatch => "ERR_ACW_DELEGATION_MISMATCH",
            Self::AcwDelegationRejected => "ERR_ACW_DELEGATION_REJECTED",
            Self::AcwKeyMismatch => "ERR_ACW_KEY_MISMATCH",
            Self::AcwActionMismatch => "ERR_ACW_ACTION_MISMATCH",
            Self::AcwScope => "ERR_ACW_SCOPE",
            Self::AcwPathSetMismatch => "ERR_ACW_PATH_SET_MISMATCH",
            Self::AcwPreviousMismatch => "ERR_ACW_PREVIOUS_MISMATCH",
            Self::AcwPolicyMismatch => "ERR_ACW_POLICY_MISMATCH",
            Self::AcwResultMismatch => "ERR_ACW_RESULT_MISMATCH",
            Self::AcwUseKeyMismatch => "ERR_ACW_USE_KEY_MISMATCH",
            Self::AcwWindowInvalid => "ERR_ACW_WINDOW_INVALID",
            Self::AcwNotYetValid => "ERR_ACW_NOT_YET_VALID",
            Self::AcwExpired => "ERR_ACW_EXPIRED",
            Self::AcwAlreadyUsed => "ERR_ACW_ALREADY_USED",
            Self::AcwRequired => "ERR_ACW_REQUIRED",
        }
    }

    /// Stable machine next-action token.  Prose may be added by callers, but
    /// this token is compared exactly by the schema tests.
    pub const fn next_action(self) -> &'static str {
        match self {
            Self::PccSchemaUnsupported => "use-canonical-schema",
            Self::PccUnknownField | Self::AcwUnknownField => "remove-unknown-field",
            Self::PccNoncanonical | Self::AcwNoncanonical => "reencode-canonical",
            Self::PccTruncated => "supply-complete-bytes",
            Self::PccTrailingBytes => "remove-trailing-bytes",
            Self::PccResourceLimit => "reduce-input-or-budget",
            Self::PccDigestMismatch => "supply-matching-bytes",
            Self::PccMissingObject => "supply-evidence-object",
            Self::PccCapsuleMalformed => "supply-valid-capsule",
            Self::PccCapsuleIncomplete => "supply-complete-capsule",
            Self::PccCapsuleMismatch => "rebind-capsule",
            Self::PccRepositoryMismatch => "verify-correct-repository",
            Self::PccStalePrevious => "refresh-previous-state",
            Self::PccProposalMismatch => "rebuild-proposal",
            Self::PccPolicyMissing => "supply-policy-evidence",
            Self::PccPolicyMismatch => "rebind-policy",
            Self::PccPolicyDenied => "change-policy-or-proposal",
            Self::PccAuthorizationIncomplete => "supply-authorization-evidence",
            Self::PccActionSignatureInvalid => "resign-action",
            Self::PccAuthorizationMismatch => "rebind-authorization",
            Self::PccAuthorizationDenied => "obtain-authorization",
            Self::PccMergeEngineMismatch => "use-recorded-engine",
            Self::PccMergeBaseAmbiguous => "recompute-merge-bases",
            Self::PccMergeConflict => "resolve-conflict",
            Self::PccIntegrationMismatch => "rebind-integration",
            Self::PccDurabilityIncomplete => "complete-durability-evidence",
            Self::PccDurabilityMismatch => "rebind-durability",
            Self::PccStaleWriter => "retry-from-current-state",
            Self::PccPublicationMissing => "complete-publication-evidence",
            Self::PccPublicationMismatch => "rebind-publication",
            Self::PccPublicationRace => "refresh-and-retry",
            Self::PccPublicationIndeterminate => "reconcile-publication",
            Self::PccWitnessRequired => "supply-required-witness",
            Self::PccWitnessQuorumInsufficient => "obtain-witness-quorum",
            Self::PccWitnessStale => "refresh-witness-evidence",
            Self::PccWitnessMismatch => "rebind-witness-evidence",
            Self::PccWitnessIntersectionInsufficient => "reconcile-witness-quorum-intersection",
            Self::AcwSchemaUnsupported => "use-supported-warrant",
            Self::AcwMalformed => "supply-complete-warrant",
            Self::AcwSignatureInvalid | Self::AcwUseKeyMismatch | Self::AcwExpired => {
                "reissue-warrant"
            }
            Self::AcwProfileMismatch => "use-device-profile",
            Self::AcwRepositoryMismatch => "issue-for-repository",
            Self::AcwBranchMismatch => "issue-for-target",
            Self::AcwRunMismatch => "issue-for-run",
            Self::AcwDelegationMismatch => "rebind-delegation",
            Self::AcwDelegationRejected => "repair-delegation",
            Self::AcwKeyMismatch => "use-bound-keys",
            Self::AcwActionMismatch => "issue-land-warrant",
            Self::AcwScope => "narrow-change-or-reissue",
            Self::AcwPathSetMismatch => "reissue-exact-warrant",
            Self::AcwPreviousMismatch => "reissue-for-previous",
            Self::AcwPolicyMismatch => "reissue-for-policy",
            Self::AcwResultMismatch => "reissue-for-result",
            Self::AcwWindowInvalid => "reissue-valid-window",
            Self::AcwNotYetValid => "wait-or-reissue",
            Self::AcwAlreadyUsed => "issue-new-warrant",
            Self::AcwRequired => "issue-warrant",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed refusal.  `field` is the exact stable logical field path owned by
/// the first failure; `path` is present for path-scope failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccRefusal {
    /// Stable primary refusal code.
    pub code: RefusalCode,
    /// Logical field path in the proof bundle.
    pub field: &'static str,
    /// First offending repository-relative path, when applicable.
    pub path: Option<Vec<u8>>,
    /// Canonical byte offset for structural failures, when known.
    pub offset: Option<usize>,
}

impl PccRefusal {
    /// Builds a refusal without a byte offset or repository path.
    pub const fn new(code: RefusalCode, field: &'static str) -> Self {
        Self {
            code,
            field,
            path: None,
            offset: None,
        }
    }

    /// Builds a refusal at a canonical byte offset.
    pub const fn at_offset(code: RefusalCode, field: &'static str, offset: usize) -> Self {
        Self {
            code,
            field,
            path: None,
            offset: Some(offset),
        }
    }

    /// Builds a path-scoped refusal.
    pub fn at_path(code: RefusalCode, field: &'static str, path: &[u8]) -> Self {
        Self {
            code,
            field,
            path: Some(path.to_vec()),
            offset: None,
        }
    }

    /// Stable machine-readable code spelling.
    pub const fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    /// Stable machine next-action token.
    pub const fn next_action(&self) -> &'static str {
        self.code.next_action()
    }
}

impl fmt::Display for PccRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.code.as_str(), self.field)
    }
}

impl std::error::Error for PccRefusal {}
