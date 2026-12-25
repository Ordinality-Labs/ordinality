use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::approval_basis::ApprovalAssurance;
use pqvcs_server_identity::verify::{
    AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound, OrderStatus,
    RedactionStatus, StrictWitnessStatus, TimeTier, TimeTierDeclaration, VerificationInput,
    VerifierFlag, WitnessQuorumStatus,
};

#[test]
fn at08_positive_dimensions_are_orthogonal_and_do_not_imply_each_other() {
    let interval = TimeIntervalMs::new(1_000, 2_000).expect("interval");
    let status = VerificationInput::new()
        .with_integrity(IntegrityStatus::Passed)
        .with_order(OrderStatus::Ordered)
        .with_authorization(AuthorizationStatus::Authorized)
        .with_witness_quorum(WitnessQuorumStatus::Met {
            required: 2,
            seen: 2,
        })
        .with_strict_witness(StrictWitnessStatus::Verified)
        .with_freshness(FreshnessStatus::Fresh)
        .with_time_interval_ms(interval)
        .with_signed_time_tier(TimeTierDeclaration::OperatorBoundedTime)
        .with_operator_bounded_time_verified(true)
        .with_approval_assurance(ApprovalAssurance::CooperativeDeviceAttribution)
        .with_legacy_unbound(LegacyUnbound::NotLegacy)
        .with_redaction_status(RedactionStatus::NotRedacted)
        .evaluate()
        .expect("valid status");

    assert_eq!(status.integrity, IntegrityStatus::Passed);
    assert_eq!(status.order, OrderStatus::Ordered);
    assert_eq!(status.authorization, AuthorizationStatus::Authorized);
    assert_eq!(
        status.witness_quorum,
        WitnessQuorumStatus::Met {
            required: 2,
            seen: 2
        }
    );
    assert_eq!(status.strict_witness, StrictWitnessStatus::Verified);
    assert_eq!(status.freshness, FreshnessStatus::Fresh);
    assert_eq!(status.time_interval_ms, Some(interval));
    assert_eq!(status.time_tier, TimeTier::OperatorBoundedTime);
    assert_eq!(
        status.approval_assurance,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert_eq!(status.legacy_unbound, LegacyUnbound::NotLegacy);
    assert_eq!(status.redaction_status, RedactionStatus::NotRedacted);
    assert!(status.flags.is_empty());
    assert!(status.core_checks_passed());
}

#[test]
fn at08_positive_failed_integrity_does_not_rewrite_order_authorization_or_witness_fields() {
    let status = VerificationInput::new()
        .with_integrity(IntegrityStatus::Failed)
        .with_order(OrderStatus::Ordered)
        .with_authorization(AuthorizationStatus::Authorized)
        .with_witness_quorum(WitnessQuorumStatus::Met {
            required: 3,
            seen: 4,
        })
        .with_strict_witness(StrictWitnessStatus::Missing)
        .with_approval_assurance(ApprovalAssurance::IndependentAccount)
        .evaluate()
        .expect("orthogonal failure status");

    assert_eq!(status.integrity, IntegrityStatus::Failed);
    assert_eq!(status.order, OrderStatus::Ordered);
    assert_eq!(status.authorization, AuthorizationStatus::Authorized);
    assert_eq!(
        status.witness_quorum,
        WitnessQuorumStatus::Met {
            required: 3,
            seen: 4
        }
    );
    assert_eq!(status.strict_witness, StrictWitnessStatus::Missing);
    assert_eq!(
        status.approval_assurance,
        ApprovalAssurance::IndependentAccount
    );
    assert!(!status.core_checks_passed());
}

#[test]
fn at08_mutant_signed_tier1_declaration_alone_is_not_elevated() {
    let status = VerificationInput::new()
        .with_signed_time_tier(TimeTierDeclaration::OperatorBoundedTime)
        .evaluate()
        .expect("declaration itself is syntactically valid");
    assert_eq!(status.time_tier, TimeTier::Unknown);
}

#[test]
fn at08_mutant_signed_tier2_is_reserved_and_rejected() {
    assert_eq!(
        VerificationInput::new()
            .with_signed_time_tier(TimeTierDeclaration::ReservedTier2)
            .evaluate()
            .expect_err("tier 2 is reserved"),
        DomainError::refused(RefusalReason::ReservedTimeTier)
    );
}

#[test]
fn at08_mutant_output_only_time_tiers_are_rejected_as_signed_declarations() {
    for declaration in [
        TimeTierDeclaration::WitnessLagObserved,
        TimeTierDeclaration::Unknown,
        TimeTierDeclaration::LegacyClaimedTime,
    ] {
        assert_eq!(
            VerificationInput::new()
                .with_signed_time_tier(declaration)
                .evaluate()
                .expect_err("output-only tier must not be signed"),
            DomainError::refused(RefusalReason::OutputOnlyTimeTierSigned)
        );
    }
}

#[test]
fn at08_positive_output_only_tiers_are_derived_from_evidence() {
    let lag = VerificationInput::new()
        .with_witness_lag_observed(true)
        .evaluate()
        .expect("lag evidence");
    assert_eq!(lag.time_tier, TimeTier::WitnessLagObserved);
    assert!(lag.flags.contains(&VerifierFlag::WitnessLagObserved));

    let legacy = VerificationInput::new()
        .with_legacy_claimed_time_only(true)
        .evaluate()
        .expect("legacy evidence");
    assert_eq!(legacy.time_tier, TimeTier::LegacyClaimedTime);
    assert!(legacy.flags.contains(&VerifierFlag::LegacyClaimedTime));

    let unknown = VerificationInput::new()
        .evaluate()
        .expect("unknown evidence");
    assert_eq!(unknown.time_tier, TimeTier::Unknown);
}

#[test]
fn at08_historical_replay_never_evaluates_wall_clock_freshness() {
    let interval = TimeIntervalMs::new(10, 20).expect("interval");
    let status = VerificationInput::new()
        .with_historical_replay(true)
        .with_freshness(FreshnessStatus::Fresh)
        .with_time_interval_ms(interval)
        .evaluate()
        .expect("historical replay");
    assert_eq!(status.freshness, FreshnessStatus::NotEvaluated);
    assert_eq!(status.time_interval_ms, Some(interval));
}

#[test]
fn at08_mutant_wall_clock_input_on_historical_replay_is_rejected() {
    assert_eq!(
        VerificationInput::new()
            .with_historical_replay(true)
            .with_wall_clock_consulted(true)
            .evaluate()
            .expect_err("wall clock is forbidden during replay"),
        DomainError::refused(RefusalReason::WallTimeOnHistoricalReplay)
    );
}

#[test]
fn at08_mutant_redaction_legacy_and_flags_remain_separate_dimensions() {
    let status = VerificationInput::new()
        .with_redaction_status(RedactionStatus::PartiallyRedacted)
        .with_legacy_unbound(LegacyUnbound::Unbound)
        .with_flag(VerifierFlag::SuspectedCompromise)
        .evaluate()
        .expect("independent dimensions");
    assert_eq!(status.redaction_status, RedactionStatus::PartiallyRedacted);
    assert_eq!(status.legacy_unbound, LegacyUnbound::Unbound);
    assert!(status.flags.contains(&VerifierFlag::RedactionPresent));
    assert!(status.flags.contains(&VerifierFlag::LegacyUnbound));
    assert!(status.flags.contains(&VerifierFlag::SuspectedCompromise));
    assert_eq!(status.integrity, IntegrityStatus::NotChecked);
    assert_eq!(status.authorization, AuthorizationStatus::NotChecked);
}
