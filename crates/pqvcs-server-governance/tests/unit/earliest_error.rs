use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};
use pqvcs_server_governance::legacy_fence::crc32c;

use pqvcs_server_governance::earliest_error::{
    scan_framed_prefix, CheckOutcome, DiagnosticBudget, DiagnosticCheck, DiagnosticMode,
    DiagnosticOracle, DiagnosticStatus, EvidenceAnchor, ExactError, ExactErrorKind,
    ExactPrefixVerifier, FailurePosition, FrameDiagnostics, FramedPrefixInput, LocalCheck,
    LocalCheckKind, NoDiagnosticChecks, PinnedFrameBoundary, ScanEnd, VerifierFailure,
    MAX_NATIVE_FRAME_BODY_BYTES, NATIVE_A_FIRST_FRAME_OFFSET,
};

// Feature: m4-server-core, Property AT-C05: earliest error and bounded diagnostics

const FIRST: u64 = NATIVE_A_FIRST_FRAME_OFFSET;

fn frame_bytes(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("test frame length");
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out.extend_from_slice(&crc32c(body).to_be_bytes());
    out
}

fn stream(bodies: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; usize::try_from(FIRST).expect("header len")];
    for body in bodies {
        out.extend_from_slice(&frame_bytes(body));
    }
    out
}

fn input<'a>(bytes: &'a [u8], diagnostics: DiagnosticMode) -> FramedPrefixInput<'a> {
    FramedPrefixInput {
        bytes,
        first_frame_offset: FIRST,
        diagnostics,
    }
}

fn pin_all(bytes: &[u8], frame_count: u64) -> PinnedFrameBoundary {
    PinnedFrameBoundary {
        frame_count,
        end_offset: u64::try_from(bytes.len()).expect("stream len"),
    }
}

fn approved(bytes: &[u8], frame_count: u64, budget: DiagnosticBudget) -> DiagnosticMode {
    DiagnosticMode::Approved {
        pinned_boundary: Some(pin_all(bytes, frame_count)),
        budget,
    }
}

fn error(kind: ExactErrorKind) -> ExactError {
    ExactError::new(kind, 0, "fixture")
}

struct Verifier {
    fail_at: Option<u64>,
    failure: VerifierFailure,
    calls: Vec<u64>,
}

impl ExactPrefixVerifier for Verifier {
    fn verify_frame(&mut self, position: u64, _body: &[u8]) -> Result<(), VerifierFailure> {
        self.calls.push(position);
        if self.fail_at == Some(position) {
            Err(self.failure)
        } else {
            Ok(())
        }
    }
}

struct Oracle {
    by_position: std::collections::BTreeMap<u64, Vec<LocalCheck>>,
    calls: Vec<u64>,
    inclusion_calls: Vec<u64>,
    inclusion_valid: bool,
}

impl Default for Oracle {
    fn default() -> Self {
        Self {
            by_position: std::collections::BTreeMap::new(),
            calls: Vec::new(),
            inclusion_calls: Vec::new(),
            inclusion_valid: true,
        }
    }
}

impl DiagnosticOracle for Oracle {
    fn frame_checks(&mut self, position: u64, _body: &[u8]) -> Vec<LocalCheck> {
        self.calls.push(position);
        self.by_position.get(&position).cloned().unwrap_or_default()
    }

    fn verify_independent_frame_inclusion(
        &mut self,
        position: u64,
        _body: &[u8],
        _boundary: &PinnedFrameBoundary,
    ) -> bool {
        self.inclusion_calls.push(position);
        self.inclusion_valid
    }
}

fn make_verifier(fail_at: Option<u64>, kind: ExactErrorKind) -> Verifier {
    Verifier {
        fail_at,
        failure: VerifierFailure::authenticated(error(kind)),
        calls: Vec::new(),
    }
}

fn check(kind: LocalCheckKind, outcome: CheckOutcome, evidence: EvidenceAnchor) -> LocalCheck {
    LocalCheck {
        kind,
        outcome,
        evidence,
    }
}

fn failed(kind: ExactErrorKind) -> CheckOutcome {
    CheckOutcome::Failed(error(kind))
}

fn certified(position: u64) -> EvidenceAnchor {
    EvidenceAnchor::WithinCertifiedPrefix { position }
}

fn filtered(frame: &FrameDiagnostics, kind: LocalCheckKind) -> &DiagnosticCheck {
    frame
        .checks
        .iter()
        .find(|check| check.kind == kind)
        .expect("filtered check")
}

#[test]
fn at_c05_positive_valid_prefix_certifies_all_frames() {
    let bytes = stream(&[b"genesis", b"delegation", b"land"]);
    let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
    let mut oracle = NoDiagnosticChecks;

    let report = scan_framed_prefix(
        &input(&bytes, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );

    assert!(report.certification_passed());
    assert_eq!(report.first_failure, None);
    assert_eq!(report.certified_prefix.events, 3);
    assert_eq!(report.certified_prefix.last_position, Some(2));
    assert_eq!(
        report.certified_prefix.end_offset,
        u64::try_from(bytes.len()).expect("len")
    );
    assert_eq!(report.scan_end, ScanEnd::InputExhausted);
    assert!(report.diagnostics.is_empty());
}

#[test]
fn at_c05_fixture_reports_only_independent_faults_after_first_failure() {
    let bytes = stream(&[
        b"valid early delegation",
        b"committed object unreadable",
        b"later forged issuer role claim",
        b"independently corrupt later object",
    ]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    oracle.by_position.insert(
        2,
        vec![
            check(
                LocalCheckKind::Signature,
                CheckOutcome::Passed,
                certified(0),
            ),
            check(
                LocalCheckKind::RoleClaim,
                failed(ExactErrorKind::RoleClaimRejected),
                certified(0),
            ),
            check(
                LocalCheckKind::RoleClaim,
                CheckOutcome::Passed,
                certified(0),
            ),
            check(
                LocalCheckKind::Authority,
                CheckOutcome::Passed,
                certified(0),
            ),
        ],
    );
    oracle.by_position.insert(
        3,
        vec![
            check(
                LocalCheckKind::ObjectRead,
                failed(ExactErrorKind::ObjectUnreadable),
                EvidenceAnchor::SelfAuthenticated,
            ),
            check(
                LocalCheckKind::Hash,
                CheckOutcome::Passed,
                EvidenceAnchor::SelfAuthenticated,
            ),
            check(
                LocalCheckKind::MergeState,
                failed(ExactErrorKind::ScopeMismatch),
                EvidenceAnchor::SelfAuthenticated,
            ),
        ],
    );
    let budget = DiagnosticBudget::new(1_000_000, 8, 8);

    let report = scan_framed_prefix(
        &input(&bytes, approved(&bytes, 4, budget)),
        &mut verifier,
        &mut oracle,
    );

    assert!(!report.certification_passed());
    let failure = report.first_failure.expect("first failure");
    assert_eq!(failure.position, FailurePosition::Authenticated(1));
    assert_eq!(failure.error.kind, ExactErrorKind::ObjectUnreadable);
    assert_eq!(report.certified_prefix.events, 1);
    assert_eq!(report.certified_prefix.last_position, Some(0));
    assert_eq!(verifier.calls, vec![0, 1]);
    assert_eq!(oracle.calls, vec![2, 3]);
    assert_eq!(report.diagnostics.len(), 2);

    let forged = report
        .diagnostics
        .iter()
        .find(|frame| frame.position == 2)
        .expect("position 2 diagnostics");
    assert_eq!(
        filtered(forged, LocalCheckKind::Signature).status,
        DiagnosticStatus::DiagnosticOnly
    );
    assert_eq!(
        filtered(forged, LocalCheckKind::Signature).outcome,
        Some(CheckOutcome::Passed)
    );
    let role_claims: Vec<_> = forged
        .checks
        .iter()
        .filter(|check| check.kind == LocalCheckKind::RoleClaim)
        .collect();
    assert_eq!(role_claims.len(), 2);
    assert_eq!(role_claims[0].status, DiagnosticStatus::DiagnosticOnly);
    assert_eq!(
        role_claims[0].outcome,
        Some(failed(ExactErrorKind::RoleClaimRejected))
    );
    assert_eq!(role_claims[1].status, DiagnosticStatus::Unavailable);
    assert_eq!(role_claims[1].outcome, None);
    assert_eq!(
        filtered(forged, LocalCheckKind::Authority).status,
        DiagnosticStatus::Unavailable
    );

    let corrupt = report
        .diagnostics
        .iter()
        .find(|frame| frame.position == 3)
        .expect("position 3 diagnostics");
    assert_eq!(
        filtered(corrupt, LocalCheckKind::ObjectRead).status,
        DiagnosticStatus::DiagnosticOnly
    );
    assert_eq!(
        filtered(corrupt, LocalCheckKind::Hash).status,
        DiagnosticStatus::DiagnosticOnly
    );
    assert_eq!(
        filtered(corrupt, LocalCheckKind::MergeState).status,
        DiagnosticStatus::Unavailable
    );
    assert_eq!(report.diagnostic_usage.events, 2);
    assert_eq!(report.diagnostic_usage.errors, 2);
    assert_eq!(report.scan_end, ScanEnd::InputExhausted);
}

#[test]
fn at_c05_failfast_never_calls_stateful_verifier_after_invalid_data() {
    let bytes = stream(&[b"valid", b"invalid", b"later role claim", b"later object"]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
    let mut oracle = Oracle::default();

    let report = scan_framed_prefix(
        &input(&bytes, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );

    assert_eq!(verifier.calls, vec![0, 1]);
    assert!(oracle.calls.is_empty());
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.scan_end, ScanEnd::DiagnosticsDisabled);
    assert_eq!(report.certified_prefix.events, 1);
}

#[test]
fn at_c05_earliest_failure_is_not_replaced_by_later_diagnostics() {
    let bytes = stream(&[b"valid", b"first invalid", b"later invalid object"]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
    let mut oracle = Oracle::default();
    oracle.by_position.insert(
        2,
        vec![check(
            LocalCheckKind::ObjectRead,
            failed(ExactErrorKind::ObjectUnreadable),
            EvidenceAnchor::SelfAuthenticated,
        )],
    );

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    let failure = report.first_failure.expect("failure");
    assert_eq!(failure.position, FailurePosition::Authenticated(1));
    assert_eq!(failure.error.kind, ExactErrorKind::ScopeMismatch);
    assert_eq!(report.certified_prefix.events, 1);
    assert_eq!(report.certified_prefix.last_position, Some(0));
    assert_eq!(report.diagnostic_usage.errors, 1);
}

#[test]
fn at_c05_pre_auth_role_gate_rejects_positive_role_derivation_after_invalid_data() {
    let bytes = stream(&[
        b"valid enrollment",
        b"invalid object",
        b"later valid signature",
    ]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    oracle.by_position.insert(
        2,
        vec![
            check(
                LocalCheckKind::RoleClaim,
                CheckOutcome::Passed,
                certified(0),
            ),
            check(LocalCheckKind::Finality, CheckOutcome::Passed, certified(0)),
        ],
    );

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    let frame = report.diagnostics.first().expect("diagnostics");
    assert_eq!(
        filtered(frame, LocalCheckKind::RoleClaim).status,
        DiagnosticStatus::Unavailable
    );
    assert_eq!(filtered(frame, LocalCheckKind::RoleClaim).outcome, None);
    assert_eq!(
        filtered(frame, LocalCheckKind::Finality).status,
        DiagnosticStatus::Unavailable
    );
    assert_eq!(verifier.calls, vec![0, 1]);
}

#[test]
fn at_c05_role_rejection_evidence_must_be_inside_certified_prefix() {
    let bytes = stream(&[b"valid", b"invalid", b"later forged role"]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    oracle.by_position.insert(
        2,
        vec![
            check(
                LocalCheckKind::RoleClaim,
                failed(ExactErrorKind::RoleClaimRejected),
                certified(0),
            ),
            check(
                LocalCheckKind::RoleClaim,
                failed(ExactErrorKind::RoleClaimRejected),
                certified(1),
            ),
            check(
                LocalCheckKind::RoleClaim,
                failed(ExactErrorKind::RoleClaimRejected),
                EvidenceAnchor::SelfAuthenticated,
            ),
        ],
    );

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    let frame = report.diagnostics.first().expect("diagnostics");
    let statuses: Vec<_> = frame
        .checks
        .iter()
        .map(|check| (check.status, check.outcome))
        .collect();
    assert_eq!(
        statuses,
        vec![
            (
                DiagnosticStatus::DiagnosticOnly,
                Some(failed(ExactErrorKind::RoleClaimRejected))
            ),
            (DiagnosticStatus::Unavailable, None),
            (DiagnosticStatus::Unavailable, None),
        ]
    );
}

#[test]
fn at_c05_bad_crc_is_prefix_level_and_never_resynchronises() {
    let mut bytes = stream(&[b"valid", b"bad crc frame", b"later"]);
    let first_len = frame_bytes(b"valid").len();
    let second_start = usize::try_from(FIRST).expect("first") + first_len;
    let crc_at = second_start + 4 + b"bad crc frame".len();
    if let Some(byte) = bytes.get_mut(crc_at) {
        *byte ^= 1;
    }
    let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
    let mut oracle = NoDiagnosticChecks;

    let report = scan_framed_prefix(
        &input(&bytes, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );

    let failure = report.first_failure.expect("failure");
    assert_eq!(failure.position, FailurePosition::PrefixLevel);
    assert_eq!(failure.error.kind, ExactErrorKind::FrameCrcMismatch);
    assert_eq!(report.certified_prefix.events, 1);
    assert_eq!(verifier.calls, vec![0]);
    assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
}

#[test]
fn at_c05_invalid_later_boundary_ends_diagnostics_without_changing_first_failure() {
    let mut bytes = stream(&[b"valid", b"invalid", b"corrupt crc"]);
    let first_two_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
    let corrupt_start = usize::try_from(FIRST).expect("first") + first_two_len;
    let crc_at = corrupt_start + 4 + b"corrupt crc".len();
    if let Some(byte) = bytes.get_mut(crc_at) {
        *byte ^= 1;
    }
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    let failure = report.first_failure.expect("failure");
    assert_eq!(failure.position, FailurePosition::Authenticated(1));
    assert_eq!(failure.error.kind, ExactErrorKind::ObjectUnreadable);
    assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
    assert!(report.diagnostics.is_empty());
    assert!(oracle.calls.is_empty());
}

#[test]
fn at_c05_missing_unproven_and_inconsistent_boundaries_end_diagnostics() {
    let bytes = stream(&[b"valid", b"invalid", b"later"]);
    let budget = DiagnosticBudget::new(1_000, 4, 4);

    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    let missing = scan_framed_prefix(
        &input(
            &bytes,
            DiagnosticMode::Approved {
                pinned_boundary: None,
                budget,
            },
        ),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(missing.scan_end, ScanEnd::MissingPinnedBoundary);

    let frame_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
    let end_before_later = FIRST + u64::try_from(frame_len).expect("len");
    let unproven_pin = DiagnosticMode::Approved {
        pinned_boundary: Some(PinnedFrameBoundary {
            frame_count: 2,
            end_offset: end_before_later,
        }),
        budget,
    };
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    let unproven = scan_framed_prefix(&input(&bytes, unproven_pin), &mut verifier, &mut oracle);
    assert!(matches!(
        unproven.scan_end,
        ScanEnd::UnauthenticatedBoundary { .. }
    ));

    let inconsistent_pin = DiagnosticMode::Approved {
        pinned_boundary: Some(PinnedFrameBoundary {
            frame_count: 3,
            end_offset: end_before_later,
        }),
        budget,
    };
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    let inconsistent =
        scan_framed_prefix(&input(&bytes, inconsistent_pin), &mut verifier, &mut oracle);
    assert!(matches!(
        inconsistent.scan_end,
        ScanEnd::InvalidBoundary { .. }
    ));
}

#[test]
fn at_c05_diagnostic_budgets_are_total_and_checked_before_emission() {
    let bytes = stream(&[b"valid", b"invalid", b"later object", b"another object"]);

    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    let byte_limited = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 4, DiagnosticBudget::new(1, 10, 10)),
        ),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        byte_limited.scan_end,
        ScanEnd::BudgetBytesExceeded { limit: 1 }
    );
    assert!(byte_limited.diagnostics.is_empty());

    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    let event_limited = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 4, DiagnosticBudget::new(1_000, 0, 10)),
        ),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        event_limited.scan_end,
        ScanEnd::BudgetEventsExceeded { limit: 0 }
    );
    assert!(event_limited.diagnostics.is_empty());

    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();
    oracle.by_position.insert(
        2,
        vec![check(
            LocalCheckKind::ObjectRead,
            failed(ExactErrorKind::ObjectUnreadable),
            EvidenceAnchor::SelfAuthenticated,
        )],
    );
    let error_limited = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 4, DiagnosticBudget::new(1_000, 10, 0)),
        ),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        error_limited.scan_end,
        ScanEnd::BudgetErrorsExceeded { limit: 0 }
    );
    assert!(error_limited.diagnostics.is_empty());
    assert_eq!(error_limited.diagnostic_usage.errors, 0);
}

#[test]
fn at_c05_exact_error_lifts_record_error_without_losing_kind_or_offset() {
    let record = RecordError::new(RecordErrorKind::ScopeMismatch, 17);
    let exact = ExactError::from_record(record, "identityPrestate");
    assert_eq!(exact.kind, ExactErrorKind::ScopeMismatch);
    assert_eq!(exact.offset, 17);
    assert_eq!(exact.code(), "ERR_RECORD_SCOPE_MISMATCH");
}

#[test]
fn at_c05_zero_length_and_truncated_frames_are_invalid_boundaries() {
    let mut zero = vec![0u8; usize::try_from(FIRST).expect("header")];
    zero.extend_from_slice(&0u32.to_be_bytes());
    zero.extend_from_slice(&crc32c(b"").to_be_bytes());
    let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
    let mut oracle = NoDiagnosticChecks;
    let report = scan_framed_prefix(
        &input(&zero, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        report.first_failure.expect("failure").error.kind,
        ExactErrorKind::FrameLengthInvalid
    );
    assert!(verifier.calls.is_empty());

    let mut truncated = vec![0u8; usize::try_from(FIRST).expect("header")];
    truncated.extend_from_slice(&9u32.to_be_bytes());
    truncated.extend_from_slice(b"abc");
    let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
    let mut oracle = NoDiagnosticChecks;
    let report = scan_framed_prefix(
        &input(&truncated, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        report.first_failure.expect("failure").error.kind,
        ExactErrorKind::FrameTruncated
    );
    assert!(verifier.calls.is_empty());

    let mut over_cap = vec![0u8; usize::try_from(FIRST).expect("header")];
    let over_cap_len = u32::try_from(MAX_NATIVE_FRAME_BODY_BYTES + 1).expect("cap len");
    over_cap.extend_from_slice(&over_cap_len.to_be_bytes());
    over_cap.extend_from_slice(&[0u8; 4]);
    let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
    let mut oracle = NoDiagnosticChecks;
    let report = scan_framed_prefix(
        &input(&over_cap, DiagnosticMode::Disabled),
        &mut verifier,
        &mut oracle,
    );
    assert_eq!(
        report.first_failure.expect("failure").error.kind,
        ExactErrorKind::FrameLengthInvalid
    );
    assert!(verifier.calls.is_empty());
}

#[test]
fn at_c05_verifier_distinguishes_unauthenticated_chain_failure_position() {
    let bytes = stream(&[b"valid", b"bad previous header", b"later"]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
    verifier.failure = VerifierFailure::prefix_level(error(ExactErrorKind::ScopeMismatch));
    let mut oracle = Oracle::default();

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    let failure = report.first_failure.expect("failure");
    assert_eq!(failure.position, FailurePosition::PrefixLevel);
    assert_eq!(failure.error.kind, ExactErrorKind::ScopeMismatch);
    assert_eq!(verifier.calls, vec![0, 1]);
}

#[test]
fn at_c05_short_invalid_length_prefix_is_length_error_not_truncation() {
    for raw_len in [
        0u32,
        u32::try_from(MAX_NATIVE_FRAME_BODY_BYTES + 1).expect("cap len"),
    ] {
        let mut bytes = vec![0u8; usize::try_from(FIRST).expect("header")];
        bytes.extend_from_slice(&raw_len.to_be_bytes());
        bytes.extend_from_slice(b"xy");
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;

        let report = scan_framed_prefix(
            &input(&bytes, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );

        assert_eq!(
            report.first_failure.expect("failure").error.kind,
            ExactErrorKind::FrameLengthInvalid
        );
        assert!(verifier.calls.is_empty());
    }
}

#[test]
fn at_c05_pin_count_and_end_must_match_complete_pinned_prefix_before_diagnostics() {
    let full = stream(&[b"valid", b"invalid", b"the original longer frame"]);
    let short = stream(&[b"valid", b"invalid", b"short"]);
    let pin = PinnedFrameBoundary {
        frame_count: 3,
        end_offset: u64::try_from(full.len()).expect("full len"),
    };
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();

    let report = scan_framed_prefix(
        &input(
            &short,
            DiagnosticMode::Approved {
                pinned_boundary: Some(pin),
                budget: DiagnosticBudget::new(1_000, 4, 4),
            },
        ),
        &mut verifier,
        &mut oracle,
    );

    assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
    assert!(report.diagnostics.is_empty());
    assert!(oracle.calls.is_empty());
    assert!(oracle.inclusion_calls.is_empty());
}

#[test]
fn at_c05_self_authenticated_evidence_requires_independent_frame_inclusion() {
    let bytes = stream(&[b"valid", b"invalid", b"replacement frame"]);
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle {
        inclusion_valid: false,
        ..Oracle::default()
    };
    oracle.by_position.insert(
        2,
        vec![check(
            LocalCheckKind::ObjectRead,
            failed(ExactErrorKind::ObjectUnreadable),
            EvidenceAnchor::SelfAuthenticated,
        )],
    );

    let report = scan_framed_prefix(
        &input(
            &bytes,
            approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
        ),
        &mut verifier,
        &mut oracle,
    );

    assert!(matches!(
        report.scan_end,
        ScanEnd::UnauthenticatedBoundary { .. }
    ));
    assert!(report.diagnostics.is_empty());
    assert_eq!(oracle.inclusion_calls, vec![2]);
    assert!(oracle.calls.is_empty());
}

#[test]
fn at_c05_byte_budget_is_enforced_before_crc_validation() {
    let mut bytes = stream(&[b"valid", b"invalid", b"bad crc"]);
    let first_two_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
    let crc_at = usize::try_from(FIRST).expect("first") + first_two_len + 4 + b"bad crc".len();
    if let Some(byte) = bytes.get_mut(crc_at) {
        *byte ^= 1;
    }
    let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
    let mut oracle = Oracle::default();

    let report = scan_framed_prefix(
        &input(&bytes, approved(&bytes, 3, DiagnosticBudget::new(1, 4, 4))),
        &mut verifier,
        &mut oracle,
    );

    assert_eq!(report.scan_end, ScanEnd::BudgetBytesExceeded { limit: 1 });
    assert!(report.diagnostics.is_empty());
    assert!(oracle.inclusion_calls.is_empty());
}
