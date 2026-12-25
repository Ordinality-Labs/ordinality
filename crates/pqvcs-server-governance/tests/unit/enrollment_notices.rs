use pqvcs_server_foundation::wire::ALG_STRICT;
use pqvcs_server_identity::approval_v2::{ApprovalRole, Decision, TAG as APPROVAL_TAG};
use pqvcs_server_identity::endorsement::{Package, Role, AUTH_INPUT_PREFIX};

// Feature: m4-server-core, Property AT-14/AT-15: enrollment notice exactness and wait release

use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_governance::enrollment_notices::{
    build_enrollment_notice, evaluate_enrollment_wait, key_material, verify_enrollment_notice,
    EnrollmentControlEvent, EnrollmentControlKind, EnrollmentEvent, EnrollmentNoticeChallenge,
    EnrollmentNoticeError, EnrollmentNoticeInput, EnrollmentNoticePins, EnrollmentWaitInput,
    EnrollmentWaitStatus, NoticeDecision, VerifiedEnrollmentNotice, VerifiedNoticeSignature,
};

const DOMAIN: [u8; 16] = [0x01; 16];
const JOURNAL: [u8; 16] = [0x02; 16];
const IDENTITY: [u8; 16] = [0x03; 16];
const ACCOUNT: [u8; 16] = [0x04; 16];
const LINEAGE: [u8; 16] = [0x05; 16];
const PARENT: [u8; 48] = [0x06; 48];
const PRIOR_POLICY: [u8; 48] = [0x07; 48];

fn lenb(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn typed_strict(fill: u8) -> Vec<u8> {
    [lenb(ALG_STRICT), lenb(&vec![fill; 2592])].concat()
}

fn event() -> EnrollmentEvent {
    EnrollmentEvent {
        domain: DOMAIN,
        identity_log: IDENTITY,
        account: ACCOUNT,
        lineage: LINEAGE,
        policy_epoch: 7,
        proposal: (b"sha384".to_vec(), vec![0x33; 48]),
        generation: 3,
    }
}

fn pins() -> EnrollmentNoticePins {
    EnrollmentNoticePins {
        journal: JOURNAL,
        parent: PARENT,
        prior_policy: PRIOR_POLICY,
        wait_enabled: true,
        notice_typed_pk: typed_strict(0x51),
    }
}

fn input(decision: NoticeDecision) -> EnrollmentNoticeInput {
    EnrollmentNoticeInput {
        pins: pins(),
        event: event(),
        decision,
        independence_exclusions: vec![typed_strict(0x61), typed_strict(0x62)],
        lost_all_factors: false,
    }
}

fn notice(decision: NoticeDecision, sequence: u64) -> VerifiedEnrollmentNotice {
    VerifiedEnrollmentNotice {
        event: event(),
        decision,
        signer: key_material(&pins().notice_typed_pk).unwrap().key_id,
        sequence,
    }
}

fn test_package(challenge: &EnrollmentNoticeChallenge) -> Package {
    Package {
        role: challenge.role,
        signer: Digest48::from_array(challenge.signer),
        sig_alg: challenge.algorithm.clone(),
        sig: b"test-signature".to_vec(),
    }
}

#[test]
fn positive_notice_challenge_is_canonical_exact_and_package_binding_is_strict() {
    let challenge = build_enrollment_notice(input(NoticeDecision::Delivered)).unwrap();
    assert_eq!(challenge.role, Role::IndependentNotice);
    assert_eq!(challenge.decision, NoticeDecision::Delivered);
    assert_eq!(challenge.approval.decision, Decision::Delivered);
    assert_eq!(challenge.approval.role, ApprovalRole::Notice);
    assert_eq!(challenge.approval.proposal, event().proposal);
    assert!(challenge.signing_input.starts_with(AUTH_INPUT_PREFIX));
    assert!(challenge
        .signing_input
        .windows(APPROVAL_TAG.len())
        .any(|window| window == APPROVAL_TAG));

    let package = test_package(&challenge);
    let submission = challenge.bind_packages(&[package]).unwrap();
    assert!(!submission.encoded_packages.is_empty());
    assert_eq!(
        challenge.bind_packages(&[]).unwrap_err(),
        EnrollmentNoticeError::MissingPackage
    );
    let mut wrong = test_package(&challenge);
    wrong.role = Role::NewNoticePop;
    assert_eq!(
        challenge.bind_packages(&[wrong]).unwrap_err(),
        EnrollmentNoticeError::UnexpectedPackage
    );
    let mut wrong_alg = test_package(&challenge);
    wrong_alg.sig_alg = b"wrong".to_vec();
    assert_eq!(
        challenge.bind_packages(&[wrong_alg]).unwrap_err(),
        EnrollmentNoticeError::PackageKeyMismatch
    );
}

#[test]
fn notice_key_must_be_independent_and_wait_must_be_enabled() {
    let mut overlapping = input(NoticeDecision::Delivered);
    overlapping.pins.notice_typed_pk = typed_strict(0x61);
    assert_eq!(
        build_enrollment_notice(overlapping).unwrap_err(),
        EnrollmentNoticeError::NoticeKeyNotIndependent
    );

    let mut unproven = input(NoticeDecision::Delivered);
    unproven.independence_exclusions.clear();
    assert_eq!(
        build_enrollment_notice(unproven).unwrap_err(),
        EnrollmentNoticeError::IndependenceUnproven
    );

    let mut disabled = input(NoticeDecision::Delivered);
    disabled.pins.wait_enabled = false;
    assert_eq!(
        build_enrollment_notice(disabled).unwrap_err(),
        EnrollmentNoticeError::WaitNotEnabled
    );
}

#[test]
fn lost_all_factors_has_no_owner_release_fallback() {
    let mut lost = input(NoticeDecision::OwnerRelease);
    lost.lost_all_factors = true;
    assert_eq!(
        build_enrollment_notice(lost).unwrap_err(),
        EnrollmentNoticeError::LostFactorsReadOnly
    );

    let delivered = build_enrollment_notice(EnrollmentNoticeInput {
        lost_all_factors: true,
        ..input(NoticeDecision::Delivered)
    })
    .unwrap();
    assert_eq!(delivered.decision, NoticeDecision::Delivered);
}

#[test]
fn verified_notice_requires_exact_event_scope_key_and_decision() {
    let challenge = build_enrollment_notice(input(NoticeDecision::OwnerRelease)).unwrap();
    let verified = VerifiedNoticeSignature {
        role: challenge.role,
        signer: challenge.signer,
        scope: &challenge.scope,
        subject_payload: &challenge.subject_payload,
    };
    let notice = verify_enrollment_notice(&pins(), &event(), verified, 11).unwrap();
    assert_eq!(notice.decision, NoticeDecision::OwnerRelease);
    assert_eq!(notice.sequence, 11);

    let wrong_role = VerifiedNoticeSignature {
        role: Role::NewNoticePop,
        ..verified
    };
    assert_eq!(
        verify_enrollment_notice(&pins(), &event(), wrong_role, 11).unwrap_err(),
        EnrollmentNoticeError::SignatureScopeMismatch
    );

    let mut wrong_scope = challenge.scope.clone();
    wrong_scope.domain = [0xee; 16];
    let wrong_scope_sig = VerifiedNoticeSignature {
        scope: &wrong_scope,
        ..verified
    };
    assert_eq!(
        verify_enrollment_notice(&pins(), &event(), wrong_scope_sig, 11).unwrap_err(),
        EnrollmentNoticeError::SignatureScopeMismatch
    );

    let mut wrong_event = event();
    wrong_event.generation = 4;
    assert!(matches!(
        verify_enrollment_notice(&pins(), &wrong_event, verified, 11).unwrap_err(),
        EnrollmentNoticeError::SignatureScopeMismatch
            | EnrollmentNoticeError::Wire(_)
            | EnrollmentNoticeError::EventMismatch { .. }
    ));
}

#[test]
fn wait_delivery_is_not_consent_and_exact_owner_release_is_required() {
    let base = EnrollmentWaitInput {
        pins: pins(),
        event: event(),
        notice_sent: true,
        notices: vec![notice(NoticeDecision::Delivered, 10)],
        controls: vec![],
        lost_all_factors: false,
    };
    let delivered = evaluate_enrollment_wait(base.clone()).unwrap();
    assert_eq!(delivered.status, EnrollmentWaitStatus::AwaitingOwnerRelease);
    assert!(!delivered.releasable());
    assert_eq!(delivered.delivery_sequence, Some(10));

    let mut both = base;
    both.notices.push(notice(NoticeDecision::OwnerRelease, 12));
    let released = evaluate_enrollment_wait(both).unwrap();
    assert_eq!(released.status, EnrollmentWaitStatus::Released);
    assert!(released.releasable());
    assert_eq!(released.owner_release_sequence, Some(12));
}

#[test]
fn wait_tracks_send_delivery_cancellation_replacement_and_loss() {
    let mut input = EnrollmentWaitInput {
        pins: pins(),
        event: event(),
        notice_sent: false,
        notices: vec![],
        controls: vec![],
        lost_all_factors: false,
    };
    assert_eq!(
        evaluate_enrollment_wait(input.clone()).unwrap().status,
        EnrollmentWaitStatus::NotSent
    );
    input.notices.push(notice(NoticeDecision::Delivered, 4));
    assert_eq!(
        evaluate_enrollment_wait(input.clone()).unwrap_err(),
        EnrollmentNoticeError::AckBeforeSend
    );

    input.notice_sent = true;
    input.controls.push(EnrollmentControlEvent {
        sequence: 8,
        kind: EnrollmentControlKind::Cancelled,
    });
    let cancelled = evaluate_enrollment_wait(input.clone()).unwrap();
    assert_eq!(cancelled.status, EnrollmentWaitStatus::Cancelled);
    assert!(!cancelled.releasable());

    input.controls[0].kind = EnrollmentControlKind::Replaced {
        replacement: (b"sha384".to_vec(), vec![0x44; 48]),
    };
    assert_eq!(
        evaluate_enrollment_wait(input.clone()).unwrap().status,
        EnrollmentWaitStatus::Replaced
    );
    input.controls[0].kind = EnrollmentControlKind::Replaced {
        replacement: event().proposal,
    };
    assert_eq!(
        evaluate_enrollment_wait(input.clone()).unwrap_err(),
        EnrollmentNoticeError::ReplacementNotDistinct
    );

    input.controls.clear();
    input.lost_all_factors = true;
    assert_eq!(
        evaluate_enrollment_wait(input).unwrap().status,
        EnrollmentWaitStatus::LostFactorsReadOnly
    );
}

#[test]
fn disabled_wait_needs_no_notice() {
    let mut disabled = EnrollmentWaitInput {
        pins: pins(),
        event: event(),
        notice_sent: false,
        notices: vec![],
        controls: vec![],
        lost_all_factors: false,
    };
    disabled.pins.wait_enabled = false;
    let report = evaluate_enrollment_wait(disabled).unwrap();
    assert_eq!(report.status, EnrollmentWaitStatus::NotRequired);
    assert!(!report.releasable());
}
