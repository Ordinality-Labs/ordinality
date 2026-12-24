use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::hard_authorization::AcceptanceWindow;
use pqvcs_server_identity::identity_v2::{Clear, RecoveryRow, Replacement};
use std::collections::BTreeSet;

use std::collections::BTreeMap;

use pqvcs_server_governance::personal_recovery::{
    build_personal_recovery, PersonalRecoveryError, PersonalRecoveryInput, PersonalRecoveryPins,
    RecoveryChallengeInput,
};
use pqvcs_server_identity::identity_replay::ReplayedRecoveryState;
use pqvcs_server_identity::identity_v2::{IdentityKind, Phase};
use pqvcs_server_identity::recovery_claim::{ClaimEdge, LineageInfo};

const DOMAIN: [u8; 16] = [0x01; 16];
const JOURNAL: [u8; 16] = [0x02; 16];
const IDENTITY: [u8; 16] = [0x03; 16];
const ACCOUNT: [u8; 16] = [0x04; 16];
const PARENT: [u8; 48] = [0x05; 48];
const PRIOR_POLICY: [u8; 48] = [0x06; 48];
const RECOVERY_POLICY: [u8; 48] = [0x07; 48];
const A: [u8; 16] = [0x11; 16];
const B: [u8; 16] = [0x22; 16];
const C: [u8; 16] = [0x33; 16];
const KEY_A: [u8; 48] = [0xa1; 48];
const KEY_B: [u8; 48] = [0xb1; 48];

fn b(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn strict_typed(fill: u8) -> Vec<u8> {
    let mut out = b(b"ML-DSA-87");
    out.extend(b(&vec![fill; 2_592]));
    out
}

fn key_id(typed: &[u8]) -> [u8; 48] {
    let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(typed);
    let algorithm = reader.b().unwrap().bytes.to_vec();
    let public = reader.b().unwrap().bytes.to_vec();
    reader.finish().unwrap();
    typed_key_ids(&algorithm, &public).unwrap().0
}

fn edge(issuer: [u8; 16], target: [u8; 16]) -> ClaimEdge {
    ClaimEdge { issuer, target }
}

fn rows() -> Vec<RecoveryRow> {
    vec![
        RecoveryRow {
            lineage: A,
            current_key: KEY_A,
            expected_stop_gen: 2,
            disposition: 1,
        },
        RecoveryRow {
            lineage: B,
            current_key: KEY_B,
            expected_stop_gen: 1,
            disposition: 2,
        },
    ]
}

fn clears() -> Vec<Clear> {
    vec![
        Clear {
            issuer: A,
            target: B,
            exact_generation: 2,
        },
        Clear {
            issuer: B,
            target: A,
            exact_generation: 1,
        },
    ]
}

fn state(old_recovery: Vec<u8>) -> ReplayedRecoveryState {
    let lineages = BTreeMap::from([
        (
            A,
            LineageInfo {
                current_key: KEY_A,
                stop_gen: 2,
                expired: false,
                removed: false,
                activated: true,
            },
        ),
        (
            B,
            LineageInfo {
                current_key: KEY_B,
                stop_gen: 1,
                expired: false,
                removed: false,
                activated: true,
            },
        ),
    ]);
    let stop_edges = BTreeMap::from([(edge(A, B), 2), (edge(B, A), 1)]);
    ReplayedRecoveryState {
        counter: 4,
        lineages,
        stop_edges,
        used_lineages: BTreeSet::from([A, B]),
        used_keys: BTreeSet::from([KEY_A, KEY_B]),
        personal_credential: Some(old_recovery),
        notice_key: None,
    }
}

fn replacement(typed: Vec<u8>) -> Replacement {
    Replacement {
        fresh_lineage: C,
        typed_pk: typed,
        principal: 1,
        purpose_mask: 1,
        not_before_ms: 10,
        not_after_ms: 100,
    }
}

fn input() -> PersonalRecoveryInput {
    let old = strict_typed(0x51);
    PersonalRecoveryInput {
        pins: PersonalRecoveryPins {
            domain: DOMAIN,
            journal: JOURNAL,
            identity_log: IDENTITY,
            account: ACCOUNT,
            policy_epoch: 7,
            parent: PARENT,
            prior_policy: PRIOR_POLICY,
            recovery_policy: RECOVERY_POLICY,
            state: state(old),
        },
        acceptance: AcceptanceWindow {
            lower_ms: 20,
            upper_ms: 90,
        },
        rows: rows(),
        clears: clears(),
        replacement: Some(replacement(strict_typed(0x61))),
        next_recovery_typed_pk: strict_typed(0x52),
        next_notice_typed_pk: Some(strict_typed(0x71)),
    }
}

fn package(challenge: &RecoveryChallengeInput) -> Package {
    Package {
        role: challenge.role,
        signer: pqvcs_server_foundation::id::Digest48::from_array(challenge.signer),
        sig_alg: challenge.algorithm.clone(),
        sig: vec![challenge.role.code() as u8; 8],
    }
}

#[test]
fn builds_one_use_scoped_challenges_on_clean_client() {
    let challenge = build_personal_recovery(input()).unwrap();
    assert_eq!(challenge.transaction.kind, IdentityKind::Recover);
    assert_eq!(challenge.transaction.phase, Phase::Apply);
    assert_eq!(challenge.transaction.account, ACCOUNT);
    assert_eq!(challenge.transaction.epoch, 7);
    assert_eq!(challenge.transaction.recovery.as_ref().unwrap().counter, 4);
    assert_eq!(challenge.redemption_plan.new_counter, 5);
    assert_eq!(challenge.redemption_plan.revoked_lineages, vec![A]);
    assert_eq!(challenge.redemption_plan.restored_lineages, vec![B]);
    assert_eq!(challenge.redemption_plan.edges_to_delete.len(), 2);

    let roles: Vec<(Role, [u8; 48])> = challenge
        .challenges
        .iter()
        .map(|item| (item.role, item.signer))
        .collect();
    assert_eq!(roles.len(), 5);
    assert!(roles.contains(&(Role::OriginalSubject, challenge.consumed_recovery_key)));
    assert!(roles.contains(&(Role::CurrentRecovery, challenge.consumed_recovery_key)));
    assert!(roles.contains(&(Role::NewRecoveryPop, challenge.next_recovery_key)));
    assert!(roles.contains(&(Role::SubjectPop, challenge.replacement_key.unwrap())));
    assert!(roles.contains(&(Role::NewNoticePop, challenge.next_notice_key.unwrap())));

    let first = &challenge.challenges[0].signing_input;
    assert!(first.starts_with(b"ord/auth/1\0"));
    assert!(first
        .windows(challenge.subject_payload.len())
        .any(|window| window == challenge.subject_payload));
    assert!(first.windows(16).any(|window| window == DOMAIN));
    assert!(first.windows(16).any(|window| window == IDENTITY));
    assert!(first.windows(48).any(|window| window == PRIOR_POLICY));
    let unique: BTreeSet<_> = challenge
        .challenges
        .iter()
        .map(|item| item.signing_input.clone())
        .collect();
    assert_eq!(unique.len(), challenge.challenges.len());
}

#[test]
fn binds_exact_complete_package_list() {
    let challenge = build_personal_recovery(input()).unwrap();
    let packages: Vec<_> = challenge.challenges.iter().map(package).collect();
    let submission = challenge.bind_packages(&packages).unwrap();
    assert_eq!(submission.packages.len(), packages.len());
    assert!(!submission.encoded_packages.is_empty());
}

#[test]
fn missing_or_extra_package_is_refused_without_fallback() {
    let challenge = build_personal_recovery(input()).unwrap();
    let packages: Vec<_> = challenge.challenges.iter().map(package).collect();
    let missing = challenge.bind_packages(&packages[1..]).unwrap_err();
    assert!(matches!(
        missing,
        PersonalRecoveryError::MissingPackage { .. }
    ));

    let mut extra = packages.clone();
    extra.push(Package {
        role: Role::AdminApprove,
        signer: pqvcs_server_foundation::id::Digest48::from_array([0x99; 48]),
        sig_alg: b"ML-DSA-87".to_vec(),
        sig: vec![1],
    });
    let unexpected = challenge.bind_packages(&extra).unwrap_err();
    assert!(matches!(
        unexpected,
        PersonalRecoveryError::UnexpectedPackage {
            role: Role::AdminApprove,
            ..
        }
    ));
}

#[test]
fn lost_personal_factor_stays_read_only() {
    let mut input = input();
    input.pins.state.personal_credential = None;
    let error = build_personal_recovery(input).unwrap_err();
    assert_eq!(error, PersonalRecoveryError::LostFactorsReadOnly);
}

#[test]
fn ordinary_device_key_cannot_substitute_for_recovery_factor() {
    let mut input = input();
    let old = key_id(&input.pins.state.personal_credential.clone().unwrap());
    input.pins.state.used_keys.insert(old);
    let error = build_personal_recovery(input).unwrap_err();
    assert_eq!(error, PersonalRecoveryError::OrdinaryDeviceFallback);
}

#[test]
fn reused_or_overlapping_fresh_capability_is_refused() {
    let mut reused = input();
    reused.next_recovery_typed_pk = reused.pins.state.personal_credential.clone().unwrap();
    assert_eq!(
        build_personal_recovery(reused).unwrap_err(),
        PersonalRecoveryError::NonFreshRecoveryCredential
    );

    let mut overlapping = input();
    overlapping.next_notice_typed_pk = Some(overlapping.next_recovery_typed_pk.clone());
    assert_eq!(
        build_personal_recovery(overlapping).unwrap_err(),
        PersonalRecoveryError::OverlappingRecoveryFactor
    );
}

#[test]
fn stale_state_or_incomplete_clear_leaves_no_plan() {
    let mut stale = input();
    stale.rows[0].current_key = [0xff; 48];
    assert!(matches!(
        build_personal_recovery(stale).unwrap_err(),
        PersonalRecoveryError::Redemption(
            pqvcs_server_identity::recovery_claim::ClaimError::StaleKey
        )
    ));

    let mut incomplete = input();
    incomplete.clears.pop();
    assert!(matches!(
        build_personal_recovery(incomplete).unwrap_err(),
        PersonalRecoveryError::Redemption(
            pqvcs_server_identity::recovery_claim::ClaimError::ClearIncomplete { .. }
        )
    ));
}
