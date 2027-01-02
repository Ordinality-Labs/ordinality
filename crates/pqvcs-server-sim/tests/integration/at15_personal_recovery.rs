//! AT-15 personal recovery client evidence.
//!
//! Public `TEST_ONLY_*` strict ML-DSA-87 key fixtures (zero security value)
//! sign the exact clean-client recovery challenges. The test composes the new
//! client constructor with the already merged task-2.18 authorization predicate
//! and task-2.19 redemption planner using real `pqvcs-kernel` signing and
//! verification.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::crypto::{verify_signature, KeyPair, Signature};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_governance::personal_recovery::{
    build_personal_recovery, PersonalRecoveryError, PersonalRecoveryInput, PersonalRecoveryPins,
};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::hard_authorization::AcceptanceWindow;
use pqvcs_server_identity::identity_replay::ReplayedRecoveryState;
use pqvcs_server_identity::identity_v2::{Clear, RecoveryRow, Replacement};
use pqvcs_server_identity::recovery_authorization::{
    authorize_recovery, RecoveryAuthorizationErrorKind, RecoveryAuthorizationInput,
    RecoveryCredential, RecoveryExclusions, RecoveryMode, RecoveryPrestate,
    VerifiedRecoverySignature,
};
use pqvcs_server_identity::recovery_claim::{ClaimEdge, ClaimError, LineageInfo};

const DOMAIN: [u8; 16] = [0x01; 16];
const JOURNAL: [u8; 16] = [0x02; 16];
const IDENTITY: [u8; 16] = [0x03; 16];
const ACCOUNT: [u8; 16] = [0x04; 16];
const PARENT: [u8; 48] = [0x05; 48];
const PRIOR_POLICY: [u8; 48] = [0x06; 48];
const RECOVERY_POLICY: [u8; 48] = [0x07; 48];
const LOST: [u8; 16] = [0x11; 16];
const SAFE: [u8; 16] = [0x22; 16];
const CLEAN: [u8; 16] = [0x33; 16];

use pqvcs_server_sim_test_support::encoding::typed_keypair as typed;
use pqvcs_server_sim_test_support::test_keys::{
    cached_key_pair, TEST_ONLY_STRICT_RECOVERY_LOST_DEVICE_KEY, TEST_ONLY_STRICT_RECOVERY_NEW_KEY,
    TEST_ONLY_STRICT_RECOVERY_NOTICE_KEY, TEST_ONLY_STRICT_RECOVERY_OLD_KEY,
    TEST_ONLY_STRICT_RECOVERY_REPLACEMENT_DEVICE_KEY, TEST_ONLY_STRICT_RECOVERY_SAFE_DEVICE_KEY,
};

fn id(key: &KeyPair) -> [u8; 48] {
    *key.key_id().as_bytes()
}

pub(crate) fn derive_key(algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    typed_key_ids(algorithm, public).ok().map(|ids| ids.0)
}

fn edge(issuer: [u8; 16], target: [u8; 16]) -> ClaimEdge {
    ClaimEdge { issuer, target }
}

pub(crate) struct Fixture {
    old_recovery: &'static KeyPair,
    new_recovery: &'static KeyPair,
    replacement_device: &'static KeyPair,
    notice: &'static KeyPair,
    pub(crate) input: PersonalRecoveryInput,
}

fn strict_typed_pk(seed: u8) -> Vec<u8> {
    const ALG: &[u8] = b"ML-DSA-87";
    let public = [seed; 2592];
    let mut out = Vec::with_capacity(4 + ALG.len() + 4 + public.len());
    out.extend_from_slice(&(ALG.len() as u32).to_be_bytes());
    out.extend_from_slice(ALG);
    out.extend_from_slice(&(public.len() as u32).to_be_bytes());
    out.extend_from_slice(&public);
    out
}

fn strict_key_id(seed: u8) -> [u8; 48] {
    derive_key(b"ML-DSA-87", &[seed; 2592]).expect("valid strict ML-DSA-87 public key")
}

fn build_input(
    old_recovery: Vec<u8>,
    new_recovery: Vec<u8>,
    replacement_device: Vec<u8>,
    notice: Vec<u8>,
    lost_key: [u8; 48],
    safe_key: [u8; 48],
) -> PersonalRecoveryInput {
    let lineages = BTreeMap::from([
        (
            LOST,
            LineageInfo {
                current_key: lost_key,
                stop_gen: 2,
                expired: false,
                removed: false,
                activated: true,
            },
        ),
        (
            SAFE,
            LineageInfo {
                current_key: safe_key,
                stop_gen: 1,
                expired: false,
                removed: false,
                activated: true,
            },
        ),
    ]);
    let state = ReplayedRecoveryState {
        counter: 4,
        lineages,
        stop_edges: BTreeMap::from([(edge(LOST, SAFE), 2), (edge(SAFE, LOST), 1)]),
        used_lineages: BTreeSet::from([LOST, SAFE]),
        used_keys: BTreeSet::from([lost_key, safe_key]),
        personal_credential: Some(old_recovery),
        notice_key: None,
    };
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
            state,
        },
        acceptance: AcceptanceWindow {
            lower_ms: 20,
            upper_ms: 90,
        },
        rows: vec![
            RecoveryRow {
                lineage: LOST,
                current_key: lost_key,
                expected_stop_gen: 2,
                disposition: 1,
            },
            RecoveryRow {
                lineage: SAFE,
                current_key: safe_key,
                expected_stop_gen: 1,
                disposition: 2,
            },
        ],
        clears: vec![
            Clear {
                issuer: LOST,
                target: SAFE,
                exact_generation: 2,
            },
            Clear {
                issuer: SAFE,
                target: LOST,
                exact_generation: 1,
            },
        ],
        replacement: Some(Replacement {
            fresh_lineage: CLEAN,
            typed_pk: replacement_device,
            principal: 1,
            purpose_mask: 1,
            not_before_ms: 10,
            not_after_ms: 100,
        }),
        next_recovery_typed_pk: new_recovery,
        next_notice_typed_pk: Some(notice),
    }
}

pub(crate) fn public_key_only_input() -> PersonalRecoveryInput {
    build_input(
        strict_typed_pk(0x41),
        strict_typed_pk(0x42),
        strict_typed_pk(0x43),
        strict_typed_pk(0x44),
        strict_key_id(0x45),
        strict_key_id(0x46),
    )
}

pub(crate) fn fixture() -> Fixture {
    let old_recovery = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_OLD_KEY);
    let new_recovery = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_NEW_KEY);
    let replacement_device = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_REPLACEMENT_DEVICE_KEY);
    let notice = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_NOTICE_KEY);
    let lost_device = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_LOST_DEVICE_KEY);
    let safe_device = cached_key_pair(TEST_ONLY_STRICT_RECOVERY_SAFE_DEVICE_KEY);
    let input = build_input(
        typed(old_recovery),
        typed(new_recovery),
        typed(replacement_device),
        typed(notice),
        id(lost_device),
        id(safe_device),
    );
    Fixture {
        old_recovery,
        new_recovery,
        replacement_device,
        notice,
        input,
    }
}

pub(crate) fn sign_challenges(
    fixture: &Fixture,
    challenge: &pqvcs_server_governance::personal_recovery::PersonalRecoveryChallenge,
) -> Vec<Package> {
    challenge
        .challenges
        .iter()
        .map(|item| {
            let key = [
                fixture.old_recovery,
                fixture.new_recovery,
                fixture.replacement_device,
                fixture.notice,
            ]
            .into_iter()
            .find(|key| id(key) == item.signer)
            .expect("challenge signer is one of the runtime keys");
            let signature = key.sign(&item.signing_input).unwrap();
            verify_signature(key.public(), &item.signing_input, &signature).unwrap();
            Package {
                role: item.role,
                signer: Digest48::from_array(item.signer),
                sig_alg: key.alg().id().to_vec(),
                sig: signature.bytes().to_vec(),
            }
        })
        .collect()
}

pub(crate) fn authorization_input<'a>(
    state: &'a ReplayedRecoveryState,
    credential: &'a RecoveryCredential,
    challenge: &'a pqvcs_server_governance::personal_recovery::PersonalRecoveryChallenge,
    signatures: &'a [VerifiedRecoverySignature<'a>],
) -> RecoveryAuthorizationInput<'a> {
    RecoveryAuthorizationInput {
        prestate: RecoveryPrestate {
            scope: challenge.scope.clone(),
            recovery_policy: RECOVERY_POLICY,
            installed: state.as_installed(),
            mode: RecoveryMode::Personal,
            credential_owner: ACCOUNT,
            personal_credential: Some(credential),
            notice_key: None,
            managed_threshold: 0,
            managed_admins: &[],
            factor_states: &[],
            max_signatures: 8,
        },
        transaction: &challenge.transaction,
        subject_payload: &challenge.subject_payload,
        signatures,
        exclusions: RecoveryExclusions {
            accounts: &[],
            keys: &[],
            typed_keys: &[],
        },
        acceptance: AcceptanceWindow {
            lower_ms: 20,
            upper_ms: 90,
        },
    }
}

pub(crate) fn verified_signatures<'a>(
    challenge: &'a pqvcs_server_governance::personal_recovery::PersonalRecoveryChallenge,
) -> Vec<VerifiedRecoverySignature<'a>> {
    challenge
        .challenges
        .iter()
        .filter(|item| item.role != Role::OriginalSubject)
        .map(|item| VerifiedRecoverySignature {
            role: item.role,
            signer: item.signer,
            scope: &challenge.scope,
            subject_payload: &challenge.subject_payload,
        })
        .collect()
}

#[test]
fn clean_client_one_use_challenge_authorizes_once_and_old_code_replay_fails() {
    let fixture = fixture();
    let challenge = build_personal_recovery(fixture.input.clone()).unwrap();
    let packages = sign_challenges(&fixture, &challenge);
    let submission = challenge.bind_packages(&packages).unwrap();
    assert_eq!(submission.packages.len(), 5);

    let credential = RecoveryCredential {
        typed_pk: typed(fixture.old_recovery),
    };
    let signatures = verified_signatures(&challenge);
    let input = authorization_input(
        &fixture.input.pins.state,
        &credential,
        &challenge,
        &signatures,
    );
    let authorization = authorize_recovery(input, &derive_key).unwrap();
    assert_eq!(authorization.mode, RecoveryMode::Personal);
    assert_eq!(authorization.consumed_counter, 4);
    assert_eq!(authorization.next_counter, 5);
    assert_eq!(
        authorization.consumed_credential,
        Some(id(fixture.old_recovery))
    );
    assert_eq!(
        authorization.next_credential,
        Some(id(fixture.new_recovery))
    );
    assert_eq!(
        authorization.replacement_key,
        Some(id(fixture.replacement_device))
    );
    assert_eq!(authorization.next_notice_key, Some(id(fixture.notice)));

    let mut consumed = fixture.input.pins.state.clone();
    consumed.counter = authorization.next_counter;
    consumed.personal_credential = Some(typed(fixture.new_recovery));
    let replay_input = authorization_input(&consumed, &credential, &challenge, &signatures);
    let replay_error = authorize_recovery(replay_input, &derive_key).unwrap_err();
    assert!(matches!(
        replay_error.kind(),
        RecoveryAuthorizationErrorKind::Redemption(ClaimError::CounterMismatch {
            expected: 5,
            got: 4
        })
    ));
}

#[test]
fn challenges_are_cryptographically_bound_and_have_no_lost_factor_fallback() {
    let fixture = fixture();
    let challenge = build_personal_recovery(fixture.input.clone()).unwrap();
    let first = challenge
        .challenges
        .iter()
        .find(|item| item.role == Role::CurrentRecovery)
        .unwrap();
    let signature = Signature::new(
        fixture.old_recovery.alg(),
        fixture
            .old_recovery
            .sign(&first.signing_input)
            .unwrap()
            .bytes()
            .to_vec(),
    );
    verify_signature(
        fixture.old_recovery.public(),
        &first.signing_input,
        &signature,
    )
    .unwrap();

    let mut tampered = first.signing_input.clone();
    let domain_offset = 11 + 96 + 4;
    tampered[domain_offset] ^= 1;
    assert!(verify_signature(fixture.old_recovery.public(), &tampered, &signature).is_err());

    let mut lost = fixture.input.clone();
    lost.pins.state.personal_credential = None;
    assert_eq!(
        build_personal_recovery(lost).unwrap_err(),
        PersonalRecoveryError::LostFactorsReadOnly
    );

    let mut reused = fixture.input.clone();
    reused.next_recovery_typed_pk = typed(fixture.old_recovery);
    assert_eq!(
        build_personal_recovery(reused).unwrap_err(),
        PersonalRecoveryError::NonFreshRecoveryCredential
    );
}
