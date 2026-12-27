use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::identity_replay::PURPOSE_LAND;
use pqvcs_server_identity::lineage_stop::LineageStatus;

use std::collections::BTreeMap;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_foundation::wire::ALG_STRICT;
use pqvcs_server_hosted_lifecycle::enrollment_pins::{
    enrollment_pop_input, evaluate_first_land, EnrollmentKeyFacts, EnrollmentPinError,
    EnrollmentPins, EnrollmentRoster, FirstLandProof, FirstLandScope, PinAdvance, PinAssurance,
    PopRefusal, PopVerifier, VerifiedHead, POP_CONTEXT, TAG,
};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_wire_test_support::rec_codec as e;

fn pin(seed: u8) -> PinFile {
    PinFile {
        domain: [seed; 16],
        genesis: TypedId::sha384_filled(seed.wrapping_add(1)),
        root_profile: b"pqvcs-profile-strict-v1".to_vec(),
        root_alg: ALG_STRICT.to_vec(),
        root_public: vec![seed; 64],
        root_id: [seed.wrapping_add(2); 48],
        native_hash: b"sha384".to_vec(),
        region: format!("region-{seed}").into_bytes(),
        owner: [seed.wrapping_add(3); 16],
        owner_typed_pk: e::b(ALG_STRICT)
            .into_iter()
            .chain(e::b(&[seed; 2592]))
            .collect(),
        recovery: [seed.wrapping_add(4); 48],
        policy: [seed.wrapping_add(5); 48],
        origin: format!("https://example.invalid/{seed}").into_bytes(),
        roster: [seed.wrapping_add(6); 48],
        publisher_note_key: vec![seed; 32],
        write_floor: 2,
        storage_role: 1,
        legacy: vec![],
    }
}

fn head(log: u8, size: u64, root: u8) -> VerifiedHead {
    VerifiedHead {
        log: [log; 16],
        size,
        root: TypedId::sha384_filled(root),
    }
}

fn heads() -> Vec<VerifiedHead> {
    vec![head(1, 3, 0x31), head(2, 5, 0x32)]
}

fn state() -> EnrollmentPins {
    EnrollmentPins::pinned(pin(20), heads()).expect("pinned state")
}

fn land_scope(seed: u8) -> FirstLandScope {
    FirstLandScope {
        domain: [20; 16],
        repo_log: [1; 16],
        account: [seed; 16],
        lineage: [seed.wrapping_add(1); 16],
        policy_epoch: 0,
        nonce: [seed.wrapping_add(2); 16],
        acceptance_upper_ms: 999,
    }
}

fn random_public_key() -> Vec<u8> {
    let mut public = vec![0u8; 2592];
    SystemRandom::new()
        .fill(&mut public)
        .expect("runtime test key generation");
    public
}

fn typed_key() -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let public = random_public_key();
    let typed = [e::b(ALG_STRICT), e::b(&public)].concat();
    let (key, _) = typed_key_ids(ALG_STRICT, &public).expect("key id");
    (typed, public, key)
}

fn mac(algorithm: &[u8], public: &[u8], input: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(algorithm);
    bytes.extend_from_slice(public);
    bytes.extend_from_slice(input);
    digest(&SHA384, &bytes).as_ref().to_vec()
}

struct TestVerifier;

impl PopVerifier for TestVerifier {
    fn verify_pop(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), PopRefusal> {
        if mac(algorithm, public_key, signing_input) == signature {
            Ok(())
        } else {
            Err(PopRefusal)
        }
    }
}

#[derive(Default)]
struct TestRoster {
    keys: BTreeMap<[u8; 48], EnrollmentKeyFacts>,
}

impl EnrollmentRoster for TestRoster {
    fn enrollment_facts(&self, key: &[u8; 48]) -> Option<EnrollmentKeyFacts> {
        self.keys.get(key).copied()
    }
}

fn facts(seed: u8, key: [u8; 48], status: LineageStatus) -> EnrollmentKeyFacts {
    EnrollmentKeyFacts {
        account: [seed; 16],
        lineage: [seed.wrapping_add(1); 16],
        key,
        status,
        purposes: PURPOSE_LAND,
        not_after_ms: 1_000,
    }
}

fn proof(seed: u8, typed: &[u8], public: &[u8]) -> (FirstLandScope, Vec<u8>, Vec<u8>) {
    let scope = land_scope(seed);
    let input = enrollment_pop_input(&scope, typed).expect("pop input");
    let signature = mac(ALG_STRICT, public, &input);
    (scope, signature, input)
}

#[test]
fn positive_pin_record_roundtrip_and_advance_are_complete_and_monotone() {
    let original = state();
    let encoded = original.encode().expect("encode");
    assert!(encoded.starts_with(TAG));
    assert_eq!(EnrollmentPins::decode(&encoded), Ok(original.clone()));
    assert_eq!(original.assurance(), PinAssurance::Pinned);

    let mut advanced_heads = heads();
    advanced_heads[0].size = 4;
    advanced_heads[0].root = TypedId::sha384_filled(0x41);
    advanced_heads.push(head(3, 1, 0x33));
    let advanced = original
        .advance(PinAdvance {
            policy_epoch: 1,
            policy_digest: [9; 48],
            write_floor: 3,
            heads: advanced_heads.clone(),
        })
        .expect("advance");
    assert_eq!(advanced.policy_epoch(), 1);
    assert_eq!(advanced.write_floor(), 3);
    assert_eq!(advanced.heads(), advanced_heads.as_slice());
    assert!(encoded.len() < advanced.encode().expect("encode advanced").len());
}

#[test]
fn positive_first_contact_confirmation_is_explicit_and_idempotent() {
    let independent = pin(20);
    let tofu = EnrollmentPins::first_contact_unconfirmed(pin(20), heads()).expect("tofu");
    assert_eq!(tofu.assurance(), PinAssurance::FirstContactUnconfirmed);
    assert_eq!(
        tofu.write_allowed(),
        Err(EnrollmentPinError::UnconfirmedFirstContact)
    );

    let confirmed = tofu.confirm(&independent).expect("confirm");
    assert_eq!(confirmed.assurance(), PinAssurance::Pinned);
    assert_eq!(confirmed.write_allowed(), Ok(()));
    assert_eq!(
        confirmed.confirm(&independent).expect("reconfirm"),
        confirmed
    );
}

#[test]
fn mutant_first_contact_mismatch_never_repins_or_confirms() {
    let tofu = EnrollmentPins::first_contact_unconfirmed(pin(20), heads()).expect("tofu");
    assert_eq!(
        tofu.confirm(&pin(21)),
        Err(EnrollmentPinError::PinMismatch {
            field: "externalPin"
        })
    );
    assert_eq!(tofu.assurance(), PinAssurance::FirstContactUnconfirmed);
    assert_eq!(
        tofu.write_allowed(),
        Err(EnrollmentPinError::UnconfirmedFirstContact)
    );
}

#[test]
fn mutant_pin_rollbacks_and_same_size_root_changes_are_refused_before_mutation() {
    let original = state();
    let rollback_floor = PinAdvance {
        policy_epoch: 0,
        policy_digest: original.policy_digest(),
        write_floor: 1,
        heads: heads(),
    };
    assert_eq!(
        original.advance(rollback_floor),
        Err(EnrollmentPinError::Rollback {
            field: "writeFloor"
        })
    );

    let mut missing = PinAdvance {
        policy_epoch: 0,
        policy_digest: original.policy_digest(),
        write_floor: 2,
        heads: heads(),
    };
    missing.heads.pop();
    assert_eq!(
        original.advance(missing),
        Err(EnrollmentPinError::Rollback {
            field: "verifiedHead"
        })
    );

    let mut rewound = heads();
    rewound[0].size = 2;
    assert_eq!(
        original.advance(PinAdvance {
            policy_epoch: 0,
            policy_digest: original.policy_digest(),
            write_floor: 2,
            heads: rewound,
        }),
        Err(EnrollmentPinError::Rollback {
            field: "verifiedHead.size"
        })
    );

    let mut changed = heads();
    changed[0].root = TypedId::sha384_filled(0x7f);
    assert_eq!(
        original.advance(PinAdvance {
            policy_epoch: 0,
            policy_digest: original.policy_digest(),
            write_floor: 2,
            heads: changed,
        }),
        Err(EnrollmentPinError::PinMismatch {
            field: "verifiedHead.root"
        })
    );
    assert_eq!(original.write_floor(), 2);
    assert_eq!(original.heads(), heads().as_slice());
}

#[test]
fn mutant_static_pin_policy_epoch_and_assurance_cannot_change_in_place() {
    let original = state();
    let mut other = original.clone();
    other.pin.origin = b"https://attacker.invalid".to_vec();
    assert_eq!(
        original.check_successor(&other),
        Err(EnrollmentPinError::PinMismatch {
            field: "externalPin"
        })
    );

    let mut epoch = original.clone();
    epoch.policy_epoch = 1;
    assert_eq!(
        original.check_successor(&epoch),
        Err(EnrollmentPinError::PinMismatch {
            field: "policyDigest"
        })
    );

    let mut assurance = original.clone();
    assurance.assurance = PinAssurance::FirstContactUnconfirmed;
    assert_eq!(
        original.check_successor(&assurance),
        Err(EnrollmentPinError::PinMismatch { field: "assurance" })
    );
}

#[test]
fn mutant_record_decode_rejects_unknown_tag_trailing_bytes_empty_heads_and_floor_regression() {
    let encoded = state().encode().expect("encode");
    let mut unknown = encoded.clone();
    unknown[0] ^= 1;
    assert_eq!(
        EnrollmentPins::decode(&unknown).unwrap_err().kind,
        RecordErrorKind::UnknownRecord
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        EnrollmentPins::decode(&trailing).unwrap_err().kind,
        RecordErrorKind::TrailingBytes
    );

    assert!(matches!(
        EnrollmentPins::pinned(pin(20), vec![]),
        Err(error) if error.kind == RecordErrorKind::InvalidValue
    ));

    let mut rollback = state();
    rollback.write_floor = 1;
    assert!(matches!(
        rollback.encode(),
        Err(error) if error.kind == RecordErrorKind::InvalidValue
    ));
}

#[test]
fn positive_first_land_active_committed_key_with_pop_is_admitted() {
    let (typed, public, key) = typed_key();
    let (scope, signature, _) = proof(30, &typed, &public);
    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Active));
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Ok(facts(30, key, LineageStatus::Active))
    );
}

#[test]
fn mutant_signers_file_lookup_key_is_not_enrollment_authority() {
    let (typed, public, key) = typed_key();
    let (scope, signature, _) = proof(30, &typed, &public);
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &TestRoster::default(), &proof, &TestVerifier),
        Err(EnrollmentPinError::KeyNotEnrolled { key })
    );
}

#[test]
fn mutant_pending_key_is_refused_even_with_valid_pop() {
    let (typed, public, key) = typed_key();
    let (scope, signature, _) = proof(30, &typed, &public);
    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Pending));
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::PendingKey { key })
    );
}

#[test]
fn mutant_inactive_scope_purpose_expiry_and_bad_pop_are_refused() {
    let (typed, public, key) = typed_key();
    let (scope, signature, _) = proof(30, &typed, &public);
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };

    for status in [
        LineageStatus::Suspended,
        LineageStatus::Expired,
        LineageStatus::Revoked,
    ] {
        let mut roster = TestRoster::default();
        roster.keys.insert(key, facts(30, key, status));
        assert_eq!(
            evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
            Err(EnrollmentPinError::InactiveKey { key })
        );
    }

    let mut roster = TestRoster::default();
    let mut wrong_account = facts(30, key, LineageStatus::Active);
    wrong_account.account = [31; 16];
    roster.keys.insert(key, wrong_account);
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::KeyScopeMismatch { field: "account" })
    );

    let mut roster = TestRoster::default();
    let mut no_land = facts(30, key, LineageStatus::Active);
    no_land.purposes = 0;
    roster.keys.insert(key, no_land);
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::LandingNotAuthorized { key })
    );

    let mut roster = TestRoster::default();
    let mut expired = facts(30, key, LineageStatus::Active);
    expired.not_after_ms = 999;
    roster.keys.insert(key, expired);
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::LandingNotAuthorized { key })
    );

    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Active));
    let mut bad_signature = signature.clone();
    bad_signature[0] ^= 1;
    let bad = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &bad_signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &bad, &TestVerifier),
        Err(EnrollmentPinError::PopInvalid { key })
    );
}

#[test]
fn mutant_legacy_enroll_pop_context_is_refused() {
    assert_eq!(POP_CONTEXT, b"ord/enroll-pop/1\0");
    let (typed, public, key) = typed_key();
    let (scope, valid_sig, canonical_input) = proof(30, &typed, &public);
    assert!(canonical_input.starts_with(b"ord/enroll-pop/1\0"));

    let mut legacy_input = concat!("s", "or/enroll-pop/1\0").as_bytes().to_vec();
    legacy_input.extend_from_slice(&canonical_input[POP_CONTEXT.len()..]);
    let legacy_sig = mac(ALG_STRICT, &public, &legacy_input);

    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Active));

    let valid_proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &valid_sig,
    };
    assert!(evaluate_first_land(&state(), &roster, &valid_proof, &TestVerifier).is_ok());

    let legacy_proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &legacy_sig,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &legacy_proof, &TestVerifier),
        Err(EnrollmentPinError::PopInvalid { key })
    );
}

#[test]
fn mutant_unconfirmed_tofu_blocks_first_land_before_roster_or_pop_uses_authority() {
    let (typed, public, key) = typed_key();
    let (scope, signature, _) = proof(30, &typed, &public);
    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Active));
    let tofu = EnrollmentPins::first_contact_unconfirmed(pin(20), heads()).expect("tofu");
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&tofu, &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::UnconfirmedFirstContact)
    );
}

#[test]
fn mutant_wrong_domain_or_policy_epoch_pin_is_not_a_valid_enrollment_scope() {
    let (typed, public, key) = typed_key();
    let (mut scope, signature, _) = proof(30, &typed, &public);
    let mut roster = TestRoster::default();
    roster
        .keys
        .insert(key, facts(30, key, LineageStatus::Active));

    scope.domain = [21; 16];
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::PinMismatch { field: "domain" })
    );

    let mut second_scope = land_scope(30);
    second_scope.policy_epoch = 1;
    let proof = FirstLandProof {
        scope: second_scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::PinMismatch {
            field: "policyEpoch"
        })
    );

    let mut wrong_repo = land_scope(30);
    wrong_repo.repo_log = [9; 16];
    let proof = FirstLandProof {
        scope: wrong_repo,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&state(), &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::KeyScopeMismatch { field: "repoLog" })
    );
}

#[test]
fn at_a_gen_managed_and_personal_first_pins_preserve_distinct_recovery_policy_and_owner() {
    let mut managed = pin(40);
    let mut personal = pin(40);
    managed.recovery = [0x41; 48];
    managed.policy = [0x42; 48];
    personal.recovery = [0x51; 48];
    personal.policy = [0x52; 48];

    let managed_state = EnrollmentPins::pinned(managed.clone(), heads()).expect("managed");
    let personal_state = EnrollmentPins::pinned(personal.clone(), heads()).expect("personal");
    assert_ne!(managed_state.pin().recovery, personal_state.pin().recovery);
    assert_ne!(managed_state.pin().policy, personal_state.pin().policy);
    assert_eq!(managed_state.policy_digest(), managed.policy);
    assert_eq!(personal_state.policy_digest(), personal.policy);
    assert_eq!(
        personal_state.confirm(&managed),
        Err(EnrollmentPinError::PinMismatch {
            field: "externalPin"
        })
    );
}

#[test]
fn at_a_gen_policy_succession_must_be_atomic_with_head_and_floor_progress() {
    let original = EnrollmentPins::pinned(pin(40), heads()).expect("state");
    let successor = original
        .advance(PinAdvance {
            policy_epoch: 1,
            policy_digest: [0x99; 48],
            write_floor: 2,
            heads: heads(),
        })
        .expect("successor");
    assert_eq!(successor.policy_epoch(), 1);
    assert_eq!(successor.policy_digest(), [0x99; 48]);

    let mut conflicting_heads = heads();
    conflicting_heads[1].root = TypedId::sha384_filled(0xaa);
    assert_eq!(
        original.advance(PinAdvance {
            policy_epoch: 1,
            policy_digest: [0x99; 48],
            write_floor: 2,
            heads: conflicting_heads,
        }),
        Err(EnrollmentPinError::PinMismatch {
            field: "verifiedHead.root"
        })
    );
}
