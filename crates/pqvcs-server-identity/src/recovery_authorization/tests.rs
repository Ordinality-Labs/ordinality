// Feature: m4-server-core, Property AT-14/AT-15: recovery authorization uses exact prior-state authority
//
// Positive vectors cover personal and managed redemption. Every negative changes
// one semantic precondition and asserts the exact stable refusal kind.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::identity_v2::{decode, IdentityPin, TAG};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_wire_test_support::wire as e;

const DOMAIN: [u8; 16] = [0xd0; 16];
const JOURNAL: [u8; 16] = [0x10; 16];
const IDENTITY_LOG: [u8; 16] = [0x1d; 16];
const ACCOUNT: [u8; 16] = [0xac; 16];
const RECOVERY_POLICY: [u8; 48] = [0x77; 48];
const MLDSA_PUBLIC_LEN: usize = 2592;
const COMPOSITE_PUBLIC_LEN: usize = 2689;

fn derive_key(algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    if algorithm.is_empty() || public.is_empty() {
        return None;
    }
    let mut state = 0xcbf2_9ce4_8422_2325u64;
    for byte in algorithm.iter().chain(public) {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 48];
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&state.to_be_bytes());
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let len = public.len() as u64;
    out[40..48].copy_from_slice(&len.to_be_bytes());
    Some(out)
}

fn typed_key_id(typed: &[u8]) -> [u8; 48] {
    let (algorithm, public) = typed_parts(typed, 0).expect("typed key");
    derive_key(algorithm, public).expect("key id")
}

fn strict_typed(fill: u8) -> Vec<u8> {
    let public = vec![fill; MLDSA_PUBLIC_LEN];
    [e::b(b"ML-DSA-87"), e::b(&public)].concat()
}

fn composite_typed(seed: u8, shared_mldsa: Option<&[u8]>) -> Vec<u8> {
    let mut public = vec![seed; COMPOSITE_PUBLIC_LEN];
    if let Some(shared) = shared_mldsa {
        for (index, byte) in shared.iter().enumerate() {
            public[index] = *byte;
        }
    }
    [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
}

fn scope() -> RecoveryScope {
    RecoveryScope {
        domain: DOMAIN,
        journal: JOURNAL,
        identity_log: IDENTITY_LOG,
        policy_epoch: 7,
        parent: vec![0x50; 48],
        prior_policy: vec![0x60; 48],
    }
}

fn acceptance() -> AcceptanceWindow {
    AcceptanceWindow {
        lower_ms: 100,
        upper_ms: 1_000,
    }
}

fn signature<'a>(
    role: Role,
    signer: [u8; 48],
    scope: &'a RecoveryScope,
    payload: &'a [u8],
) -> VerifiedRecoverySignature<'a> {
    VerifiedRecoverySignature {
        role,
        signer,
        scope,
        subject_payload: payload,
    }
}

fn recovery_row(lineage: u8, key: u8, stop_generation: u64, disposition: u64) -> Vec<u8> {
    let mut out = e::d(lineage);
    out.extend(e::k(key));
    out.extend(e::u(stop_generation));
    out.extend(e::u(disposition));
    out
}

fn replacement_bytes(typed_pk: &[u8]) -> Vec<u8> {
    let mut inner = e::d(0x66);
    inner.extend(e::b(typed_pk));
    inner.extend(e::u(1));
    inner.extend(e::u(1));
    inner.extend(e::u(0));
    inner.extend(e::u(2_000));
    e::b(&inner)
}

fn recovery_tx_rows(
    epoch: u64,
    counter: u64,
    recovery_new_pk: &[u8],
    replacement: Option<&[u8]>,
    next_notice_pk: &[u8],
    rows: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = TAG.to_vec();
    out.extend(e::sh_strict(0x01));
    out.extend(e::d(0xd0));
    out.extend(e::d(0x1d));
    out.extend(e::d(0xac));
    out.extend(e::d(0x11));
    out.extend(e::u(epoch));
    out.extend(e::u(8));
    out.extend(e::u(2));
    out.extend(e::u(0));
    out.extend(e::k(0));
    out.extend(e::b(b""));
    out.extend(e::u(0));
    out.extend(e::u(0));
    out.extend(e::u(0));
    out.extend(e::b(b""));
    out.extend(e::b(recovery_new_pk));
    out.extend(e::u(counter));
    out.extend(e::k(0x77));
    out.extend(e::d(0xac));
    out.extend(e::list(rows));
    out.extend(replacement.map_or_else(|| e::b(b""), replacement_bytes));
    out.extend(e::list(&[]));
    out.extend(e::b(next_notice_pk));
    out.push(0);
    out
}

fn recovery_tx(
    epoch: u64,
    counter: u64,
    recovery_new_pk: &[u8],
    replacement: Option<&[u8]>,
    next_notice_pk: &[u8],
) -> Vec<u8> {
    recovery_tx_rows(
        epoch,
        counter,
        recovery_new_pk,
        replacement,
        next_notice_pk,
        &[],
    )
}

fn decode_tx(bytes: &[u8]) -> IdentityV2 {
    let pin = IdentityPin {
        domain: DOMAIN,
        identity_log: IDENTITY_LOG,
        expected_generation: None,
    };
    decode(bytes, &ProfileSet::all(), &pin).expect("valid recovery transaction")
}

fn no_exclusions<'a>(
    accounts: &'a [[u8; 16]],
    keys: &'a [[u8; 48]],
    typed_keys: &'a [Vec<u8>],
) -> RecoveryExclusions<'a> {
    RecoveryExclusions {
        accounts,
        keys,
        typed_keys,
    }
}

fn assert_kind<T: std::fmt::Debug>(
    result: RecoveryResult<T>,
    kind: RecoveryAuthorizationErrorKind,
) {
    assert_eq!(result.expect_err("must refuse").kind(), kind);
}

struct PersonalFixture {
    bytes: Vec<u8>,
    credential: RecoveryCredential,
    new_typed: Vec<u8>,
    replacement_typed: Vec<u8>,
    notice_typed: Vec<u8>,
    lineages: BTreeMap<[u8; 16], crate::recovery_claim::LineageInfo>,
    stop_edges: BTreeMap<crate::recovery_claim::ClaimEdge, u64>,
    used_lineages: BTreeSet<[u8; 16]>,
    used_keys: BTreeSet<[u8; 48]>,
}

impl PersonalFixture {
    fn new(epoch: u64, counter: u64, new_typed: Vec<u8>) -> Self {
        let credential = RecoveryCredential {
            typed_pk: strict_typed(0x30),
        };
        let replacement_typed = strict_typed(0x41);
        let notice_typed = strict_typed(0x51);
        let bytes = recovery_tx(
            epoch,
            counter,
            &new_typed,
            Some(&replacement_typed),
            &notice_typed,
        );
        Self {
            bytes,
            credential,
            new_typed,
            replacement_typed,
            notice_typed,
            lineages: BTreeMap::new(),
            stop_edges: BTreeMap::new(),
            used_lineages: BTreeSet::new(),
            used_keys: BTreeSet::new(),
        }
    }

    fn positive() -> Self {
        Self::new(7, 4, strict_typed(0x31))
    }

    fn positive_with_rows(rows: &[Vec<u8>]) -> Self {
        let credential = RecoveryCredential {
            typed_pk: strict_typed(0x30),
        };
        let new_typed = strict_typed(0x31);
        let replacement_typed = strict_typed(0x41);
        let notice_typed = strict_typed(0x51);
        let bytes = recovery_tx_rows(
            7,
            4,
            &new_typed,
            Some(&replacement_typed),
            &notice_typed,
            rows,
        );
        Self {
            bytes,
            credential,
            new_typed,
            replacement_typed,
            notice_typed,
            lineages: BTreeMap::new(),
            stop_edges: BTreeMap::new(),
            used_lineages: BTreeSet::new(),
            used_keys: BTreeSet::new(),
        }
    }

    fn keys(&self) -> ([u8; 48], [u8; 48], [u8; 48], [u8; 48]) {
        (
            typed_key_id(&self.credential.typed_pk),
            typed_key_id(&self.new_typed),
            typed_key_id(&self.replacement_typed),
            typed_key_id(&self.notice_typed),
        )
    }

    fn prestate<'a>(
        &'a self,
        counter: u64,
        factors: &'a [FactorState],
        admins: &'a [ManagedAdmin],
    ) -> RecoveryPrestate<'a> {
        RecoveryPrestate {
            scope: scope(),
            recovery_policy: RECOVERY_POLICY,
            installed: InstalledState {
                counter,
                lineages: &self.lineages,
                stop_edges: &self.stop_edges,
                used_lineages: &self.used_lineages,
                used_keys: &self.used_keys,
            },
            mode: RecoveryMode::Personal,
            credential_owner: ACCOUNT,
            personal_credential: Some(&self.credential),
            notice_key: None,
            managed_threshold: 0,
            managed_admins: admins,
            factor_states: factors,
            max_signatures: 8,
        }
    }

    fn good_signatures<'a>(
        &'a self,
        evidence_scope: &'a RecoveryScope,
    ) -> Vec<VerifiedRecoverySignature<'a>> {
        let (old, new, replacement, notice) = self.keys();
        vec![
            signature(Role::CurrentRecovery, old, evidence_scope, &self.bytes),
            signature(Role::NewRecoveryPop, new, evidence_scope, &self.bytes),
            signature(Role::SubjectPop, replacement, evidence_scope, &self.bytes),
            signature(Role::NewNoticePop, notice, evidence_scope, &self.bytes),
        ]
    }
}

fn personal_input<'a>(
    fixture: &'a PersonalFixture,
    tx: &'a IdentityV2,
    prestate: RecoveryPrestate<'a>,
    signatures: &'a [VerifiedRecoverySignature<'a>],
    exclusions: RecoveryExclusions<'a>,
) -> RecoveryAuthorizationInput<'a> {
    RecoveryAuthorizationInput {
        prestate,
        transaction: tx,
        subject_payload: &fixture.bytes,
        signatures,
        exclusions,
        acceptance: acceptance(),
    }
}

#[test]
fn personal_recovery_authorizes_and_consumes_counter_once() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let input = personal_input(
        &fixture,
        &tx,
        fixture.prestate(4, &factors, &admins),
        &signatures,
        no_exclusions(&accounts, &keys, &typed_keys),
    );
    let out = authorize_recovery(input, &derive_key).expect("valid recovery");
    let (old, new, replacement, notice) = fixture.keys();
    assert_eq!(out.mode, RecoveryMode::Personal);
    assert_eq!(out.consumed_counter, 4);
    assert_eq!(out.next_counter, 5);
    assert_eq!(out.consumed_credential, Some(old));
    assert_eq!(out.next_credential, Some(new));
    assert_eq!(out.replacement_key, Some(replacement));
    assert_eq!(out.next_notice_key, Some(notice));
}

#[test]
fn duplicate_redemption_rejects_after_counter_is_consumed() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let input = personal_input(
        &fixture,
        &tx,
        fixture.prestate(5, &factors, &admins),
        &signatures,
        no_exclusions(&accounts, &keys, &typed_keys),
    );
    assert_kind(
        authorize_recovery(input, &derive_key),
        RecoveryAuthorizationErrorKind::Redemption(
            crate::recovery_claim::ClaimError::CounterMismatch {
                expected: 5,
                got: 4,
            },
        ),
    );
}

#[test]
fn exact_epoch_policy_owner_and_counter_are_required() {
    for (epoch, counter, kind) in [
        (8, 4, RecoveryAuthorizationErrorKind::StaleEpoch),
        (
            7,
            5,
            RecoveryAuthorizationErrorKind::Redemption(
                crate::recovery_claim::ClaimError::CounterMismatch {
                    expected: 4,
                    got: 5,
                },
            ),
        ),
    ] {
        let fixture = PersonalFixture::new(epoch, counter, strict_typed(0x31));
        let tx = decode_tx(&fixture.bytes);
        let evidence_scope = scope();
        let signatures = fixture.good_signatures(&evidence_scope);
        let admins = [];
        let factors = [];
        let accounts = [];
        let keys = [];
        let typed_keys = [];
        let input = personal_input(
            &fixture,
            &tx,
            fixture.prestate(4, &factors, &admins),
            &signatures,
            no_exclusions(&accounts, &keys, &typed_keys),
        );
        assert_kind(authorize_recovery(input, &derive_key), kind);
    }

    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let mut prestate = fixture.prestate(4, &factors, &admins);
    prestate.recovery_policy = [0x78; 48];
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                prestate.clone(),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::RecoveryPolicyMismatch,
    );
    prestate.recovery_policy = RECOVERY_POLICY;
    prestate.credential_owner = [0x79; 16];
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                prestate,
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::CredentialOwnerMismatch,
    );
}

#[test]
fn personal_rotation_requires_old_approval_and_fresh_new_pop() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let good = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];

    for (drop_index, kind) in [
        (
            0,
            RecoveryAuthorizationErrorKind::MissingCurrentRecoveryApproval,
        ),
        (1, RecoveryAuthorizationErrorKind::MissingNewRecoveryPop),
    ] {
        let signatures: Vec<_> = good
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, _)| *index != drop_index)
            .map(|(_, signature)| signature)
            .collect();
        assert_kind(
            authorize_recovery(
                personal_input(
                    &fixture,
                    &tx,
                    fixture.prestate(4, &factors, &admins),
                    &signatures,
                    no_exclusions(&accounts, &keys, &typed_keys),
                ),
                &derive_key,
            ),
            kind,
        );
    }

    let reused = PersonalFixture::new(7, 4, strict_typed(0x30));
    let reused_tx = decode_tx(&reused.bytes);
    let reused_sigs = reused.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            personal_input(
                &reused,
                &reused_tx,
                reused.prestate(4, &factors, &admins),
                &reused_sigs,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::NonFreshRecoveryCredential,
    );

    let replacement_collision = PersonalFixture::new(7, 4, strict_typed(0x41));
    let collision_tx = decode_tx(&replacement_collision.bytes);
    let collision_sigs = replacement_collision.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            personal_input(
                &replacement_collision,
                &collision_tx,
                replacement_collision.prestate(4, &factors, &admins),
                &collision_sigs,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::NonFreshRecoveryCredential,
    );
}

#[test]
fn evidence_must_bind_same_payload_and_old_scope() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let mut signatures = fixture.good_signatures(&evidence_scope);
    signatures[0].subject_payload = b"not the transaction";
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                fixture.prestate(4, &factors, &admins),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::SignatureScopeMismatch,
    );

    let mut wrong_scope = scope();
    wrong_scope.policy_epoch = 8;
    let signatures = fixture.good_signatures(&wrong_scope);
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                fixture.prestate(4, &factors, &admins),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::SignatureScopeMismatch,
    );
}

#[test]
fn duplicate_packages_and_oversized_lists_reject_before_counting() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let mut signatures = fixture.good_signatures(&evidence_scope);
    let duplicate = signatures[0];
    signatures.push(duplicate);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                fixture.prestate(4, &factors, &admins),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::DuplicateSignature,
    );

    let mut prestate = fixture.prestate(4, &factors, &admins);
    prestate.max_signatures = 3;
    assert_kind(
        authorize_recovery(
            personal_input(
                &fixture,
                &tx,
                prestate,
                &fixture.good_signatures(&evidence_scope),
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::TooManySignatures,
    );
}

struct ManagedFixture {
    bytes: Vec<u8>,
    admins: Vec<ManagedAdmin>,
    factors: Vec<FactorState>,
    replacement_typed: Vec<u8>,
    notice_typed: Vec<u8>,
    lineages: BTreeMap<[u8; 16], crate::recovery_claim::LineageInfo>,
    stop_edges: BTreeMap<crate::recovery_claim::ClaimEdge, u64>,
    used_lineages: BTreeSet<[u8; 16]>,
    used_keys: BTreeSet<[u8; 48]>,
}

impl ManagedFixture {
    fn new() -> Self {
        let replacement_typed = strict_typed(0x41);
        let notice_typed = strict_typed(0x51);
        let bytes = recovery_tx(7, 4, b"", Some(&replacement_typed), &notice_typed);
        let admins = vec![
            ManagedAdmin {
                account: [0x21; 16],
                typed_pk: strict_typed(0x21),
            },
            ManagedAdmin {
                account: [0x22; 16],
                typed_pk: strict_typed(0x22),
            },
            ManagedAdmin {
                account: [0x23; 16],
                typed_pk: strict_typed(0x23),
            },
        ];
        let factors = admins
            .iter()
            .map(|admin| FactorState {
                key: typed_key_id(&admin.typed_pk),
                account: admin.account,
                status: LineageStatus::Active,
                principal_kind: PRINCIPAL_HUMAN,
                purposes: PURPOSE_RECOVERY,
                not_after_ms: 2_000,
            })
            .collect();
        Self {
            bytes,
            admins,
            factors,
            replacement_typed,
            notice_typed,
            lineages: BTreeMap::new(),
            stop_edges: BTreeMap::new(),
            used_lineages: BTreeSet::new(),
            used_keys: BTreeSet::new(),
        }
    }

    fn keys(&self) -> (Vec<[u8; 48]>, [u8; 48], [u8; 48]) {
        (
            self.admins
                .iter()
                .map(|admin| typed_key_id(&admin.typed_pk))
                .collect(),
            typed_key_id(&self.replacement_typed),
            typed_key_id(&self.notice_typed),
        )
    }

    fn prestate<'a>(&'a self) -> RecoveryPrestate<'a> {
        RecoveryPrestate {
            scope: scope(),
            recovery_policy: RECOVERY_POLICY,
            installed: InstalledState {
                counter: 4,
                lineages: &self.lineages,
                stop_edges: &self.stop_edges,
                used_lineages: &self.used_lineages,
                used_keys: &self.used_keys,
            },
            mode: RecoveryMode::Managed,
            credential_owner: ACCOUNT,
            personal_credential: None,
            notice_key: None,
            managed_threshold: 2,
            managed_admins: &self.admins,
            factor_states: &self.factors,
            max_signatures: 8,
        }
    }

    fn good_signatures<'a>(
        &'a self,
        evidence_scope: &'a RecoveryScope,
    ) -> Vec<VerifiedRecoverySignature<'a>> {
        let (admins, replacement, notice) = self.keys();
        vec![
            signature(Role::AdminApprove, admins[0], evidence_scope, &self.bytes),
            signature(Role::AdminApprove, admins[1], evidence_scope, &self.bytes),
            signature(Role::SubjectPop, replacement, evidence_scope, &self.bytes),
            signature(Role::NewNoticePop, notice, evidence_scope, &self.bytes),
        ]
    }
}

fn managed_input<'a>(
    fixture: &'a ManagedFixture,
    tx: &'a IdentityV2,
    signatures: &'a [VerifiedRecoverySignature<'a>],
    exclusions: RecoveryExclusions<'a>,
) -> RecoveryAuthorizationInput<'a> {
    RecoveryAuthorizationInput {
        prestate: fixture.prestate(),
        transaction: tx,
        subject_payload: &fixture.bytes,
        signatures,
        exclusions,
        acceptance: acceptance(),
    }
}

#[test]
fn managed_recovery_counts_two_distinct_prior_admin_accounts() {
    let fixture = ManagedFixture::new();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let out = authorize_recovery(
        managed_input(
            &fixture,
            &tx,
            &signatures,
            no_exclusions(&accounts, &keys, &typed_keys),
        ),
        &derive_key,
    )
    .expect("valid managed recovery");
    assert_eq!(out.mode, RecoveryMode::Managed);
    assert_eq!(out.counted_admins, vec![[0x21; 16], [0x22; 16]]);
    assert_eq!(out.consumed_credential, None);
    assert_eq!(out.next_credential, None);
}

#[test]
fn at14_eligibility_is_derived_only_from_exact_prior_state() {
    let fixture = ManagedFixture::new();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let accounts = [];
    let keys = [];
    let typed_keys = [];

    let mut one_only = fixture.good_signatures(&evidence_scope);
    one_only.remove(1);
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &one_only,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::InsufficientAdminApprovals,
    );

    let mut suspended = ManagedFixture::new();
    suspended.factors[1].status = LineageStatus::Suspended;
    let suspended_tx = decode_tx(&suspended.bytes);
    let suspended_sigs = suspended.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            managed_input(
                &suspended,
                &suspended_tx,
                &suspended_sigs,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::KeyNotValid,
    );

    let rotated_key = typed_key_id(&strict_typed(0x29));
    let mut rotated = fixture.good_signatures(&evidence_scope);
    rotated[1].signer = rotated_key;
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &rotated,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::UnknownAdminKey,
    );
}

#[test]
fn at15_admin_key_must_cover_the_complete_acceptance_interval() {
    let mut fixture = ManagedFixture::new();
    fixture.factors[1].not_after_ms = 1_000;
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::KeyNotValid,
    );

    fixture.factors[1].not_after_ms = 1_001;
    let signatures = fixture.good_signatures(&evidence_scope);
    assert!(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        )
        .is_ok(),
        "half-open validity ending after final acceptance must authorize"
    );
}

#[test]
fn managed_approval_excludes_involved_nonhuman_and_overlapping_keys() {
    let fixture = ManagedFixture::new();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admin_key = typed_key_id(&fixture.admins[1].typed_pk);
    let empty_accounts = [];
    let empty_keys = [];
    let empty_typed = [];

    let excluded_accounts = [[0x22; 16]];
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &signatures,
                no_exclusions(&excluded_accounts, &empty_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::ExcludedApprover,
    );

    let excluded_keys = [admin_key];
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &signatures,
                no_exclusions(&empty_accounts, &excluded_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::ExcludedApprover,
    );

    let mut nonhuman = ManagedFixture::new();
    nonhuman.factors[1].principal_kind = 2;
    let nonhuman_tx = decode_tx(&nonhuman.bytes);
    let nonhuman_sigs = nonhuman.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            managed_input(
                &nonhuman,
                &nonhuman_tx,
                &nonhuman_sigs,
                no_exclusions(&empty_accounts, &empty_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::NonHumanPrincipal,
    );

    let mut no_recovery_purpose = ManagedFixture::new();
    no_recovery_purpose.factors[1].purposes = 2;
    let no_purpose_tx = decode_tx(&no_recovery_purpose.bytes);
    let no_purpose_sigs = no_recovery_purpose.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            managed_input(
                &no_recovery_purpose,
                &no_purpose_tx,
                &no_purpose_sigs,
                no_exclusions(&empty_accounts, &empty_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::KeyNotValid,
    );

    let mut proposer_account = ManagedFixture::new();
    proposer_account.admins[1].account = ACCOUNT;
    proposer_account.factors[1].account = ACCOUNT;
    let proposer_tx = decode_tx(&proposer_account.bytes);
    let proposer_sigs = proposer_account.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            managed_input(
                &proposer_account,
                &proposer_tx,
                &proposer_sigs,
                no_exclusions(&empty_accounts, &empty_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::ExcludedApprover,
    );

    let mut successor_overlap = ManagedFixture::new();
    let replacement = successor_overlap.admins[1].typed_pk.clone();
    let notice = successor_overlap.notice_typed.clone();
    successor_overlap.replacement_typed = replacement.clone();
    successor_overlap.bytes = recovery_tx(7, 4, b"", Some(&replacement), &notice);
    let successor_tx = decode_tx(&successor_overlap.bytes);
    let successor_sigs = successor_overlap.good_signatures(&evidence_scope);
    assert_kind(
        authorize_recovery(
            managed_input(
                &successor_overlap,
                &successor_tx,
                &successor_sigs,
                no_exclusions(&empty_accounts, &empty_keys, &empty_typed),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::ExcludedApprover,
    );
}

#[test]
fn composite_component_overlap_is_not_independent() {
    let shared = vec![0x90; MLDSA_PUBLIC_LEN];
    let target_typed = composite_typed(0x91, Some(&shared));
    let admin_overlap = composite_typed(0x92, Some(&shared));
    let admin_good = composite_typed(0x93, None);
    let target_key = typed_key_id(&target_typed);
    let overlap_key = typed_key_id(&admin_overlap);
    let good_key = typed_key_id(&admin_good);
    let replacement_typed = strict_typed(0x41);
    let notice_typed = strict_typed(0x51);
    let bytes = recovery_tx(7, 4, b"", Some(&replacement_typed), &notice_typed);
    let tx = decode_tx(&bytes);
    let admins = vec![
        ManagedAdmin {
            account: [0x21; 16],
            typed_pk: admin_overlap,
        },
        ManagedAdmin {
            account: [0x22; 16],
            typed_pk: admin_good,
        },
    ];
    let factors = vec![
        FactorState {
            key: overlap_key,
            account: [0x21; 16],
            status: LineageStatus::Active,
            principal_kind: PRINCIPAL_HUMAN,
            purposes: PURPOSE_RECOVERY,
            not_after_ms: 2_000,
        },
        FactorState {
            key: good_key,
            account: [0x22; 16],
            status: LineageStatus::Active,
            principal_kind: PRINCIPAL_HUMAN,
            purposes: PURPOSE_RECOVERY,
            not_after_ms: 2_000,
        },
    ];
    let evidence_scope = scope();
    let signatures = vec![
        signature(Role::AdminApprove, overlap_key, &evidence_scope, &bytes),
        signature(Role::AdminApprove, good_key, &evidence_scope, &bytes),
        signature(
            Role::SubjectPop,
            typed_key_id(&replacement_typed),
            &evidence_scope,
            &bytes,
        ),
        signature(
            Role::NewNoticePop,
            typed_key_id(&notice_typed),
            &evidence_scope,
            &bytes,
        ),
    ];
    let accounts = [];
    let keys = [];
    let typed_keys = [target_typed];
    let lineages = BTreeMap::new();
    let stop_edges = BTreeMap::new();
    let used_lineages = BTreeSet::new();
    let input = RecoveryAuthorizationInput {
        prestate: RecoveryPrestate {
            scope: scope(),
            recovery_policy: RECOVERY_POLICY,
            installed: InstalledState {
                counter: 4,
                lineages: &lineages,
                stop_edges: &stop_edges,
                used_lineages: &used_lineages,
                used_keys: &BTreeSet::new(),
            },
            mode: RecoveryMode::Managed,
            credential_owner: ACCOUNT,
            personal_credential: None,
            notice_key: None,
            managed_threshold: 2,
            managed_admins: &admins,
            factor_states: &factors,
            max_signatures: 8,
        },
        transaction: &tx,
        subject_payload: &bytes,
        signatures: &signatures,
        exclusions: RecoveryExclusions {
            accounts: &accounts,
            keys: &keys,
            typed_keys: &typed_keys,
        },
        acceptance: acceptance(),
    };
    assert_eq!(target_key, typed_key_id(&typed_keys[0]));
    assert_kind(
        authorize_recovery(input, &derive_key),
        RecoveryAuthorizationErrorKind::ExcludedApprover,
    );
}

#[test]
fn replacement_and_notice_keys_must_prove_possession() {
    let fixture = PersonalFixture::positive();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let good = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    for (drop_index, kind) in [
        (2, RecoveryAuthorizationErrorKind::MissingReplacementPop),
        (3, RecoveryAuthorizationErrorKind::MissingNewNoticePop),
    ] {
        let signatures: Vec<_> = good
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, _)| *index != drop_index)
            .map(|(_, signature)| signature)
            .collect();
        assert_kind(
            authorize_recovery(
                personal_input(
                    &fixture,
                    &tx,
                    fixture.prestate(4, &factors, &admins),
                    &signatures,
                    no_exclusions(&accounts, &keys, &typed_keys),
                ),
                &derive_key,
            ),
            kind,
        );
    }
}

#[test]
fn target_pop_is_never_independent_recovery_authority() {
    let fixture = ManagedFixture::new();
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let mut signatures = fixture.good_signatures(&evidence_scope);
    signatures.remove(1);
    let target_pop = signature(
        Role::SubjectPop,
        [0xee; 48],
        &evidence_scope,
        &fixture.bytes,
    );
    signatures.push(target_pop);
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    assert_kind(
        authorize_recovery(
            managed_input(
                &fixture,
                &tx,
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::InsufficientAdminApprovals,
    );
}

#[test]
fn managed_mode_refuses_single_credential_rotation() {
    let new_typed = strict_typed(0x31);
    let replacement_typed = strict_typed(0x41);
    let notice_typed = strict_typed(0x51);
    let bytes = recovery_tx(7, 4, &new_typed, Some(&replacement_typed), &notice_typed);
    let tx = decode_tx(&bytes);
    let admins = vec![
        ManagedAdmin {
            account: [0x21; 16],
            typed_pk: strict_typed(0x21),
        },
        ManagedAdmin {
            account: [0x22; 16],
            typed_pk: strict_typed(0x22),
        },
    ];
    let factors: Vec<_> = admins
        .iter()
        .map(|admin| FactorState {
            key: typed_key_id(&admin.typed_pk),
            account: admin.account,
            status: LineageStatus::Active,
            principal_kind: PRINCIPAL_HUMAN,
            purposes: PURPOSE_RECOVERY,
            not_after_ms: 2_000,
        })
        .collect();
    let evidence_scope = scope();
    let signatures = vec![
        signature(
            Role::AdminApprove,
            typed_key_id(&admins[0].typed_pk),
            &evidence_scope,
            &bytes,
        ),
        signature(
            Role::AdminApprove,
            typed_key_id(&admins[1].typed_pk),
            &evidence_scope,
            &bytes,
        ),
    ];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let lineages = BTreeMap::new();
    let stop_edges = BTreeMap::new();
    let used_lineages = BTreeSet::new();
    let input = RecoveryAuthorizationInput {
        prestate: RecoveryPrestate {
            scope: scope(),
            recovery_policy: RECOVERY_POLICY,
            installed: InstalledState {
                counter: 4,
                lineages: &lineages,
                stop_edges: &stop_edges,
                used_lineages: &used_lineages,
                used_keys: &BTreeSet::new(),
            },
            mode: RecoveryMode::Managed,
            credential_owner: ACCOUNT,
            personal_credential: None,
            notice_key: None,
            managed_threshold: 2,
            managed_admins: &admins,
            factor_states: &factors,
            max_signatures: 8,
        },
        transaction: &tx,
        subject_payload: &bytes,
        signatures: &signatures,
        exclusions: no_exclusions(&accounts, &keys, &typed_keys),
        acceptance: acceptance(),
    };
    assert_kind(
        authorize_recovery(input, &derive_key),
        RecoveryAuthorizationErrorKind::ManagedRecoveryRotation,
    );
}

#[test]
fn redemption_reuses_exact_prior_lineage_key_and_stop_generation() {
    let rows = vec![recovery_row(0x22, 0x44, 3, 1)];
    let mut fixture = PersonalFixture::positive_with_rows(&rows);
    fixture.lineages.insert(
        [0x22; 16],
        crate::recovery_claim::LineageInfo {
            current_key: [0x44; 48],
            stop_gen: 3,
            expired: false,
            removed: false,
            activated: true,
        },
    );
    fixture.used_lineages.insert([0x22; 16]);
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let out = authorize_recovery(
        personal_input(
            &fixture,
            &tx,
            fixture.prestate(4, &factors, &admins),
            &signatures,
            no_exclusions(&accounts, &keys, &typed_keys),
        ),
        &derive_key,
    )
    .expect("exact prior row state authorizes");
    assert_eq!(out.redemption_plan.revoked_lineages, vec![[0x22; 16]]);
    assert_eq!(out.redemption_plan.new_counter, 5);

    let mut stale_fixture = PersonalFixture::positive_with_rows(&rows);
    stale_fixture.lineages.insert(
        [0x22; 16],
        crate::recovery_claim::LineageInfo {
            current_key: [0x44; 48],
            stop_gen: 4,
            expired: false,
            removed: false,
            activated: true,
        },
    );
    stale_fixture.used_lineages.insert([0x22; 16]);
    assert_kind(
        authorize_recovery(
            personal_input(
                &stale_fixture,
                &tx,
                stale_fixture.prestate(4, &factors, &admins),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::Redemption(
            crate::recovery_claim::ClaimError::StaleStopGeneration,
        ),
    );
}

#[test]
fn counter_consumption_never_wraps() {
    let fixture = PersonalFixture::new(7, u64::MAX, strict_typed(0x31));
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let input = personal_input(
        &fixture,
        &tx,
        fixture.prestate(u64::MAX, &factors, &admins),
        &signatures,
        no_exclusions(&accounts, &keys, &typed_keys),
    );
    assert_kind(
        authorize_recovery(input, &derive_key),
        RecoveryAuthorizationErrorKind::Redemption(
            crate::recovery_claim::ClaimError::CounterOverflow,
        ),
    );
}

#[test]
fn recovery_scope_replay_binding_is_exact() {
    let identity_log = [0x33; 16];
    let scope = RecoveryScope {
        domain: DOMAIN,
        journal: JOURNAL,
        identity_log,
        policy_epoch: 7,
        parent: b"parent".to_vec(),
        prior_policy: b"policy".to_vec(),
    };
    let prestate = ReplayedRecoveryState {
        counter: 4,
        lineages: BTreeMap::new(),
        stop_edges: BTreeMap::new(),
        used_lineages: BTreeSet::new(),
        used_keys: BTreeSet::new(),
        personal_credential: None,
        notice_key: None,
    };
    let authorization = RecoveryAuthorization::test_replay_witness(
        b"subject",
        ACCOUNT,
        scope.clone(),
        prestate.clone(),
    );
    assert!(authorization.matches_replay(
        b"subject",
        &ACCOUNT,
        DOMAIN,
        JOURNAL,
        identity_log,
        7,
        &scope.parent,
        &scope.prior_policy,
        50,
        &prestate,
    ));
    assert!(!authorization.matches_replay(
        b"mutated",
        &ACCOUNT,
        DOMAIN,
        JOURNAL,
        identity_log,
        7,
        &scope.parent,
        &scope.prior_policy,
        50,
        &prestate,
    ));
}
