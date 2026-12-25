use pqvcs_server_foundation::rec_codec::Reader;
use pqvcs_server_identity::approval_basis::AcceptanceWindow;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::identity_v2::{IdentityV2, PRINCIPAL_HUMAN};
use pqvcs_server_identity::lineage_stop::LineageStatus;
use pqvcs_server_identity::recovery_claim::InstalledState;

// Feature: m4-server-core, Property AT-14/AT-15: recovery authorization uses exact prior-state authority
//
// Positive vectors cover personal and managed redemption. Every negative changes
// one semantic precondition and asserts the exact stable refusal kind.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::identity_v2::{decode, IdentityPin, TAG};
use pqvcs_server_identity::recovery_authorization::{
    authorize_recovery, FactorState, ManagedAdmin, RecoveryAuthorizationError,
    RecoveryAuthorizationErrorKind, RecoveryAuthorizationInput, RecoveryCredential,
    RecoveryExclusions, RecoveryMode, RecoveryPrestate, RecoveryScope, VerifiedRecoverySignature,
    PURPOSE_RECOVERY,
};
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
    lineages: BTreeMap<[u8; 16], pqvcs_server_identity::recovery_claim::LineageInfo>,
    stop_edges: BTreeMap<pqvcs_server_identity::recovery_claim::ClaimEdge, u64>,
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

struct ManagedFixture {
    bytes: Vec<u8>,
    admins: Vec<ManagedAdmin>,
    factors: Vec<FactorState>,
    replacement_typed: Vec<u8>,
    notice_typed: Vec<u8>,
    lineages: BTreeMap<[u8; 16], pqvcs_server_identity::recovery_claim::LineageInfo>,
    stop_edges: BTreeMap<pqvcs_server_identity::recovery_claim::ClaimEdge, u64>,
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

mod part1;
mod part2;

type RecoveryResult<T> = Result<T, RecoveryAuthorizationError>;

fn typed_parts(typed_pk: &[u8], _position: usize) -> RecoveryResult<(&[u8], &[u8])> {
    let mut r = Reader::new(typed_pk);
    let alg = r.b().expect("alg").bytes;
    let pk = r.b().expect("pk").bytes;
    Ok((alg, pk))
}
