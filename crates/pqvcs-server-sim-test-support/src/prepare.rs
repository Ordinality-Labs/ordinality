//! Shared fixtures for scheduler prepare tests. These helpers construct only
//! public core values; runtime randomness is never needed because no signing
//! key or secret material participates in this seam.

use aws_lc_rs::digest;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, StorageObjectMetadata, StoragePath};
use pqvcs_server_hosted::prepare::{HeadPosition, IfMatch, PrepareInput, PreparePrestate};
use pqvcs_server_ops::cas::CasNonce;
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple};
use pqvcs_server_ops::quota::{
    ByteLimits, GroupCharge, ProofIoCharge, QuotaGenerations, QuotaLedger, QuotaLimits, QuotaScope,
    Reservation, ReservationId, RetainedBytes,
};
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, WorkCharge, WorkLane,
    WorkReservation,
};
use pqvcs_server_sim::SimFs;

/// TEST-ONLY SHA-384 object hasher. It is cryptographic but the fixture still
/// carries no key material or production authorization evidence.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha384;

impl ObjectHasher for Sha384 {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let hashed = digest::digest(&digest::SHA384, bytes);
        let mut out = [0u8; 48];
        out.copy_from_slice(hashed.as_ref());
        Digest48::from_array(out)
    }
}

pub fn sha384(bytes: &[u8]) -> Digest48 {
    Sha384.digest(bytes)
}

pub fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid prepare test path")
}

pub fn head_path() -> StoragePath {
    path("repo/head")
}

pub fn scope() -> QuotaScope {
    QuotaScope::new([0xd0; 16], [0x06; 16], [0xa0; 16], b"eu-test".to_vec())
        .expect("valid quota scope")
}

pub fn position(index: u64, fill: u8) -> HeadPosition {
    HeadPosition::new(index, vec![fill; 48], NativeHash::Sha384).expect("valid head position")
}

pub fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

pub fn byte_limits(cap: u64) -> ByteLimits {
    ByteLimits {
        max_encoded_work_bytes: cap,
        max_operations: cap,
        max_proof_decoded_bytes: cap,
        max_proof_expansions: cap,
        max_proof_expanded_bytes: cap,
        max_proof_signature_checks: cap,
        max_proof_path_checks: cap,
        max_proof_outbound_bytes: cap,
        max_active_reservations: cap,
        max_staged_bytes: cap,
        max_retained_bytes: cap,
        max_backup_bytes: cap,
        max_physical_bytes: cap,
    }
}

pub fn quota_limits(cap: u64) -> QuotaLimits {
    let bytes = byte_limits(cap);
    QuotaLimits {
        per_request: bytes,
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    }
}

fn typed_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn minimal_charge() -> GroupCharge {
    let object = typed_id(0x44);
    GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: ProofIoCharge {
            decoded_bytes: 20,
            expansion_count: 1,
            expanded_bytes: 24,
            signature_checks: 1,
            path_checks: 1,
            outbound_bytes: 16,
        },
        staged_peak_bytes: 200,
        closure_objects: vec![object.clone()],
        object_measurements: vec![pqvcs_server_ops::quota::CasObjectMeasurement {
            object,
            encoded_len: 64,
        }],
        verified_retained: Vec::new(),
        retained: RetainedBytes {
            journal_frame_bytes: 16,
            backup_bytes: 8,
            ..RetainedBytes::default()
        },
    }
}

pub fn quota_reservation(scope: &QuotaScope) -> Reservation {
    let (mut ledger, _) = QuotaLedger::recover(SimFs::new(), quota_limits(1_000_000))
        .expect("empty quota ledger opens");
    ledger
        .reserve(
            ReservationId::from_u64(301),
            scope.clone(),
            71,
            minimal_charge(),
        )
        .expect("quota reservation admitted")
}

pub fn direct_charge() -> WorkCharge {
    WorkCharge {
        journal_frames: 2,
        event_bytes: 90,
        referenced_bytes: 30,
        proof_replay_bytes: 10,
        history_bytes: 200,
    }
}

pub struct PrepareFixture {
    pub scope: QuotaScope,
    pub prestate: PreparePrestate,
    pub quota_reservation: Reservation,
    pub usage_input: ObligationInput,
    pub usage_reservation: WorkReservation,
    pub dependent_lineages: Vec<[u8; 16]>,
}

pub fn fixture() -> PrepareFixture {
    let scope = scope();
    let direct = direct_charge();
    let usage_input = ObligationInput {
        id: ObligationId::from_u64(302),
        domain: scope.domain(),
        account: scope.account(),
        generation: 72,
        kind: ObligationKind::OrdinaryGroup,
        direct,
        headroom: HeadroomCharge::ZERO,
    };
    let usage_reservation = WorkReservation {
        id: usage_input.id,
        domain: usage_input.domain,
        account: usage_input.account,
        kind: ObligationKind::OrdinaryGroup,
        lane: WorkLane::Ordinary,
        sequence: 7,
        direct,
        headroom: HeadroomCharge::ZERO,
    };
    PrepareFixture {
        quota_reservation: quota_reservation(&scope),
        scope,
        prestate: PreparePrestate {
            head: position(3, 0x41),
            hwm: tuple(4, 1_024, 0x42),
            head_metadata: StorageObjectMetadata {
                generation: 5,
                fence: FenceToken::new(5),
            },
            deny_generation: 6,
            policy_generation: 7,
            quota_generations: QuotaGenerations {
                account: 1,
                tenant: 1,
            },
        },
        usage_input,
        usage_reservation,
        dependent_lineages: vec![[0x31; 16], [0x32; 16]],
    }
}

pub fn input(fixture: &PrepareFixture, candidate_bytes: &[u8], nonce: u64) -> PrepareInput {
    PrepareInput {
        scope: fixture.scope.clone(),
        candidate_bytes: candidate_bytes.to_vec(),
        replayed_base: fixture.prestate.head.clone(),
        if_match: IfMatch {
            expected_head: fixture.prestate.head.clone(),
            deny_generation: fixture.prestate.deny_generation,
            policy_generation: fixture.prestate.policy_generation,
        },
        prestate: fixture.prestate.clone(),
        nonce: CasNonce::from_u64(nonce),
        quota_reservation: fixture.quota_reservation.clone(),
        usage_input: fixture.usage_input.clone(),
        usage_reservation: fixture.usage_reservation.clone(),
        dependent_lineages: fixture.dependent_lineages.clone(),
        native: NativeHash::Sha384,
        storage_role: StorageRole::A,
    }
}
