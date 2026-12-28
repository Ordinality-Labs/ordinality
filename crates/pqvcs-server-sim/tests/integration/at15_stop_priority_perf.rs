// Regression test verifying StopPriorityIntake::confirm_floor performs O(Q)
// digest work (zero full-chain rehashes) as the deny chain grows.

use std::cell::Cell;

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::SignedHeader;
use pqvcs_server_hosted::stop_priority::{StopIntakeStatus, StopPriorityRequest};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::lineage_stop::{LineageStatus, StopLineage};
use pqvcs_server_proofs::floor_custody::deny_entry_digest;
use pqvcs_server_proofs::intake_fence::{DenyPackage, FloorStatement, Signed, FLOOR_CONTEXT};

use super::at15_stop_priority::{bootstrap_sim, empty_hwm, native_digest, quorum, verify};

struct CountingDigest {
    calls: Cell<usize>,
}

impl CountingDigest {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }

    fn reset(&self) {
        self.calls.set(0);
    }

    fn count(&self) -> usize {
        self.calls.get()
    }
}

impl NativeDigest for CountingDigest {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        native_digest(algorithm, bytes)
    }

    fn digest_into(&self, algorithm: &[u8], bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        self.calls.set(self.calls.get() + 1);
        let digest = native_digest(algorithm, bytes)?;
        let dest = out.get_mut(..digest.len())?;
        dest.copy_from_slice(&digest);
        Some(digest.len())
    }
}

fn sign_floor(statement: &FloorStatement) -> Signed<FloorStatement> {
    let payload = statement.encode().expect("floor bytes");
    let digest = native_digest(b"sha384", &payload).expect("sha384 digest");
    let sig = [b"sim-stop-floor".as_slice(), digest.as_slice()].concat();
    FloorStatement::decode_signed(&statement.encode_signed(&sig).expect("signed floor"))
        .expect("decode signed floor")
}

#[test]
fn at15_confirm_floor_digest_work_is_independent_of_deny_chain_length() {
    let mut intake = bootstrap_sim();
    let q = quorum();
    let counting = CountingDigest::new();

    let mut digests_at_fence_1 = 0;
    let mut digests_at_fence_11 = 0;

    for step in 0..12u8 {
        let target = StopLineage {
            lineage: [0x20u8.wrapping_add(step); 16],
            account: [0xa0; 16],
            key: [0x60u8.wrapping_add(step); 48],
            generation: 7,
            status: LineageStatus::Active,
            not_after_ms: 1_000,
        };
        let issuer = StopLineage {
            lineage: [0x11; 16],
            account: [0xa0; 16],
            key: [0x51; 48],
            generation: 3,
            status: LineageStatus::Active,
            not_after_ms: 1_000,
        };
        let req = StopPriorityRequest {
            issuer,
            target,
            expected_generation: 7,
            validated_hwm: empty_hwm(),
            validated_deny_generation: u64::from(step),
            target_key: target.key,
            stop_payload: vec![0xaa, step],
            packages: vec![DenyPackage {
                role: 1,
                signer: [0x80u8.wrapping_add(step); 48],
                algorithm: b"ML-DSA-87".to_vec(),
                signature: vec![0x40, step],
            }],
            at_ms: 10,
            active_lineages: 16,
        };

        let pending = intake
            .submit_stop(&req, &native_digest)
            .expect("submit stop");
        assert_eq!(pending.status, StopIntakeStatus::Pending);
        assert_eq!(pending.fence, u64::from(step));

        let tip = intake.entries().last().expect("tip entry").clone();
        let statements: Vec<Signed<FloorStatement>> = q
            .operators
            .iter()
            .take(3)
            .map(|pin| {
                let stmt = FloorStatement {
                    header: SignedHeader {
                        profile: pin.profile,
                        algorithm: pin.algorithm.clone(),
                        key_ids: pin.key_ids.clone(),
                        profile_offset: FLOOR_CONTEXT.len() + 4,
                    },
                    operator: pin.operator,
                    domain: q.domain,
                    fence: tip.fence,
                    deny_hash: deny_entry_digest(&native_digest, HashAlg::Sha384, &tip)
                        .expect("deny digest"),
                    old_count: tip.old_count,
                    old_end: tip.old_end,
                    old_root: tip.old_root.clone(),
                };
                sign_floor(&stmt)
            })
            .collect();

        counting.reset();
        let received = intake
            .confirm_floor(&statements, &counting, &verify)
            .expect("confirm floor");
        assert_eq!(received.status, StopIntakeStatus::Received);

        if step == 1 {
            digests_at_fence_1 = counting.count();
        } else if step == 11 {
            digests_at_fence_11 = counting.count();
        }
    }

    // Q = 3 operators * 2 digests (tip + predecessor) + 1 payload digest = 7 digests,
    // regardless of whether the deny chain has 2 entries or 12 entries.
    assert_eq!(digests_at_fence_1, 7);
    assert_eq!(digests_at_fence_11, digests_at_fence_1);
}
