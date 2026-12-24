//! Shared floor-custody, HTTP export, and operations-evidence fixtures for `pqvcs-server-sim` tests.

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted::http_export::HttpExportScope;
use pqvcs_server_hosted::stop_observation::ExactCutRequest;
use pqvcs_server_identity::http_request::Ctx;
use pqvcs_server_ops::group_boundary::Tuple;
use pqvcs_server_ops::operations_automation::CertainFloor;
use pqvcs_server_proofs::floor_custody::FloorOperatorPin;
use pqvcs_server_proofs::intake_fence::IntakeChallenge;

pub fn challenge(request: &ExactCutRequest) -> IntakeChallenge {
    IntakeChallenge {
        lineage: request.lineage,
        nonce: request.nonce,
        note_digest32: request.note_digest32,
        j_head: request.j_head.clone(),
        cut_size: request.cut_size,
        cut_root: request.cut_root.clone(),
        policy: request.policy.clone(),
        expires_ms: request.expires_ms,
    }
}

pub fn export_floor() -> CertainFloor {
    CertainFloor {
        floor_fence: 9,
        pinned_hwm: Tuple {
            count: 7,
            end: 700,
            root: vec![0x51; 48],
        },
        quorum_operators: 3,
        intersection_operators: 2,
    }
}

pub fn floor_operator(number: u8) -> FloorOperatorPin {
    FloorOperatorPin {
        operator: [number; 16],
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![[number; 48]],
    }
}

pub fn http_request_ctx(
    domain: [u8; 16],
    journal: [u8; 16],
    repo: Option<[u8; 16]>,
    target_log: [u8; 16],
    policy_epoch: u64,
) -> Ctx {
    Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    }
}

pub fn http_export_ctx() -> Ctx {
    http_request_ctx([0xd0; 16], [0xd1; 16], Some([0xa0; 16]), [0xd2; 16], 7)
}

pub fn http_export_scope() -> HttpExportScope {
    HttpExportScope {
        domain: [0xd0; 16],
        journal: [0xd1; 16],
        repo: [0xa0; 16],
        target_log: [0xd2; 16],
        policy_epoch: 7,
    }
}

pub fn task_index(tasks: &[&str], task: &str) -> usize {
    tasks
        .iter()
        .position(|candidate| *candidate == task)
        .expect("fixture task exists")
}
