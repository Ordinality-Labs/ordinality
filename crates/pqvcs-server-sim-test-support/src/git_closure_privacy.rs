#![allow(dead_code)]

use std::collections::BTreeSet;

use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_hosted::git_closure_privacy::{
    GitBodyMode, GitClosureObject, GitClosureObjectKind, GitClosurePrivacyInput,
    RegionalPrivacyFacts,
};
use pqvcs_server_hosted::prepare::{HeadPosition, PrepareScheduler, PreparedCandidate};
use pqvcs_server_identity::metadata_admission::{
    Candidate, IssuedWorkload, Origin, PathChange, PreState, Use,
};
use pqvcs_server_sim::SimStorageFs;

use super::prepare::{fixture as prepare_fixture, input as prepare_input, position, Sha384};

pub const DOMAIN: [u8; 16] = [1; 16];
pub const REPO: [u8; 16] = [2; 16];
pub const DEVICE: [u8; 16] = [7; 16];

pub fn attempt() -> Vec<u8> {
    b"attempt:0123456789abcdef0123456789abcdef".to_vec()
}

pub fn source(index: u64, fill: u8) -> HeadPosition {
    position(index, fill)
}

pub fn prepared_with(candidate_bytes: &[u8], nonce: u64) -> PreparedCandidate {
    let fixture = prepare_fixture();
    let request = prepare_input(&fixture, candidate_bytes, nonce);
    let mut scheduler = PrepareScheduler::new(SimStorageFs::new(), Sha384);
    scheduler
        .prepare(&request)
        .expect("fixture candidate prepares")
}

pub fn prepared() -> PreparedCandidate {
    prepared_with(b"git closure candidate", 401)
}

pub fn typed_id(byte: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![byte; 48],
    }
}

pub fn object(byte: u8, kind: GitClosureObjectKind) -> GitClosureObject {
    GitClosureObject {
        id: typed_id(byte),
        kind,
    }
}

pub fn metadata() -> Candidate {
    Candidate {
        origin: Origin::V2,
        usage: Use::NewAuthority,
        region: b"eu-test".to_vec(),
        domain: DOMAIN,
        repo: REPO,
        run_id: b"run1".to_vec(),
        workload_id: attempt(),
        device_id: Some(DEVICE),
        device_label_present: false,
        changes: vec![
            PathChange::Modify(b"src/main.rs".to_vec()),
            PathChange::Rename {
                from: b"old.txt".to_vec(),
                to: b"new.txt".to_vec(),
            },
        ],
        path_patterns: vec![b"src/**".to_vec()],
    }
}

pub fn prestate() -> PreState {
    PreState {
        region: b"eu-test".to_vec(),
        issued_workloads: vec![IssuedWorkload {
            domain: DOMAIN,
            repo: REPO,
            run_id: b"run1".to_vec(),
            workload_id: attempt(),
        }],
        issued_devices: BTreeSet::from([DEVICE]),
        legacy_only_paths: BTreeSet::new(),
        existing_paths: vec![b"old.txt".to_vec(), b"src/main.rs".to_vec()],
    }
}

pub fn regional() -> RegionalPrivacyFacts<'static> {
    RegionalPrivacyFacts {
        authorized_region: b"eu-test",
        regional_git_body_enabled: true,
        redaction_execution_enabled: true,
        restore_replay_enabled: true,
    }
}

pub fn input_with_closure<'a>(
    prepared: &'a PreparedCandidate,
    closure: &'a HeadPosition,
    metadata: &'a Candidate,
    prestate: &'a PreState,
    replayed_objects: &'a [GitClosureObject],
    closure_objects: &'a [GitClosureObject],
    mode: GitBodyMode,
) -> GitClosurePrivacyInput<'a> {
    GitClosurePrivacyInput {
        prepared,
        closure_source: closure,
        metadata,
        metadata_prestate: prestate,
        replayed_objects,
        closure_objects,
        body_mode: mode,
        regional: regional(),
    }
}

pub fn input<'a>(
    prepared: &'a PreparedCandidate,
    closure: &'a HeadPosition,
    metadata: &'a Candidate,
    prestate: &'a PreState,
    objects: &'a [GitClosureObject],
    mode: GitBodyMode,
) -> GitClosurePrivacyInput<'a> {
    input_with_closure(
        prepared, closure, metadata, prestate, objects, objects, mode,
    )
}

#[derive(Debug, Default)]
pub struct PromotionState {
    pub installed: bool,
}

impl PromotionState {
    pub fn promote(
        &mut self,
        admission: &pqvcs_server_hosted::git_closure_privacy::GitClosureAdmission,
    ) {
        assert!(admission.may_promote());
        self.installed = true;
    }
}

pub fn finish(
    request: &GitClosurePrivacyInput<'_>,
) -> (
    Result<
        pqvcs_server_hosted::git_closure_privacy::GitClosureAdmission,
        pqvcs_server_hosted::git_closure_privacy::GitClosurePrivacyError,
    >,
    PromotionState,
) {
    let result = pqvcs_server_hosted::git_closure_privacy::admit_git_closure_privacy(request);
    let mut promotion = PromotionState::default();
    if let Ok(admission) = result.as_ref() {
        promotion.promote(admission);
    }
    (result, promotion)
}
