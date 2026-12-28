use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;

use super::super::test_support::{fixture, init, revision, snapshot, view};
use super::super::{record, OpIndex};
use crate::error::CliError;
use crate::keys::{publish_delegation, Signer};

fn make_agent_signer(repo: &crate::repo::Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let Signer::Device(device_key) = device else {
        panic!("expected device signer");
    };
    let profile = repo.config().profile;
    let (agent_key, _secret) = KeyPair::generate_exportable(profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:test-agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
    publish_delegation(repo, &run, &signed, device_key.public()).unwrap();
    Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    }
}

fn current_view(repo: &crate::repo::Repo, idx: &OpIndex) -> View {
    let id = idx.current_view().unwrap();
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

#[test]
fn undo_target_for_run_stops_at_run_start_and_protects_pre_run_ops() {
    let mut f = fixture();
    let _init_rev = init(&mut f);
    let change = ChangeId::random().unwrap();
    let (pre_run_op, _) = snapshot(&mut f, change, b"human pre-run edit");

    // Device sees pre-run snapshot.
    assert_eq!(f.idx.undo_target().map(|op| &op.op_id), Some(&pre_run_op));

    let run = [0xAA; 16];
    let agent = make_agent_signer(&f.repo, &f.device, run);
    let start_view = current_view(&f.repo, &f.idx);
    let start_op = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &start_view,
        &[],
        None,
    )
    .unwrap();

    // Immediately after RUN_START, agent has nothing to undo while device still sees pre_run_op.
    assert!(f.idx.undo_target_for_run(&run).is_none());
    assert_eq!(f.idx.undo_target().map(|op| &op.op_id), Some(&pre_run_op));

    // Agent records one snapshot after RUN_START.
    let agent_rev = revision(&f.repo, change, None, b"agent edit");
    let agent_view = view(&agent_rev, None);
    let agent_op = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &agent_view,
        std::slice::from_ref(&agent_rev),
        None,
    )
    .unwrap();

    assert_eq!(
        f.idx.undo_target_for_run(&run).map(|op| &op.op_id),
        Some(&agent_op)
    );

    // Agent undoes its own snapshot -> succeeds.
    let undo_op = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::UNDO,
        &start_view,
        &[],
        Some(&agent_op),
    )
    .unwrap();

    // Now agent has nothing left to undo, and can redo its own undo.
    assert!(f.idx.undo_target_for_run(&run).is_none());
    assert_eq!(
        f.idx.redo_target_for_run(&run).map(|op| &op.op_id),
        Some(&undo_op)
    );

    // Agent UNDO targeting pre-run op or RUN_START is rejected by record_batch_coalesced.
    let pre_run_err = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::UNDO,
        &start_view,
        &[],
        Some(&pre_run_op),
    )
    .unwrap_err();
    assert!(
        matches!(pre_run_err, CliError::AgentRunBoundary(_)),
        "expected AgentRunBoundary, got {pre_run_err:?}"
    );

    let start_undo_err = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::UNDO,
        &start_view,
        &[],
        Some(&start_op),
    )
    .unwrap_err();
    assert!(
        matches!(start_undo_err, CliError::AgentRunBoundary(_)),
        "expected AgentRunBoundary for undoing RUN_START, got {start_undo_err:?}"
    );

    // Agent OP_RESTORE targeting pre-run op is rejected, but targeting RUN_START is allowed.
    let restore_pre_err = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::OP_RESTORE,
        &start_view,
        &[],
        Some(&pre_run_op),
    )
    .unwrap_err();
    assert!(
        matches!(restore_pre_err, CliError::AgentRunBoundary(_)),
        "expected AgentRunBoundary for OP_RESTORE before RUN_START, got {restore_pre_err:?}"
    );

    let restore_start = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::OP_RESTORE,
        &start_view,
        &[],
        Some(&start_op),
    );
    assert!(
        restore_start.is_ok(),
        "OP_RESTORE at RUN_START must be allowed"
    );
}
