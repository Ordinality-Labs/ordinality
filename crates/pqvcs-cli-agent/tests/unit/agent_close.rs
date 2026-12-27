use pqvcs_cli_agent::commands::agent::close::close_dead_runs_with;
use pqvcs_cli_agent::commands::agent::current_view;
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::wc::state::{self, WcState};
use pqvcs_cli_engine::wc;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use std::fs;

#[test]
fn close_dead_runs_with_appends_journal_delta_instead_of_rewriting_base() {
    let mut f = fixture();
    for i in 0..60usize {
        let p = f.repo.root().join(format!("f{i:03}.txt"));
        fs::write(p, format!("body-{i:03}\n")).unwrap();
    }
    init(&mut f);
    wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();
    WcState::load(&f.repo).unwrap().save(&f.repo).unwrap();

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    // Start a dead agent run (unlocked `active` file).
    let run = [0x42u8; 16];
    let agent_key = KeyPair::generate(Profile::Default).unwrap();
    let now = SystemClock.now();
    let del_rec = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let delegation = SignedRecord::sign(&del_rec, f.device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(f.repo.config().hash);
    let agent = Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    };
    let view = current_view(&f.repo, &f.idx).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    let active_dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&active_dir).unwrap();
    fs::write(active_dir.join("active"), b"").unwrap();

    // Edit one file while the dead run is open.
    fs::write(f.repo.root().join("f000.txt"), b"edited-in-dead-run\n").unwrap();

    close_dead_runs_with(&f.repo, &mut f.idx, &f.device, || Ok(None)).unwrap();

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "close_dead_runs_with must append journal delta instead of rewriting base"
    );
    assert!(
        jpath.exists(),
        "close_dead_runs_with must create .ord/wc-state.journal"
    );
    let loaded = WcState::load(&f.repo).unwrap();
    assert_eq!(
        loaded.records.get(b"f000.txt".as_slice()).unwrap().size,
        b"edited-in-dead-run\n".len() as u64
    );
}
