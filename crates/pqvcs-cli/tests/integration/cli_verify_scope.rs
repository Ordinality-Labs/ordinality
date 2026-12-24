//! `ord verify` agent path-scope verification tests.

use std::fs;
use std::path::Path;

use pqvcs_cli::commands::verify::Summary;
use pqvcs_cli::keys::{delegation_path, Signer};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord,
    StoredRecord,
};

use crate::verify_helpers::VerifyExt;
use pqvcs_cli_test_support::common::fixture::{Hist, Item};
use pqvcs_cli_test_support::common::TestDir;

fn failure(r: Result<Summary, CliError>) -> (u64, String) {
    match r {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn file(name: &str, content: &[u8]) -> (Vec<u8>, Item) {
    (name.as_bytes().to_vec(), Item::File(content.to_vec()))
}

fn scoped_agent(h: &Hist, run: [u8; 16], patterns: Vec<Vec<u8>>) -> Signer {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    let record = DelegationRecord {
        delegator: h.device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:scoped".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: h.repo().config().repository.to_vec(),
            patterns,
            actions: vec![ActionType::Land],
        }],
        not_before: now - 1000,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&record, h.device.key(), Profile::Default).unwrap();
    let path = delegation_path(h.repo(), &run);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        StoredRecord::from_signed(&delegation).encode().unwrap(),
    )
    .unwrap();
    let delegation_id = delegation.entry_id(h.alg());
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

#[test]
fn verify_passes_scoped_agent_run_and_fails_on_forged_uncovered_or_denied_path() {
    fn base_hist(root: &Path) -> Hist {
        let mut h = Hist::new(root, HashAlgorithm::Sha384, Profile::Default);
        h.init();
        h.snapshot(&[file("a.txt", b"one")]);
        h.save(b"first");
        h
    }

    // 1. Valid scoped agent run passes verify.
    let dir_ok = TestDir::new("verify-scope-ok");
    let mut h_ok = base_hist(dir_ok.path());
    let agent_ok = scoped_agent(
        &h_ok,
        [0x41; 16],
        vec![b"docs/**".to_vec(), b"!docs/secret.md".to_vec()],
    );
    h_ok.run_start(&agent_ok);
    h_ok.snapshot_as(
        Some(&agent_ok),
        op_type::SNAPSHOT,
        &[
            file("a.txt", b"one"),
            (
                b"docs".to_vec(),
                Item::Dir(vec![(b"guide.md".to_vec(), b"allowed\n".to_vec())]),
            ),
        ],
    );
    h_ok.run_end(&agent_ok);
    h_ok.verify().unwrap();

    fn forge_agent_snapshot(h: &mut Hist, agent: &Signer, items: &[(Vec<u8>, Item)]) {
        let before_view_id = h.idx().current_view().unwrap().clone();
        let before_view = h.view();
        let current: Change = h.get(&before_view.working_copy);
        let rev = h.put(&Change {
            predecessors: vec![before_view.working_copy.clone()],
            tree: h.tree(items),
            time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
            ..current
        });
        let after_view = View::new(rev.clone(), before_view.branches().to_vec()).unwrap();
        // Normal recording must now fail closed with AgentScopeViolation.
        let err = h
            .record(
                Some(agent),
                op_type::SNAPSHOT,
                &after_view,
                std::slice::from_ref(&rev),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, CliError::AgentScopeViolation { .. }),
            "expected AgentScopeViolation, got {err:?}"
        );
        // Forge the frame directly into the oplog to test offline `ord verify`.
        let after_view_id = h.put(&after_view);
        let Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } = agent
        else {
            unreachable!()
        };
        let rec = LocalOperationRecord {
            operation_type: op_type::SNAPSHOT,
            repository: h.repo().config().repository.to_vec(),
            signer: key.key_id(),
            delegation: Some(delegation_id.clone()),
            agent_run: Some(run.to_vec()),
            previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
            inputs: vec![before_view_id],
            outputs: vec![after_view_id, rev],
            client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        };
        h.append_raw(Some(agent), &rec);
    }

    // 2. Forged agent snapshot touching an uncovered path fails at exact op position.
    let dir_uncovered = TestDir::new("verify-scope-uncovered");
    let mut h_uncovered = base_hist(dir_uncovered.path());
    let agent_bad = scoped_agent(&h_uncovered, [0x42; 16], vec![b"docs/**".to_vec()]);
    h_uncovered.run_start(&agent_bad); // position 3
    forge_agent_snapshot(
        &mut h_uncovered,
        &agent_bad,
        &[file("a.txt", b"one"), file("Cargo.toml", b"tampered\n")],
    ); // position 4
    h_uncovered.run_end(&agent_bad); // position 5
    let (position, reason) = failure(h_uncovered.verify());
    assert_eq!(position, 4, "{reason}");
    assert!(reason.contains("Cargo.toml"), "{reason}");

    // 3. Forged agent snapshot touching a denied path fails at exact op position.
    let dir_denied = TestDir::new("verify-scope-denied");
    let mut h_denied = base_hist(dir_denied.path());
    let agent_denied = scoped_agent(
        &h_denied,
        [0x43; 16],
        vec![b"docs/**".to_vec(), b"!docs/secret.md".to_vec()],
    );
    h_denied.run_start(&agent_denied); // position 3
    forge_agent_snapshot(
        &mut h_denied,
        &agent_denied,
        &[
            file("a.txt", b"one"),
            (
                b"docs".to_vec(),
                Item::Dir(vec![(b"secret.md".to_vec(), b"leaked\n".to_vec())]),
            ),
        ],
    ); // position 4
    h_denied.run_end(&agent_denied); // position 5
    let (position, reason) = failure(h_denied.verify());
    assert_eq!(position, 4, "{reason}");
    assert!(reason.contains("docs/secret.md"), "{reason}");
}

#[test]
fn verify_rejects_crafted_agent_branch_and_revision_scope_violations() {
    for (idx, operation_type) in [
        op_type::GIT_IMPORT,
        op_type::MERGE,
        op_type::REBASE,
        op_type::DUPLICATE,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TestDir::new(&format!("verify-branch-scope-{idx}"));
        let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
        h.init();
        h.snapshot(&[(
            b"src".to_vec(),
            Item::Dir(vec![(b"main.rs".to_vec(), b"fn main() {}\n".to_vec())]),
        )]);
        h.save(b"baseline");

        let agent = scoped_agent(
            &h,
            [0x50 + u8::try_from(idx).unwrap(); 16],
            vec![b"src/**".to_vec(), b"!secret/**".to_vec()],
        );
        h.run_start(&agent); // position 3

        // Keep working_copy completely unchanged, but add a new branch `probe`
        // whose revision touches denied path `secret/note.txt`.
        let before_view_id = h.idx().current_view().unwrap().clone();
        let before_view = h.view();
        let main_tip = before_view
            .branches()
            .iter()
            .find(|(name, _)| name.as_slice() == b"main")
            .unwrap()
            .1
            .clone();
        let probe_tree = h.tree(&[
            (
                b"src".to_vec(),
                Item::Dir(vec![(b"main.rs".to_vec(), b"fn main() {}\n".to_vec())]),
            ),
            (
                b"secret".to_vec(),
                Item::Dir(vec![(b"note.txt".to_vec(), b"leaked\n".to_vec())]),
            ),
        ]);
        let probe_rev = h.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![main_tip],
            predecessors: vec![],
            tree: probe_tree,
            description: b"out-of-scope branch commit".to_vec(),
            time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        });
        let mut branches = before_view.branches().to_vec();
        branches.push((b"probe".to_vec(), probe_rev.clone()));
        let after_view = View::new(before_view.working_copy.clone(), branches).unwrap();

        let created = if operation_type == op_type::GIT_IMPORT {
            let sync = GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Unborn(b"refs/heads/main".to_vec()),
                vec![],
                vec![],
                vec![probe_rev.clone()],
            )
            .unwrap();
            vec![h.put(&sync)]
        } else {
            vec![probe_rev.clone()]
        };

        // Normal recording must reject the out-of-scope operation before appending.
        let err = h
            .record(Some(&agent), operation_type, &after_view, &created, None)
            .unwrap_err();
        assert!(
            matches!(err, CliError::AgentScopeViolation { .. }),
            "expected AgentScopeViolation for op_type {operation_type}, got {err:?}"
        );

        // Forge the operation directly into the oplog to verify `ord verify` catches it.
        let after_view_id = h.put(&after_view);
        let Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } = &agent
        else {
            unreachable!()
        };
        let mut outputs = vec![after_view_id];
        outputs.extend(created);
        let rec = LocalOperationRecord {
            operation_type,
            repository: h.repo().config().repository.to_vec(),
            signer: key.key_id(),
            delegation: Some(delegation_id.clone()),
            agent_run: Some(run.to_vec()),
            previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
            inputs: vec![before_view_id],
            outputs,
            client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        };
        h.append_raw(Some(&agent), &rec); // position 4
        h.run_end(&agent); // position 5

        let (position, reason) = failure(h.verify());
        assert_eq!(position, 4, "op_type {operation_type}: {reason}");
        assert!(
            reason.contains("secret/note.txt"),
            "op_type {operation_type}: {reason}"
        );
    }
}
