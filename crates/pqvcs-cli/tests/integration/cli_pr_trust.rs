//! CLI integration tests for `ord pr check` signer trust-gating flags
//! (`--require-trusted`, `--fail-on-revoked`, and `--local-trust-only`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{Hist, Item};
use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, key_store, stderr, stdout, OrdHarness,
};

#[test]
fn cli_pr_check_trust_gating_flags_enforce_local_and_revset_scoped_policy() {
    let ord = OrdHarness::new("pr-check-trust-gating");
    let _ = key_store(&ord);
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Key A signs the base commit on `main` (outside `main..feat/trust`) and will be revoked.
    let key_a_pair = KeyPair::generate(Profile::Default).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), key_a_pair.public()).unwrap();
    let key_a_id = hex::encode(key_a_pair.key_id().as_bytes());
    let key_a = Signer::Device(key_a_pair);

    // Key B signs a human commit and delegates an agent run on `feat/trust`.
    let key_b_pair = KeyPair::generate(Profile::Default).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), key_b_pair.public()).unwrap();
    let key_b_id = hex::encode(key_b_pair.key_id().as_bytes());
    let key_b = Signer::Device(key_b_pair);

    // Save base commit on `main` with Key A.
    h.snapshot_as(
        Some(&key_a),
        op_type::SNAPSHOT,
        &[(b"base.txt".to_vec(), Item::File(b"base\n".to_vec()))],
    );
    let base_view = h.view();
    let base_wc: Change = h.get(&base_view.working_copy);
    let base_rev = h.put(&Change {
        predecessors: vec![base_view.working_copy.clone()],
        description: b"base on main".to_vec(),
        ..base_wc.clone()
    });
    let next_wc = h.put(&Change {
        id: ChangeId::random().unwrap(),
        parents: vec![base_rev.clone()],
        predecessors: vec![],
        tree: base_wc.tree,
        description: vec![],
        time: 0,
    });
    let view_main = View::new(next_wc.clone(), vec![(b"main".to_vec(), base_rev.clone())]).unwrap();
    h.record(
        Some(&key_a),
        op_type::SAVE,
        &view_main,
        &[base_rev.clone(), next_wc],
        None,
    )
    .unwrap();

    // Save human commit on `feat/trust` with Key B.
    h.snapshot_as(
        Some(&key_b),
        op_type::SNAPSHOT,
        &[(b"feat.txt".to_vec(), Item::File(b"feat\n".to_vec()))],
    );
    let feat_view = h.view();
    let feat_wc: Change = h.get(&feat_view.working_copy);
    let feat_rev = h.put(&Change {
        predecessors: vec![feat_view.working_copy.clone()],
        description: b"feature human".to_vec(),
        ..feat_wc.clone()
    });
    let next_feat_wc = h.put(&Change {
        id: ChangeId::random().unwrap(),
        parents: vec![feat_rev.clone()],
        predecessors: vec![],
        tree: feat_wc.tree,
        description: vec![],
        time: 0,
    });
    let view_feat = View::new(
        next_feat_wc.clone(),
        vec![
            (b"main".to_vec(), base_rev.clone()),
            (b"feat/trust".to_vec(), feat_rev.clone()),
        ],
    )
    .unwrap();
    h.record(
        Some(&key_b),
        op_type::SAVE,
        &view_feat,
        &[feat_rev, next_feat_wc],
        None,
    )
    .unwrap();
    h.close();

    // Also add an agent run delegated by Key B and advance `feat/trust` to it.
    let run = [0x88; 16];
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let agent = build_agent_signer(&repo, &key_b, run, b"local:pr-agent", true);
        let view = current_view(&repo, &idx);
        record(
            &repo,
            &mut idx,
            &agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        fs::write(ord.work().join("agent.txt"), b"agent\n").unwrap();
        scan::snapshot(&repo, &mut idx, &agent).unwrap();
        let view = current_view(&repo, &idx);
        let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        wc.description = b"agent feature commit".to_vec();
        let saved_rev = repo.store().put(&wc.encode().unwrap()).unwrap();
        let next_wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![saved_rev.clone()],
            predecessors: vec![],
            tree: wc.tree,
            description: vec![],
            time: SystemClock.now(),
        };
        let next_rev = repo.store().put(&next_wc.encode().unwrap()).unwrap();
        let next_view = View::new(
            next_rev.clone(),
            vec![
                (b"main".to_vec(), base_rev),
                (b"feat/trust".to_vec(), saved_rev.clone()),
            ],
        )
        .unwrap();
        record(
            &repo,
            &mut idx,
            &agent,
            op_type::SAVE,
            &next_view,
            &[saved_rev, next_rev],
            None,
        )
        .unwrap();
        let view = current_view(&repo, &idx);
        record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    }

    // Revoke historical Key A (only outside `main..feat/trust`) in local trust store.
    assert_eq!(
        ord.run_in_process(["key", "revoke", &key_a_id, "--local", "--reason", "old-key"])
            .status
            .code(),
        Some(0)
    );

    let run_without_global_keys = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args.iter().copied(),
            &[
                ("PQVCS_KEY_DIR", None),
                ("HOME", None),
                ("XDG_DATA_HOME", None),
                ("LOCALAPPDATA", None),
            ],
        )
    };

    // 1. Default `ord pr check` (no trust flags) reports ready and exits 0.
    let default_out = ord.run_in_process(["pr", "check", "--head", "feat/trust", "--base", "main"]);
    assert_eq!(
        default_out.status.code(),
        Some(0),
        "{}",
        stderr(&default_out)
    );
    assert!(
        stdout(&default_out).contains("READY"),
        "{}",
        stdout(&default_out)
    );

    // 2. `--require-trusted --local-trust-only` blocks with explicit untrusted Key_ID reason.
    let blocked_untrusted = run_without_global_keys(&[
        "pr",
        "check",
        "--head",
        "feat/trust",
        "--base",
        "main",
        "--require-trusted",
        "--local-trust-only",
        "--json",
    ]);
    assert_eq!(
        blocked_untrusted.status.code(),
        Some(1),
        "{}",
        stderr(&blocked_untrusted)
    );
    let blocked_json = stdout(&blocked_untrusted);
    assert!(
        blocked_json.contains("\"status\":\"blocked\""),
        "{blocked_json}"
    );
    assert!(
        blocked_json.contains("untrusted signer key(s)"),
        "{blocked_json}"
    );
    assert!(blocked_json.contains(&key_b_id), "{blocked_json}");

    // 3. `--fail-on-revoked --local-trust-only` reports ready because Key B is unrevoked
    //    and revoked Key A is only in `main` (outside `main..feat/trust`).
    let allow_unrevoked = run_without_global_keys(&[
        "pr",
        "check",
        "--head",
        "feat/trust",
        "--base",
        "main",
        "--fail-on-revoked",
        "--local-trust-only",
    ]);
    assert_eq!(
        allow_unrevoked.status.code(),
        Some(0),
        "{}",
        stderr(&allow_unrevoked)
    );
    assert!(
        stdout(&allow_unrevoked).contains("READY"),
        "{}",
        stdout(&allow_unrevoked)
    );

    // 4. Trust Key B locally: `--require-trusted --local-trust-only` reports ready.
    assert_eq!(
        ord.run_in_process(["key", "trust", &key_b_id, "--local", "--label", "dev-b"])
            .status
            .code(),
        Some(0)
    );
    let ready_trusted = run_without_global_keys(&[
        "pr",
        "check",
        "--head",
        "feat/trust",
        "--base",
        "main",
        "--require-trusted",
        "--local-trust-only",
        "--json",
    ]);
    assert_eq!(
        ready_trusted.status.code(),
        Some(0),
        "{}",
        stderr(&ready_trusted)
    );
    assert!(
        stdout(&ready_trusted).contains("\"status\":\"ready\""),
        "{}",
        stdout(&ready_trusted)
    );

    // 5. Revoke Key B locally: both `--fail-on-revoked` and `--require-trusted` report blocked.
    assert_eq!(
        ord.run_in_process([
            "key",
            "revoke",
            &key_b_id,
            "--local",
            "--reason",
            "compromised"
        ])
        .status
        .code(),
        Some(0)
    );
    for flag in ["--fail-on-revoked", "--require-trusted"] {
        let blocked_rev = run_without_global_keys(&[
            "pr",
            "check",
            "--head",
            "feat/trust",
            "--base",
            "main",
            flag,
            "--local-trust-only",
            "--json",
        ]);
        assert_eq!(
            blocked_rev.status.code(),
            Some(1),
            "{}",
            stderr(&blocked_rev)
        );
        let rev_json = stdout(&blocked_rev);
        assert!(rev_json.contains("\"status\":\"blocked\""), "{rev_json}");
        assert!(rev_json.contains("revoked signer key(s)"), "{rev_json}");
        assert!(rev_json.contains(&key_b_id), "{rev_json}");
        assert!(rev_json.contains("compromised"), "{rev_json}");
    }
}
