use std::fs;

use pqvcs_cli::commands::{finish_with_context, open_index_write, save, BridgeContext, RunContext};
use pqvcs_cli::git::colocate;
use pqvcs_cli::keys::{self, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::proof::{
    capture_git_publication, capture_scan_with_store, AuthorityScope, CaptureInput,
    GitPublicationInput,
};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan::scan_revision;
use pqvcs_cli_git::bridge_context::BridgeContextGitExt;
use pqvcs_cli_git::git::config;
use pqvcs_cli_proof::commands::proof_create::{self, ProofCreateArgs};
use pqvcs_cli_test_support::lib_fixture::{fixture, init, isolate_git_env, real_git, EnvGuard};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, ActionType, AgentChangeWarrant, DelegationRecord,
    DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;
use pqvcs_wire_proofs::change_proof::{canonical_policy_digest, PccPublicationOutcome};

fn object48(id: &ObjectId) -> Result<[u8; 48], &'static str> {
    id.digest()
        .try_into()
        .map_err(|_| "expected 48-byte digest")
}

fn input<'a>(signer: &'a Signer) -> CaptureInput<'a> {
    CaptureInput {
        authority: AuthorityScope {
            authority_domain: [1; 16],
            authority_journal_id: [2; 16],
            target_log_id: [3; 16],
        },
        intent: b"proof evidence",
        signer,
    }
}

#[test]
fn observe_git_and_publication_do_not_write_config_cache_on_miss_and_reuse_bridge() {
    pqvcs_cli_git::register_bridge_provider();
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();

    let cache_path = f.repo.dir().join("git").join("config-cache");
    fs::write(f.repo.root().join("proof.txt"), b"readonly\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let _ = fs::remove_file(&cache_path);
    assert!(!cache_path.exists());

    let mut bridge = BridgeContext::default();
    let snapshot = capture_scan_with_store(
        &f.repo,
        &f.idx,
        &scan,
        input(f.device),
        f.repo.store(),
        Some(&mut bridge),
    )
    .unwrap();
    assert!(snapshot.repository.git.present);
    assert!(
        !cache_path.exists(),
        "observe_git must never write .ord/git/config-cache on miss"
    );
    assert!(bridge.git().is_some() && bridge.config().is_some());

    // Record save and finish export to publish a Git commit.
    let (view, revision) = scan.changed.clone().unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    scan.state.save(&f.repo).unwrap();
    let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: current.tree.clone(),
        description: b"readonly publication".to_vec(),
        time: now,
    };
    let described = f
        .repo
        .store()
        .put(&described_change.encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![described.clone()],
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = f.repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &next_view,
        &[described.clone(), next],
        None,
    )
    .unwrap();
    finish_with_context(&f.repo, &mut f.idx, f.device, Some(&mut bridge)).unwrap();

    // Remove config-cache again to verify capture_git_publication never writes it,
    // and verify reusing `bridge` avoids `config::read_uncached`.
    let _ = fs::remove_file(&cache_path);
    config::reset_read_uncached_count();
    let pub_cached = capture_git_publication(
        &f.repo,
        &f.idx,
        GitPublicationInput {
            before: &snapshot.repository.git,
            ordinal_head: object48(&described).unwrap(),
        },
        Some(&mut bridge),
    )
    .unwrap();
    assert_eq!(pub_cached.facts.outcome, PccPublicationOutcome::Published);
    assert_eq!(
        config::read_uncached_count(),
        0,
        "capture_git_publication should reuse cached (Git, GitConfig) from BridgeContext"
    );
    assert!(
        !cache_path.exists(),
        "capture_git_publication must never write .ord/git/config-cache"
    );

    // Even without BridgeContext on a cache miss, capture_git_publication must not write config-cache.
    let pub_none = capture_git_publication(
        &f.repo,
        &f.idx,
        GitPublicationInput {
            before: &snapshot.repository.git,
            ordinal_head: object48(&described).unwrap(),
        },
        None,
    )
    .unwrap();
    assert_eq!(pub_none.facts.outcome, PccPublicationOutcome::Published);
    assert!(
        !cache_path.exists(),
        "capture_git_publication with bridge=None must never write .ord/git/config-cache"
    );
}

#[test]
fn warm_proof_create_and_agent_save_skip_read_uncached_and_keep_refusal_memory_only() {
    use save::SaveArgs;

    pqvcs_cli_git::register_bridge_provider();
    let mut env = EnvGuard::new();
    let base = pqvcs_cli::test_tmp::temp_root().join(format!(
        "proof-warm-{}",
        hex::encode(pqvcs_kernel::history::ChangeId::random().unwrap().0)
    ));
    let home = base.join("home");
    let keys_dir = base.join("keys");
    let repo_root = base.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_root).unwrap();
    isolate_git_env(&mut env, &home);
    env.set("ORD_KEY_DIR", keys_dir.as_os_str());

    let (ord_dir, repo_id, device_key) = {
        let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let key_store = KeyStore::file(keys_dir.clone());
        let device = keys::device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let empty = pqvcs_kernel::history::Tree::empty().encode().unwrap();
        let tree = repo.store().put(&empty).unwrap();
        let change = Change {
            id: pqvcs_kernel::history::ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree,
            description: Vec::new(),
            time: 0,
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), Vec::new()).unwrap();
        record(&repo, &mut idx, &device, op_type::INIT, &view, &[rev], None).unwrap();
        let out = real_git(repo.root(), &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        colocate::colocate(&repo).unwrap();
        let Signer::Device(device_key) = device else {
            panic!("expected device signer");
        };
        (
            repo.dir().to_path_buf(),
            repo.config().repository,
            device_key,
        )
    };

    let ctx = RunContext::resolve_from(&repo_root, &[], None).unwrap();

    // Warm up config-cache and wc-state with one standard save.
    fs::write(repo_root.join("warm.txt"), b"v1\n").unwrap();
    save::save(
        &SaveArgs {
            message: Some("warmup".to_owned()),
            include: Vec::new(),
            paths: Vec::new(),
            allow_empty: false,
            amend: false,
            patch: false,
            dry_run: false,
            no_verify: true,
            verbose: false,
        },
        &ctx,
    )
    .unwrap();
    assert!(
        ord_dir.join("git").join("config-cache").exists(),
        "warmup save should populate .ord/git/config-cache"
    );

    // 1. Warm `ord proof create` must not call `config::read_uncached`.
    fs::write(repo_root.join("warm.txt"), b"v2\n").unwrap();
    let proof_out = home.join("warm-human.ocp");
    config::reset_read_uncached_count();
    proof_create::create(
        &ProofCreateArgs {
            message: Some("warm proof".to_owned()),
            warrant: None,
            output: Some(proof_out.clone()),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        config::read_uncached_count(),
        0,
        "warm ord proof create must not call config::read_uncached"
    );
    assert!(proof_out.exists(), "proof envelope should be written");
    assert!(
        !ord_dir.join("git").join("export-pending").exists(),
        "export-pending marker should be cleared after coalesced proof create"
    );

    // 2. Start an active agent run and verify warm `agent ord save` skips `config::read_uncached`.
    let run_id = [0x42u8; 16];
    let (agent_key, agent_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let agent_key_text = agent_secret.to_text().unwrap();
    let now = SystemClock.now();
    let delegation_record = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:warm-agent".to_vec(),
        agent_run: run_id.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo_id.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry: now.saturating_add(3_600_000),
    };
    let signed_delegation =
        SignedRecord::sign(&delegation_record, &device_key, Profile::Default).unwrap();
    let del_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    {
        let repo = Repo::open(&repo_root, pqvcs_cli::repo::LockMode::Write).unwrap();
        keys::publish_delegation(&repo, &run_id, &signed_delegation, device_key.public()).unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let view_id = idx.current_view().cloned().unwrap();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
        let (_, run_start_key) =
            SecretKey::from_text_with_key_pair(agent_key_text.as_str()).unwrap();
        let agent_signer = Signer::Agent {
            key: run_start_key,
            delegation: signed_delegation.clone(),
            delegation_id: del_id.clone(),
            run: run_id,
        };
        record(
            &repo,
            &mut idx,
            &agent_signer,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
    }

    let agent_run_hex = hex::encode(run_id);
    env.set(keys::AGENT_RUN_VAR, &agent_run_hex);
    env.set(keys::AGENT_KEY_VAR, agent_key_text.as_str());

    fs::write(repo_root.join("warm.txt"), b"v3-agent\n").unwrap();
    config::reset_read_uncached_count();
    save::save(
        &SaveArgs {
            message: Some("warm agent save".to_owned()),
            include: Vec::new(),
            paths: Vec::new(),
            allow_empty: false,
            amend: false,
            patch: false,
            dry_run: false,
            no_verify: false,
            verbose: false,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        config::read_uncached_count(),
        0,
        "warm agent ord save must not call config::read_uncached"
    );
    assert!(
        !ord_dir.join("git").join("export-pending").exists(),
        "export-pending marker should be cleared after coalesced agent save"
    );

    // 3. Warrant refusal in `ord proof create` must remain strictly memory-only.
    let (ops_before, head_before, wc_state_before) = {
        let repo = Repo::open(&repo_root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let head = real_git(&repo_root, &["rev-parse", "HEAD"]);
        assert!(head.status.success());
        let wc_state = fs::read(ord_dir.join("wc-state")).unwrap();
        (idx.ops().len(), head.stdout, wc_state)
    };
    let cache_path = ord_dir.join("git").join("config-cache");
    let _ = fs::remove_file(&cache_path);

    // Issue a warrant scoped only to `allowed.txt` while modifying `outside.txt`.
    let bad_warrant_path = home.join("scoped.acw");
    {
        let repo = Repo::open(&repo_root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().cloned().unwrap();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
        let current = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let prev_rev = current
            .parents
            .first()
            .cloned()
            .unwrap_or_else(|| view.working_copy.clone());
        let prev_tree = Change::decode(&repo.store().get(&prev_rev).unwrap())
            .unwrap()
            .tree;
        let nonce = vec![0x77u8; 16];
        let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
        let proposal = ObjectId::from_digest(HashAlgorithm::Sha384, &[0x11u8; 48]).unwrap();
        let policy_digest = ObjectId::from_digest(
            HashAlgorithm::Sha384,
            &canonical_policy_digest(b"pqvcs/local-agent-policy/v1\nallow=Land\n"),
        )
        .unwrap();
        let warrant_record = AgentChangeWarrant {
            warrant_id: warrant_id.clone(),
            nonce,
            repository: repo_id.to_vec(),
            branch_or_target: b"refs/heads/main".to_vec(),
            run: run_id.to_vec(),
            delegation: del_id,
            agent_key: agent_key.key_id(),
            delegator_key: device_key.key_id(),
            action: ActionType::Land,
            paths: vec![b"allowed.txt".to_vec()],
            previous_revision: prev_rev,
            previous_tree: prev_tree,
            proposal: proposal.clone(),
            policy_digest,
            policy_epoch: 0,
            not_before: now,
            expiry: now.saturating_add(300_000),
            maximum_one_use_window: 300_000,
            use_key: compute_use_key(HashAlgorithm::Sha384, &repo_id, &warrant_id, &proposal)
                .unwrap(),
        };
        let signed_warrant = sign_warrant(&warrant_record, &device_key, Profile::Default).unwrap();
        let stored = StoredRecord::from_signed(&signed_warrant).encode().unwrap();
        fs::write(&bad_warrant_path, stored).unwrap();
    }

    fs::write(repo_root.join("outside.txt"), b"unauthorized\n").unwrap();
    let refused = proof_create::create(
        &ProofCreateArgs {
            message: Some("should refuse".to_owned()),
            warrant: Some(bad_warrant_path),
            output: Some(home.join("refused.ocp")),
        },
        &ctx,
    );
    assert!(refused.is_err(), "out-of-scope warrant must be refused");

    let (ops_after, head_after, wc_state_after) = {
        let repo = Repo::open(&repo_root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let head = real_git(&repo_root, &["rev-parse", "HEAD"]);
        assert!(head.status.success());
        let wc_state = fs::read(ord_dir.join("wc-state")).unwrap();
        (idx.ops().len(), head.stdout, wc_state)
    };
    assert_eq!(ops_after, ops_before, "refusal must not append to oplog");
    assert_eq!(head_after, head_before, "refusal must not update Git HEAD");
    assert_eq!(
        wc_state_after, wc_state_before,
        "refusal must not modify wc-state"
    );
    assert!(
        !cache_path.exists(),
        "refusal must not create .ord/git/config-cache"
    );
    let _ = fs::remove_dir_all(&base);
}
