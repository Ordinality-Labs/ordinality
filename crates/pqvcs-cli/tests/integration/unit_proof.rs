//! Public-API `proof` unit tests relocated from `src/proof.rs`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;

use pqvcs_cli::error::CliError;
use pqvcs_cli::git::colocate;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::proof::{
    capture_authorization, capture_policy, capture_scan, capture_scan_with_store, capture_warrant,
    capture_working_copy, validate_warrant_binding, verify_warrant_authority, AuthorityScope,
    AuthorizationDecision, AuthorizationEvidenceInput, AuthorizationReason, CaptureInput,
    PolicyEvidenceInput, PolicyRuleDecision, PolicySnapshot, ProofSnapshot, ProofSnapshotError,
    ProposalSnapshot, RepositorySnapshot, WarrantSnapshot,
};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan::{scan_revision, RevisionScan};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, ActionRecord, ActionScope, ActionType,
    AgentChangeWarrant, DelegationRecord, DelegationScope, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire::change_proof::{PccRefusal, RefusalCode, PCC_MAX_PATHS};

const DIGEST_LEN: usize = 48;

fn array48(bytes: &[u8]) -> Result<[u8; DIGEST_LEN], &'static str> {
    bytes.try_into().map_err(|_| "expected 48-byte digest")
}

fn object48(id: &ObjectId) -> Result<[u8; DIGEST_LEN], &'static str> {
    array48(id.digest())
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut out = Vec::with_capacity(prefix.len() + 1 + name.len());
        out.extend_from_slice(prefix);
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

use crate::common::lib_fixture::{
    fixture, init, isolate_git_env, real_git, EnvGuard, Fixture, OpsTestDir as TestDir,
};

fn scope() -> AuthorityScope {
    AuthorityScope {
        authority_domain: [1; 16],
        authority_journal_id: [2; 16],
        target_log_id: [3; 16],
    }
}

fn input<'a>(signer: &'a Signer) -> CaptureInput<'a> {
    CaptureInput {
        authority: scope(),
        signer,
        intent: b"land the proof snapshot",
    }
}

fn agent(f: &Fixture, run: [u8; 16]) -> Signer {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:proof".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: 0,
        expiry: u64::MAX,
    };
    let delegation = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(f.repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn snapshot(f: &mut Fixture, signer: &Signer) -> ProofSnapshot {
    init(f);
    fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    capture_scan(&f.repo, &f.idx, &scan, input(signer)).unwrap()
}

fn action_for(snapshot: &ProofSnapshot, signer: &Signer) -> ActionRecord {
    let (delegation, run) = match signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            delegation_id, run, ..
        } => (Some(delegation_id.clone()), Some(run.to_vec())),
    };
    ActionRecord {
        action_type: ActionType::Land,
        actor: signer.key().key_id(),
        device: b"local:proof".to_vec(),
        delegation,
        agent_run: run,
        scope: ActionScope {
            repository: snapshot.repository.repository_id.to_vec(),
            paths: snapshot.proposal.paths.clone(),
        },
        base: None,
        inputs: snapshot
            .proposal
            .input_object_ids
            .iter()
            .copied()
            .map(object)
            .collect(),
        outputs: snapshot
            .proposal
            .output_object_ids
            .iter()
            .copied()
            .map(object)
            .collect(),
        intent: None,
        client_time: 41,
    }
}

fn reasons() -> Vec<AuthorizationReason> {
    vec![AuthorizationReason {
        code: b"ALLOW_RULE_MATCH".to_vec(),
        path: None,
        rule: b"land-all".to_vec(),
    }]
}

fn policy() -> PolicySnapshot {
    capture_policy(PolicyEvidenceInput {
        policy_id: [4; DIGEST_LEN],
        epoch: 7,
        version: 1,
        bytes: b"canonical-policy",
        evidence_object_id: None,
        rule_decisions: &[PolicyRuleDecision {
            rule: b"land-all".to_vec(),
            decision: b"allow".to_vec(),
            reason: b"path covered".to_vec(),
        }],
    })
    .unwrap()
}

const A_DIGEST_FOR_TEST: u64 = 16;

fn warrant_for(
    snap: &ProofSnapshot,
    policy: &PolicySnapshot,
    f: &Fixture,
    agent: &Signer,
) -> AgentChangeWarrant {
    let (run, delegation, agent_key) = match agent {
        Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } => (run.to_vec(), delegation_id.clone(), key.key_id()),
        Signer::Device(_) => unreachable!(),
    };
    let proposal = object(snap.proposal.proposal_digest);
    let policy_digest = object(array48(&policy.fields.policy_digest).unwrap());
    let repository = snap.repository.repository_id.to_vec();
    let warrant_id = vec![8; DIGEST_LEN];
    let use_key =
        compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
    AgentChangeWarrant {
        warrant_id,
        nonce: vec![7; 16],
        repository,
        branch_or_target: b"main".to_vec(),
        run,
        delegation,
        agent_key,
        delegator_key: f.device.key().key_id(),
        action: ActionType::Land,
        paths: snap.proposal.paths.clone(),
        previous_revision: object(snap.repository.previous_revision),
        previous_tree: object(snap.repository.previous_tree),
        proposal,
        policy_digest,
        policy_epoch: policy.fields.epoch,
        not_before: 10,
        expiry: 100,
        maximum_one_use_window: 100,
        use_key,
    }
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(HashMap::new()),
        }
    }

    fn total_gets(&self) -> usize {
        self.gets.borrow().values().sum()
    }

    fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }
}

fn put_blob(store: &dyn ObjectStore, data: &[u8]) -> ObjectId {
    pqvcs_kernel::chunk::store_file(
        store,
        HashAlgorithm::Sha384,
        data,
        &pqvcs_kernel::chunk::ChunkerParams::default(),
    )
    .unwrap()
}

fn put_tree(store: &dyn ObjectStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

/// Reference implementation matching the original `flatten_root` + `changed_paths` +
/// `object_set` algorithm for byte-identical parity checks.
fn reference_proposal_fields(
    store: &dyn ObjectStore,
    old_view_id: &ObjectId,
    old_rev_id: &ObjectId,
    old_tree_id: &ObjectId,
    new_view_id: &ObjectId,
    new_rev_id: &ObjectId,
    new_tree_id: &ObjectId,
) -> ReferenceProposalFields {
    use pqvcs_cli::wc::state::Entry;

    fn ref_flatten_rec(
        store: &dyn ObjectStore,
        id: &ObjectId,
        prefix: &[u8],
        flat: &mut BTreeMap<Vec<u8>, Entry>,
    ) {
        let tree = Tree::decode(&store.get(id).unwrap()).unwrap();
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if entry.kind == EntryKind::Directory {
                if let Ok(bytes) = store.get(&entry.target) {
                    if let Ok(sub) = Tree::decode(&bytes) {
                        if !sub.entries().is_empty() {
                            ref_flatten_rec(store, &entry.target, &path, flat);
                            continue;
                        }
                    }
                }
            }
            flat.insert(
                path,
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
        }
    }

    fn ref_flatten(store: &dyn ObjectStore, id: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let mut flat = BTreeMap::new();
        ref_flatten_rec(store, id, b"", &mut flat);
        flat
    }

    fn ref_at_or_under(path: &[u8], prefix: &[u8]) -> bool {
        path == prefix
            || (path.len() > prefix.len()
                && path.starts_with(prefix)
                && path.get(prefix.len()) == Some(&b'/'))
    }

    fn ref_collect(
        store: &dyn ObjectStore,
        tree_id: &ObjectId,
        prefix: &[u8],
        paths: &[Vec<u8>],
        out: &mut BTreeSet<[u8; DIGEST_LEN]>,
    ) {
        out.insert(object48(tree_id).unwrap());
        let tree = Tree::decode(&store.get(tree_id).unwrap()).unwrap();
        for entry in tree.entries() {
            if entry.kind != EntryKind::Directory {
                continue;
            }
            let child = join(prefix, &entry.name);
            if paths.iter().any(|p| ref_at_or_under(p, &child)) {
                ref_collect(store, &entry.target, &child, paths, out);
            }
        }
    }

    let old_flat = ref_flatten(store, old_tree_id);
    let new_flat = ref_flatten(store, new_tree_id);
    let paths: Vec<Vec<u8>> = old_flat
        .keys()
        .chain(new_flat.keys())
        .filter(|p| old_flat.get(*p) != new_flat.get(*p))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut input_set = BTreeSet::new();
    for id in [old_view_id, old_rev_id, old_tree_id] {
        input_set.insert(object48(id).unwrap());
    }
    for path in &paths {
        if let Some(entry) = old_flat.get(path) {
            input_set.insert(object48(&entry.target).unwrap());
        }
    }
    ref_collect(store, old_tree_id, b"", &paths, &mut input_set);

    let mut output_set = BTreeSet::new();
    for id in [new_view_id, new_rev_id, new_tree_id] {
        output_set.insert(object48(id).unwrap());
    }
    for path in &paths {
        if let Some(entry) = new_flat.get(path) {
            output_set.insert(object48(&entry.target).unwrap());
        }
    }
    ref_collect(store, new_tree_id, b"", &paths, &mut output_set);

    ReferenceProposalFields {
        paths,
        input_object_ids: input_set.into_iter().collect(),
        output_object_ids: output_set.into_iter().collect(),
    }
}

fn setup_synthetic_scan(
    f: &mut Fixture,
    old_tree_id: ObjectId,
    new_tree_id: ObjectId,
) -> (ObjectId, ObjectId, RevisionScan, ObjectId, ObjectId) {
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let old_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: old_tree_id,
        description: b"old".to_vec(),
        time: now,
    };
    let old_rev_id = f.repo.store().put(&old_change.encode().unwrap()).unwrap();
    let old_view = View::new(old_rev_id.clone(), Vec::new()).unwrap();
    let old_view_id = f.repo.store().put(&old_view.encode().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &old_view,
        std::slice::from_ref(&old_rev_id),
        None,
    )
    .unwrap();

    let new_change = Change {
        id: old_change.id,
        parents: Vec::new(),
        predecessors: vec![old_rev_id.clone()],
        tree: new_tree_id,
        description: b"new".to_vec(),
        time: now,
    };
    let new_rev_id = f.repo.store().put(&new_change.encode().unwrap()).unwrap();
    let new_view = View::new(new_rev_id.clone(), Vec::new()).unwrap();
    let new_view_id = f.repo.store().put(&new_view.encode().unwrap()).unwrap();
    let scan = RevisionScan::synthetic(
        Some((new_view, new_rev_id.clone())),
        pqvcs_cli::wc::state::WcState::default(),
        pqvcs_cli::wc::scan::SnapshotReport::default(),
    );
    (old_view_id, old_rev_id, scan, new_view_id, new_rev_id)
}

fn measure_single_file_edit_reads(dir_count: usize) -> usize {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();
    let mut old_entries = Vec::with_capacity(dir_count);
    let mut new_entries = Vec::with_capacity(dir_count);
    let mut unchanged_subtree_ids = Vec::new();

    for i in 0..dir_count {
        let dir_name = format!("dir_{i:04}").into_bytes();
        if i == 0 {
            let old_blob = put_blob(store, b"before");
            let new_blob = put_blob(store, b"after");
            let old_deep = put_tree(
                store,
                vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: old_blob,
                }],
            );
            let new_deep = put_tree(
                store,
                vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: new_blob,
                }],
            );
            let old_dir = put_tree(
                store,
                vec![TreeEntry {
                    name: b"nested".to_vec(),
                    kind: EntryKind::Directory,
                    target: old_deep,
                }],
            );
            let new_dir = put_tree(
                store,
                vec![TreeEntry {
                    name: b"nested".to_vec(),
                    kind: EntryKind::Directory,
                    target: new_deep,
                }],
            );
            old_entries.push(TreeEntry {
                name: dir_name.clone(),
                kind: EntryKind::Directory,
                target: old_dir,
            });
            new_entries.push(TreeEntry {
                name: dir_name,
                kind: EntryKind::Directory,
                target: new_dir,
            });
        } else {
            let blob = put_blob(store, format!("unchanged-{i}").as_bytes());
            let deep = put_tree(
                store,
                vec![TreeEntry {
                    name: b"keep.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob,
                }],
            );
            let dir = put_tree(
                store,
                vec![TreeEntry {
                    name: b"nested".to_vec(),
                    kind: EntryKind::Directory,
                    target: deep.clone(),
                }],
            );
            unchanged_subtree_ids.push(deep);
            unchanged_subtree_ids.push(dir.clone());
            old_entries.push(TreeEntry {
                name: dir_name.clone(),
                kind: EntryKind::Directory,
                target: dir.clone(),
            });
            new_entries.push(TreeEntry {
                name: dir_name,
                kind: EntryKind::Directory,
                target: dir,
            });
        }
    }

    let old_root = put_tree(store, old_entries);
    let new_root = put_tree(store, new_entries);
    let (old_view_id, old_rev_id, scan, new_view_id, new_rev_id) =
        setup_synthetic_scan(&mut f, old_root.clone(), new_root.clone());

    let counting = CountingStore::new(f.repo.store());
    let snap =
        capture_scan_with_store(&f.repo, &f.idx, &scan, input(&f.device), &counting).unwrap();

    for id in &unchanged_subtree_ids {
        assert_eq!(
            counting.get_count(id),
            0,
            "unchanged subtree {id:?} must not be read"
        );
    }

    for (id, &count) in counting.gets.borrow().iter() {
        assert_eq!(
            count, 1,
            "object {id:?} should be read at most once, got {count}"
        );
    }

    let expected = reference_proposal_fields(
        f.repo.store(),
        &old_view_id,
        &old_rev_id,
        &old_root,
        &new_view_id,
        &new_rev_id,
        &new_root,
    );
    assert_eq!(snap.proposal.paths, expected.paths);
    assert_eq!(snap.proposal.input_object_ids, expected.input_object_ids);
    assert_eq!(snap.proposal.output_object_ids, expected.output_object_ids);

    counting.total_gets()
}

fn object(digest: [u8; DIGEST_LEN]) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

struct ReferenceProposalFields {
    paths: Vec<Vec<u8>>,
    input_object_ids: Vec<[u8; DIGEST_LEN]>,
    output_object_ids: Vec<[u8; DIGEST_LEN]>,
}

#[test]
fn m7_proposal_paths_nested_file_in_spaced_worktree_root() {
    let dir = TestDir::new();
    let root = dir.0.join("spaced worktree root");
    fs::create_dir(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let mut f = Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    };
    init(&mut f);
    fs::create_dir(f.repo.root().join("nested")).unwrap();
    fs::write(f.repo.root().join("nested/child.txt"), b"nested\n").unwrap();

    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
    assert_eq!(
        captured.snapshot.proposal.paths,
        vec![b"nested/child.txt".to_vec()]
    );
    assert!(!captured
        .snapshot
        .proposal
        .paths
        .iter()
        .any(|path| path.contains(&b'\\')));
}

#[test]
fn proof_git_observation_captures_an_unmapped_attached_head() {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();
    fs::write(f.repo.root().join("side.txt"), b"git-side\n").unwrap();
    let out = real_git(f.repo.root(), &["add", "side.txt"]);
    assert!(out.status.success(), "git add: {out:?}");
    let out = real_git(
        f.repo.root(),
        &[
            "-c",
            "user.name=Proof",
            "-c",
            "user.email=proof@example.com",
            "commit",
            "-q",
            "-m",
            "git side",
        ],
    );
    assert!(out.status.success(), "git commit: {out:?}");
    fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let git = snapshot.repository.git.clone();
    assert!(git.present);
    assert_eq!(git.branch, b"refs/heads/main");
    assert_eq!(git.head.len(), 20);
    assert!(git.ordinal_revision.is_empty());
    snapshot.repository_record().unwrap();
}

#[test]
fn proof_snapshot_refuses_an_unchanged_scan() {
    let mut f = fixture();
    init(&mut f);
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    assert!(scan.changed.is_none());
    assert!(matches!(
        capture_scan(&f.repo, &f.idx, &scan, input(&f.device)),
        Err(ProofSnapshotError::UnchangedScan)
    ));
}

#[test]
fn proof_snapshot_digest_is_stable_for_identical_evidence() {
    let mut f = fixture();
    init(&mut f);
    fs::create_dir_all(f.repo.root().join("docs")).unwrap();
    fs::write(f.repo.root().join("docs/proof.txt"), b"proof\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let first = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let second = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    assert_eq!(first.proposal.input_object_ids.len(), 3);
    assert_eq!(first.proposal.output_object_ids.len(), 5);
    assert_eq!(first, second);
}

#[test]
fn authorization_evidence_is_exact_before_mutation_and_mutants_fail_closed() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let action_record = action_for(&snap, &agent);
    let signed = SignedRecord::sign(&action_record, agent.key(), Profile::Default).unwrap();
    let before_ops = f.idx.ops().len();
    let auth = capture_authorization(
        &snap.proposal,
        AuthorizationEvidenceInput {
            action: &signed,
            signer: &agent,
            profile: Profile::Default,
            decision: AuthorizationDecision::Allow,
            reasons: &reasons(),
        },
    )
    .unwrap();
    assert_eq!(f.idx.ops().len(), before_ops);
    assert_eq!(auth.fields.signed_action_bytes, signed.payload);
    assert_eq!(
        auth.fields.signer_key_id,
        agent.key().key_id().as_bytes().to_vec()
    );
    assert!(!auth.fields.delegation_bytes.is_empty());
    assert_eq!(auth.fields.decision, b"allow");
    assert!(auth.signer_status.action_signature_valid);
    assert_eq!(auth.signer_status.delegation_valid, Some(true));
    assert!(auth.signer_status.decision_allow);
    let record = auth.record().unwrap();
    assert_eq!(
        record.bytes(A_DIGEST_FOR_TEST),
        Some(auth.fields.authorization_digest.as_slice())
    );

    let other = KeyPair::generate(Profile::Default).unwrap();
    let bad_signature = SignedRecord::sign(&action_record, &other, Profile::Default).unwrap();
    let err = capture_authorization(
        &snap.proposal,
        AuthorizationEvidenceInput {
            action: &bad_signature,
            signer: &agent,
            profile: Profile::Default,
            decision: AuthorizationDecision::Allow,
            reasons: &reasons(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccActionSignatureInvalid,
            field: "authorization.signature",
            ..
        })
    ));

    let mut wrong = action_record.clone();
    wrong.scope.paths.push(b"extra.txt".to_vec());
    wrong.scope.paths.sort();
    let wrong = SignedRecord::sign(&wrong, agent.key(), Profile::Default).unwrap();
    let err = capture_authorization(
        &snap.proposal,
        AuthorizationEvidenceInput {
            action: &wrong,
            signer: &agent,
            profile: Profile::Default,
            decision: AuthorizationDecision::Allow,
            reasons: &reasons(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccAuthorizationMismatch,
            field: "authorization.action",
            ..
        })
    ));

    let denial = [AuthorizationReason {
        code: b"ERR_PCC_AUTHORIZATION_DENIED".to_vec(),
        path: Some(b"proof.txt".to_vec()),
        rule: b"land-all".to_vec(),
    }];
    let denied = capture_authorization(
        &snap.proposal,
        AuthorizationEvidenceInput {
            action: &signed,
            signer: &agent,
            profile: Profile::Default,
            decision: AuthorizationDecision::Deny,
            reasons: &denial,
        },
    )
    .unwrap();
    assert_eq!(denied.fields.decision, b"deny");
    assert!(!denied.signer_status.decision_allow);
    assert_eq!(denied.fields.reason_set.len(), 1);
}

#[test]
fn warrant_evidence_records_signed_bytes_and_reports_exact_scope_mutant() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let policy = policy();
    let record = warrant_for(&snap, &policy, &f, &agent);
    let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
    let warrant = capture_warrant(&signed).unwrap();
    assert_eq!(warrant.fields.signed_acw_bytes, signed.payload);
    assert_eq!(
        warrant.fields.device_signature_bytes,
        signed.signature.bytes().to_vec()
    );
    validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &policy).unwrap();
    warrant.record().unwrap();

    let mut out = record.clone();
    out.paths.clear();
    let out = sign_warrant(&out, f.device.key(), Profile::Default).unwrap();
    let mutant = capture_warrant(&out).unwrap();
    let err =
        validate_warrant_binding(&mutant, &snap.repository, &snap.proposal, &policy).unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwScope);
    assert_eq!(err.path, Some(b"proof.txt".to_vec()));
}

#[test]
fn single_file_edit_does_not_read_unchanged_subtrees_and_scales_constantly() {
    let reads_5 = measure_single_file_edit_reads(5);
    let reads_25 = measure_single_file_edit_reads(25);
    let reads_100 = measure_single_file_edit_reads(100);
    assert_eq!(reads_5, 12);
    assert_eq!(reads_5, reads_25);
    assert_eq!(reads_25, reads_100);
}

#[test]
fn structural_diff_preserves_empty_dirs_and_type_transitions() {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();

    let empty_tree = put_tree(store, Vec::new());
    let blob_a = put_blob(store, b"a");
    let blob_b = put_blob(store, b"b");
    let blob_c = put_blob(store, b"c");
    let non_empty_old = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"one.txt".to_vec(),
                kind: EntryKind::File,
                target: blob_a.clone(),
            },
            TreeEntry {
                name: b"two.txt".to_vec(),
                kind: EntryKind::File,
                target: blob_b.clone(),
            },
        ],
    );
    let non_empty_new = put_tree(
        store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_c.clone(),
        }],
    );

    let old_root = put_tree(
        store,
        vec![
            // Unchanged empty dir
            TreeEntry {
                name: b"empty_keep".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            // Removed empty dir
            TreeEntry {
                name: b"empty_removed".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            // Empty dir -> non-empty dir
            TreeEntry {
                name: b"empty_to_full".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            // File -> non-empty dir
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::File,
                target: blob_a.clone(),
            },
            // Non-empty dir -> file
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::Directory,
                target: non_empty_old,
            },
        ],
    );
    let new_root = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"empty_added".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            TreeEntry {
                name: b"empty_keep".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree,
            },
            TreeEntry {
                name: b"empty_to_full".to_vec(),
                kind: EntryKind::Directory,
                target: non_empty_new.clone(),
            },
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::Directory,
                target: non_empty_new,
            },
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::File,
                target: blob_b,
            },
        ],
    );

    let (old_view_id, old_rev_id, scan, new_view_id, new_rev_id) =
        setup_synthetic_scan(&mut f, old_root.clone(), new_root.clone());
    let snap = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let expected = reference_proposal_fields(
        f.repo.store(),
        &old_view_id,
        &old_rev_id,
        &old_root,
        &new_view_id,
        &new_rev_id,
        &new_root,
    );

    assert_eq!(snap.proposal.paths, expected.paths);
    assert_eq!(snap.proposal.input_object_ids, expected.input_object_ids);
    assert_eq!(snap.proposal.output_object_ids, expected.output_object_ids);
    assert!(snap.proposal.paths.contains(&b"empty_added".to_vec()));
    assert!(snap.proposal.paths.contains(&b"empty_removed".to_vec()));
    assert!(!snap.proposal.paths.contains(&b"empty_keep".to_vec()));
    assert!(snap.proposal.paths.contains(&b"file_to_dir".to_vec()));
    assert!(snap
        .proposal
        .paths
        .contains(&b"file_to_dir/nested.txt".to_vec()));
    assert!(snap.proposal.paths.contains(&b"dir_to_file".to_vec()));
    assert!(snap
        .proposal
        .paths
        .contains(&b"dir_to_file/one.txt".to_vec()));
    assert!(snap
        .proposal
        .paths
        .contains(&b"dir_to_file/two.txt".to_vec()));
}

#[test]
fn structural_diff_refuses_changes_exceeding_pcc_max_paths() {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();
    let blob = put_blob(store, b"payload");
    let old_root = put_tree(store, Vec::new());
    let entries: Vec<TreeEntry> = (0..=PCC_MAX_PATHS)
        .map(|i| TreeEntry {
            name: format!("file_{i:05}.txt").into_bytes(),
            kind: EntryKind::File,
            target: blob.clone(),
        })
        .collect();
    let new_root = put_tree(store, entries);
    let (_ov, _or, scan, _nv, _nr) = setup_synthetic_scan(&mut f, old_root, new_root);
    let err = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap_err();
    assert!(matches!(err, ProofSnapshotError::TooManyPaths));
}

#[test]
fn structural_diff_enforces_tree_budget_depth_limit() {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();
    let old_root = put_tree(store, Vec::new());
    let mut current = put_tree(
        store,
        vec![TreeEntry {
            name: b"leaf.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(store, b"deep"),
        }],
    );
    // 256 nested directory levels exceeds TreeBudget MAX_DEPTH (256).
    for _ in 0..256 {
        current = put_tree(
            store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: current,
            }],
        );
    }
    let (_ov, _or, scan, _nv, _nr) = setup_synthetic_scan(&mut f, old_root, current);
    let err = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap_err();
    assert!(matches!(
        err,
        ProofSnapshotError::Cli(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
}

#[test]
fn verify_warrant_authority_rejects_mismatched_delegator_agent_or_signature() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let policy = policy();
    let record = warrant_for(&snap, &policy, &f, &agent);
    let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
    let warrant = capture_warrant(&signed).unwrap();

    verify_warrant_authority(
        &signed,
        &warrant,
        f.device.key().public(),
        &agent.key().key_id(),
        Profile::Default,
    )
    .unwrap();

    let substitute = pqvcs_kernel::crypto::KeyPair::generate(Profile::Default).unwrap();
    let mut forged_record = record.clone();
    forged_record.delegator_key = substitute.key_id();
    let forged_signed = sign_warrant(&forged_record, &substitute, Profile::Default).unwrap();
    let forged_warrant = capture_warrant(&forged_signed).unwrap();
    let err = verify_warrant_authority(
        &forged_signed,
        &forged_warrant,
        f.device.key().public(),
        &agent.key().key_id(),
        Profile::Default,
    )
    .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwKeyMismatch);
    assert_eq!(err.field, "warrant.delegatorKeyId");

    let other_agent = pqvcs_kernel::crypto::KeyPair::generate(Profile::Default).unwrap();
    let err = verify_warrant_authority(
        &signed,
        &warrant,
        f.device.key().public(),
        &other_agent.key_id(),
        Profile::Default,
    )
    .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwKeyMismatch);
    assert_eq!(err.field, "warrant.agentKeyId");

    let mut tampered_signed = signed.clone();
    let mut sig_bytes = tampered_signed.signature.bytes().to_vec();
    sig_bytes[0] ^= 0xff;
    tampered_signed.signature =
        pqvcs_kernel::crypto::Signature::new(tampered_signed.signature.alg(), sig_bytes);
    let tampered_warrant = capture_warrant(&tampered_signed).unwrap();
    let err = verify_warrant_authority(
        &tampered_signed,
        &tampered_warrant,
        f.device.key().public(),
        &agent.key().key_id(),
        Profile::Default,
    )
    .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwSignatureInvalid);
    assert_eq!(err.field, "warrant.signature");
}

#[test]
fn validate_warrant_binding_refusal_precedence_and_unsorted_public_structs() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let policy = policy();
    let record = warrant_for(&snap, &policy, &f, &agent);
    let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
    let base_warrant = capture_warrant(&signed).unwrap();

    // Extra warrant path when all proposal paths are covered -> AcwPathSetMismatch.
    let mut extra_warrant = base_warrant.clone();
    extra_warrant.fields.paths = vec![b"a.txt".to_vec(), b"proof.txt".to_vec()];
    let err = validate_warrant_binding(&extra_warrant, &snap.repository, &snap.proposal, &policy)
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwPathSetMismatch);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, None);

    // Missing path + extra warrant path -> AcwScope takes precedence over AcwPathSetMismatch.
    let mut missing_proposal = snap.proposal.clone();
    missing_proposal.paths = vec![b"proof.txt".to_vec(), b"z.txt".to_vec()];
    let err =
        validate_warrant_binding(&extra_warrant, &snap.repository, &missing_proposal, &policy)
            .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwScope);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, Some(b"z.txt".to_vec()));

    // Unsorted public ProposalSnapshot.paths with missing paths preserves first-in-order AcwScope.
    let mut unsorted_proposal = snap.proposal.clone();
    unsorted_proposal.paths = vec![b"z.txt".to_vec(), b"proof.txt".to_vec(), b"a.txt".to_vec()];
    let mut unsorted_warrant = base_warrant.clone();
    unsorted_warrant.fields.paths = vec![b"extra.txt".to_vec(), b"proof.txt".to_vec()];
    let err = validate_warrant_binding(
        &unsorted_warrant,
        &snap.repository,
        &unsorted_proposal,
        &policy,
    )
    .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwScope);
    assert_eq!(err.field, "warrant.paths");
    assert_eq!(err.path, Some(b"z.txt".to_vec()));

    // Unsorted public slices covering the same elements in different order -> AcwPathSetMismatch.
    let mut reordered_proposal = snap.proposal.clone();
    reordered_proposal.paths = vec![b"b.txt".to_vec(), b"a.txt".to_vec()];
    let mut sorted_warrant = base_warrant;
    sorted_warrant.fields.paths = vec![b"a.txt".to_vec(), b"b.txt".to_vec()];
    let err = validate_warrant_binding(
        &sorted_warrant,
        &snap.repository,
        &reordered_proposal,
        &policy,
    )
    .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwPathSetMismatch);
    assert_eq!(err.field, "warrant.paths");
}

#[test]
fn validate_warrant_binding_linear_scaling_regression() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let policy = policy();
    let record = warrant_for(&snap, &policy, &f, &agent);
    let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
    let base_warrant = capture_warrant(&signed).unwrap();

    fn make_paths(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| format!("src/mod_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
            .collect()
    }

    fn min_validate_ns(
        warrant: &WarrantSnapshot,
        repository: &RepositorySnapshot,
        proposal: &ProposalSnapshot,
        policy: &PolicySnapshot,
        runs: usize,
    ) -> u128 {
        validate_warrant_binding(warrant, repository, proposal, policy).unwrap();
        (0..runs)
            .map(|_| {
                let start = std::time::Instant::now();
                validate_warrant_binding(warrant, repository, proposal, policy).unwrap();
                start.elapsed().as_nanos()
            })
            .min()
            .unwrap()
    }

    let small_paths = make_paths(500);
    let mut small_warrant = base_warrant.clone();
    small_warrant.fields.paths = small_paths.clone();
    let mut small_proposal = snap.proposal.clone();
    small_proposal.paths = small_paths;

    let large_paths = make_paths(10_000);
    let mut large_warrant = base_warrant;
    large_warrant.fields.paths = large_paths.clone();
    let mut large_proposal = snap.proposal.clone();
    large_proposal.paths = large_paths;

    let small_ns = min_validate_ns(
        &small_warrant,
        &snap.repository,
        &small_proposal,
        &policy,
        5,
    )
    .max(10_000);
    let large_ns = min_validate_ns(
        &large_warrant,
        &snap.repository,
        &large_proposal,
        &policy,
        5,
    );
    // 20x input growth (500 -> 10,000): linear scales <= ~20x; quadratic scales ~400x.
    assert!(
        large_ns < small_ns.saturating_mul(100),
        "validate_warrant_binding scaling regression: 500 paths={small_ns}ns, 10000 paths={large_ns}ns (ratio={:.2}x)",
        large_ns as f64 / small_ns as f64
    );
}
