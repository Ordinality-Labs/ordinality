use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{OpIndex, PendingOp};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::{execute_transaction, marker_path, CheckoutReport, CheckoutTx};
use pqvcs_cli::wc::scan::{snapshot_with_rules, SnapshotReport};
use pqvcs_cli::wc::{state, GitWcRules};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::{fixture::copy_dir_linking_objects, git::RepoTemplate, TestDir};

pub(super) struct Fixture<'a> {
    pub(super) _dir: Option<TestDir>,
    pub(super) repo: Repo,
    pub(super) idx: OpIndex,
    pub(super) device: &'a Signer,
}

pub(super) fn commit_tx(
    f: &mut Fixture<'_>,
    (from, to): (&ObjectId, &ObjectId),
    init: Option<&[u8]>,
    skip_checkout: bool,
    wc_state: Option<state::WcState>,
) -> (CheckoutReport, Option<state::WcState>) {
    let batch = f.repo.store().batch();
    let (op_type, predecessors) = if let Some(bytes) = init {
        batch.put(bytes).unwrap();
        (op_type::INIT, vec![])
    } else {
        let id = f.idx.current_view().unwrap();
        let wc = View::decode(&f.repo.store().get(id).unwrap()).unwrap();
        (op_type::RESTORE, vec![wc.working_copy])
    };
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors,
        tree: to.clone(),
        description: b"round-trip fixture".to_vec(),
        time: 0,
    };
    let rev = batch.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    batch.put(&view.encode().unwrap()).unwrap();
    let op = PendingOp {
        op_type,
        view: &view,
        created: std::slice::from_ref(&rev),
        second_input: None,
    };
    let tx = CheckoutTx {
        from,
        to,
        ops: std::slice::from_ref(&op),
        batch: Some(batch),
        wc_state,
        cached_trees: None,
        head_transition: None,
        skip_checkout,
    };
    let result = execute_transaction(&f.repo, &mut f.idx, f.device, tx).unwrap();
    assert!(skip_checkout || !marker_path(&f.repo).exists());
    (result.report, result.wc_state)
}

pub(super) fn snapshot_cached(
    f: &mut Fixture<'_>,
    wc_state: Option<state::WcState>,
) -> (SnapshotReport, state::WcState) {
    snapshot_with_rules(
        &f.repo,
        &mut f.idx,
        f.device,
        &[],
        &[],
        GitWcRules::default(),
        wc_state,
    )
    .unwrap()
}

pub(super) fn open_fixture<'a>(
    _dir: Option<TestDir>,
    repo: Repo,
    device: &'a Signer,
) -> Fixture<'a> {
    let (idx, _) = OpIndex::open(&repo).unwrap();
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

pub(super) fn fixture<'a>(name: &str, template: &RepoTemplate, device: &'a Signer) -> Fixture<'a> {
    let dir = TestDir::new(name);
    copy_dir_linking_objects(&template.work().join(".ord"), &dir.path().join(".ord"));
    let repo = Repo::open(dir.path(), LockMode::Write).unwrap();
    open_fixture(Some(dir), repo, device)
}

pub(super) fn current_tree(f: &Fixture<'_>) -> ObjectId {
    let id = f.idx.current_view().unwrap();
    let view = View::decode(&f.repo.store().get(id).unwrap()).unwrap();
    Change::decode(&f.repo.store().get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

pub(super) fn cached_template() -> (RepoTemplate, Signer) {
    let entry = device_entry_name(default_composite_algorithm());
    let template = RepoTemplate::cached("prop-roundtrip", |ord| {
        let (key, _) = KeyStore::file(ord.key_dir())
            .load_or_create_key_pair(entry, Profile::Default)
            .unwrap();
        let device = Signer::Device(key);
        let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
        let empty_bytes = Tree::empty().encode().unwrap();
        let empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty_bytes);
        let mut f = open_fixture(None, repo, &device);
        commit_tx(&mut f, (&empty, &empty), Some(&empty_bytes), true, None);
    });
    let device = Signer::Device(
        KeyStore::file(template.key_dir())
            .load_key_pair(entry)
            .unwrap()
            .unwrap(),
    );
    (template, device)
}
