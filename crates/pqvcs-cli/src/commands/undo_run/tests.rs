use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;

use super::*;

#[test]
fn prepare_skips_untouched_sibling_directories() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

    use crate::keys::Signer;
    use crate::ops::test_support::{fixture, init};

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = fixture();
    std::fs::create_dir_all(f.repo.root().join("touched")).unwrap();
    std::fs::create_dir_all(f.repo.root().join("untouched_a")).unwrap();
    std::fs::create_dir_all(f.repo.root().join("untouched_b/sub")).unwrap();
    std::fs::write(f.repo.root().join("touched/item.txt"), b"before\n").unwrap();
    std::fs::write(f.repo.root().join("untouched_a/a.txt"), b"a\n").unwrap();
    std::fs::write(f.repo.root().join("untouched_b/sub/b.txt"), b"b\n").unwrap();
    init(&mut f);
    crate::wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();

    let root_view = load_view(f.repo.store(), f.idx.current_view().unwrap()).unwrap();
    let root_change = load_change_from_store(f.repo.store(), &root_view.working_copy).unwrap();
    let root_tree = Tree::decode(&f.repo.store().get(&root_change.tree).unwrap()).unwrap();
    let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
    let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

    let run_id = [99u8; 16];
    let key = KeyPair::generate(Profile::Default).unwrap();
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    let del_rec = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:agent".to_vec(),
        agent_run: run_id.to_vec(),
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
        key,
        delegation,
        delegation_id,
        run: run_id,
    };

    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &root_view,
        &[],
        None,
    )
    .unwrap();
    std::fs::write(f.repo.root().join("touched/item.txt"), b"after\n").unwrap();
    crate::wc::scan::snapshot(&f.repo, &mut f.idx, &agent).unwrap();
    let end_view = load_view(f.repo.store(), f.idx.current_view().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &end_view,
        &[],
        None,
    )
    .unwrap();

    let args = UndoArgs {
        op: None,
        selective: false,
        run: Some(hex::encode(run_id)),
        revision: None,
        parent: None,
        yes: false,
        force: false,
        dry_run: true,
        exclude: Vec::new(),
        paths: Vec::new(),
    };
    let counting = CountingStore {
        inner: f.repo.store(),
        gets: std::cell::RefCell::new(Vec::new()),
    };
    let prepared = prepare(&counting, &f.idx, &args, None, &[], &[], false).unwrap();
    assert_eq!(prepared.plans.len(), 1);
    assert_eq!(prepared.plans[0].path, b"touched/item.txt");
    assert_eq!(prepared.plans[0].action, Action::Revert);

    let reads = counting.gets.borrow();
    assert!(
        !reads.contains(&untouched_a_id),
        "untouched_a directory tree must not be decoded during undo_run::prepare"
    );
    assert!(
        !reads.contains(&untouched_b_id),
        "untouched_b directory tree must not be decoded during undo_run::prepare"
    );
}
