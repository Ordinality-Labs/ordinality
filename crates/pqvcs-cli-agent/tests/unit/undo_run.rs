use pqvcs_cli_agent::commands::undo::UndoArgs;
use pqvcs_cli_core::helpers::{load_change_from_store, load_view};
use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::IndexedOp;
use pqvcs_cli_engine::commands::undo_engine::{Action, Plan, Target};
use pqvcs_cli_engine::wc::checkout;
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::history::View;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use pqvcs_cli_agent::commands::undo_run::{prepare, render_done, Prepared};
use pqvcs_cli_engine::wc::state::Entry;

#[test]
fn prepare_skips_untouched_sibling_directories() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

    use pqvcs_cli_core::keys::Signer;
    use pqvcs_cli_core::ops::test_support::{fixture, init};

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
    pqvcs_cli_engine::wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();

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
    pqvcs_cli_engine::wc::scan::snapshot(&f.repo, &mut f.idx, &agent).unwrap();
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
        stat: false,
        patch: false,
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
#[test]
fn render_done_conflict_hints_mention_interactive_resolve_and_show() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id.clone(),
    };
    let prepared = Prepared {
        start: IndexedOp {
            position: 0,
            op_id: id.clone(),
            signer: pqvcs_kernel::crypto::KeyId::from_slice(&[0u8; 48]).unwrap(),
            op_type: op_type::RUN_START,
            run: None,
            input_view: None,
            second_input: None,
            output_view: id.clone(),
            created: Vec::new(),
            client_time: 0,
            undone: false,
        },
        run_hex: "deadbeef".to_owned(),
        plans: vec![Plan {
            path: b"c.txt".to_vec(),
            action: Action::Conflict,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry),
            merged: None,
        }],
        current_view: View::new_with_tags(id.clone(), Vec::new(), Vec::new()).unwrap(),
        current_change: Change {
            id: pqvcs_kernel::history::ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: id.clone(),
            description: Vec::new(),
            time: 0,
        },
    };
    let report = checkout::CheckoutReport::default();

    let text_target = Target {
        tree: id.clone(),
        revision: id.clone(),
        view: prepared.current_view.clone(),
        has_non_text_conflict: false,
    };
    let text_plain = render_done(&prepared, &text_target, &report, Style::plain());
    assert!(!text_plain.contains('\x1b'));
    assert!(text_plain.contains("'ord resolve'"), "{text_plain}");
    assert!(text_plain.contains("'ord resolve --show'"), "{text_plain}");
    assert!(text_plain.contains("'ord resolve --list'"), "{text_plain}");
    assert!(
        text_plain.contains("'ord resolve --mark-resolved <path>'"),
        "{text_plain}"
    );
    assert!(
        text_plain.contains("'ord resolve --take <side> <path>'"),
        "{text_plain}"
    );
    assert!(text_plain.contains("'ord save'"), "{text_plain}");

    let non_text_target = Target {
        tree: id.clone(),
        revision: id,
        view: prepared.current_view.clone(),
        has_non_text_conflict: true,
    };
    let non_text_plain = render_done(&prepared, &non_text_target, &report, Style::plain());
    assert!(!non_text_plain.contains('\x1b'));
    assert!(
        !non_text_plain.contains("conflict files written; edit them"),
        "{non_text_plain}"
    );
    assert!(non_text_plain.contains("'ord resolve'"), "{non_text_plain}");
    assert!(
        non_text_plain.contains("'ord resolve --show'"),
        "{non_text_plain}"
    );
    assert!(
        non_text_plain.contains("'ord resolve --list'"),
        "{non_text_plain}"
    );
    assert!(
        non_text_plain.contains("'ord resolve --take <side> <path>'"),
        "{non_text_plain}"
    );
    assert!(
        non_text_plain.contains("'ord resolve --mark-resolved <path>'"),
        "{non_text_plain}"
    );
    assert!(non_text_plain.contains("'ord save'"), "{non_text_plain}");

    let text_styled = render_done(&prepared, &text_target, &report, Style::colored());
    assert!(text_styled.contains(&Style::colored().conflict("conflict files written")));
    let non_text_styled = render_done(&prepared, &non_text_target, &report, Style::colored());
    assert!(non_text_styled.contains(&Style::colored().conflict("conflicts recorded")));
}
