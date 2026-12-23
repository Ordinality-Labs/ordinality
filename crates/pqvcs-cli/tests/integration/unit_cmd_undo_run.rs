use pqvcs_cli::commands::undo::UndoArgs;
use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::record;
use pqvcs_cli::wc::{build_tree, state::Entry, tree::TreeCache};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::BTreeMap;
use std::io;

use pqvcs_cli::commands::undo_run::*;

#[test]
fn terminal_decline_does_not_authorize() {
    let mut input = io::Cursor::new(b"n\n".to_vec());
    let mut output = Vec::new();
    let confirmed = confirm_in(&mut input, &mut output, true, false).unwrap();
    assert!(!confirmed);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Undo these changes? [y/N]"));
    assert!(text.contains("not undoing; no changes applied"));
}

#[test]
fn terminal_yes_authorizes() {
    let mut input = io::Cursor::new(b"yes\n".to_vec());
    let mut output = Vec::new();
    assert!(confirm_in(&mut input, &mut output, true, false).unwrap());
}

#[test]
fn off_terminal_requires_the_flag() {
    let mut input = io::Cursor::new(Vec::new());
    let mut output = Vec::new();
    assert!(matches!(
        confirm_in(&mut input, &mut output, false, false),
        Err(CliError::NeedsYes)
    ));
    assert!(confirm_in(&mut input, &mut output, false, true).unwrap());
}

#[test]
fn preview_escapes_paths_and_totals_actions() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![
        Plan {
            path: b"add".to_vec(),
            action: Action::Remove,
            before: None,
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"bad\nname".to_vec(),
            action: Action::Conflict,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry),
            merged: None,
        },
    ];
    let text = render_preview(&plans);
    assert!(text.contains("remove add\n"));
    assert!(text.contains("conflict bad\\x0aname\n"));
    assert!(text.contains("2 paths to undo: 0 revert, 1 remove, 0 restore, 1 conflict\n"));
}

#[test]
fn preview_includes_merge_action_and_count() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![Plan {
        path: b"auto.txt".to_vec(),
        action: Action::Merge,
        before: Some(entry.clone()),
        after: Some(entry.clone()),
        current: Some(entry),
        merged: Some(b"merged\n".to_vec()),
    }];
    let text = render_preview(&plans);
    assert!(text.contains("merge auto.txt\n"));
    assert!(text.contains("1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n"));
}

#[test]
fn prepare_skips_untouched_sibling_directories() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

    use pqvcs_cli::keys::Signer;
    use pqvcs_cli::ops::test_support::{fixture, init};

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
    pqvcs_cli::wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();

    let root_view = load_view(f.repo.store(), f.idx.current_view().unwrap()).unwrap();
    let root_change = load_change_from_store(f.repo.store(), &root_view.working_copy).unwrap();
    let root_tree = Tree::decode(&f.repo.store().get(&root_change.tree).unwrap()).unwrap();
    let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
    let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

    let run_id = [99u8; 16];
    let key = KeyPair::generate(Profile::Default).unwrap();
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
        not_before: 0,
        expiry: u64::MAX,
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
    pqvcs_cli::wc::scan::snapshot(&f.repo, &mut f.idx, &agent).unwrap();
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
        run: Some(hex::encode(run_id)),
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

#[test]
fn collapse_collisions_matches_flat_oracle() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    fn flat_next_collision(current_flat: &FlatTree, plans: &[Plan]) -> Option<Vec<u8>> {
        let mut tentative = current_flat.clone();
        for plan in plans {
            let owns_subtree = plan.action == Action::Conflict
                && plan
                    .current
                    .as_ref()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory);
            if owns_subtree {
                apply_shape(&mut tentative, &plan.path, shape_entry(plan));
            } else {
                match shape_entry(plan) {
                    Some(entry) => {
                        tentative.insert(plan.path.clone(), entry);
                    }
                    None => {
                        tentative.remove(&plan.path);
                    }
                }
            }
        }
        tentative
            .keys()
            .filter(|path| {
                let prefix = descendant_prefix(path);
                tentative
                    .range((
                        std::ops::Bound::Included(prefix.clone()),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .is_some_and(|(other, _)| other.starts_with(&prefix))
            })
            .min()
            .cloned()
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let file = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: store.put(&obj.encode().unwrap()).unwrap(),
        }
    };

    let mut current_flat = BTreeMap::new();
    current_flat.insert(b"dir_a/x.txt".to_vec(), file(b"x"));
    current_flat.insert(b"dir_a/y.txt".to_vec(), file(b"y"));
    current_flat.insert(b"file_b".to_vec(), file(b"fb"));
    current_flat.insert(b"untouched/u.txt".to_vec(), file(b"u"));
    let current_tree = build_tree(&store, &current_flat).unwrap();

    let cases: Vec<Vec<Plan>> = vec![
        // Case 1(b): restore file over non-empty directory with partial removal
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Restore,
                before: Some(file(b"before-a")),
                after: None,
                current: None,
                merged: None,
            },
            Plan {
                path: b"dir_a/x.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"x")),
                current: Some(file(b"x")),
                merged: None,
            },
        ],
        // Case 1(b) no collision: all descendants removed
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Restore,
                before: Some(file(b"before-a")),
                after: None,
                current: None,
                merged: None,
            },
            Plan {
                path: b"dir_a/x.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"x")),
                current: Some(file(b"x")),
                merged: None,
            },
            Plan {
                path: b"dir_a/y.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"y")),
                current: Some(file(b"y")),
                merged: None,
            },
        ],
        // Case 2: restore child under existing file
        vec![Plan {
            path: b"file_b/child.txt".to_vec(),
            action: Action::Restore,
            before: Some(file(b"child")),
            after: None,
            current: None,
            merged: None,
        }],
        // Case 2 no collision: existing file removed
        vec![
            Plan {
                path: b"file_b".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(file(b"fb")),
                current: Some(file(b"fb")),
                merged: None,
            },
            Plan {
                path: b"file_b/child.txt".to_vec(),
                action: Action::Restore,
                before: Some(file(b"child")),
                after: None,
                current: None,
                merged: None,
            },
        ],
        // owns_subtree conflict covers current descendants without colliding
        vec![Plan {
            path: b"dir_a".to_vec(),
            action: Action::Conflict,
            before: Some(file(b"before-a")),
            after: None,
            current: Some(Entry {
                kind: EntryKind::Directory,
                target: current_tree.clone(),
            }),
            merged: None,
        }],
        // Case 1(a): owns_subtree conflict plus planned descendant still collides at dir_a
        vec![
            Plan {
                path: b"dir_a".to_vec(),
                action: Action::Conflict,
                before: Some(file(b"before-a")),
                after: None,
                current: Some(Entry {
                    kind: EntryKind::Directory,
                    target: current_tree.clone(),
                }),
                merged: None,
            },
            Plan {
                path: b"dir_a/z.txt".to_vec(),
                action: Action::Restore,
                before: Some(file(b"z")),
                after: None,
                current: None,
                merged: None,
            },
        ],
    ];

    let mut cache = TreeCache::new(&store);
    for (i, plans) in cases.iter().enumerate() {
        let expected = flat_next_collision(&current_flat, plans);
        let actual = next_collision(&mut cache, plans, &current_tree).unwrap();
        assert_eq!(actual, expected, "mismatch on collision case {i}");
    }
}
