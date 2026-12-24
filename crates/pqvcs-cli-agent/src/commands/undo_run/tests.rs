use std::io;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::history::Change;

use super::super::undo_common::Target;
use super::*;
use crate::commands::diff::DiffChangeKind;
use crate::ops::IndexedOp;
use crate::term::Style;

#[test]
fn terminal_decline_does_not_authorize() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(b"n\n".to_vec());
    let mut output = Vec::new();
    let confirmed = confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap();
    assert!(!confirmed);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Undo these changes? [y/N/d/s]"));
    assert!(text.contains("not undoing; no changes applied"));
}

#[test]
fn terminal_yes_authorizes() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(b"yes\n".to_vec());
    let mut output = Vec::new();
    assert!(confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain()
    )
    .unwrap());
}

#[test]
fn off_terminal_requires_the_flag() {
    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let mut input = io::Cursor::new(Vec::new());
    let mut output = Vec::new();
    assert!(matches!(
        confirm_in(
            &mut input,
            &mut output,
            false,
            false,
            &mut cache,
            Style::plain()
        ),
        Err(CliError::NeedsYes)
    ));
    assert!(confirm_in(
        &mut input,
        &mut output,
        false,
        true,
        &mut cache,
        Style::plain()
    )
    .unwrap());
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
    let text = render_preview(&plans, Style::plain());
    assert!(!text.contains('\x1b'));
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
    let text = render_preview(&plans, Style::plain());
    assert!(!text.contains('\x1b'));
    assert!(text.contains("merge auto.txt\n"));
    assert!(text.contains("1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n"));
}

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
        yes: false,
        force: false,
        dry_run: true,
        json: false,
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

#[test]
fn preview_applies_semantic_styles_and_escapes_paths_first() {
    let id = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"x");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let plans = vec![
        Plan {
            path: b"rev.txt".to_vec(),
            action: Action::Revert,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"rem.txt".to_vec(),
            action: Action::Remove,
            before: None,
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
        Plan {
            path: b"res.txt".to_vec(),
            action: Action::Restore,
            before: Some(entry.clone()),
            after: None,
            current: None,
            merged: None,
        },
        Plan {
            path: b"mrg.txt".to_vec(),
            action: Action::Merge,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: Some(b"merged\n".to_vec()),
        },
        Plan {
            path: b"bad\x1b[31m.txt".to_vec(),
            action: Action::Conflict,
            before: Some(entry.clone()),
            after: Some(entry.clone()),
            current: Some(entry.clone()),
            merged: None,
        },
    ];
    let styled = render_preview(&plans, Style::colored());
    assert!(styled.contains(&format!(
        "{} rev.txt\n",
        Style::colored().modified("revert")
    )));
    assert!(styled.contains(&format!("{} rem.txt\n", Style::colored().deleted("remove"))));
    assert!(styled.contains(&format!("{} res.txt\n", Style::colored().added("restore"))));
    assert!(styled.contains(&format!(
        "{} mrg.txt\n",
        Style::colored().branch_badge("merge")
    )));
    assert!(styled.contains(&format!(
        "{} bad\\x1b[31m.txt\n",
        Style::colored().conflict("conflict")
    )));

    let refuse_plans = vec![Plan {
        path: b"existing.txt".to_vec(),
        action: Action::Refuse,
        before: Some(entry.clone()),
        after: Some(entry.clone()),
        current: Some(entry),
        merged: None,
    }];
    let refused_styled = render_preview(&refuse_plans, Style::colored());
    assert!(refused_styled.contains(&format!(
        "{} existing.txt:",
        Style::colored().conflict("refusing")
    )));
    let refused_plain = render_preview(&refuse_plans, Style::plain());
    assert!(!refused_plain.contains('\x1b'));
    assert!(refused_plain.contains("refusing existing.txt:"));
}

#[test]
fn confirm_in_loops_on_stat_and_diff_and_declines_on_eof() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put = |data: &[u8]| {
        let id = store_file(
            &store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap();
        Entry {
            kind: EntryKind::File,
            target: id,
        }
    };
    let plans = vec![Plan {
        path: b"hello.txt".to_vec(),
        action: Action::Revert,
        before: Some(put(b"before\n")),
        after: Some(put(b"after\n")),
        current: Some(put(b"after\n")),
        merged: None,
    }];

    // Interactive `s` -> `d` -> `y`
    let mut cache = PlanDiffCache::new(&store, &plans);
    let mut input = io::Cursor::new(b"s\nd\ny\n".to_vec());
    let mut output = Vec::new();
    let accepted = confirm_in(
        &mut input,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap();
    assert!(accepted);
    let text = String::from_utf8(output).unwrap();
    assert_eq!(text.matches("Undo these changes? [y/N/d/s] ").count(), 3);
    assert!(text.contains("M hello.txt  +1 -1 +-\n"), "{text}");
    assert!(
        text.contains("1 file changed, 1 insertion(+), 1 deletion(-)\n"),
        "{text}"
    );
    assert!(
        text.contains("diff --ord a/hello.txt b/hello.txt\n"),
        "{text}"
    );
    assert!(text.contains("-after\n+before\n"), "{text}");

    // Interactive `stat` -> `diff` -> EOF (must not loop infinitely)
    let mut cache_eof = PlanDiffCache::new(&store, &plans);
    let mut input_eof = io::Cursor::new(b"stat\ndiff\n".to_vec());
    let mut output_eof = Vec::new();
    let accepted_eof = confirm_in(
        &mut input_eof,
        &mut output_eof,
        true,
        false,
        &mut cache_eof,
        Style::plain(),
    )
    .unwrap();
    assert!(!accepted_eof);
    let text_eof = String::from_utf8(output_eof).unwrap();
    assert_eq!(
        text_eof.matches("Undo these changes? [y/N/d/s] ").count(),
        3
    );
    assert!(
        text_eof.contains("not undoing; no changes applied\n"),
        "{text_eof}"
    );
}

#[test]
fn build_plan_diffs_handles_merge_in_memory_without_store_writes() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    struct ReadOnlyStore<'a>(&'a dyn ObjectStore);

    impl ObjectStore for ReadOnlyStore<'_> {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            panic!("build_plan_diffs must not write to the object store");
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let current_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"agent1\nkeep\nuser3\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let current = Entry {
        kind: EntryKind::File,
        target: current_id,
    };
    let plans = vec![Plan {
        path: b"notes.txt".to_vec(),
        action: Action::Merge,
        before: None,
        after: None,
        current: Some(current),
        merged: Some(b"before1\nkeep\nuser3\n".to_vec()),
    }];

    let ro = ReadOnlyStore(&store);
    let diffs = build_plan_diffs(&ro, &plans, true).unwrap();
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].change, DiffChangeKind::Modified);
    assert_eq!(diffs[0].insertions, Some(1));
    assert_eq!(diffs[0].deletions, Some(1));
    let patch = diffs[0].patch.as_deref().unwrap();
    assert!(
        patch.contains("diff --ord a/notes.txt b/notes.txt\n"),
        "{patch}"
    );
    assert!(patch.contains("-agent1\n+before1\n"), "{patch}");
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
