use std::io;

use super::*;
use crate::commands::diff::DiffChangeKind;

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

struct PanicReader;

impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("stdin must not be read when non-interactive");
    }
}

impl io::BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("stdin must not be read when non-interactive");
    }

    fn consume(&mut self, _amt: usize) {}
}

#[test]
fn confirm_with_terminal_blocks_prompt_when_non_interactive_env_or_agent_run() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_RUN_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_KEY_VAR);

    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mut cache = PlanDiffCache::new(&store, &[]);
    let base_ctx =
        crate::commands::RunContext::without_directory(crate::term::Presentation::plain());

    // 1. --non-interactive returns NeedsYes without touching stdin even with is_terminal = true.
    let mut output = Vec::new();
    let err = preview::confirm_with_terminal(
        &base_ctx.clone().with_non_interactive(true),
        &mut PanicReader,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(output.is_empty());

    // 2. ORD_NON_INTERACTIVE=1 returns NeedsYes without touching stdin.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "1");
    let err = preview::confirm_with_terminal(
        &base_ctx,
        &mut PanicReader,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);

    // 3. Active agent run returns NeedsYes without touching stdin.
    let agent_ctx = base_ctx.clone().with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    );
    let err = preview::confirm_with_terminal(
        &agent_ctx,
        &mut PanicReader,
        &mut output,
        true,
        false,
        &mut cache,
        Style::plain(),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 4. --yes still authorizes even when non-interactive.
    assert!(preview::confirm_with_terminal(
        &base_ctx.with_non_interactive(true),
        &mut PanicReader,
        &mut output,
        true,
        true,
        &mut cache,
        Style::plain(),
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
fn build_target_tree_patches_incrementally_and_matches_build_tree_oracle() {
    use std::cell::RefCell;

    use pqvcs_kernel::store::MemoryStore;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
        tree_puts: RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            let id = self.inner.put(encoded)?;
            if Tree::decode(encoded).is_ok() {
                self.tree_puts.borrow_mut().push(id.clone());
            }
            Ok(id)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let store_bytes = |bytes: &[u8]| {
        store_file(
            &store,
            HashAlgorithm::Sha384,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    let mut base_flat = FlatTree::new();
    for i in 0..8usize {
        let path = format!("d{i}/sub/file.txt").into_bytes();
        base_flat.insert(
            path,
            Entry {
                kind: EntryKind::File,
                target: store_bytes(format!("v1-{i}\n").as_bytes()),
            },
        );
    }
    let base_tree = build_tree(&store, &base_flat).unwrap();
    let base_root = Tree::decode(&store.get(&base_tree).unwrap()).unwrap();
    let mut untouched_ids = std::collections::HashSet::new();
    for i in 1..8usize {
        let dir_id = base_root
            .get(format!("d{i}").as_bytes())
            .unwrap()
            .target
            .clone();
        let sub_id = Tree::decode(&store.get(&dir_id).unwrap())
            .unwrap()
            .get(b"sub")
            .unwrap()
            .target
            .clone();
        untouched_ids.insert(dir_id);
        untouched_ids.insert(sub_id);
    }

    let oracle_build = |base: &ObjectId, plans: &[Plan]| -> ObjectId {
        let mut flat = load_flat(&store, base).unwrap();
        for plan in plans {
            match plan.action {
                Action::Conflict => {
                    let conflict = Conflict {
                        origin: ConflictOrigin::UndoRun,
                        base: conflict_side(plan.after.as_ref()).unwrap(),
                        current: conflict_side(plan.current.as_ref()).unwrap(),
                        other: conflict_side(plan.before.as_ref()).unwrap(),
                    };
                    let id = store.put(&conflict.encode().unwrap()).unwrap();
                    apply_shape(
                        &mut flat,
                        &plan.path,
                        Some(Entry {
                            kind: EntryKind::Conflict,
                            target: id,
                        }),
                    );
                }
                Action::Merge => {
                    let bytes = plan.merged.as_deref().unwrap();
                    let kind = plan
                        .current
                        .as_ref()
                        .map(|e| e.kind)
                        .unwrap_or(EntryKind::File);
                    let id = store_bytes(bytes);
                    apply_shape(&mut flat, &plan.path, Some(Entry { kind, target: id }));
                }
                Action::Revert | Action::Remove | Action::Restore => {
                    apply_shape(&mut flat, &plan.path, plan.before.clone());
                }
                Action::Refuse => panic!("unexpected refuse in oracle"),
            }
        }
        build_tree(&store, &flat).unwrap()
    };

    // 1. Single-file edit in d0/sub/file.txt must read only [root, d0, d0/sub]
    //    and write only [d0/sub', d0', root'].
    let revert_plan = vec![Plan {
        path: b"d0/sub/file.txt".to_vec(),
        action: Action::Revert,
        before: Some(Entry {
            kind: EntryKind::File,
            target: store_bytes(b"v0-0\n"),
        }),
        after: base_flat.get(b"d0/sub/file.txt".as_slice()).cloned(),
        current: base_flat.get(b"d0/sub/file.txt".as_slice()).cloned(),
        merged: None,
    }];
    let counting = CountingStore {
        inner: &store,
        gets: RefCell::new(Vec::new()),
        tree_puts: RefCell::new(Vec::new()),
    };
    let (actual_tree, has_non_text) = build_target_tree(
        &counting,
        HashAlgorithm::Sha384,
        &base_tree,
        &revert_plan,
        CliError::Resolve,
    )
    .unwrap();
    assert!(!has_non_text);
    assert_eq!(actual_tree, oracle_build(&base_tree, &revert_plan));
    assert_eq!(
        counting.tree_puts.borrow().len(),
        3,
        "only d0/sub, d0, and root trees should be written"
    );
    for read_id in counting.gets.borrow().iter() {
        assert!(
            !untouched_ids.contains(read_id),
            "unchanged sibling subtree {read_id:?} must not be read"
        );
    }

    // 2. Equivalence across deletion (with empty-dir pruning), restore, merge,
    //    symlink update, and directory-to-conflict replacement.
    let d2_dir_id = base_root.get(b"d2").unwrap().target.clone();
    let multi_plans = vec![
        // File deletion pruning d1/sub and d1
        Plan {
            path: b"d1/sub/file.txt".to_vec(),
            action: Action::Remove,
            before: None,
            after: base_flat.get(b"d1/sub/file.txt".as_slice()).cloned(),
            current: base_flat.get(b"d1/sub/file.txt".as_slice()).cloned(),
            merged: None,
        },
        // Directory-to-conflict replacement at d2
        Plan {
            path: b"d2".to_vec(),
            action: Action::Conflict,
            before: Some(Entry {
                kind: EntryKind::File,
                target: store_bytes(b"was-a-file\n"),
            }),
            after: None,
            current: Some(Entry {
                kind: EntryKind::Directory,
                target: d2_dir_id,
            }),
            merged: None,
        },
        // Symlink update at d3/sub/file.txt
        Plan {
            path: b"d3/sub/file.txt".to_vec(),
            action: Action::Revert,
            before: Some(Entry {
                kind: EntryKind::Symlink,
                target: store_bytes(b"target-link"),
            }),
            after: base_flat.get(b"d3/sub/file.txt".as_slice()).cloned(),
            current: base_flat.get(b"d3/sub/file.txt".as_slice()).cloned(),
            merged: None,
        },
        // Text merge at d4/sub/file.txt
        Plan {
            path: b"d4/sub/file.txt".to_vec(),
            action: Action::Merge,
            before: None,
            after: None,
            current: base_flat.get(b"d4/sub/file.txt".as_slice()).cloned(),
            merged: Some(b"merged-d4\n".to_vec()),
        },
        // Restore a brand-new nested path
        Plan {
            path: b"new_dir/nested/restored.txt".to_vec(),
            action: Action::Restore,
            before: Some(Entry {
                kind: EntryKind::Executable,
                target: store_bytes(b"#!/bin/sh\necho ok\n"),
            }),
            after: None,
            current: None,
            merged: None,
        },
    ];
    let (multi_tree, multi_non_text) = build_target_tree(
        &store,
        HashAlgorithm::Sha384,
        &base_tree,
        &multi_plans,
        CliError::Resolve,
    )
    .unwrap();
    assert!(multi_non_text);
    assert_eq!(multi_tree, oracle_build(&base_tree, &multi_plans));
}
