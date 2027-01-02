use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Cursor};
use std::path::PathBuf;

use pqvcs_kernel::clock::Clock;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use super::{
    build_tree, checkout, current_signer, interactive, load_working_copy, make_text_conflict,
    op_type, record, resolve_interactive_in, setup_repo_with_conflicts, side, store_bytes, Change,
    ChangeId, ConflictOrigin, Entry, EntryKind, LockMode, MultiConflict, OpIndex, Repo, RunContext,
    SystemClock, TempDir, Tree, TreeCache, View,
};
use crate::term::strip_ansi;

fn seed_conflicts_in_wc<F>(
    label: &str,
    build_conflicts: F,
) -> (TempDir, TempDir, crate::test_env::EnvGuard, RunContext)
where
    F: FnOnce(&Repo) -> Vec<(Vec<u8>, MultiConflict)>,
{
    let (work, keys, env, ctx) = setup_repo_with_conflicts(label, vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let conflicts = build_conflicts(&repo);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (path, mc) in conflicts {
        let cid = repo.store().put(&mc.encode().unwrap()).unwrap();
        flat.insert(
            path,
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);
    (work, keys, env, ctx)
}

#[test]
fn wizard_undo_stack_is_bounded_and_evicts_oldest() {
    let mut stack = interactive::ops::WizardUndoStack::with_limit(2);
    assert!(stack.is_empty());
    stack.push(interactive::ops::WizardUndoEntry::Skip {
        index: 0,
        path: b"a.txt".to_vec(),
    });
    stack.push(interactive::ops::WizardUndoEntry::Skip {
        index: 1,
        path: b"b.txt".to_vec(),
    });
    stack.push(interactive::ops::WizardUndoEntry::Skip {
        index: 2,
        path: b"c.txt".to_vec(),
    });
    assert_eq!(stack.len(), 2);
    assert_eq!(
        stack.pop(),
        Some(interactive::ops::WizardUndoEntry::Skip {
            index: 2,
            path: b"c.txt".to_vec(),
        })
    );
    assert_eq!(
        stack.pop(),
        Some(interactive::ops::WizardUndoEntry::Skip {
            index: 1,
            path: b"b.txt".to_vec(),
        })
    );
    assert!(stack.pop().is_none());
}

pub(super) fn assert_wizard_diff_kinds() {
    use crate::term::Presentation;
    let (_work, _keys, _env, plain_ctx) = seed_conflicts_in_wc("wizard-diff-kinds", |repo| {
        let two_sided = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![side(
                EntryKind::File,
                store_bytes(repo, b"fn f() -> u32 { 0 }\n"),
            )],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"fn f() -> u32 { 1 }\n")),
                side(EntryKind::File, store_bytes(repo, b"fn f() -> u32 { 2 }\n")),
            ],
        };
        let undo_run = MultiConflict {
            origin: ConflictOrigin::UndoRun,
            bases: vec![side(EntryKind::File, store_bytes(repo, b"after_val\n"))],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"current_val\n")),
                side(EntryKind::File, store_bytes(repo, b"before_val\n")),
            ],
        };
        let multi = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                side(EntryKind::File, store_bytes(repo, b"b1\n")),
                side(EntryKind::File, store_bytes(repo, b"b2\n")),
            ],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"s1\n")),
                side(EntryKind::File, store_bytes(repo, b"s2\n")),
                side(EntryKind::File, store_bytes(repo, b"s3\n")),
            ],
        };
        let binary = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![side(EntryKind::File, store_bytes(repo, b"\x00base"))],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"\x00ours")),
                side(EntryKind::File, store_bytes(repo, b"\x00theirs")),
            ],
        };
        vec![
            (b"a.rs".to_vec(), two_sided),
            (b"b.txt".to_vec(), undo_run),
            (b"c.txt".to_vec(), multi),
            (b"d.bin".to_vec(), binary),
        ]
    });

    let colored_ctx = plain_ctx.clone().with_presentation(Presentation {
        color: true,
        stderr_color: true,
        ..Presentation::plain()
    });
    let (mut out_plain, mut out_colored) = (Vec::new(), Vec::new());
    resolve_interactive_in(
        &plain_ctx,
        false,
        &[],
        &mut Cursor::new(b"d\ns\ndiff\ns\nd\ns\nd\ns\n" as &[u8]),
        &mut out_plain,
        true,
    )
    .unwrap();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut Cursor::new(b"d\ns\ndiff\ns\nd\ns\nd\ns\n" as &[u8]),
        &mut out_colored,
        true,
    )
    .unwrap();
    let (plain, colored) = (
        String::from_utf8(out_plain).unwrap(),
        String::from_utf8(out_colored).unwrap(),
    );
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("[diff: ours -> theirs]"), "{plain}");
    assert!(plain.contains("[diff: current -> before]"), "{plain}");
    assert!(plain.contains("[diff: side-1 -> side-2]"), "{plain}");
    assert!(plain.contains("1 additional side not shown"), "{plain}");
    assert!(
        plain.contains("unified text diff unavailable for d.bin"),
        "{plain}"
    );
}

#[test]
fn wizard_undo_after_skip_and_single_file_resolution_restores_conflict() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-undo-single", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c_a = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"a-ours\n",
        b"a-base\n",
        b"a-theirs\n",
    );
    let c_b = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"b-ours\n",
        b"b-base\n",
        b"b-theirs\n",
    );
    drop(repo);
    let (work, _keys, _env, ctx) = {
        drop((work, _keys, _env, ctx));
        let (work, keys, env, ctx) = setup_repo_with_conflicts("wizard-undo-single2", vec![]);
        let repo = Repo::open(&work.path, LockMode::Write).unwrap();
        let mc_a = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![side(EntryKind::File, store_bytes(&repo, b"a-base\n"))],
            adds: vec![
                side(EntryKind::File, store_bytes(&repo, b"a-ours\n")),
                side(EntryKind::File, store_bytes(&repo, b"a-theirs\n")),
            ],
        };
        let mc_b = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![side(EntryKind::File, store_bytes(&repo, b"b-base\n"))],
            adds: vec![
                side(EntryKind::File, store_bytes(&repo, b"b-ours\n")),
                side(EntryKind::File, store_bytes(&repo, b"b-theirs\n")),
            ],
        };
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = crate::keys::device_key_store().unwrap();
        let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
        let mut flat = BTreeMap::new();
        flat.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: repo.store().put(&mc_a.encode().unwrap()).unwrap(),
            },
        );
        flat.insert(
            b"b.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: repo.store().put(&mc_b.encode().unwrap()).unwrap(),
            },
        );
        let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
        let tree = build_tree(repo.store(), &flat).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree: tree.clone(),
            description: vec![],
            time: SystemClock.now(),
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), vec![]).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::RESTORE,
            &view,
            &[rev],
            None,
        )
        .unwrap();
        checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
        drop(repo);
        let _ = (c_a, c_b);
        (work, keys, env, ctx)
    };

    // 1. Skip a.txt -> at b.txt undo skip (in memory, no repo write) ->
    // 2. Take ours on a.txt -> at b.txt undo resolution (op_type::RESTORE) ->
    // 3. Take theirs on a.txt, take ours on b.txt.
    let mut input = Cursor::new(b"s\nu\no\nu\nt\no\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("u=undo"), "{text}");
    assert!(text.contains("undid skip of a.txt\n"), "{text}");
    assert!(text.contains("undid a.txt (took ours)\n"), "{text}");
    assert!(text.contains("done: 2 resolved, 0 skipped\n"), "{text}");
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-theirs\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"b-ours\n");
}

#[test]
fn wizard_undo_refuses_safely_on_external_concurrent_view_change() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-undo-drift", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let mc_a = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(EntryKind::File, store_bytes(&repo, b"a-base\n"))],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"a-ours\n")),
            side(EntryKind::File, store_bytes(&repo, b"a-theirs\n")),
        ],
    };
    let mc_b = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(EntryKind::File, store_bytes(&repo, b"b-base\n"))],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"b-ours\n")),
            side(EntryKind::File, store_bytes(&repo, b"b-theirs\n")),
        ],
    };
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: repo.store().put(&mc_a.encode().unwrap()).unwrap(),
        },
    );
    flat.insert(
        b"b.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: repo.store().put(&mc_b.encode().unwrap()).unwrap(),
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    struct DriftReader {
        repo_path: PathBuf,
        step: usize,
    }
    impl io::Read for DriftReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }
    impl BufRead for DriftReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&[])
        }
        fn consume(&mut self, _amt: usize) {}
        fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
            self.step = self.step.saturating_add(1);
            let line = match self.step {
                1 => "o\n",
                2 => {
                    // External command mutates the repository view before user presses `u`.
                    let repo = Repo::open(&self.repo_path, LockMode::Write).unwrap();
                    let (mut idx, _) = OpIndex::open(&repo).unwrap();
                    let ks = crate::keys::device_key_store().unwrap();
                    let signer = current_signer(&repo, &ks, SystemClock.now()).unwrap();
                    let cur_view_id = idx.current_view().unwrap().clone();
                    let cur_view = View::decode(&repo.store().get(&cur_view_id).unwrap()).unwrap();
                    let wc_id = repo.workspace_working_copy(&cur_view).unwrap().clone();
                    let mut wc = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
                    wc.description = b"external concurrent mutation".to_vec();
                    let new_wc = repo.store().put(&wc.encode().unwrap()).unwrap();
                    let new_view = cur_view
                        .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc.clone())
                        .unwrap();
                    record(
                        &repo,
                        &mut idx,
                        &signer,
                        op_type::RESTORE,
                        &new_view,
                        &[new_wc],
                        None,
                    )
                    .unwrap();
                    "u\n"
                }
                _ => "q\n",
            };
            buf.push_str(line);
            Ok(line.len())
        }
    }

    let mut reader = DriftReader {
        repo_path: work.path.clone(),
        step: 0,
    };
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut reader, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("repository view changed externally"),
        "expected concurrent-drift refusal error: {text}"
    );
    // External mutation preserved and a.txt remains resolved.
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-ours\n");
}

#[test]
fn wizard_bulk_all_and_rest_commit_atomically_and_support_undo() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-bulk-undo", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_2 = |tag: &str| MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(
            EntryKind::File,
            store_bytes(&repo, format!("{tag}-base\n").as_bytes()),
        )],
        adds: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-ours\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-theirs\n").as_bytes()),
            ),
        ],
    };
    let conflicts = vec![
        (b"a.txt".to_vec(), make_2("a")),
        (b"b.txt".to_vec(), make_2("b")),
        (b"c.txt".to_vec(), make_2("c")),
    ];
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (p, mc) in conflicts {
        flat.insert(
            p,
            Entry {
                kind: EntryKind::Conflict,
                target: repo.store().put(&mc.encode().unwrap()).unwrap(),
            },
        );
    }
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    let ops_initial = idx.ops().len();
    drop(repo);

    // 1. Run `all ours`, then `u` at the post-bulk Finish? prompt to undo the entire batch,
    //    then `rest theirs` and Enter to finish!
    let mut input = Cursor::new(b"all ours\nu\nrest theirs\n\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("undid bulk resolution of 3 files\n"),
        "{text}"
    );
    assert!(text.contains("done: 3 resolved, 0 skipped\n"), "{text}");
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-theirs\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"b-theirs\n");
    assert_eq!(fs::read(work.path.join("c.txt")).unwrap(), b"c-theirs\n");

    // Verify exact op count: +1 for `all ours`, +1 for `u` restore, +1 for `rest theirs` = +3 ops total.
    let repo = Repo::open(&work.path, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        idx.ops().len(),
        ops_initial.saturating_add(3),
        "each bulk commit and undo must record exactly one operation"
    );
}

#[test]
fn wizard_bulk_invalid_side_aborts_without_snapshot_or_oplog_change() {
    let (work, _keys, _env, ctx) = seed_conflicts_in_wc("wizard-bulk-invalid", |repo| {
        let mc_two = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![side(EntryKind::File, store_bytes(repo, b"a-base\n"))],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"a-ours\n")),
                side(EntryKind::File, store_bytes(repo, b"a-theirs\n")),
            ],
        };
        let mc_three = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                side(EntryKind::File, store_bytes(repo, b"b-b1\n")),
                side(EntryKind::File, store_bytes(repo, b"b-b2\n")),
            ],
            adds: vec![
                side(EntryKind::File, store_bytes(repo, b"b-s1\n")),
                side(EntryKind::File, store_bytes(repo, b"b-s2\n")),
                side(EntryKind::File, store_bytes(repo, b"b-s3\n")),
            ],
        };
        vec![(b"a.txt".to_vec(), mc_two), (b"b.txt".to_vec(), mc_three)]
    });
    let ops_before = {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };

    // Add an untracked dirty file so any premature snapshot would record an op.
    fs::write(work.path.join("dirty.txt"), b"uncommitted\n").unwrap();

    // `all both` and `all ours` (rejected by 3-sided b.txt) must abort without snapshot or mutation.
    let mut input = Cursor::new(b"all both\nall ours\nrest ours\nq\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("cannot select 'both'"), "{text}");
    assert!(
        text.contains("cannot select 'ours' on 3-sided conflict"),
        "{text}"
    );
    assert!(text.contains("quit: 0 resolved, 0 skipped\n"), "{text}");

    let repo = Repo::open(&work.path, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        idx.ops().len(),
        ops_before,
        "invalid bulk side must leave op log unchanged without taking a snapshot"
    );
    let wc = load_working_copy(&repo, &idx).unwrap();
    let mut cache = TreeCache::new(repo.store());
    assert_eq!(
        cache
            .entry_at(&wc.change.tree, b"a.txt")
            .unwrap()
            .map(|e| e.kind),
        Some(EntryKind::Conflict)
    );
    assert_eq!(
        cache
            .entry_at(&wc.change.tree, b"b.txt")
            .unwrap()
            .map(|e| e.kind),
        Some(EntryKind::Conflict)
    );
    let _ = strip_ansi(&text);
}
