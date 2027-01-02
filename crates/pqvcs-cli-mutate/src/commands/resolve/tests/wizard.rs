use super::*;
use crate::term::strip_ansi;

#[test]
fn wizard_tty_handles_multi_sided_conflict_reprompts_without_snapshot_and_prints_summary() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_body = |tag: &str| -> Vec<u8> {
        let mut s = String::new();
        for i in 1..=25 {
            if i == 2 {
                s.push_str(&format!("{tag}-\x1b[31mctrl\n"));
            } else {
                s.push_str(&format!("{tag}-line-{i}\n"));
            }
        }
        s.into_bytes()
    };
    let side1 = make_body("s1");
    let side2 = make_body("s2");
    let side3 = make_body("s3");
    let base1 = make_body("b1");
    let base2 = make_body("b2");

    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(EntryKind::File, store_bytes(&repo, &base1)),
            side(EntryKind::File, store_bytes(&repo, &base2)),
        ],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, &side1)),
            side(EntryKind::File, store_bytes(&repo, &side2)),
            side(EntryKind::File, store_bytes(&repo, &side3)),
        ],
    };

    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&mc.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"multi.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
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
    let ops_before = idx.ops().len();
    drop(repo);

    // Add an untracked dirty file so a premature snapshot would record an op.
    fs::write(work.path.join("dirty.txt"), b"uncommitted\n").unwrap();

    // First verify invalid inputs alone (`ours`, `side-99`, `bogus`, then `q`)
    // do not take a snapshot and do not abort the wizard.
    let mut bad_input = Cursor::new(b"ours\nside-99\nbogus\nq\n" as &[u8]);
    let mut bad_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut bad_input, &mut bad_out, true).unwrap();
    let bad_text = String::from_utf8(bad_out).unwrap();
    assert!(
        bad_text.contains("side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: cannot select 'ours'"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("error: side 99 is out of range"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("unrecognized action; enter p, side-1..=side-3, base-1..=base-2"),
        "{bad_text}"
    );
    assert!(
        bad_text.contains("quit: 0 resolved, 0 skipped\n"),
        "{bad_text}"
    );

    {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            idx.ops().len(),
            ops_before,
            "invalid wizard side choices must not take a snapshot"
        );
    }

    // Now preview (`p`) and resolve with `side-2`.
    let mut good_input = Cursor::new(b"p\nside-2\n" as &[u8]);
    let mut good_out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut good_input, &mut good_out, true).unwrap();
    let good_text = String::from_utf8(good_out).unwrap();
    assert!(
        good_text.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("... (15 lines omitted)\n"),
        "{good_text}"
    );
    assert!(good_text.contains("\\x1b[31mctrl\n"), "{good_text}");
    assert!(!good_text.contains('\x1b'), "{good_text}");
    assert!(
        good_text.contains("resolved multi.txt (took side 2)\n"),
        "{good_text}"
    );
    assert!(
        good_text.contains("done: 1 resolved, 0 skipped\n"),
        "{good_text}"
    );
    assert_eq!(fs::read(work.path.join("multi.txt")).unwrap(), side2);
}

#[test]
fn wizard_tty_accepts_base_add_and_numeric_side_inputs() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-multi-inputs", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let make_mc = |tag: &str| MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-b2\n").as_bytes()),
            ),
        ],
        adds: vec![
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s1\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s2\n").as_bytes()),
            ),
            side(
                EntryKind::File,
                store_bytes(&repo, format!("{tag}-s3\n").as_bytes()),
            ),
        ],
    };
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    for (name, tag) in [(b"a.txt".as_slice(), "a"), (b"b.txt", "b"), (b"c.txt", "c")] {
        let cid = repo.store().put(&make_mc(tag).encode().unwrap()).unwrap();
        flat.insert(
            name.to_vec(),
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

    // a.txt -> base-2, b.txt -> add-2, c.txt -> 3
    let mut input = Cursor::new(b"base-2\nadd-2\n3\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("done: 3 resolved, 0 skipped\n"), "{text}");
    assert_eq!(fs::read(work.path.join("a.txt")).unwrap(), b"a-b2\n");
    assert_eq!(fs::read(work.path.join("b.txt")).unwrap(), b"b-s2\n");
    assert_eq!(fs::read(work.path.join("c.txt")).unwrap(), b"c-s3\n");
}

#[test]
fn styled_preview_header_and_wizard_preserve_strip_ansi_parity() {
    use crate::term::{Presentation, Style};

    let (work, _keys, _env, plain_ctx) = setup_repo_with_conflicts("wizard-style-parity", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"ctx1\nours-\x1b[31minj\nctx2\n",
        b"ctx1\nbase-val\nctx2\n",
        b"ctx1\ntheirs-val\nctx2\n",
    );
    let plain_preview = conflict::render_preview(repo.store(), &c, PREVIEW_CONTEXT_LINES).unwrap();
    let colored_preview = interactive::style_preview(&plain_preview, Style::colored());
    assert!(colored_preview.contains("\x1b["), "{colored_preview}");
    assert!(!plain_preview.contains('\x1b'), "{plain_preview}");
    assert_eq!(strip_ansi(&colored_preview), plain_preview);

    let plain_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::plain(),
    );
    let colored_hdr = interactive::format_show_header(
        b"dir/a\x1b[31m.txt",
        "text, merge",
        ", 1 hunk",
        Style::colored(),
    );
    assert!(colored_hdr.contains("\x1b["), "{colored_hdr}");
    assert_eq!(strip_ansi(&colored_hdr), plain_hdr);

    // Also test full interactive wizard output parity (colored vs plain).
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&c.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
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

    let colored_ctx = plain_ctx.clone().with_presentation(Presentation {
        color: true,
        stderr_color: true,
        ..Presentation::plain()
    });

    let mut in_plain = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_plain = Vec::new();
    resolve_interactive_in(&plain_ctx, false, &[], &mut in_plain, &mut out_plain, true).unwrap();

    let mut in_colored = Cursor::new(b"p\ns\n" as &[u8]);
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut in_colored,
        &mut out_colored,
        true,
    )
    .unwrap();

    let plain_str = String::from_utf8(out_plain).unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    assert!(!plain_str.contains('\x1b'), "{plain_str}");
    assert!(colored_str.contains("\x1b["), "{colored_str}");
    assert_eq!(strip_ansi(&colored_str), plain_str);
}

#[test]
fn wizard_targeted_non_wc_revision_hides_mark_resolved_tracks_rev_across_files_and_replays_wc() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-targeted-non-wc", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

    // Build two conflicted files on target revision `rev_target`.
    let make_conflict = |name: &str| -> ObjectId {
        let mc = MultiConflict {
            origin: ConflictOrigin::Rebase,
            bases: vec![side(
                EntryKind::File,
                store_bytes(&repo, format!("{name}-base\n").as_bytes()),
            )],
            adds: vec![
                side(
                    EntryKind::File,
                    store_bytes(&repo, format!("{name}-ours\n").as_bytes()),
                ),
                side(
                    EntryKind::File,
                    store_bytes(&repo, format!("{name}-theirs\n").as_bytes()),
                ),
            ],
        };
        repo.store().put(&mc.encode().unwrap()).unwrap()
    };
    let cid_a = make_conflict("a");
    let cid_b = make_conflict("b");

    let mut target_flat = BTreeMap::new();
    target_flat.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid_a,
        },
    );
    target_flat.insert(
        b"b.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid_b,
        },
    );
    let target_tree = build_tree(repo.store(), &target_flat).unwrap();
    let target_change_id = ChangeId::random().unwrap();
    let target_change = Change {
        id: target_change_id,
        parents: vec![],
        predecessors: vec![],
        tree: target_tree.clone(),
        description: b"conflicted ancestor".to_vec(),
        time: SystemClock.now(),
    };
    let target_rev = repo.store().put(&target_change.encode().unwrap()).unwrap();

    // Build a descendant working-copy revision `@` on top of `target_rev` that adds `c.txt`.
    let mut wc_flat = target_flat;
    wc_flat.insert(
        b"c.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: store_bytes(&repo, b"wc-only\n"),
        },
    );
    let wc_tree = build_tree(repo.store(), &wc_flat).unwrap();
    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![target_rev.clone()],
        predecessors: vec![],
        tree: wc_tree.clone(),
        description: b"wc child".to_vec(),
        time: SystemClock.now(),
    };
    let wc_rev = repo.store().put(&wc_change.encode().unwrap()).unwrap();

    let view = View::new(
        wc_rev.clone(),
        vec![(b"topic".to_vec(), target_rev.clone())],
    )
    .unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::REBASE,
        &view,
        &[target_rev.clone(), wc_rev],
        None,
    )
    .unwrap();
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &wc_tree).unwrap();
    drop(repo);

    // Run interactive wizard targeting `topic` (non-`@`):
    // - Try `r` first -> must be rejected and NOT appear in the prompt.
    // - Preview `p`, resolve `a.txt` with `1` (ours).
    // - Resolve `b.txt` with `2` (theirs), tracking the rewritten rev ID across files.
    let mut input = Cursor::new(b"r\np\n1\n2\n" as &[u8]);
    let mut out = Vec::new();
    interactive::resolve_interactive_for_rev_in(
        &ctx,
        Some("topic"),
        false,
        &[],
        &mut input,
        &mut out,
        true,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("r=mark-resolved"),
        "non-@ targeted wizard must hide r=mark-resolved: {text}"
    );
    assert!(
        !text.contains("e=edit"),
        "non-@ targeted wizard must hide e=edit: {text}"
    );
    assert!(
        text.contains("unrecognized action"),
        "typing r on non-@ targeted wizard must be rejected: {text}"
    );
    assert!(text.contains("resolved a.txt"), "{text}");
    assert!(text.contains("resolved b.txt"), "{text}");
    assert!(text.contains("done: 2 resolved, 0 skipped"), "{text}");

    // Verify `topic` preserved its Change_ID, has both files cleanly resolved,
    // and `@` was replayed on top of the updated `topic` with `c.txt` intact.
    let repo = Repo::open(&work.path, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let new_topic_id = view
        .branches()
        .iter()
        .find(|(name, _)| name == b"topic")
        .map(|(_, target)| target.clone())
        .unwrap();
    assert_ne!(new_topic_id, target_rev);
    let new_topic = Change::decode(&repo.store().get(&new_topic_id).unwrap()).unwrap();
    assert_eq!(new_topic.id, target_change_id);

    let wc_id = repo.workspace_working_copy(&view).unwrap();
    let new_wc = Change::decode(&repo.store().get(wc_id).unwrap()).unwrap();
    assert_eq!(new_wc.parents, vec![new_topic_id]);

    assert_eq!(
        fs::read_to_string(work.path.join("a.txt")).unwrap(),
        "a-ours\n"
    );
    assert_eq!(
        fs::read_to_string(work.path.join("b.txt")).unwrap(),
        "b-theirs\n"
    );
    assert_eq!(
        fs::read_to_string(work.path.join("c.txt")).unwrap(),
        "wc-only\n"
    );
}

#[test]
fn wizard_prompt_styled_and_non_text_edit_guard() {
    use crate::term::Style;

    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("wizard-prompt-styled", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let bin_conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(EntryKind::File, store_bytes(&repo, b"\x00base"))],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"\x00ours")),
            side(EntryKind::File, store_bytes(&repo, b"\x00theirs")),
        ],
    };
    let bin_summary = conflict::summarize_multi(repo.store(), &bin_conflict).unwrap();
    assert!(!bin_summary.kind.is_text());

    let plain = interactive::wizard_prompt_styled(&bin_summary, true, false, false, Style::plain());
    let colored =
        interactive::wizard_prompt_styled(&bin_summary, true, false, false, Style::colored());
    assert!(!plain.contains("e=edit"), "{plain}");
    assert!(!plain.contains('\x1b'), "{plain}");
    assert!(colored.contains("\x1b["), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);

    let plain_edit =
        interactive::wizard_prompt_styled(&bin_summary, true, true, true, Style::plain());
    let colored_edit =
        interactive::wizard_prompt_styled(&bin_summary, true, true, true, Style::colored());
    assert!(plain_edit.contains("e=edit"), "{plain_edit}");
    assert!(colored_edit.contains("\x1b["), "{colored_edit}");
    assert_eq!(strip_ansi(&colored_edit), plain_edit);

    // Seed the binary conflict into `@` and verify `e` is hidden and rejected.
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&bin_conflict.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"bin.dat".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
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

    let mut input = Cursor::new(b"e\ns\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("e=edit"), "{text}");
    assert!(text.contains("unrecognized action"), "{text}");
    assert!(text.contains("skipped bin.dat\n"), "{text}");
}

#[cfg(unix)]
#[test]
fn wizard_file_menu_edit_is_lock_free_and_fails_closed_on_conflict_drift() {
    use std::os::unix::fs::PermissionsExt;

    let (work, _keys, mut env, ctx) = setup_repo_with_conflicts("wizard-edit-menu", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let c = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"top\nours1\nc1\nc2\nc3\nours2\nbot\n",
        b"top\nbase1\nc1\nc2\nc3\nbase2\nbot\n",
        b"top\ntheirs1\nc1\nc2\nc3\ntheirs2\nbot\n",
    );
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&c.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"notes.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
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

    // 1. Editor checks `.ord/lock` is unlocked and clears all markers -> mark resolved.
    let editor_script = work.path.join("edit-clear.sh");
    let lock_path = work.path.join(".ord").join("lock");
    let script = format!(
        "#!/bin/sh\nset -e\n\
         python3 -c 'import fcntl, sys; f = open(sys.argv[1], \"r+\"); fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB); f.close()' '{}'\n\
         printf 'clean-from-menu\\n' > \"$1\"\n",
        lock_path.display()
    );
    fs::write(&editor_script, script).unwrap();
    fs::set_permissions(&editor_script, fs::Permissions::from_mode(0o755)).unwrap();
    env.remove("VISUAL");
    env.set("EDITOR", editor_script.as_os_str());

    let mut input = Cursor::new(b"e\ny\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut out, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("e=edit"), "{text}");
    assert!(text.contains("Mark file resolved?"), "{text}");
    assert!(text.contains("done: 1 resolved, 0 skipped"), "{text}");
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        "clean-from-menu\n"
    );

    // 2. Conflict drift while editor is open must fail closed.
    let (work2, _k2, mut env2, ctx2) = setup_repo_with_conflicts("wizard-edit-drift", vec![]);
    let repo2 = Repo::open(&work2.path, LockMode::Write).unwrap();
    let c2 = make_text_conflict(
        &repo2,
        ConflictOrigin::Merge,
        b"ours\n",
        b"base\n",
        b"theirs\n",
    );
    let (mut idx2, _) = OpIndex::open(&repo2).unwrap();
    let ks2 = crate::keys::device_key_store().unwrap();
    let signer2 = current_signer(&repo2, &ks2, SystemClock.now()).unwrap();
    let cid2 = repo2.store().put(&c2.encode().unwrap()).unwrap();
    let mut flat2 = BTreeMap::new();
    flat2.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid2,
        },
    );
    let empty2 = repo2.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree2 = build_tree(repo2.store(), &flat2).unwrap();
    let ch2 = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree2.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev2 = repo2.store().put(&ch2.encode().unwrap()).unwrap();
    let view2 = View::new(rev2.clone(), vec![]).unwrap();
    record(
        &repo2,
        &mut idx2,
        &signer2,
        op_type::RESTORE,
        &view2,
        &[rev2],
        None,
    )
    .unwrap();
    checkout::checkout(&repo2, &mut idx2, &signer2, &empty2, &tree2).unwrap();
    drop(repo2);

    // Editor resolves the conflict out-of-band by rewriting the working copy to a non-conflicted
    // tree via a helper flag: here we test drift directly by invoking `edit_conflict_file_in_editor`
    // with an editor that mutates the conflict in `.ord`? Even simpler: use a different expected
    // conflict ID in `edit_conflict_file_in_editor`, AND also test live drift by having the editor
    // write a marker while a concurrent op replaces the conflict!
    let noop_editor = work2.path.join("noop-editor.sh");
    fs::write(&noop_editor, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&noop_editor, fs::Permissions::from_mode(0o755)).unwrap();
    env2.remove("VISUAL");
    env2.set("EDITOR", noop_editor.as_os_str());

    // Passing a mismatched expected_conflict_id simulates conflict drift and must fail closed.
    let drifted_id = ObjectId::of_encoded(
        pqvcs_kernel::hash::HashAlgorithm::default(),
        b"drifted-conflict",
    );
    let drift_err =
        interactive_hunk::edit_conflict_file_in_editor(&ctx2, b"a.txt", &drifted_id).unwrap_err();
    assert!(
        drift_err.to_string().contains("conflict changed"),
        "{drift_err}"
    );
}

#[test]
fn wizard_diff_renders_two_sided_undo_run_multi_sided_and_binary_fallback() {
    undo_bulk::assert_wizard_diff_kinds();
}

mod preview_style;
mod undo_bulk;
