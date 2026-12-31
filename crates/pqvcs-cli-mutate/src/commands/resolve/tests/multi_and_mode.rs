use super::*;

fn setup_repo_with_multi_conflicts(
    label: &str,
    build: impl FnOnce(&Repo) -> Vec<(&'static [u8], MultiConflict)>,
) -> (
    TempDir,
    TempDir,
    crate::test_env::EnvGuard,
    RunContext,
    ObjectId,
) {
    let (work, keys_dir, env, ctx) = setup_repo_with_conflicts(label, vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let conflicts = build(&repo);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::device_default().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

    let mut flat = BTreeMap::new();
    for (name, mc) in conflicts {
        let cid = repo.store().put(&mc.encode_minimal().unwrap()).unwrap();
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
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);
    (work, keys_dir, env, ctx, rev)
}

#[test]
fn wizard_multi_sided_prompts_numbered_sides_and_recovers_from_invalid_choices() {
    let (work, _keys, _env, ctx, _rev) =
        setup_repo_with_multi_conflicts("wizard-multi-sided", |repo| {
            let mc_with_bases = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![
                    side(EntryKind::File, store_bytes(repo, b"base-one\n")),
                    side(EntryKind::File, store_bytes(repo, b"base-two\n")),
                ],
                adds: vec![
                    side(EntryKind::File, store_bytes(repo, b"side-one\n")),
                    side(EntryKind::File, store_bytes(repo, b"side-two\n")),
                    side(EntryKind::File, store_bytes(repo, b"side-three\n")),
                ],
            };
            let mc_second = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![
                    side(EntryKind::File, store_bytes(repo, b"b1\n")),
                    side(EntryKind::File, store_bytes(repo, b"b2\n")),
                ],
                adds: vec![
                    side(EntryKind::File, store_bytes(repo, b"alpha\n")),
                    side(EntryKind::File, store_bytes(repo, b"beta\n")),
                    side(EntryKind::File, store_bytes(repo, b"gamma\n")),
                ],
            };
            vec![(b"a_multi.txt", mc_with_bases), (b"b_multi.txt", mc_second)]
        });

    // On a_multi.txt:
    //   'o' -> recoverable error (cannot select 'ours' on 3-sided conflict)
    //   'side-9' -> recoverable out-of-range error
    //   'base-2' -> resolves to base-two
    // On b_multi.txt:
    //   'base-9' -> recoverable out-of-range error
    //   'side-3' -> resolves to gamma
    let mut input = Cursor::new(b"o\nside-9\nbase-2\nbase-9\nside-3\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();

    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("side-1..=side-3, base-1..=base-2"),
        "expected multi-sided prompt with bases, got:\n{text}"
    );
    assert!(text.contains("error: cannot select 'ours'"), "{text}");
    assert!(text.contains("error: side 9 is out of range"), "{text}");
    assert!(text.contains("error: base 9 is out of range"), "{text}");
    assert!(
        text.contains("resolved a_multi.txt (took base 2)"),
        "{text}"
    );
    assert!(
        text.contains("resolved b_multi.txt (took side 3)"),
        "{text}"
    );

    assert_eq!(
        fs::read(work.path.join("a_multi.txt")).unwrap(),
        b"base-two\n"
    );
    assert_eq!(fs::read(work.path.join("b_multi.txt")).unwrap(), b"gamma\n");
}

#[test]
fn wizard_prompt_and_select_side_handle_empty_bases_defensively() {
    let (_dir, repo) = temp_repo("empty-bases-defensive");
    let mc_empty_bases = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"s1\n")),
            side(EntryKind::File, store_bytes(&repo, b"s2\n")),
            side(EntryKind::File, store_bytes(&repo, b"s3\n")),
        ],
    };
    let summary = conflict::summarize_multi(repo.store(), &mc_empty_bases).unwrap();
    assert!(summary.is_multi_sided());
    assert!(summary.bases.is_empty());

    let prompt = interactive::wizard_prompt(&summary);
    assert!(
        prompt.contains("side-1..=side-3"),
        "expected side-1..=side-3 in prompt: {prompt}"
    );
    assert!(
        !prompt.contains("base-"),
        "prompt must omit base-N when bases is empty: {prompt}"
    );

    let err = select_side(&mc_empty_bases, ConflictSideArg::BaseIndex(0), b"f.txt").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("conflict has no bases"), "{msg}");
    assert!(!msg.contains("base-0"), "{msg}");
}

#[test]
fn wizard_prompt_and_unrecognized_action_message_agree_on_h_and_r() {
    let dummy_side = || conflict::SideSummary {
        kind_name: "file",
        detail: Some("12 B".to_owned()),
    };
    let two_sided = |origin| conflict::ConflictSummary {
        origin,
        kind: conflict::ConflictKind::Text,
        hunk_count: Some(2),
        current: dummy_side(),
        after: dummy_side(),
        before: dummy_side(),
        bases: vec![dummy_side()],
        adds: vec![dummy_side(), dummy_side()],
    };
    let multi_sided = conflict::ConflictSummary {
        origin: ConflictOrigin::Merge,
        kind: conflict::ConflictKind::Text,
        hunk_count: Some(2),
        current: dummy_side(),
        after: dummy_side(),
        before: dummy_side(),
        bases: vec![dummy_side(), dummy_side()],
        adds: vec![dummy_side(), dummy_side(), dummy_side()],
    };

    let summaries = [
        ("merge_two_sided", two_sided(ConflictOrigin::Merge)),
        ("undo_run_two_sided", two_sided(ConflictOrigin::UndoRun)),
        ("multi_sided", multi_sided),
    ];

    for (label, summary) in summaries {
        for allow_mark_resolved in [false, true] {
            for allow_hunks in [false, true] {
                for allow_edit in [false, true] {
                    let prompt = interactive::wizard_prompt_with_options(
                        &summary,
                        allow_mark_resolved,
                        allow_hunks,
                        allow_edit,
                        crate::term::Style::plain(),
                    );
                    let fallback = interactive::unrecognized_action_message(
                        &summary,
                        allow_mark_resolved,
                        allow_hunks,
                        allow_edit,
                    );

                    assert_eq!(
                        prompt.contains("h=hunks"),
                        allow_hunks,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): prompt={prompt:?}"
                    );
                    assert_eq!(
                        fallback.contains("p, h, "),
                        allow_hunks,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): fallback={fallback:?}"
                    );
                    assert_eq!(
                        prompt.contains("e=edit"),
                        allow_edit,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): prompt={prompt:?}"
                    );
                    assert_eq!(
                        fallback.contains("m, e, "),
                        allow_edit,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): fallback={fallback:?}"
                    );
                    assert_eq!(
                        prompt.contains("r=mark-resolved"),
                        allow_mark_resolved,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): prompt={prompt:?}"
                    );
                    assert_eq!(
                        fallback.contains(", r, s"),
                        allow_mark_resolved,
                        "{label} (r={allow_mark_resolved}, h={allow_hunks}, e={allow_edit}): fallback={fallback:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn validate_tool_conflict_rejects_mode_only_conflict() {
    let (_dir, repo) = temp_repo("tool-mode-only");
    let text = store_bytes(&repo, b"#!/bin/sh\necho ok\n");
    let mode_only = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(EntryKind::File, text.clone())],
        adds: vec![
            side(EntryKind::Executable, text.clone()),
            side(EntryKind::File, text),
        ],
    };

    let err = validate_tool_conflict(repo.store(), b"run.sh", &mode_only).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("mode-only conflict"), "{msg}");
    assert!(msg.contains("ord resolve --take <side> run.sh"), "{msg}");
}

#[test]
fn partial_tool_summary_propagates_stdout_write_error() {
    let summary = render_partial_tool_summary(
        &[b"first.txt".to_vec()],
        &[b"second.txt".to_vec()],
        pqvcs_cli_runtime::term::Style::plain(),
    );
    assert!(summary.contains("first.txt"), "{summary}");
    assert!(summary.contains("second.txt"), "{summary}");

    let err = tool_mode::write_partial_summary_or_err(
        &summary,
        CliError::Resolve("merge tool failed".to_owned()),
        |_| {
            Err(CliError::Io {
                path: std::path::PathBuf::from("standard output"),
                source: io::Error::new(io::ErrorKind::StorageFull, "disk full"),
            })
        },
    );
    assert!(
        matches!(err, CliError::Io { ref path, .. } if path == std::path::Path::new("standard output")),
        "expected stdout I/O error to be propagated, got: {err:?}"
    );

    let mut written = String::new();
    let original = tool_mode::write_partial_summary_or_err(
        &summary,
        CliError::Resolve("merge tool failed".to_owned()),
        |text| {
            written.push_str(text);
            Ok(())
        },
    );
    assert_eq!(written, summary);
    assert!(
        matches!(original, CliError::Resolve(ref msg) if msg == "merge tool failed"),
        "expected original resolve error when stdout write succeeds, got: {original:?}"
    );
}

#[test]
fn prepare_tool_file_computes_resolved_kind_from_three_way_mode_or_unix_exec_bit() {
    let (work, _keys, _env, ctx, rev) =
        setup_repo_with_multi_conflicts("tool-resolved-kind", |repo| {
            // 1. Theirs adds +x while both sides edit text -> 3-way mode merge yields Executable.
            let theirs_adds_x = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![side(EntryKind::File, store_bytes(repo, b"base\n"))],
                adds: vec![
                    side(EntryKind::File, store_bytes(repo, b"ours\n")),
                    side(EntryKind::Executable, store_bytes(repo, b"theirs\n")),
                ],
            };
            // 2. Theirs removes +x while both sides edit text -> 3-way mode merge yields File.
            let theirs_removes_x = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![side(EntryKind::Executable, store_bytes(repo, b"base\n"))],
                adds: vec![
                    side(EntryKind::Executable, store_bytes(repo, b"ours\n")),
                    side(EntryKind::File, store_bytes(repo, b"theirs\n")),
                ],
            };
            // 3. Add/add conflict with differing modes (no base) -> falls back to Unix exec bit.
            let add_add_mixed = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![empty_side()],
                adds: vec![
                    side(EntryKind::File, store_bytes(repo, b"ours\n")),
                    side(EntryKind::Executable, store_bytes(repo, b"theirs\n")),
                ],
            };
            vec![
                (b"add_x.sh", theirs_adds_x),
                (b"drop_x.sh", theirs_removes_x),
                (b"add_add.sh", add_add_mixed),
            ]
        });

    let p1 = prepare_tool_file(&ctx, &rev, true, b"add_x.sh").unwrap();
    assert_eq!(p1.resolved_kind, EntryKind::Executable);

    let p2 = prepare_tool_file(&ctx, &rev, true, b"drop_x.sh").unwrap();
    assert_eq!(p2.resolved_kind, EntryKind::File);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let add_add_path = work.path.join("add_add.sh");
        fs::set_permissions(&add_add_path, fs::Permissions::from_mode(0o755)).unwrap();
        let p3_exec = prepare_tool_file(&ctx, &rev, true, b"add_add.sh").unwrap();
        assert_eq!(p3_exec.resolved_kind, EntryKind::Executable);

        fs::set_permissions(&add_add_path, fs::Permissions::from_mode(0o644)).unwrap();
        let p3_file = prepare_tool_file(&ctx, &rev, true, b"add_add.sh").unwrap();
        assert_eq!(p3_file.resolved_kind, EntryKind::File);
    }
    let _ = &work;
}

#[test]
fn resolve_configured_tool_reuses_open_repo_and_preloaded_prefs_with_precedence() {
    let (dir, mut repo) = temp_repo("tool-precedence");
    let local_prefs_path = crate::prefs::local_preferences_path(repo.dir());

    // Configure repo-local merge.tool and merge.tool_cmd.
    fs::write(
        &local_prefs_path,
        "merge.tool = vimdiff\nmerge.tool_cmd = echo $MERGED\n",
    )
    .unwrap();
    let prefs = LayeredPreferences::load(Some(repo.dir())).unwrap();

    // 1. Explicit `--tool` takes highest precedence while still returning configured_cmd.
    let (tool, cmd) = resolve_configured_tool(&repo, Some("meld"), Some(&prefs)).unwrap();
    assert_eq!(tool, "meld");
    assert_eq!(cmd.as_deref(), Some("echo $MERGED"));

    // 2. Repo config `mergetool` overrides `merge.tool` and `merge.tool_cmd`.
    let mut cfg = repo.config().clone();
    cfg.mergetool = Some("kdiff3".to_owned());
    repo.write_config(cfg).unwrap();
    let (tool, cmd) = resolve_configured_tool(&repo, None, Some(&prefs)).unwrap();
    assert_eq!(tool, "kdiff3");
    assert_eq!(cmd.as_deref(), Some("echo $MERGED"));

    // Explicit `--tool` still beats `repo.config().mergetool`.
    let (tool, _) = resolve_configured_tool(&repo, Some("code"), None).unwrap();
    assert_eq!(tool, "code");

    // 3. Clearing `repo.config().mergetool` falls back to `merge.tool` (when $ORD_MERGETOOL unset).
    let mut cfg = repo.config().clone();
    cfg.mergetool = None;
    repo.write_config(cfg).unwrap();
    if crate::env::var(mergetool::MERGETOOL_ENV)
        .ok()
        .is_none_or(|v| v.trim().is_empty())
    {
        let (tool, cmd) = resolve_configured_tool(&repo, None, Some(&prefs)).unwrap();
        assert_eq!(tool, "vimdiff");
        assert_eq!(cmd.as_deref(), Some("echo $MERGED"));

        // 4. With only `merge.tool_cmd`, selects `"custom"` (testing lazy load via `None`).
        fs::write(&local_prefs_path, "merge.tool_cmd = echo $MERGED\n").unwrap();
        let (tool, cmd) = resolve_configured_tool(&repo, None, None).unwrap();
        assert_eq!(tool, "custom");
        assert_eq!(cmd.as_deref(), Some("echo $MERGED"));
    }

    drop(repo);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn conflict_edit_check_detects_same_size_same_mtime_replacement() {
    use std::io::Write as _;

    use crate::wc::state::{fingerprint_of_path, mtime_ns, WcFingerprint, FAST_PATH_MARGIN_NS};

    let (work, _keys, _env, _ctx, _rev) =
        setup_repo_with_multi_conflicts("conflict-same-size-mtime", |repo| {
            let mc = MultiConflict {
                origin: ConflictOrigin::Merge,
                bases: vec![side(EntryKind::File, store_bytes(repo, b"base-line\n"))],
                adds: vec![
                    side(EntryKind::File, store_bytes(repo, b"ours-line\n")),
                    side(EntryKind::File, store_bytes(repo, b"theirs-ln\n")),
                ],
            };
            vec![(b"conflict.txt", mc)]
        });

    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let abs = repo.root().join("conflict.txt");
    let orig_bytes = fs::read(&abs).unwrap();
    let orig_meta = fs::symlink_metadata(&abs).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    let orig_mtime_ns = mtime_ns(&orig_meta);

    let mut wc_state = WcState::load(&repo).unwrap();
    let rec = wc_state.records.get(&b"conflict.txt"[..]).unwrap().clone();
    assert!(matches!(
        rec.state,
        PathState::ConflictWritten {
            written: Some(_),
            ..
        }
    ));
    let orig_fp = rec
        .fingerprint
        .expect("ConflictWritten regular file must have a platform fingerprint");
    #[cfg(windows)]
    assert!(matches!(orig_fp, WcFingerprint::Windows { .. }));
    #[cfg(unix)]
    assert!(matches!(orig_fp, WcFingerprint::Unix { .. }));

    let settled_ms = orig_mtime_ns.saturating_add(FAST_PATH_MARGIN_NS) / 1_000_000 + 5_000;
    wc_state.written_ms = wc_state.written_ms.max(settled_ms);
    assert!(wc_state.is_fresh(&rec, rec.size, rec.mtime_ns, Some(orig_fp)));

    let dummy_conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![],
        adds: vec![],
    };
    assert!(
        !is_conflict_modified_on_disk(&repo, &wc_state, b"conflict.txt", &dummy_conflict).unwrap(),
        "unchanged settled conflict file must not report as modified"
    );

    // Replace conflict.txt with different bytes of the exact same size and mtime.
    let mut replaced = orig_bytes.clone();
    replaced[0] ^= 0x01;
    assert_eq!(replaced.len(), orig_bytes.len());
    assert_ne!(replaced, orig_bytes);

    let tmp = repo.root().join(".conflict-replacement.tmp");
    let mut tmp_file = fs::File::create(&tmp).unwrap();
    tmp_file.write_all(&replaced).unwrap();
    tmp_file.set_modified(orig_mtime).unwrap();
    drop(tmp_file);
    pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, &abs).unwrap();

    let new_meta = fs::symlink_metadata(&abs).unwrap();
    assert_eq!(new_meta.len(), orig_meta.len());
    assert_eq!(mtime_ns(&new_meta), orig_mtime_ns);
    assert_ne!(fingerprint_of_path(&abs), Some(orig_fp));

    assert!(
        is_conflict_modified_on_disk(&repo, &wc_state, b"conflict.txt", &dummy_conflict).unwrap(),
        "same-size, same-mtime replacement of ConflictWritten file must be detected as edited"
    );
}
