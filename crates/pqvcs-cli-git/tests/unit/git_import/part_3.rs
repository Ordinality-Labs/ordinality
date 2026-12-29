use super::{
    change, checkout_tree_for_move, commit_empty, config, current_view, filter_wc_state, fixture,
    flat, fs, git, git_stdin, import_now, import_with_context_and_policy, parse_git_id,
    prepare_import, reference_checkout_tree_for_move, refs, root, seed_special_wc_state,
    start_repo, store, store_blob, store_file, take_flatten_tree_calls, text, AttributeScratch,
    AttributesLoader, BTreeMap, CatFile, CheckoutMove, ChunkerParams, CliError, Entry, EntryKind,
    FailingSigner, Git, GitId, GitUnavailablePolicy, HashMap, ObjectId, ParsedGitTreeCache,
    PathState, TargetTreeReuse, Tree, TreeBudgetCache, TreeEntry, WcRecord, WcState,
};

#[test]
fn checkout_tree_for_move_structural_diff_matches_reference_across_edge_cases() {
    let (f, _env) = start_repo("move-parity");
    let root = root(&f);
    let blob = |content: &[u8]| -> String {
        text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            content,
        ))
    };
    let write_commit = |entries: &[(&str, &str, &str)], msg: &str| -> GitId {
        git(&root, &["read-tree", "--empty"]);
        for (mode, oid, path) in entries {
            git(
                &root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("{mode},{oid},{path}"),
                ],
            );
        }
        let tree = text(&git(&root, &["write-tree"]));
        let commit = text(&git(&root, &["commit-tree", &tree, "-m", msg]));
        parse_git_id(&commit)
    };

    let b_same = blob(b"same\n");
    let b_v1 = blob(b"line1\nline2\n");
    let b_v2 = blob(b"line1\nline2\nline3\n");
    let b_attrs = blob(b"*.txt text eol=crlf\n");
    let b_foreign = blob(b"foreign\n");

    // c1:
    // - unchanged/a.txt (stays unchanged)
    // - deleted_in_wc/keep.txt (stays unchanged, deleted in old_working_tree)
    // - deleted_dir/old.txt (deleted in c2)
    // - del_only_dir/keep.txt + del_only_dir/gone.txt (gone.txt deleted in c2)
    // - file_to_dir (file in c1 -> directory in c2)
    // - dir_to_file/inside.txt (directory in c1 -> file in c2)
    // - del_file (file in c1 -> deleted in c2)
    // - smudge/.gitattributes + smudge/doc.txt
    let c1 = write_commit(
        &[
            ("100644", &b_same, "unchanged/a.txt"),
            ("100644", &b_same, "deleted_in_wc/keep.txt"),
            ("100644", &b_same, "deleted_dir/old.txt"),
            ("100644", &b_same, "del_only_dir/keep.txt"),
            ("100644", &b_v1, "del_only_dir/gone.txt"),
            ("100644", &b_v1, "file_to_dir"),
            ("100644", &b_v1, "dir_to_file/inside.txt"),
            ("100644", &b_v1, "del_file"),
            ("100644", &b_attrs, "smudge/.gitattributes"),
            ("100644", &b_v1, "smudge/doc.txt"),
        ],
        "c1",
    );

    // c2:
    // - unchanged/a.txt (unchanged)
    // - deleted_in_wc/keep.txt (unchanged)
    // - del_only_dir/keep.txt (only deletion happened inside del_only_dir)
    // - file_to_dir/child.txt (file -> dir)
    // - dir_to_file (dir -> file)
    // - new_conflict_dir/added.txt (added dir colliding with local file)
    // - foreign_empty/ord~1/data (all-foreign empty dir)
    // - foreign_with_local/ord~1/data (all-foreign dir with local file below it)
    // - foreign_beats_local_file/ord~1/data (new foreign dir colliding with local file)
    // - smudge/.gitattributes + smudge/doc.txt (changed -> smudged to CRLF)
    let c2 = write_commit(
        &[
            ("100644", &b_same, "unchanged/a.txt"),
            ("100644", &b_same, "deleted_in_wc/keep.txt"),
            ("100644", &b_same, "del_only_dir/keep.txt"),
            ("100644", &b_v2, "file_to_dir/child.txt"),
            ("100644", &b_v2, "dir_to_file"),
            ("100644", &b_v2, "new_conflict_dir/added.txt"),
            ("100644", &b_foreign, "foreign_empty/ord~1/data"),
            ("100644", &b_foreign, "foreign_with_local/ord~1/data"),
            ("100644", &b_foreign, "foreign_beats_local_file/ord~1/data"),
            ("100644", &b_attrs, "smudge/.gitattributes"),
            ("100644", &b_v2, "smudge/doc.txt"),
        ],
        "c2",
    );

    // Build an adversarial old_working_tree with local edits, local-only files,
    // local file vs directory conflicts, and deleted working-copy directories.
    let local_blob = store_file(
        f.repo.store(),
        f.repo.config().hash,
        b"local edit\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let wc_file = |content: &[u8]| Entry {
        kind: EntryKind::File,
        target: store_file(
            f.repo.store(),
            f.repo.config().hash,
            content,
            &ChunkerParams::default(),
        )
        .unwrap(),
    };
    let mut wc_entries = BTreeMap::new();
    // Local edit inside unchanged subtree -> preserved.
    wc_entries.insert(b"unchanged/a.txt".to_vec(), wc_file(b"local-modified\n"));
    wc_entries.insert(b"unchanged/local.txt".to_vec(), wc_file(b"local-sibling\n"));
    // deleted_in_wc/ is absent from old_working_tree.
    // deleted_dir has both tracked old.txt and local-only survivor.txt.
    wc_entries.insert(b"deleted_dir/old.txt".to_vec(), wc_file(b"same\n"));
    wc_entries.insert(b"deleted_dir/survivor.txt".to_vec(), wc_file(b"keep me\n"));
    // Local file at del_only_dir: c2 only deletes del_only_dir/gone.txt, so no updated target -> kept!
    wc_entries.insert(b"del_only_dir".to_vec(), wc_file(b"local file wins\n"));
    // file_to_dir is a file in old_working_tree -> replaced by file_to_dir/child.txt.
    wc_entries.insert(b"file_to_dir".to_vec(), wc_file(b"old file\n"));
    // dir_to_file has tracked + local file -> both replaced by dir_to_file file.
    wc_entries.insert(b"dir_to_file/inside.txt".to_vec(), wc_file(b"inside\n"));
    wc_entries.insert(b"dir_to_file/local.txt".to_vec(), wc_file(b"dropped\n"));
    // del_file was replaced locally by a directory -> kept when Git deletes del_file!
    wc_entries.insert(b"del_file/local.txt".to_vec(), wc_file(b"kept dir\n"));
    // Local file colliding with new_conflict_dir/added.txt -> dropped!
    wc_entries.insert(
        b"new_conflict_dir".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: local_blob.clone(),
        },
    );
    // Local file below foreign_with_local -> directory must NOT become empty marker!
    wc_entries.insert(
        b"foreign_with_local/local.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: local_blob.clone(),
        },
    );
    // Local file at foreign_beats_local_file -> conflicts with updated foreign leaf!
    wc_entries.insert(
        b"foreign_beats_local_file".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: local_blob,
        },
    );
    wc_entries.insert(
        b"smudge/.gitattributes".to_vec(),
        wc_file(b"*.txt text eol=crlf\n"),
    );
    wc_entries.insert(b"smudge/doc.txt".to_vec(), wc_file(b"line1\r\nline2\r\n"));

    let old_working_tree =
        pqvcs_cli_core::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let mut probe_cache = HashMap::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);

    let actual = checkout_tree_for_move(
        &f.repo,
        f.repo.store(),
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        CheckoutMove {
            old_commit: Some(&c1),
            new_commit: &c2,
            old_working_tree: &old_working_tree,
            fallback_tree: &empty_tree,
            target_reuse: TargetTreeReuse::Disabled,
            new_commit_has_foreign: true,
        },
        &mut probe_cache,
        &mut budget_cache,
        &mut tree_cache,
        &mut attrs_loader,
        &mut scratch,
    )
    .unwrap();
    let expected = reference_checkout_tree_for_move(
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        Some(&c1),
        &c2,
        &old_working_tree,
        &empty_tree,
    );
    assert_eq!(
        actual, expected,
        "structural diff tree must match reference flat-merge tree identically"
    );

    // Also verify exact parity when reusing a freshly converted target tree for c2.
    let c2_converted = reference_checkout_tree_for_move(
        &f.repo,
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        None,
        &c2,
        &empty_tree,
        &empty_tree,
    );
    let actual_reused = checkout_tree_for_move(
        &f.repo,
        f.repo.store(),
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        CheckoutMove {
            old_commit: Some(&c1),
            new_commit: &c2,
            old_working_tree: &old_working_tree,
            fallback_tree: &c2_converted,
            target_reuse: TargetTreeReuse::FreshInRun,
            new_commit_has_foreign: true,
        },
        &mut probe_cache,
        &mut budget_cache,
        &mut tree_cache,
        &mut attrs_loader,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(
        actual_reused, expected,
        "structural diff with target tree reuse must match reference flat-merge tree identically"
    );

    let actual_flat = flat(&f, &actual);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &actual_flat[b"smudge/doc.txt".as_slice()].target,
        )
        .unwrap(),
        b"line1\r\nline2\r\nline3\r\n"
    );
    assert_eq!(
        actual_flat[b"del_only_dir".as_slice()].kind,
        EntryKind::File
    );
    assert!(actual_flat.contains_key(b"del_file/local.txt".as_slice()));
    assert!(actual_flat.contains_key(b"deleted_dir/survivor.txt".as_slice()));
    assert!(!actual_flat.contains_key(b"deleted_dir/old.txt".as_slice()));
    assert!(!actual_flat.contains_key(b"deleted_in_wc/keep.txt".as_slice()));
    assert_eq!(
        actual_flat[b"foreign_empty".as_slice()],
        Entry {
            kind: EntryKind::Directory,
            target: empty_tree.clone(),
        }
    );
    assert!(actual_flat.contains_key(b"foreign_with_local/local.txt".as_slice()));
    assert_eq!(
        actual_flat[b"foreign_beats_local_file".as_slice()],
        Entry {
            kind: EntryKind::Directory,
            target: empty_tree,
        }
    );
}

#[test]
fn checkout_tree_for_move_falls_back_when_needed_old_subtree_is_pruned() {
    let (f, _env) = start_repo("pruned-old-subtree");
    let root = root(&f);
    fs::create_dir_all(root.join("changed")).unwrap();
    fs::create_dir_all(root.join("unchanged")).unwrap();
    fs::write(root.join("changed/a.txt"), b"v1\n").unwrap();
    fs::write(root.join("unchanged/b.txt"), b"same\n").unwrap();
    git(&root, &["add", "."]);
    let c1_hex = commit_empty(&f, "c1");
    let old_changed_tree_hex = text(&git(&root, &["rev-parse", "HEAD:changed"]));

    fs::write(root.join("changed/a.txt"), b"v2\n").unwrap();
    git(&root, &["add", "changed/a.txt"]);
    let c2_hex = commit_empty(&f, "c2");

    // Remove only the loose Git tree object for c1's `changed/` subtree,
    // leaving c1's commit and root tree intact.
    let shard = &old_changed_tree_hex[..2];
    let rest = &old_changed_tree_hex[2..];
    let loose_path = root.join(".git/objects").join(shard).join(rest);
    assert!(
        loose_path.exists(),
        "expected loose tree object at {loose_path:?}"
    );
    fs::remove_file(&loose_path).unwrap();

    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let fallback_blob = store_file(
        f.repo.store(),
        f.repo.config().hash,
        b"fallback\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let fallback_tree = store(
        f.repo.store(),
        &Tree::new(vec![TreeEntry {
            name: b"fallback.txt".to_vec(),
            kind: EntryKind::File,
            target: fallback_blob,
        }])
        .unwrap(),
    )
    .unwrap();
    let c1_id = parse_git_id(&c1_hex);
    let c2_id = parse_git_id(&c2_hex);
    let mut probe_cache = HashMap::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);

    // Build a non-empty working tree containing `changed/` so the diff needs c1:changed.
    let mut wc_entries = BTreeMap::new();
    wc_entries.insert(
        b"changed/a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: store_file(
                f.repo.store(),
                f.repo.config().hash,
                b"v1\n",
                &ChunkerParams::default(),
            )
            .unwrap(),
        },
    );
    let old_working_tree =
        pqvcs_cli_core::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);

    let result = checkout_tree_for_move(
        &f.repo,
        f.repo.store(),
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        CheckoutMove {
            old_commit: Some(&c1_id),
            new_commit: &c2_id,
            old_working_tree: &old_working_tree,
            fallback_tree: &fallback_tree,
            target_reuse: TargetTreeReuse::Disabled,
            new_commit_has_foreign: true,
        },
        &mut probe_cache,
        &mut budget_cache,
        &mut tree_cache,
        &mut attrs_loader,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(result, fallback_tree);
}

#[test]
fn filter_wc_state_skips_tree_walk_and_save_without_special_records() {
    let f = fixture();
    let target_a = store_file(
        f.repo.store(),
        f.repo.config().hash,
        b"alpha\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let target_b = store_file(
        f.repo.store(),
        f.repo.config().hash,
        b"beta\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let link_target = store_blob(f.repo.store(), b"dest").unwrap();
    let mut entries = BTreeMap::new();
    entries.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: target_a.clone(),
        },
    );
    let tree = pqvcs_cli_core::wc::tree::build_tree(f.repo.store(), &entries).unwrap();
    let wc_state_path = pqvcs_cli_core::wc::state::path(&f.repo);

    // 1. Missing wc-state file: zero flatten_tree calls and file is not created.
    let _ = take_flatten_tree_calls();
    assert!(filter_wc_state(&f.repo, f.repo.store(), &tree)
        .unwrap()
        .is_none());
    assert_eq!(take_flatten_tree_calls(), 0);
    assert!(!wc_state_path.exists());

    // 2. Only Normal + SymlinkAsFile records: zero flatten_tree calls and no save.
    let mut state = WcState::new(10);
    state.records.insert(
        b"a.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(Entry {
                kind: EntryKind::File,
                target: target_a.clone(),
            }),
            size: 6,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"link".to_vec(),
        WcRecord {
            state: PathState::SymlinkAsFile {
                target: link_target,
            },
            size: 4,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();
    let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    fs::OpenOptions::new()
        .write(true)
        .open(&wc_state_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let _ = take_flatten_tree_calls();
    assert!(filter_wc_state(&f.repo, f.repo.store(), &tree)
        .unwrap()
        .is_none());
    assert_eq!(take_flatten_tree_calls(), 0);
    assert_eq!(
        fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
        old_time,
        "wc-state must not be rewritten when no special records exist"
    );

    // 3. Matching special record: uses targeted lookup (zero flatten_tree calls), keeps record,
    //    does NOT rewrite wc-state.
    state.records.insert(
        b"a.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: Entry {
                    kind: EntryKind::File,
                    target: target_a.clone(),
                },
                reason: b"keep".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&wc_state_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let _ = take_flatten_tree_calls();
    assert!(filter_wc_state(&f.repo, f.repo.store(), &tree)
        .unwrap()
        .is_none());
    assert_eq!(take_flatten_tree_calls(), 0);
    assert_eq!(
        fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
        old_time,
        "wc-state must not be rewritten when no special records are removed"
    );

    // 4. Stale Unmaterialized, Pending, and ConflictWritten records are pruned in memory
    //    without touching .ord/wc-state on disk.
    state.records.insert(
        b"stale_unmat".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: Entry {
                    kind: EntryKind::File,
                    target: target_b.clone(),
                },
                reason: b"stale".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"stale_pending".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(Entry {
                    kind: EntryKind::File,
                    target: target_b.clone(),
                }),
                disk: target_a,
                reason: b"pending".to_vec(),
            },
            size: 1,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"stale_conflict".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: target_b,
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&wc_state_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let _ = take_flatten_tree_calls();
    let filtered = filter_wc_state(&f.repo, f.repo.store(), &tree)
        .unwrap()
        .expect("expected filtered WcState when stale special records are pruned");
    assert_eq!(take_flatten_tree_calls(), 0);
    assert!(filtered.records.contains_key(b"a.txt".as_slice()));
    assert!(filtered.records.contains_key(b"link".as_slice()));
    assert!(!filtered.records.contains_key(b"stale_unmat".as_slice()));
    assert!(!filtered.records.contains_key(b"stale_pending".as_slice()));
    assert!(!filtered.records.contains_key(b"stale_conflict".as_slice()));

    assert_eq!(
        fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
        old_time,
        "filter_wc_state must not write .ord/wc-state to disk"
    );
    let on_disk = WcState::load(&f.repo).unwrap();
    assert!(on_disk.records.contains_key(b"stale_unmat".as_slice()));
    assert!(on_disk.records.contains_key(b"stale_pending".as_slice()));
    assert!(on_disk.records.contains_key(b"stale_conflict".as_slice()));
}

#[test]
fn prepare_import_defers_wc_state_save_on_commit_move() {
    let (mut f, _env) = start_repo("defer-wc-state-move");
    let root = root(&f);
    fs::write(root.join("same.txt"), b"same\n").unwrap();
    fs::write(root.join("changed.txt"), b"before\n").unwrap();
    fs::write(root.join("pending.txt"), b"before\n").unwrap();
    fs::write(root.join("conflict.txt"), b"before\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let working = change(&f, &current_view(&f).working_copy);
    let before = flat(&f, &working.tree);
    let disk_before = seed_special_wc_state(&f.repo, &before);

    fs::write(root.join("changed.txt"), b"after\n").unwrap();
    fs::write(root.join("pending.txt"), b"after\n").unwrap();
    fs::write(root.join("conflict.txt"), b"after\n").unwrap();
    git(
        &root,
        &["add", "changed.txt", "pending.txt", "conflict.txt"],
    );
    commit_empty(&f, "move head");

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let state = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();
    let batch = f.repo.store().batch();
    let prepared = prepare_import(
        &f.repo, &batch, &f.idx, &mapping, &git_bin, &cfg, &state, None,
    )
    .unwrap();

    let pending = prepared
        .wc_state
        .expect("commit move should return pruned WcState");
    assert!(pending.records.contains_key(b"same.txt".as_slice()));
    assert!(!pending.records.contains_key(b"changed.txt".as_slice()));
    assert!(!pending.records.contains_key(b"pending.txt".as_slice()));
    assert!(!pending.records.contains_key(b"conflict.txt".as_slice()));

    assert_eq!(
        fs::read(pqvcs_cli_core::wc::state::path(&f.repo)).unwrap(),
        disk_before,
        "prepare_import must not overwrite .ord/wc-state on disk before oplog commit"
    );
}

#[test]
fn prepare_import_defers_wc_state_save_on_unborn_branch() {
    let (mut f, _env) = start_repo("defer-wc-state-unborn");
    let root = root(&f);
    fs::write(root.join("changed.txt"), b"before\n").unwrap();
    fs::write(root.join("pending.txt"), b"before\n").unwrap();
    fs::write(root.join("conflict.txt"), b"before\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let working = change(&f, &current_view(&f).working_copy);
    let before = flat(&f, &working.tree);
    let disk_before = seed_special_wc_state(&f.repo, &before);

    git(&root, &["symbolic-ref", "HEAD", "refs/heads/orphan"]);

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let state = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();
    let batch = f.repo.store().batch();
    let prepared = prepare_import(
        &f.repo, &batch, &f.idx, &mapping, &git_bin, &cfg, &state, None,
    )
    .unwrap();

    let pending = prepared
        .wc_state
        .expect("unborn branch move should return pruned WcState");
    assert!(!pending.records.contains_key(b"changed.txt".as_slice()));
    assert!(!pending.records.contains_key(b"pending.txt".as_slice()));
    assert!(!pending.records.contains_key(b"conflict.txt".as_slice()));

    assert_eq!(
        fs::read(pqvcs_cli_core::wc::state::path(&f.repo)).unwrap(),
        disk_before,
        "prepare_import on unborn branch must not overwrite .ord/wc-state on disk"
    );
}

#[test]
fn import_failure_before_oplog_commit_leaves_wc_state_intact() {
    let (mut f, _env) = start_repo("import-fail-wc-state");
    let root = root(&f);
    fs::write(root.join("same.txt"), b"same\n").unwrap();
    fs::write(root.join("changed.txt"), b"before\n").unwrap();
    fs::write(root.join("pending.txt"), b"before\n").unwrap();
    fs::write(root.join("conflict.txt"), b"before\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let working = change(&f, &current_view(&f).working_copy);
    let before = flat(&f, &working.tree);
    let disk_before = seed_special_wc_state(&f.repo, &before);
    let ops_before = f.idx.ops().len();
    let view_before = f.idx.current_view().unwrap().clone();

    fs::write(root.join("changed.txt"), b"after\n").unwrap();
    fs::write(root.join("pending.txt"), b"after\n").unwrap();
    fs::write(root.join("conflict.txt"), b"after\n").unwrap();
    git(
        &root,
        &["add", "changed.txt", "pending.txt", "conflict.txt"],
    );
    commit_empty(&f, "move head");

    let mut ctx = pqvcs_cli_git::bridge_context::BridgeContext::default();
    let err = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &FailingSigner,
        &mut ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::Io { .. }),
        "expected injected signer error, got {err:?}"
    );
    assert_eq!(f.idx.ops().len(), ops_before);
    assert_eq!(f.idx.current_view().unwrap(), &view_before);
    assert_eq!(
        fs::read(pqvcs_cli_core::wc::state::path(&f.repo)).unwrap(),
        disk_before,
        "failed import before oplog commit must preserve .ord/wc-state on disk"
    );
    assert!(ctx.wc_state().is_none());

    // A subsequent successful import commits GIT_IMPORT, persists the pruned wc-state,
    // and updates BridgeContext to match disk.
    import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
    .unwrap();
    let on_disk = WcState::load(&f.repo).unwrap();
    assert!(on_disk.records.contains_key(b"same.txt".as_slice()));
    assert!(!on_disk.records.contains_key(b"changed.txt".as_slice()));
    assert!(!on_disk.records.contains_key(b"pending.txt".as_slice()));
    assert!(!on_disk.records.contains_key(b"conflict.txt".as_slice()));
    let cached = ctx
        .wc_state()
        .expect("BridgeContext should cache saved WcState after successful import");
    assert!(cached.records.contains_key(b"same.txt".as_slice()));
    assert!(!cached.records.contains_key(b"changed.txt".as_slice()));
    assert!(!cached.records.contains_key(b"pending.txt".as_slice()));
    assert!(!cached.records.contains_key(b"conflict.txt".as_slice()));
}

#[test]
fn filter_wc_state_uses_targeted_lookups_for_special_records() {
    use pqvcs_kernel_test_support::CountingStore;

    let rec = |state: PathState| WcRecord {
        state,
        size: 0,
        mtime_ns: 0,
        fingerprint: None,
    };
    let file_entry = |target: &ObjectId| Entry {
        kind: EntryKind::File,
        target: target.clone(),
    };

    let f = fixture();
    let hash = f.repo.config().hash;
    let target_a = store_file(f.repo.store(), hash, b"alpha\n", &ChunkerParams::default()).unwrap();
    let target_b = store_file(f.repo.store(), hash, b"beta\n", &ChunkerParams::default()).unwrap();
    let conflict_id = store_blob(f.repo.store(), b"conflict-obj").unwrap();
    let link_target = store_blob(f.repo.store(), b"dest").unwrap();

    let mut entries = BTreeMap::new();
    for i in 0..128_usize {
        let leaf = store_file(
            f.repo.store(),
            hash,
            format!("unrelated {i}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        entries.insert(format!("u{i:03}/file.txt").into_bytes(), file_entry(&leaf));
    }
    for path in [
        b"nested/sub/keep_unmat.txt".as_slice(),
        b"nested/sub/keep_pending.txt".as_slice(),
        b"nested/sub/stale_present.txt".as_slice(),
        b"nested/sub/case.txt".as_slice(),
        b"nested/other/stale_unmat.txt".as_slice(),
    ] {
        entries.insert(path.to_vec(), file_entry(&target_a));
    }
    entries.insert(
        b"nested/sub/keep_conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    let tree = pqvcs_cli_core::wc::tree::build_tree(f.repo.store(), &entries).unwrap();

    let mut state = WcState::new(10);
    state.set_base_tree(Some(tree.clone()), 1);
    // Ordinary records remain untouched.
    state.records.insert(
        b"u000/file.txt".to_vec(),
        rec(PathState::Normal(file_entry(&target_b))),
    );
    state.records.insert(
        b"link".to_vec(),
        rec(PathState::SymlinkAsFile {
            target: link_target,
        }),
    );
    // Matching special records (kept).
    state.records.insert(
        b"nested/sub/keep_unmat.txt".to_vec(),
        rec(PathState::Unmaterialized {
            entry: file_entry(&target_a),
            reason: b"keep".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/sub/keep_pending.txt".to_vec(),
        rec(PathState::Pending {
            wanted: Some(file_entry(&target_a)),
            disk: target_b.clone(),
            reason: b"pending".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/sub/absent_pending.txt".to_vec(),
        rec(PathState::Pending {
            wanted: None,
            disk: target_b.clone(),
            reason: b"pending-remove".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/sub/keep_conflict.txt".to_vec(),
        rec(PathState::ConflictWritten {
            conflict: conflict_id.clone(),
            written: None,
        }),
    );
    // Stale special records (pruned), including case mismatch and empty path key.
    state.records.insert(
        b"nested/other/stale_unmat.txt".to_vec(),
        rec(PathState::Unmaterialized {
            entry: file_entry(&target_b),
            reason: b"stale".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/other/missing_pending.txt".to_vec(),
        rec(PathState::Pending {
            wanted: Some(file_entry(&target_b)),
            disk: target_a.clone(),
            reason: b"stale-pending".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/sub/stale_present.txt".to_vec(),
        rec(PathState::Pending {
            wanted: None,
            disk: target_b,
            reason: b"now-present".to_vec(),
        }),
    );
    state.records.insert(
        b"nested/other/stale_conflict.txt".to_vec(),
        rec(PathState::ConflictWritten {
            conflict: conflict_id,
            written: None,
        }),
    );
    state.records.insert(
        b"nested/sub/CASE.TXT".to_vec(),
        rec(PathState::Unmaterialized {
            entry: file_entry(&target_a),
            reason: b"case-mismatch".to_vec(),
        }),
    );
    state.save(&f.repo).unwrap();

    let counting = CountingStore::new(f.repo.store());
    let _ = take_flatten_tree_calls();
    let filtered = filter_wc_state(&f.repo, &counting, &tree)
        .unwrap()
        .expect("expected stale special records to be pruned");
    assert_eq!(take_flatten_tree_calls(), 0);
    // Only root, nested, nested/sub, and nested/other trees should be read (4 unique trees),
    // never any of the 128 unrelated directories.
    assert_eq!(
        counting.get_ids().len(),
        4,
        "expected only 4 unique tree reads (root, nested, nested/sub, nested/other)"
    );
    assert!(filtered.base_tree.is_none());

    for kept in [
        b"u000/file.txt".as_slice(),
        b"link".as_slice(),
        b"nested/sub/keep_unmat.txt".as_slice(),
        b"nested/sub/keep_pending.txt".as_slice(),
        b"nested/sub/absent_pending.txt".as_slice(),
        b"nested/sub/keep_conflict.txt".as_slice(),
    ] {
        assert!(
            filtered.records.contains_key(kept),
            "expected {kept:?} kept"
        );
    }
    for pruned in [
        b"nested/other/stale_unmat.txt".as_slice(),
        b"nested/other/missing_pending.txt".as_slice(),
        b"nested/sub/stale_present.txt".as_slice(),
        b"nested/other/stale_conflict.txt".as_slice(),
        b"nested/sub/CASE.TXT".as_slice(),
    ] {
        assert!(
            !filtered.records.contains_key(pruned),
            "expected {pruned:?} pruned"
        );
    }
}
