use super::*;

#[test]
fn resolve_mark_resolved_rejects_hfs_repository_aliases_in_conflict_dir() {
    let aliases: &[&str] = &[
        ".g\u{200c}it",
        ".o\u{feff}rd",
        ".g\u{200c}\u{0131}t",
        #[cfg(unix)]
        ".\x01git",
        #[cfg(unix)]
        ".\x08ord",
        #[cfg(unix)]
        ".\x7fgit",
        #[cfg(unix)]
        ".\x01g\u{0131}t",
    ];

    for (i, alias) in aliases.iter().copied().enumerate() {
        let (work, _keys, _env, ctx) = setup_repo_with_conflicts(&format!("hfs-alias-{i}"), vec![]);
        let repo = Repo::open(&work.path, LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(_keys.path.clone());
        let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

        let id_a = store_bytes(&repo, b"side-a\n");
        let id_b = store_bytes(&repo, b"side-b\n");
        let mut cur_entries = BTreeMap::new();
        cur_entries.insert(
            b"ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: id_a,
            },
        );
        let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();
        let mut oth_entries = BTreeMap::new();
        oth_entries.insert(
            b"ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: id_b,
            },
        );
        let oth_tree = build_tree(repo.store(), &oth_entries).unwrap();

        let conflict = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::Directory, cur_tree),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::Directory, oth_tree),
        };
        let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flat.insert(
            b"dir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
        let tree = build_tree(repo.store(), &flat).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree,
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
        drop(repo);

        // Place an HFS+ repository alias inside the conflicted directory on disk.
        let alias_dir = work.path.join("dir").join("sub").join(alias);
        fs::create_dir_all(&alias_dir).unwrap();
        fs::write(alias_dir.join("payload"), b"malicious").unwrap();
        fs::write(work.path.join("dir/ok.txt"), b"resolved\n").unwrap();

        let args = ResolveArgs {
            revision: None,
            list: false,
            show: false,
            extract: None,
            side: None,
            take: None,
            hunk: None,
            mark_resolved: true,
            allow_markers: false,
            tool: None,
            cache_list: false,
            cache_clear: false,
            cache_export: None,
            cache_import: None,
            cache_keys: Vec::new(),
            overwrite: false,
            all: false,
            force: false,
            dry_run: false,
            paths: vec![PathBuf::from("dir")],
        };
        let err = resolve(&args, &ctx).expect_err(&format!(
            "expected ord resolve --mark-resolved to reject alias {alias:?}"
        ));
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::InvalidParams(msg))
                    if msg.contains("repository directory alias")
            ),
            "unexpected error for {alias:?}: {err:?}"
        );

        // Verify the conflict was not resolved or committed with the alias entry.
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let wc = load_working_copy(&repo, &idx).unwrap();
        let mut cache = TreeCache::new(repo.store());
        assert_eq!(
            cache
                .entry_at(&wc.change.tree, b"dir")
                .unwrap()
                .map(|e| e.kind),
            Some(EntryKind::Conflict),
            "conflict should remain unresolved after rejecting {alias:?}"
        );
        assert!(
            !cache.has_descendant(&wc.change.tree, b"dir").unwrap(),
            "no child entries under dir/ should have been committed for {alias:?}"
        );
    }
}

#[test]
fn resolve_extract_rejects_hfs_repository_aliases_without_writing_dest() {
    let aliases: &[&str] = &[
        ".g\u{200c}it",
        ".o\u{feff}rd",
        ".g\u{200c}\u{0131}t",
        ".\x01git",
        ".\x08ord",
        ".\x7fgit",
    ];

    for (i, alias) in aliases.iter().copied().enumerate() {
        let (work, _keys, _env, ctx) =
            setup_repo_with_conflicts(&format!("extract-hfs-alias-{i}"), vec![]);
        let repo = Repo::open(&work.path, LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(_keys.path.clone());
        let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

        let ok_id = store_bytes(&repo, b"safe-content\n");
        let bad_id = store_bytes(&repo, b"malicious\n");
        let mut cur_entries = BTreeMap::new();
        // Alphabetically earlier valid entry must not be written when a later entry is unsafe.
        cur_entries.insert(
            b"aaa/ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ok_id.clone(),
            },
        );
        cur_entries.insert(
            format!("zzz/{alias}/payload").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: bad_id,
            },
        );
        let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();

        let mut oth_entries = BTreeMap::new();
        oth_entries.insert(
            b"aaa/ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ok_id,
            },
        );
        let oth_tree = build_tree(repo.store(), &oth_entries).unwrap();

        let conflict = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::Directory, cur_tree),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::Directory, oth_tree),
        };
        let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flat.insert(
            b"dir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: cid,
            },
        );
        let tree = build_tree(repo.store(), &flat).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree,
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
        drop(repo);

        let dest = work.path.join(format!("extracted-{i}"));
        let args = ResolveArgs {
            revision: None,
            list: false,
            show: false,
            extract: Some(dest.clone()),
            side: Some(ConflictSideArg::Current),
            take: None,
            hunk: None,
            mark_resolved: false,
            allow_markers: false,
            tool: None,
            cache_list: false,
            cache_clear: false,
            cache_export: None,
            cache_import: None,
            cache_keys: Vec::new(),
            overwrite: false,
            all: false,
            force: false,
            dry_run: false,
            paths: vec![PathBuf::from("dir")],
        };
        let err = resolve(&args, &ctx).expect_err(&format!(
            "expected ord resolve --extract to reject alias {alias:?}"
        ));
        let msg = err.to_string();
        assert!(
            matches!(err, CliError::Resolve(_))
                && msg.contains("repository directory alias")
                && msg.contains(&escape(alias.as_bytes())),
            "unexpected error for {alias:?}: {msg}"
        );
        assert!(
            !msg.bytes().any(|b| b < 0x20 || b == 0x7f),
            "error message leaked raw control characters for {alias:?}: {msg:?}"
        );
        assert!(
            !dest.exists(),
            "destination directory should not have been created for {alias:?}"
        );
    }
}

#[test]
fn extract_tree_windows_platform_rejects_reserved_and_ads_without_writing_dest() {
    let bad_names: &[(&str, &str)] = &[
        ("CON", "reserved name"),
        ("NUL", "reserved name"),
        ("COM1", "reserved name"),
        ("readme.txt:$DATA", "bad character"),
        ("file:stream", "bad character"),
    ];

    let (dir, repo) = temp_repo("extract-win-names");
    let ok_id = store_bytes(&repo, b"safe\n");
    let bad_id = store_bytes(&repo, b"unsafe\n");

    for (i, &(bad_name, expected_reason)) in bad_names.iter().enumerate() {
        let mut entries = BTreeMap::new();
        entries.insert(
            b"aaa/ok.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ok_id.clone(),
            },
        );
        entries.insert(
            format!("zzz/{bad_name}").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: bad_id.clone(),
            },
        );
        let tree_id = build_tree(repo.store(), &entries).unwrap();
        let tree = Tree::decode(&repo.store().get(&tree_id).unwrap()).unwrap();

        let dest = dir.join(format!("out-win-{i}"));
        let err = extract_tree_for_platform(
            repo.store(),
            &tree,
            &dest,
            Some(&dir),
            DiskPathPlatform::Windows,
        )
        .expect_err(&format!(
            "expected Windows extraction to reject {bad_name:?}"
        ));
        let msg = err.to_string();
        assert!(
            matches!(err, CliError::Resolve(_))
                && msg.contains(expected_reason)
                && msg.contains(&escape(bad_name.as_bytes())),
            "unexpected error for {bad_name:?}: {msg}"
        );
        assert!(
            !dest.exists(),
            "destination should not exist after rejecting {bad_name:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn disk_path_for_platform_enforces_hfs_windows_and_macos_rules() {
    let root = Path::new("/tmp/ord-disk-path-test");

    // HFS+ aliases are rejected on every platform.
    for platform in [
        DiskPathPlatform::Unix,
        DiskPathPlatform::MacOs,
        DiskPathPlatform::Windows,
    ] {
        for alias in [
            ".g\u{200c}it".as_bytes(),
            ".o\u{feff}rd".as_bytes(),
            ".g\u{200c}\u{0131}t".as_bytes(),
            b".\x01git".as_slice(),
            b".git".as_slice(),
            b".ord".as_slice(),
            b".git:$DATA".as_slice(),
            b"..".as_slice(),
        ] {
            let mut rel = b"sub/".to_vec();
            rel.extend_from_slice(alias);
            let err = disk_path_for_platform(root, &rel, platform).expect_err(&format!(
                "expected {platform:?} to reject {:?}",
                escape(alias)
            ));
            let msg = err.to_string();
            assert!(
                !msg.bytes().any(|b| b < 0x20 || b == 0x7f),
                "error leaked raw control bytes: {msg:?}"
            );
        }
    }

    // Windows reserved names and ADS are rejected on Windows, but allowed on Linux/Unix.
    for name in [
        b"CON".as_slice(),
        b"NUL",
        b"COM1",
        b"readme.txt:$DATA",
        b"file:stream",
        b"notes:v1.txt",
    ] {
        assert!(
            disk_path_for_platform(root, name, DiskPathPlatform::Windows).is_err(),
            "Windows should reject {:?}",
            escape(name)
        );
        assert!(
            disk_path_for_platform(root, name, DiskPathPlatform::Unix).is_ok(),
            "Unix should allow {:?}",
            escape(name)
        );
    }

    // Non-UTF-8 components are rejected on macOS and Windows, but allowed on non-macOS Unix.
    let non_utf8 = b"dir/bad-\xff-name.txt";
    assert!(disk_path_for_platform(root, non_utf8, DiskPathPlatform::MacOs).is_err());
    assert!(disk_path_for_platform(root, non_utf8, DiskPathPlatform::Windows).is_err());
    #[cfg(unix)]
    assert!(disk_path_for_platform(root, non_utf8, DiskPathPlatform::Unix).is_ok());
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn resolve_extract_allows_valid_posix_filename_on_linux() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("extract-posix-colon", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(_keys.path.clone());
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();

    let id_a = store_bytes(&repo, b"posix-a\n");
    let id_b = store_bytes(&repo, b"posix-b\n");
    let mut cur_entries = BTreeMap::new();
    cur_entries.insert(
        b"notes:v1.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: id_a,
        },
    );
    let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();

    let mut oth_entries = BTreeMap::new();
    oth_entries.insert(
        b"notes:v1.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: id_b,
        },
    );
    let oth_tree = build_tree(repo.store(), &oth_entries).unwrap();

    let conflict = Conflict {
        origin: ConflictOrigin::Merge,
        current: ConflictSide::entry(EntryKind::Directory, cur_tree),
        base: ConflictSide::absent(),
        other: ConflictSide::entry(EntryKind::Directory, oth_tree),
    };
    let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"dir".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
        },
    );
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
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
    drop(repo);

    let dest = work.path.join("extracted-posix");
    let args = ResolveArgs {
        revision: None,
        list: false,
        show: false,
        extract: Some(dest.clone()),
        side: Some(ConflictSideArg::Current),
        take: None,
        hunk: None,
        mark_resolved: false,
        allow_markers: false,
        tool: None,
        cache_list: false,
        cache_clear: false,
        cache_export: None,
        cache_import: None,
        cache_keys: Vec::new(),
        overwrite: false,
        all: false,
        force: false,
        dry_run: false,
        paths: vec![PathBuf::from("dir")],
    };
    resolve(&args, &ctx).unwrap();
    assert_eq!(fs::read(dest.join("notes:v1.txt")).unwrap(), b"posix-a\n");
}

#[test]
fn resolve_helpers_reject_hfs_alias_paths_via_disk_path() {
    let (dir, repo) = temp_repo("tool-helper-hfs");
    let id_a = store_bytes(&repo, b"side-a\n");
    let id_b = store_bytes(&repo, b"side-b\n");
    // Ambiguous file/executable conflict forces resolve_tool_entry_kind to consult disk_path on Unix.
    let conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::File, id_a),
            side(EntryKind::Executable, id_b),
        ],
        origin: ConflictOrigin::Merge,
    };

    let alias_path = "sub/.g\u{200c}it/file".as_bytes();

    #[cfg(unix)]
    {
        let err = resolve_tool_entry_kind(&repo, true, alias_path, &conflict)
            .expect_err("resolve_tool_entry_kind should reject HFS+ alias path");
        assert!(
            matches!(err, CliError::Resolve(msg) if msg.contains("repository directory alias"))
        );
    }

    let err = is_conflict_modified_on_disk(&repo, &WcState::default(), alias_path, &conflict)
        .expect_err("is_conflict_modified_on_disk should reject HFS+ alias path");
    assert!(matches!(err, CliError::Resolve(msg) if msg.contains("repository directory alias")));

    let err = check_disk_markers(&repo, alias_path)
        .expect_err("check_disk_markers should reject HFS+ alias path");
    assert!(matches!(err, CliError::Resolve(msg) if msg.contains("repository directory alias")));

    let _ = fs::remove_dir_all(&dir);
}
