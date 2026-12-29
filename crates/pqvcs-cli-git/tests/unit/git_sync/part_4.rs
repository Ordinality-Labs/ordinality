use super::{
    build_nested_tree, config, empty_marker, ensure_rescue, fs, git_with_stdin, git_write_tree,
    load, read_nested_tree_file, recorded_rescue_base, rescue_operations, rescued_file, store,
    Change, Git, GitId, GitSyncRecord, HeadState, ObjectFormat, Scratch, TestDirSpec, TestFileSpec,
    Tree,
};

#[test]
fn rescue_reuses_unchanged_parent_subtrees_with_minimal_cat_file_reads() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    // Build an 8-directory, 40-file repository and export it as an Origin::Exported commit.
    let mut dir_names = Vec::new();
    for d in 0..8 {
        dir_names.push(format!("dir{d}"));
    }
    let file_specs: Vec<(String, Vec<u8>)> = (0..5)
        .map(|f| {
            (
                format!("file{f}.txt"),
                format!("initial content {f}\n").into_bytes(),
            )
        })
        .collect();
    let dir_refs: Vec<(&str, Vec<TestFileSpec<'_>>)> = dir_names
        .iter()
        .map(|d| {
            let files: Vec<TestFileSpec<'_>> = file_specs
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                .collect();
            (d.as_str(), files)
        })
        .collect();
    let dir_slices: Vec<TestDirSpec<'_>> = dir_refs
        .iter()
        .map(|(d, files)| (*d, files.as_slice()))
        .collect();

    for (d, files) in &dir_slices {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, &dir_slices);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Stage a single-file edit in dir0/file0.txt while leaving dir1..dir7 untouched.
    fs::write(root.join("dir0/file0.txt"), b"staged single-file edit\n").unwrap();
    scratch.git(&["add", "dir0/file0.txt"]);
    let staged_tree = git_write_tree(&scratch);

    // Save a different change so export triggers staged index rescue.
    scratch.save_empty(20);
    let _ = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    scratch.export().unwrap();
    let (tree_reads, blob_reads) = pqvcs_cli_git::git::objects::take_cat_file_read_counts();

    // Only root (staged + base) and dir0 (staged + base) should be read over CatFile,
    // and only the single modified blob dir0/file0.txt should be read.
    assert!(
        tree_reads <= 4,
        "expected at most 4 CatFile tree reads for single-file rescue across 8 dirs, got {tree_reads}"
    );
    assert_eq!(
        blob_reads, 1,
        "expected exactly 1 CatFile blob read for single-file rescue, got {blob_reads}"
    );

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1);
    let rescued_change: Change = load(&scratch.fixture.repo, &rescues[0]).unwrap();
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &rescued_change.tree,
            &[b"dir0", b"file0.txt"]
        ),
        b"staged single-file edit\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &rescued_change.tree,
            &[b"dir7", b"file4.txt"]
        ),
        b"initial content 4\n"
    );

    // Compare against a full unbased rescue of the same staged_tree: the resulting
    // Ordinality Tree ObjectId must be byte-for-byte identical.
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut full_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut full_marker,
    )
    .unwrap();
    let full_rev = full_marker.rescue.expect("unbased rescue").revision;
    let full_change: Change = load(&scratch.fixture.repo, &full_rev).unwrap();
    assert_eq!(
        rescued_change.tree, full_change.tree,
        "reused-subtree rescue must produce the exact same Tree as full unbased rescue"
    );
}

#[test]
fn rescue_handles_gitattributes_edits_in_root_and_nested_directories() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.git(&["config", "core.autocrlf", "false"]);

    let dirs: &[TestDirSpec<'_>] = &[
        (
            "dir_a",
            &[("a.txt", b"alpha\nline2\n"), ("keep.bin", b"raw\nbytes\n")],
        ),
        ("dir_b", &[("b.txt", b"beta\nline2\n")]),
    ];
    for (d, files) in dirs {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, dirs);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Case 1: nested dir_a/.gitattributes edit should re-smudge dir_a/a.txt to CRLF
    // while reusing dir_a/keep.bin and the untouched sibling dir_b.
    fs::write(root.join("dir_a/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    scratch.git(&["add", "dir_a/.gitattributes"]);
    let nested_staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let head_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let head_commit_id = GitId::new(ObjectFormat::Sha1, &hex::decode(head_hex).unwrap()).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let base_pair = recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &head_commit_id,
    )
    .unwrap()
    .expect("exported HEAD should provide a rescue base");

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut nested_marker = empty_marker(sync_id.clone());
    let _ = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &nested_staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut nested_marker,
    )
    .unwrap();
    let (nested_tree_reads, nested_blob_reads) =
        pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    assert!(
        nested_tree_reads <= 4,
        "dir_b should be pruned on nested .gitattributes edit, got {nested_tree_reads} tree reads"
    );
    // Only dir_a/.gitattributes (probed + converted) and dir_a/a.txt should be read;
    // dir_a/keep.bin and dir_b/b.txt are reused without reading blobs.
    assert!(
        nested_blob_reads <= 3,
        "unaffected files should be reused on nested .gitattributes edit, got {nested_blob_reads} blob reads"
    );
    let nested_rev = nested_marker.rescue.expect("nested rescue").revision;
    let nested_change: Change = load(&scratch.fixture.repo, &nested_rev).unwrap();
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &nested_change.tree,
            &[b"dir_a", b"a.txt"]
        ),
        b"alpha\r\nline2\r\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &nested_change.tree,
            &[b"dir_b", b"b.txt"]
        ),
        b"beta\nline2\n"
    );

    // Case 2: root .gitattributes edit should re-smudge both dir_a/a.txt and dir_b/b.txt.
    scratch.git(&["rm", "-qf", "dir_a/.gitattributes"]);
    fs::write(root.join(".gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    scratch.git(&["add", ".gitattributes"]);
    let root_staged_tree = git_write_tree(&scratch);

    let mut root_marker = empty_marker(sync_id.clone());
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &root_staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut root_marker,
    )
    .unwrap();
    let root_rev = root_marker.rescue.expect("root attrs rescue").revision;
    let root_change: Change = load(&scratch.fixture.repo, &root_rev).unwrap();

    let mut unbased_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &root_staged_tree,
        None,
        &mut unbased_marker,
    )
    .unwrap();
    let unbased_rev = unbased_marker.rescue.expect("unbased root rescue").revision;
    let unbased_change: Change = load(&scratch.fixture.repo, &unbased_rev).unwrap();
    assert_eq!(root_change.tree, unbased_change.tree);
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &root_change.tree,
            &[b"dir_a", b"a.txt"]
        ),
        b"alpha\r\nline2\r\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &root_change.tree,
            &[b"dir_b", b"b.txt"]
        ),
        b"beta\r\nline2\r\n"
    );
}

#[test]
fn rescue_falls_back_to_unpruned_probe_for_delegated_filter_attributes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    let dirs: &[TestDirSpec<'_>] = &[
        (
            "sub",
            &[(".gitattributes", b"*.txt ident\n"), ("id.txt", b"$Id$\n")],
        ),
        ("other", &[("x.txt", b"before\n")]),
    ];
    for (d, files) in dirs {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, dirs);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Stage a change only in other/x.txt so sub/ is unchanged and initially pruned;
    // parent_attrs has `ident` (delegated), which must trigger the unpruned probe fallback.
    fs::write(root.join("other/x.txt"), b"after\n").unwrap();
    scratch.git(&["add", "other/x.txt"]);
    let staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let head_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let head_commit_id = GitId::new(ObjectFormat::Sha1, &hex::decode(head_hex).unwrap()).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let base_pair = recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &head_commit_id,
    )
    .unwrap()
    .expect("exported HEAD should provide a rescue base");

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut based_marker = empty_marker(sync_id.clone());
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut based_marker,
    )
    .unwrap();
    let based_rev = based_marker
        .rescue
        .expect("based delegated rescue")
        .revision;
    let based_change: Change = load(&scratch.fixture.repo, &based_rev).unwrap();

    let mut unbased_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut unbased_marker,
    )
    .unwrap();
    let unbased_rev = unbased_marker
        .rescue
        .expect("unbased delegated rescue")
        .revision;
    let unbased_change: Change = load(&scratch.fixture.repo, &unbased_rev).unwrap();

    assert_eq!(based_change.tree, unbased_change.tree);
    let expanded = read_nested_tree_file(
        &scratch.fixture.repo,
        &based_change.tree,
        &[b"sub", b"id.txt"],
    );
    let expanded_str = String::from_utf8(expanded).unwrap();
    assert!(
        expanded_str.starts_with("$Id: ") && expanded_str.ends_with(" $\n"),
        "expected delegated ident expansion in rescued tree, got: {expanded_str:?}"
    );
}

#[test]
fn rescue_disables_base_reuse_for_observed_or_foreign_commits_and_skips_hfs_attr_dirs() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();

    // 1. Replacement refs (allow_recorded == false) disable base reuse.
    let exported_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let exported_id = GitId::new(ObjectFormat::Sha1, &hex::decode(exported_hex).unwrap()).unwrap();
    let mapping =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &exported_id
    )
    .unwrap()
    .is_some());
    assert!(
        recorded_rescue_base(
            &scratch.fixture.repo,
            &mapping,
            &empty_sync,
            false,
            &exported_id
        )
        .unwrap()
        .is_none(),
        "replacement refs must disable base reuse"
    );

    // 2. Origin::Observed commits disable base reuse (to avoid skipping HFS-alias warnings).
    scratch.git(&["commit", "--allow-empty", "-qm", "observed git commit"]);
    let observed_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let observed_id = GitId::new(ObjectFormat::Sha1, &hex::decode(observed_hex).unwrap()).unwrap();
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let mapping_after =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(
        recorded_rescue_base(
            &scratch.fixture.repo,
            &mapping_after,
            &empty_sync,
            true,
            &observed_id,
        )
        .unwrap()
        .is_none(),
        "Origin::Observed commit must disable rescue base reuse"
    );

    // 3. Staged HFS-alias directory containing a .gitattributes file is skipped by probe and importer.
    let attr_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"* text eol=crlf\n",
    ))
    .unwrap()
    .trim()
    .to_owned();
    let file_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"normal\n",
    ))
    .unwrap()
    .trim()
    .to_owned();
    let hfs_dir_tree = String::from_utf8(git_with_stdin(
        &root,
        &["mktree"],
        format!("100644 blob {attr_blob}\t.gitattributes\n").as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let staged_hex = String::from_utf8(git_with_stdin(
        &root,
        &["mktree"],
        format!("040000 tree {hfs_dir_tree}\t.git\u{200c}\n100644 blob {file_blob}\tok.txt\n")
            .as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let staged_tree = GitId::new(ObjectFormat::Sha1, &hex::decode(staged_hex).unwrap()).unwrap();

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();
    let rescued_rev = marker.rescue.expect("hfs rescue").revision;
    let rescued_change: Change = load(&scratch.fixture.repo, &rescued_rev).unwrap();
    let rescued_tree: Tree = load(&scratch.fixture.repo, &rescued_change.tree).unwrap();
    assert!(rescued_tree.get(".git\u{200c}".as_bytes()).is_none());
    assert_eq!(
        rescued_file(&scratch, &rescued_rev, b"ok.txt"),
        b"normal\n",
        ".gitattributes inside skipped HFS-alias directory must not affect normal files"
    );
}

#[test]
fn rescue_unborn_and_unmapped_fallback_reads_each_git_tree_at_most_once() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    // Unborn repository with 5 subdirectories (1 root + 5 subdirs = 6 Git trees).
    for d in 0..5 {
        let dir = root.join(format!("d{d}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.txt"), format!("unborn {d}\n")).unwrap();
        scratch.git(&["add", &format!("d{d}/f.txt")]);
    }
    let staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();

    // Unmapped commit ID returns None from recorded_rescue_base.
    let unmapped = GitId::new(ObjectFormat::Sha1, &[0xAB; 20]).unwrap();
    let mapping =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &unmapped
    )
    .unwrap()
    .is_none());

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut marker = empty_marker(sync_id);
    let _ = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();
    let (tree_reads, blob_reads) = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    assert_eq!(
        tree_reads, 6,
        "fallback rescue with ParsedGitTreeCache must read each of the 6 Git trees once, got {tree_reads}"
    );
    assert_eq!(blob_reads, 5);
}
