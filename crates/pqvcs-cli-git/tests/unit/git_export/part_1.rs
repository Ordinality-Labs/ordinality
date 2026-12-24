use super::*;

#[test]
fn writes_parent_first_with_git_modes_and_reuses_unchanged_directory() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let raw = blob(repo, b"raw\r\n");
    let attrs = blob(repo, b"regular text\nexecutable text\n");
    let subdir = tree(repo, vec![entry(b"raw", EntryKind::File, raw)]);
    let parent_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs.clone()),
            entry(b"dir", EntryKind::Directory, subdir.clone()),
        ],
    );
    let parent = scratch.revision(1, &parent_tree, &[]);
    let second_parent = scratch.revision(2, &parent_tree, &[]);
    let conflict = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\r\n")),
            base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
            other: ConflictSide::absent(),
        },
    )
    .unwrap();
    let link = GitId::new(FORMAT, &[7; 20]).unwrap();
    let module = store(repo, &GitLink { id: link.clone() }).unwrap();
    let tip_tree = tree(
        repo,
        vec![
            entry(b"dir", EntryKind::Directory, subdir),
            entry(b".gitattributes", EntryKind::File, attrs),
            entry(b"regular", EntryKind::File, blob(repo, b"one\r\ntwo\r\n")),
            entry(
                b"executable",
                EntryKind::Executable,
                blob(repo, b"#!script\r\n"),
            ),
            entry(b"link", EntryKind::Symlink, blob(repo, b"regular")),
            entry(b"conflicted", EntryKind::Conflict, conflict),
            entry(b"module", EntryKind::Submodule, module),
        ],
    );
    let tip = scratch.revision(3, &tip_tree, &[parent.clone(), second_parent.clone()]);
    scratch.save(&tip, &[(b"main", &tip)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert!(report.observed.refs.is_empty());
    assert_eq!(report.observed.head, HeadState::Unborn(MAIN_REF.to_vec()));
    assert_eq!(report.head, Some(HeadState::Attached(MAIN_REF.to_vec())));
    assert!(!scratch.git.git_dir().join("index").exists());
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert!(scratch.git(&["for-each-ref"]).is_empty());
    assert_eq!(
        report
            .commits
            .iter()
            .map(|item| &item.revision)
            .collect::<Vec<_>>(),
        vec![&parent, &second_parent, &tip]
    );
    let parent_record = scratch.record_of(&report.commits[0]);
    let parent_body = parse_commit_body(FORMAT, &parent_record.body).unwrap();
    let tip_record = scratch.record_of(&report.commits[2]);
    let body = parse_commit_body(FORMAT, &tip_record.body).unwrap();
    assert_eq!(tip_record.origin, Origin::Exported);
    assert_eq!(
        body.parents,
        vec![report.commits[0].git.clone(), report.commits[1].git.clone()]
    );
    assert_eq!(
        body.author,
        b"Export Test <export@ord.invalid> 1700000000 +0000"
    );
    assert_eq!(body.committer, body.author);
    assert_eq!(body.ord_change, Some(ChangeId([3; 16])));
    assert_eq!(body.message, b"revision 3\n");
    let expected = [
        (b"regular".as_slice(), 0o100644, b"one\ntwo\n".as_slice()),
        (b"executable", 0o100755, b"#!script\n"),
        (b"link", 0o120000, b"regular"),
        (b"conflicted", 0o100644, b"<<<<<<< current\nmine\r\n||||||| after agent run\nbase\n=======\n>>>>>>> before agent run\n"),
    ];
    let entries = scratch.tree_of(&body.tree);
    for (name, mode, bytes) in expected {
        let entry = get(&entries, name);
        assert_eq!(entry.mode, mode);
        assert_eq!(scratch.raw("blob", &entry.id), bytes);
    }
    let directory = get(&entries, b"dir");
    assert_eq!(directory.mode, 0o040000);
    assert_eq!(
        directory.id,
        get(&scratch.tree_of(&parent_body.tree), b"dir").id
    );
    let nested = scratch.tree_of(&directory.id);
    assert_eq!(scratch.raw("blob", &get(&nested, b"raw").id), b"raw\r\n");
    let module = get(&entries, b"module");
    assert_eq!((module.mode, &module.id), (0o160000, &link));
    assert_eq!(scratch.raw("commit", &tip_record.id), tip_record.body);
    let all = scratch.git(&[
        "cat-file",
        "--batch-all-objects",
        "--batch-check=%(objectname)",
    ]);
    for id in std::str::from_utf8(&all).unwrap().lines() {
        scratch.git(&["cat-file", "-p", id]);
    }
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&tip_record.id)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());
}

#[test]
fn restores_a_pruned_commit_then_rewrites_it_when_clean_changes_the_tree() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let root = tree(
        repo,
        vec![entry(b"file", EntryKind::File, blob(repo, b"raw\r\n"))],
    );
    let tip = scratch.revision(1, &root, &[]);
    let view = scratch.save(&tip, &[(b"main", &tip)]);
    let first = scratch.plan();
    scratch.remember_export(&view, &first);
    let old = scratch.record_of(&first.commits[0]);
    let parsed = parse_commit_body(FORMAT, &old.body).unwrap();
    let empty = scratch.plan();
    assert!(empty.commits.is_empty() && empty.updates.is_empty() && empty.warnings.is_empty());
    assert!(empty.head.is_none());

    scratch.remove_object(&old.id);
    scratch.remove_object(&get(&scratch.tree_of(&parsed.tree), b"file").id);
    scratch.remove_object(&parsed.tree);
    let restored = scratch.plan();
    assert_eq!(restored.commits.len(), 1);
    assert_eq!(restored.commits[0].revision, tip);
    assert_eq!(scratch.record_of(&restored.commits[0]), old);
    assert_eq!(scratch.raw("commit", &old.id), old.body);
    assert!(restored.updates.is_empty() && restored.head.is_none());
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());

    scratch.remove_object(&old.id);
    scratch.git(&["config", "core.autocrlf", "true"]);
    scratch.git(&["config", "user.name", "Not the original author"]);
    let rebuilt = scratch.plan();
    assert_eq!(rebuilt.commits.len(), 1);
    let new = scratch.record_of(&rebuilt.commits[0]);
    assert_ne!(new.id, old.id);
    let new_body = parse_commit_body(FORMAT, &new.body).unwrap();
    assert_eq!(new_body.author, parsed.author);
    assert_eq!(new_body.committer, parsed.committer);
    assert_eq!(new_body.ord_change, parsed.ord_change);
    assert_eq!(new_body.message, parsed.message);
    assert_eq!(
        scratch.raw("blob", &get(&scratch.tree_of(&new_body.tree), b"file").id),
        b"raw\n"
    );
    assert_eq!(rebuilt.updates[0].old.as_ref(), Some(&old.id));
    assert_eq!(rebuilt.updates[0].new.as_ref(), Some(&new.id));
}

#[test]
fn foreign_entries_survive_until_shadowed_and_missing_ones_block_dependent_refs() {
    let mut scratch = Scratch::new();
    let old_wc = init_view(&scratch);
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let parent = scratch.revision(1, &empty, &[]);
    let writer = scratch.writer();
    let payload = writer
        .write(GitObjectType::Blob, b"hidden content\n")
        .unwrap();
    let dir = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100644,
                name: b"keep".to_vec(),
                id: payload.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    let root = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o040000,
                name: b"foreign".to_vec(),
                id: dir.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    writer.flush().unwrap();
    let foreign = ForeignEntry {
        path: b"foreign/keep".to_vec(),
        mode: 0o100644,
        id: payload.clone(),
    };
    observe(
        &mut scratch,
        &old_wc,
        &parent,
        root,
        vec![],
        vec![foreign.clone()],
    );
    let tip = scratch.revision(2, &empty, std::slice::from_ref(&parent));
    let repo = &scratch.fixture.repo;
    let replacement = tree(
        repo,
        vec![entry(
            b"foreign",
            EntryKind::File,
            blob(repo, b"replacement"),
        )],
    );
    let child = scratch.revision(3, &replacement, std::slice::from_ref(&tip));
    let independent = scratch.revision(4, &empty, &[]);
    scratch.save(
        &child,
        &[(b"main", &child), (b"parked:other/topic:2", &independent)],
    );
    let report = scratch.plan();
    assert_eq!(report.commits.len(), 3);
    let inherited = scratch.record_of(&report.commits[0]);
    assert_eq!(inherited.foreign_entries(), std::slice::from_ref(&foreign));
    let body = parse_commit_body(FORMAT, &inherited.body).unwrap();
    assert_eq!(get(&scratch.tree_of(&body.tree), b"foreign").id, dir);
    assert!(scratch
        .record_of(&report.commits[1])
        .foreign_entries()
        .is_empty());

    scratch.remove_object(&payload);
    let blocked = scratch.plan();
    assert_eq!(blocked.commits.len(), 1);
    assert_eq!(blocked.commits[0].revision, independent);
    assert!(blocked.head.is_none());
    assert_eq!(blocked.updates.len(), 1);
    assert_eq!(blocked.updates[0].name, b"refs/ord/parked/other%2Ftopic/2");
    assert!(blocked
        .warnings
        .iter()
        .any(|msg| msg.contains("refs/heads/main") && msg.contains("foreign/keep")));
}

#[test]
fn missing_boundary_commit_leaves_ref_at_observed_value() {
    let mut scratch = Scratch::new();
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let revision = scratch.revision(1, &empty, &[]);
    let writer = scratch.writer();
    let root = writer.write(GitObjectType::Tree, b"").unwrap();
    writer.flush().unwrap();
    let boundary = GitId::new(FORMAT, &[9; 20]).unwrap();
    let view = init_view(&scratch);
    let old = observe(
        &mut scratch,
        &view,
        &revision,
        root,
        vec![boundary.clone()],
        vec![],
    );
    scratch.save(&revision, &[(b"main", &revision)]);
    fs::write(
        scratch.git.git_dir().join("refs/heads/main"),
        format!("{}\n", git_hex(&old)),
    )
    .unwrap();
    scratch.remove_object(&old);
    let report = scratch.plan();
    assert!(report.commits.is_empty() && report.updates.is_empty() && report.head.is_none());
    assert_eq!(report.observed.refs.get(MAIN_REF), Some(&old));
    assert!(report
        .warnings
        .iter()
        .any(|msg| msg.contains("boundary commit") && msg.contains(&git_hex(&boundary))));
}

#[test]
fn plans_only_explicit_ref_deletions_and_prefers_the_sync_head() {
    let mut scratch = Scratch::new();
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let tip = scratch.revision(1, &empty, &[]);
    let view = scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip), (b"gone", &tip)]);
    let mut first = scratch.plan();
    first.head = Some(HeadState::Attached(b"refs/heads/topic".to_vec()));
    scratch.remember_export(&view, &first);
    let git = &first.commits[0].git;
    scratch.git(&["update-ref", "refs/heads/git-only", &git_hex(git)]);
    scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip)]);
    let planned = scratch.plan();
    assert!(planned.commits.is_empty());
    assert_eq!(
        planned.head,
        Some(HeadState::Attached(b"refs/heads/topic".to_vec()))
    );
    assert_eq!(planned.updates.len(), 1);
    assert_eq!(planned.updates[0].name, b"refs/heads/gone");
    assert_eq!(planned.updates[0].old.as_ref(), Some(git));
    assert_eq!(planned.updates[0].new, None);
}

#[test]
fn catch_up_export_converts_each_revision_under_its_own_attributes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    let ord_dir = scratch.fixture.repo.dir().to_owned();
    let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    // The checkout holds the later save's rules, plus a deeper file that
    // turns the encoding off, in the work tree and the index.
    fs::write(root.join(".gitattributes"), b"").unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(
        root.join("sub/.gitattributes"),
        b"*.txt -working-tree-encoding\n",
    )
    .unwrap();
    scratch.git(&["add", ".gitattributes", "sub/.gitattributes"]);
    fs::create_dir(scratch.git.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git.git_dir().join("info/attributes"),
        b"*.dat working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    fs::write(
        ord_dir.join("global-attributes"),
        b"*.glob working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    let relative = ord_dir
        .strip_prefix(&root)
        .unwrap()
        .join("global-attributes");
    scratch.git(&["config", "core.attributesFile", relative.to_str().unwrap()]);

    let repo = &scratch.fixture.repo;
    let encoded = blob(repo, &utf16);
    let sub = tree(
        repo,
        vec![entry(b"b.txt", EntryKind::File, encoded.clone())],
    );
    let rules = b"*.txt working-tree-encoding=UTF-16LE\n";
    let first_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
            entry(b"a.dat", EntryKind::File, encoded.clone()),
            entry(b"a.glob", EntryKind::File, encoded.clone()),
            entry(b"notes.txt", EntryKind::File, encoded.clone()),
            entry(b"sub", EntryKind::Directory, sub),
        ],
    );
    let second_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, b"")),
            entry(b"notes.txt", EntryKind::File, encoded),
        ],
    );
    let first = scratch.revision(1, &first_tree, &[]);
    let second = scratch.revision(2, &second_tree, std::slice::from_ref(&first));
    scratch.save(&second, &[(b"main", &second)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert_eq!(report.commits.len(), 2);
    assert_eq!(report.commits[0].revision, first);

    let tree_of = |commit: &ExportedCommit| {
        let record = scratch.record_of(commit);
        let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
        scratch.tree_of(&tree)
    };
    let entries = tree_of(&report.commits[0]);
    for name in [b"notes.txt".as_slice(), b"a.dat", b"a.glob"] {
        assert_eq!(scratch.raw("blob", &get(&entries, name).id), b"hi\n");
    }
    let nested = scratch.tree_of(&get(&entries, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&nested, b"b.txt").id), b"hi\n");
    let entries = tree_of(&report.commits[1]);
    assert_eq!(scratch.raw("blob", &get(&entries, b"notes.txt").id), utf16);
    assert!(!ord_dir.join("git/attributes").exists());
    assert_eq!(
        scratch.git(&["ls-files"]),
        b".gitattributes\nsub/.gitattributes\n"
    );
}

#[test]
fn delegated_clean_filters_run_from_the_checkout() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "filter.upper.required", "true"]);
    scratch.git(&["config", "--add", "filter.off.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "--add", "filter.off.clean", ""]);
    let repo = &scratch.fixture.repo;
    let rules = blob(repo, b"*.up filter=upper\n*.off filter=off\n");
    let text = blob(repo, b"hi\n");
    let root_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, rules),
            entry(b"a.off", EntryKind::File, text.clone()),
            entry(b"a.up", EntryKind::File, text),
        ],
    );
    let revision = scratch.revision(1, &root_tree, &[]);
    scratch.save(&revision, &[(b"main", &revision)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    let record = scratch.record_of(&report.commits[0]);
    let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
    let entries = scratch.tree_of(&tree);
    assert_eq!(scratch.raw("blob", &get(&entries, b"a.up").id), b"HI\n");
    assert_eq!(scratch.raw("blob", &get(&entries, b"a.off").id), b"hi\n");
}

#[test]
fn rejects_30_level_shared_subtree_dag_during_export() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let file = blob(repo, b"marker\n");
    let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
    for _ in 0..30 {
        subtree = tree(
            repo,
            vec![
                entry(b"a", EntryKind::Directory, subtree.clone()),
                entry(b"b", EntryKind::Directory, subtree),
            ],
        );
    }

    let cfg = config::read(&scratch.git, repo).unwrap();
    let empty = tree(repo, vec![]);
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let attrs = attrs_loader.load(repo, &empty).unwrap();
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut objects = Objects {
        repo,
        store: repo.store(),
        git: &scratch.git,
        cfg: &cfg,
        writer: scratch.writer(),
        reader: None,
        checker: None,
    };
    let mut builder = TreeBuilder::new(
        &mut objects,
        &mut attrs_loader,
        &attrs,
        None,
        &mut scratch_attr,
        &[],
    );
    let direct_err = builder
        .directory(b"", Some(&subtree), None, &[])
        .unwrap_err();
    assert!(
        matches!(
            direct_err,
            BuildError::Cli(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ),
        "unexpected error: {direct_err:?}"
    );

    let revision = scratch.revision(1, &subtree, &[]);
    scratch.save(&revision, &[(b"main", &revision)]);
    let f = &mut scratch.fixture;
    let mapping = mapping::load(&f.repo, &f.idx).unwrap();
    let export_err = export(&f.repo, &mut f.idx, &f.device, &mapping, &scratch.git).unwrap_err();
    assert!(
        matches!(
            export_err,
            CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            ))
        ),
        "unexpected error: {export_err:?}"
    );
}

#[test]
fn rejects_300_level_nested_ord_and_foreign_trees_during_export() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let file = blob(repo, b"deep\n");
    let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
    for _ in 0..300 {
        subtree = tree(repo, vec![entry(b"d", EntryKind::Directory, subtree)]);
    }

    let cfg = config::read(&scratch.git, repo).unwrap();
    let empty = tree(repo, vec![]);
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let attrs = attrs_loader.load(repo, &empty).unwrap();
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut objects = Objects {
        repo,
        store: repo.store(),
        git: &scratch.git,
        cfg: &cfg,
        writer: scratch.writer(),
        reader: None,
        checker: None,
    };
    let mut builder = TreeBuilder::new(
        &mut objects,
        &mut attrs_loader,
        &attrs,
        None,
        &mut scratch_attr,
        &[],
    );
    let direct_err = builder
        .directory(b"", Some(&subtree), None, &[])
        .unwrap_err();
    assert!(
        matches!(
            direct_err,
            BuildError::Cli(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ),
        "unexpected error: {direct_err:?}"
    );

    let foreign_blob = builder
        .objects
        .writer
        .write(GitObjectType::Blob, b"foreign\n")
        .unwrap();
    let mut deep_path = Vec::new();
    for _ in 0..300 {
        deep_path.extend_from_slice(b"d/");
    }
    deep_path.extend_from_slice(b".ord");
    let foreign = [ForeignEntry {
        path: deep_path,
        mode: 0o100644,
        id: foreign_blob,
    }];
    let foreign_err = builder
        .directory(b"", Some(&empty), None, &foreign)
        .unwrap_err();
    assert!(
        matches!(
            foreign_err,
            BuildError::Cli(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ),
        "unexpected error: {foreign_err:?}"
    );
}

#[test]
fn reuses_unchanged_packed_sibling_blobs_after_git_gc() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let keep_a = blob(repo, b"sibling a\n");
    let keep_b = blob(repo, b"sibling b\n");
    let exec_blob = blob(repo, b"#!/bin/sh\necho hi\n");
    let link_blob = blob(repo, b"keep_a");
    let conflict = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\n")),
            base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
            other: ConflictSide::absent(),
        },
    )
    .unwrap();
    let edit_v1 = blob(repo, b"v1\n");
    let edit_v2 = blob(repo, b"v2\n");

    let tree_v1 = tree(
        repo,
        vec![
            entry(b"keep_a", EntryKind::File, keep_a.clone()),
            entry(b"keep_b", EntryKind::File, keep_b.clone()),
            entry(b"exec", EntryKind::Executable, exec_blob.clone()),
            entry(b"link", EntryKind::Symlink, link_blob.clone()),
            entry(b"conflicted", EntryKind::Conflict, conflict.clone()),
            entry(b"edit", EntryKind::File, edit_v1),
        ],
    );
    let rev1 = scratch.revision(1, &tree_v1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
    let entries1 = scratch.tree_of(&parsed1.tree);

    scratch.git(&["gc", "--prune=now", "--quiet"]);
    assert_eq!(loose_object_count(&scratch.git), 0);

    let tree_v2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b"keep_a", EntryKind::File, keep_a),
            entry(b"keep_b", EntryKind::File, keep_b),
            entry(b"exec", EntryKind::Executable, exec_blob),
            entry(b"link", EntryKind::Symlink, link_blob),
            entry(b"conflicted", EntryKind::Conflict, conflict),
            entry(b"edit", EntryKind::File, edit_v2),
        ],
    );
    let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    assert_eq!(report2.commits.len(), 1);

    let rec2 = scratch.record_of(&report2.commits[0]);
    let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
    let entries2 = scratch.tree_of(&parsed2.tree);
    for name in [
        b"keep_a".as_slice(),
        b"keep_b",
        b"exec",
        b"link",
        b"conflicted",
    ] {
        let before = get(&entries1, name);
        let after = get(&entries2, name);
        assert_eq!(after.id, before.id);
        assert_eq!(after.mode, before.mode);
        assert!(
            !loose_object_exists(&scratch.git, &after.id),
            "unchanged sibling {:?} should not be rewritten as loose",
            std::str::from_utf8(name)
        );
    }
    assert_eq!(scratch.raw("blob", &get(&entries2, b"edit").id), b"v2\n");
    // Only the modified blob, the new root tree, and the new commit should be loose.
    assert_eq!(loose_object_count(&scratch.git), 3);

    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());
}

#[test]
fn missing_parent_blob_reexports_and_non_blob_parent_fails() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let keep = blob(repo, b"keep\n");
    let edit_v1 = blob(repo, b"v1\n");
    let edit_v2 = blob(repo, b"v2\n");

    let tree_v1 = tree(
        repo,
        vec![
            entry(b"keep", EntryKind::File, keep.clone()),
            entry(b"edit", EntryKind::File, edit_v1),
        ],
    );
    let rev1 = scratch.revision(1, &tree_v1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
    let keep_git_id = get(&scratch.tree_of(&parsed1.tree), b"keep").id.clone();

    // Remove the parent blob from Git so reuse must fall back to re-exporting it.
    scratch.remove_object(&keep_git_id);
    assert!(!loose_object_exists(&scratch.git, &keep_git_id));

    let tree_v2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep.clone()),
            entry(b"edit", EntryKind::File, edit_v2),
        ],
    );
    let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    let rec2 = scratch.record_of(&report2.commits[0]);
    let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
    assert_eq!(
        get(&scratch.tree_of(&parsed2.tree), b"keep").id,
        keep_git_id
    );
    assert!(loose_object_exists(&scratch.git, &keep_git_id));
    assert_eq!(scratch.raw("blob", &keep_git_id), b"keep\n");
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());

    // Now test a corrupt packed parent tree entry whose ID points to a Git tree object
    // rather than a blob: Objects::exists must reject the type mismatch with GitData.
    let mut corrupt = Scratch::new();
    let old_wc = init_view(&corrupt);
    let keep = blob(&corrupt.fixture.repo, b"keep\n");
    let edit_a = blob(&corrupt.fixture.repo, b"a\n");
    let edit_b = blob(&corrupt.fixture.repo, b"b\n");
    let parent_tree_ord = tree(
        &corrupt.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep.clone()),
            entry(b"edit", EntryKind::File, edit_a),
        ],
    );
    let parent_rev = corrupt.revision(10, &parent_tree_ord, &[]);
    let writer = corrupt.writer();
    let wrong_type_id = writer.write(GitObjectType::Tree, b"").unwrap();
    let edit_git_id = writer.write(GitObjectType::Blob, b"a\n").unwrap();
    let bad_root = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"keep".to_vec(),
                    id: wrong_type_id,
                },
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"edit".to_vec(),
                    id: edit_git_id,
                },
            ])
            .unwrap(),
        )
        .unwrap();
    writer.flush().unwrap();
    let bad_commit = observe(&mut corrupt, &old_wc, &parent_rev, bad_root, vec![], vec![]);
    corrupt.git(&["update-ref", "refs/heads/main", &git_hex(&bad_commit)]);
    corrupt.git(&["gc", "--prune=now", "--quiet"]);

    let child_tree_ord = tree(
        &corrupt.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep),
            entry(b"edit", EntryKind::File, edit_b),
        ],
    );
    let child_rev = corrupt.revision(11, &child_tree_ord, std::slice::from_ref(&parent_rev));
    corrupt.save(&child_rev, &[(b"main", &child_rev)]);
    let f = &mut corrupt.fixture;
    let mapping = mapping::load(&f.repo, &f.idx).unwrap();
    let err = export(&f.repo, &mut f.idx, &f.device, &mapping, &corrupt.git).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::GitData("unexpected Git object type during export")
        ),
        "expected GitData type mismatch, got {err:?}"
    );
}

#[test]
fn gitattributes_changes_force_reexport_of_unchanged_siblings() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/filter.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.custom.clean", "sh tools/filter.sh"]);
    scratch.git(&["config", "filter.custom.required", "true"]);

    let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let repo = &scratch.fixture.repo;
    let crlf_blob = blob(repo, b"one\r\ntwo\r\n");
    let enc_blob = blob(repo, &utf16);
    let filt_blob = blob(repo, b"hello\n");
    let plain_blob = blob(repo, b"plain\n");

    let tree1 = tree(
        repo,
        vec![
            entry(
                b".gitattributes",
                EntryKind::File,
                blob(repo, b"*.filt filter=custom\n"),
            ),
            entry(b"a.txt", EntryKind::File, crlf_blob.clone()),
            entry(b"b.enc", EntryKind::File, enc_blob.clone()),
            entry(b"c.filt", EntryKind::File, filt_blob.clone()),
            entry(b"d.bin", EntryKind::File, plain_blob.clone()),
        ],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries1, b"a.txt").id),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(scratch.raw("blob", &get(&entries1, b"b.enc").id), utf16);
    assert_eq!(
        scratch.raw("blob", &get(&entries1, b"c.filt").id),
        b"HELLO\n"
    );

    scratch.git(&["gc", "--prune=now", "--quiet"]);
    // Change the filter script so re-running the clean filter produces distinct output.
    fs::write(root.join("tools/filter.sh"), b"printf 'FILTERED\\n'\n").unwrap();

    let tree2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(
                b".gitattributes",
                EntryKind::File,
                blob(
                    &scratch.fixture.repo,
                    b"*.txt text\n*.enc working-tree-encoding=UTF-16LE\n*.filt filter=custom\n",
                ),
            ),
            entry(b"a.txt", EntryKind::File, crlf_blob),
            entry(b"b.enc", EntryKind::File, enc_blob),
            entry(b"c.filt", EntryKind::File, filt_blob),
            entry(b"d.bin", EntryKind::File, plain_blob),
        ],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    let rec2 = scratch.record_of(&report2.commits[0]);
    let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries2, b"a.txt").id),
        b"one\ntwo\n"
    );
    assert_eq!(scratch.raw("blob", &get(&entries2, b"b.enc").id), b"hi\n");
    assert_eq!(
        scratch.raw("blob", &get(&entries2, b"c.filt").id),
        b"FILTERED\n"
    );
    // Unaffected sibling `d.bin` still reuses its packed parent blob.
    assert_eq!(get(&entries2, b"d.bin").id, get(&entries1, b"d.bin").id);
    assert!(!loose_object_exists(
        &scratch.git,
        &get(&entries2, b"d.bin").id
    ));
}
