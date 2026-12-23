use super::*;

#[test]
fn delegated_export_reuses_unchanged_subtrees_and_blobs_when_fingerprint_matches() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(
        root.join("tools/count_clean.sh"),
        b"printf 'hit\\n' >> tools/clean.log\ntr a-z A-Z\n",
    )
    .unwrap();
    scratch.git(&["config", "filter.custom.clean", "sh tools/count_clean.sh"]);
    scratch.git(&["config", "filter.custom.smudge", "cat"]);
    scratch.git(&["config", "filter.custom.required", "true"]);

    let repo = &scratch.fixture.repo;
    let utf16: Vec<u8> = b"hi\n".iter().flat_map(|&b| [b, 0]).collect();
    let attrs_blob = blob(
        repo,
        b"*.filt filter=custom\n*.id ident\n*.enc working-tree-encoding=UTF-16LE\n",
    );
    let top_filt = blob(repo, b"top\n");
    let sub_filt = blob(repo, b"sub\n");
    let sub_ident = blob(repo, b"$Id: 0123456789abcdef0123456789abcdef01234567 $\n");
    let sub_enc = blob(repo, &utf16);
    let sub_dir = tree(
        repo,
        vec![
            entry(b"a.filt", EntryKind::File, sub_filt),
            entry(b"b.id", EntryKind::File, sub_ident),
            entry(b"c.enc", EntryKind::File, sub_enc),
        ],
    );
    let tree1 = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(b"note.txt", EntryKind::File, blob(repo, b"v1\n")),
            entry(b"root.filt", EntryKind::File, top_filt.clone()),
            entry(b"sub", EntryKind::Directory, sub_dir.clone()),
        ],
    );
    let remember = |scratch: &mut Scratch, view: &View, report: &ExportReport| {
        let mut refs = Vec::new();
        for update in &report.updates {
            let git = update.new.as_ref().unwrap();
            let name = std::str::from_utf8(&update.name).unwrap();
            scratch.git(&["update-ref", name, &git_hex(git)]);
            refs.push((update.name.clone(), git.clone()));
        }
        let head = report
            .head
            .clone()
            .unwrap_or_else(|| report.observed.head.clone());
        let sync = GitSyncRecord::new(
            FORMAT,
            head,
            refs,
            report
                .commits
                .iter()
                .map(|item| item.record.clone())
                .collect(),
            vec![],
        )
        .unwrap();
        scratch.record_sync(op_type::GIT_EXPORT, view, &sync);
    };
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    remember(&mut scratch, &view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries1, b"root.filt").id),
        b"TOP\n"
    );
    let sub1_id = get(&entries1, b"sub").id.clone();
    let sub1 = scratch.tree_of(&sub1_id);
    assert_eq!(scratch.raw("blob", &get(&sub1, b"a.filt").id), b"SUB\n");
    assert_eq!(scratch.raw("blob", &get(&sub1, b"b.id").id), b"$Id$\n");
    assert_eq!(scratch.raw("blob", &get(&sub1, b"c.enc").id), b"hi\n");
    let hits1 = fs::read_to_string(root.join("tools/clean.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(hits1, 2, "initial export should clean both filtered files");

    // Pack objects and clear the counter; an unrelated edit under the same
    // conversion environment must reuse `sub/` and `root.filt` with 0 filter runs.
    scratch.git(&["gc", "--prune=now", "--quiet"]);
    fs::write(root.join("tools/clean.log"), b"").unwrap();
    let tree2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(
                b"note.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"v2\n"),
            ),
            entry(b"root.filt", EntryKind::File, top_filt.clone()),
            entry(b"sub", EntryKind::Directory, sub_dir.clone()),
        ],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    let view2 = scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    remember(&mut scratch, &view2, &report2);
    let rec2 = scratch.record_of(&report2.commits[0]);
    let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    assert_eq!(get(&entries2, b"sub").id, sub1_id);
    assert!(!loose_object_exists(&scratch.git, &sub1_id));
    assert_eq!(
        get(&entries2, b"root.filt").id,
        get(&entries1, b"root.filt").id
    );
    assert!(!loose_object_exists(
        &scratch.git,
        &get(&entries2, b"root.filt").id
    ));
    let hits2 = fs::read_to_string(root.join("tools/clean.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        hits2, 0,
        "unchanged filtered files must not invoke clean filter when fingerprint matches"
    );

    // Changing `filter.*.clean` config invalidates the fingerprint and forces re-clean.
    scratch.git(&["config", "filter.custom.clean", "sed 's/^/v2:/'"]);
    let tree3 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(
                b"note.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"v3\n"),
            ),
            entry(b"root.filt", EntryKind::File, top_filt.clone()),
            entry(b"sub", EntryKind::Directory, sub_dir.clone()),
        ],
    );
    let rev3 = scratch.revision(3, &tree3, std::slice::from_ref(&rev2));
    let view3 = scratch.save(&rev3, &[(b"main", &rev3)]);
    let report3 = scratch.plan();
    remember(&mut scratch, &view3, &report3);
    let rec3 = scratch.record_of(&report3.commits[0]);
    let entries3 = scratch.tree_of(&parse_commit_body(FORMAT, &rec3.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries3, b"root.filt").id),
        b"v2:top\n"
    );
    let sub3 = scratch.tree_of(&get(&entries3, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&sub3, b"a.filt").id), b"v2:sub\n");

    // Editing `.git/info/attributes` invalidates the fingerprint and re-cleans affected files.
    fs::write(
        scratch.git.git_dir().join("info/attributes"),
        b"*.filt -filter\n",
    )
    .unwrap();
    let tree4 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(
                b"note.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"v4\n"),
            ),
            entry(b"root.filt", EntryKind::File, top_filt.clone()),
            entry(b"sub", EntryKind::Directory, sub_dir),
        ],
    );
    let rev4 = scratch.revision(4, &tree4, std::slice::from_ref(&rev3));
    let view4 = scratch.save(&rev4, &[(b"main", &rev4)]);
    let report4 = scratch.plan();
    remember(&mut scratch, &view4, &report4);
    let rec4 = scratch.record_of(&report4.commits[0]);
    let entries4 = scratch.tree_of(&parse_commit_body(FORMAT, &rec4.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries4, b"root.filt").id),
        b"top\n"
    );
    let sub4 = scratch.tree_of(&get(&entries4, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&sub4, b"a.filt").id), b"sub\n");

    // Clear `.git/info/attributes` and edit a subtree `.gitattributes` to verify
    // `same_tree_attrs` is cleared and affected subtree paths re-clean.
    fs::write(scratch.git.git_dir().join("info/attributes"), b"").unwrap();
    let sub_dir_v5 = tree(
        &scratch.fixture.repo,
        vec![
            entry(
                b".gitattributes",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"*.filt -filter\n"),
            ),
            entry(
                b"a.filt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"sub\n"),
            ),
        ],
    );
    let tree5 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob),
            entry(
                b"note.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"v5\n"),
            ),
            entry(b"root.filt", EntryKind::File, top_filt),
            entry(b"sub", EntryKind::Directory, sub_dir_v5),
        ],
    );
    let rev5 = scratch.revision(5, &tree5, std::slice::from_ref(&rev4));
    scratch.save(&rev5, &[(b"main", &rev5)]);
    let report5 = scratch.plan();
    let rec5 = scratch.record_of(&report5.commits[0]);
    let entries5 = scratch.tree_of(&parse_commit_body(FORMAT, &rec5.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries5, b"root.filt").id),
        b"v2:top\n"
    );
    let sub5 = scratch.tree_of(&get(&entries5, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&sub5, b"a.filt").id), b"sub\n");
}
