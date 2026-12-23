use super::*;

#[test]
fn delegated_import_reuses_unchanged_subtrees_and_skips_unpruned_probe_when_fingerprint_matches() {
    let (mut f, _env) = start_repo("import-delegated-fingerprint-reuse");
    let root = root(&f);
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(
        root.join("tools/count_smudge.sh"),
        b"printf 'hit\\n' >> tools/smudge.log\ntr a-z A-Z\n",
    )
    .unwrap();
    git(&root, &["config", "filter.custom.clean", "cat"]);
    git(
        &root,
        &["config", "filter.custom.smudge", "sh tools/count_smudge.sh"],
    );
    git(&root, &["config", "filter.custom.required", "true"]);

    fs::create_dir_all(root.join("sub/deep")).unwrap();
    fs::write(
        root.join(".gitattributes"),
        b"*.filt filter=custom\n*.id ident\n*.enc working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    fs::write(root.join("top.txt"), b"v1\n").unwrap();
    fs::write(root.join("root.filt"), b"top\n").unwrap();
    fs::write(root.join("sub/a.filt"), b"sub\n").unwrap();
    fs::write(root.join("sub/deep/b.id"), b"$Id$\n").unwrap();
    let utf16: Vec<u8> = b"hi\n".iter().flat_map(|&b| [b, 0]).collect();
    fs::write(root.join("sub/deep/c.enc"), &utf16).unwrap();
    git(
        &root,
        &["add", ".gitattributes", "top.txt", "root.filt", "sub"],
    );
    commit_empty(&f, "initial");
    crate::git::colocate::colocate(&f.repo).unwrap();

    fs::write(root.join("tools/smudge.log"), b"").unwrap();
    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);

    let tip1 = branch_revision(&f, b"main");
    let tree1 = change(&f, &tip1).tree;
    let flat1 = flat(&f, &tree1);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"root.filt".as_slice()].target)
            .unwrap(),
        b"TOP\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"SUB\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/deep/c.enc".as_slice()].target)
            .unwrap(),
        utf16
    );
    let hits1 = fs::read_to_string(root.join("tools/smudge.log"))
        .unwrap()
        .lines()
        .count();
    assert!(
        hits1 >= 2,
        "initial import should smudge both filtered files, got {hits1}"
    );

    // Unrelated edit with unchanged conversion environment: must skip the second
    // unpruned probe_attributes walk, reuse `sub/` and `root.filt`, and run 0 smudges.
    fs::write(root.join("tools/smudge.log"), b"").unwrap();
    fs::write(root.join("top.txt"), b"v2\n").unwrap();
    git(&root, &["add", "top.txt"]);
    commit_empty(&f, "unrelated edit");
    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let probe_reads = take_attribute_probe_tree_reads();
    assert_eq!(
        probe_reads, 4,
        "pruned probe should read only the new and parent root trees for commit import (2) and checkout move (2), not re-walk sub/deep"
    );
    let hits2 = fs::read_to_string(root.join("tools/smudge.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        hits2, 0,
        "unchanged filtered files must not invoke smudge filter when fingerprint matches"
    );
    let tip2 = branch_revision(&f, b"main");
    let tree2 = change(&f, &tip2).tree;
    let root1: Tree = object(&f, &tree1);
    let root2: Tree = object(&f, &tree2);
    assert_eq!(root2.get(b"sub"), root1.get(b"sub"));
    assert_eq!(root2.get(b"root.filt"), root1.get(b"root.filt"));

    // Changing `filter.*.smudge` config invalidates the fingerprint and re-smudges.
    git(&root, &["config", "filter.custom.smudge", "sed 's/^/v2:/'"]);
    fs::write(root.join("top.txt"), b"v3\n").unwrap();
    git(&root, &["add", "top.txt"]);
    commit_empty(&f, "smudge config change");
    import_now(&mut f);
    let tip3 = branch_revision(&f, b"main");
    let flat3 = flat(&f, &change(&f, &tip3).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat3[b"root.filt".as_slice()].target)
            .unwrap(),
        b"v2:top\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat3[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"v2:sub\n"
    );

    // Editing `.git/info/attributes` invalidates the fingerprint and re-smudges.
    fs::write(root.join(".git/info/attributes"), b"*.filt -filter\n").unwrap();
    fs::write(root.join("top.txt"), b"v4\n").unwrap();
    git(&root, &["add", "top.txt"]);
    commit_empty(&f, "info attributes change");
    import_now(&mut f);
    let tip4 = branch_revision(&f, b"main");
    let flat4 = flat(&f, &change(&f, &tip4).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat4[b"root.filt".as_slice()].target)
            .unwrap(),
        b"top\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat4[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"sub\n"
    );

    // Clear `.git/info/attributes` and edit `sub/.gitattributes` to verify subtree
    // `.gitattributes` changes re-smudge affected paths.
    fs::write(root.join(".git/info/attributes"), b"").unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.filt -filter\n").unwrap();
    git(&root, &["add", "sub/.gitattributes"]);
    commit_empty(&f, "subtree attributes change");
    import_now(&mut f);
    let tip5 = branch_revision(&f, b"main");
    let flat5 = flat(&f, &change(&f, &tip5).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat5[b"root.filt".as_slice()].target)
            .unwrap(),
        b"v2:top\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat5[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"sub\n"
    );
}
