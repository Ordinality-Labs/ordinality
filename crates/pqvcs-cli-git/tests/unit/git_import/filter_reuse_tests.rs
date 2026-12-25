use std::fs;

use super::{
    branch_revision, change, commit_empty, flat, git, import_now, root, start_repo,
    take_attribute_probe_tree_reads, take_conversion_dir_enters,
};

#[test]
fn import_reuses_sibling_directories_when_subdir_has_delegated_rules() {
    let (mut f, _env) = start_repo("import-scoped-delegated-sibling-reuse");
    let root = root(&f);
    fs::write(root.join("root.txt"), b"v1\n").unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.txt ident\n").unwrap();
    fs::write(root.join("sub/id.txt"), b"$Id$\n").unwrap();

    let dir_count = 32_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("sibling {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial with delegated subdir and 32 siblings");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Case 1: Edit inside the delegated subdirectory while all 32 siblings are unchanged;
    // the second probe is skipped and all 32 sibling directories are reused.
    fs::write(root.join("sub/id.txt"), b"v2 $Id$\n").unwrap();
    git(&root, &["add", "sub/id.txt"]);
    commit_empty(&f, "edit delegated subdir only");

    let _ = take_attribute_probe_tree_reads();
    let _ = take_conversion_dir_enters();
    import_now(&mut f);
    let probe_reads_1 = take_attribute_probe_tree_reads();
    let dir_enters_1 = take_conversion_dir_enters();
    assert!(
        probe_reads_1 < dir_count,
        "expected skipped second probe (< {dir_count} probe tree reads), got {probe_reads_1}"
    );
    assert_eq!(
        dir_enters_1, 2,
        "expected Conversion to enter only root and sub/, got {dir_enters_1}"
    );

    // Case 2: Edit an unrelated root file so `sub/` and all 32 siblings are unchanged;
    // the targeted second probe enters only `sub/` while siblings stay pruned and reused.
    fs::write(root.join("root.txt"), b"v2\n").unwrap();
    git(&root, &["add", "root.txt"]);
    commit_empty(&f, "unrelated root edit");

    let _ = take_attribute_probe_tree_reads();
    let _ = take_conversion_dir_enters();
    import_now(&mut f);
    let probe_reads_2 = take_attribute_probe_tree_reads();
    let dir_enters_2 = take_conversion_dir_enters();
    assert!(
        probe_reads_2 < dir_count,
        "expected targeted second probe (< {dir_count} probe tree reads), got {probe_reads_2}"
    );
    assert_eq!(
        dir_enters_2, 1,
        "expected Conversion to reuse unchanged deterministic ident sub/ and enter only root, got {dir_enters_2}"
    );

    let tip = branch_revision(&f, b"main");
    let flat_tip = flat(&f, &change(&f, &tip).tree);
    let expanded =
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat_tip[b"sub/id.txt".as_slice()].target)
            .unwrap();
    let expanded_str = String::from_utf8(expanded).unwrap();
    assert!(
        expanded_str.starts_with("v2 $Id: ") && expanded_str.ends_with(" $\n"),
        "expected ident expansion in sub/id.txt, got {expanded_str:?}"
    );
}

#[cfg(unix)]
#[test]
fn import_reuses_unchanged_custom_filter_and_respects_opt_out_and_config_change() {
    let (mut f, _env) = start_repo("import-custom-filter-reuse");
    let root = root(&f);
    let count_log = f.repo.dir().join("smudge-invocations.log");
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(
        root.join("tools/smudge.sh"),
        format!(
            "printf '1\\n' >> {}\ntr A-Z a-z\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&count_log)
        ),
    )
    .unwrap();
    git(&root, &["config", "filter.lower.clean", "tr a-z A-Z"]);
    git(
        &root,
        &["config", "filter.lower.smudge", "sh tools/smudge.sh"],
    );
    git(&root, &["config", "filter.lower.required", "true"]);

    fs::write(root.join(".gitattributes"), b"*.filt filter=lower\n").unwrap();
    fs::create_dir_all(root.join("unchanged")).unwrap();
    fs::create_dir_all(root.join("mixed")).unwrap();
    for i in 0..8 {
        fs::write(
            root.join(format!("unchanged/u_{i:02}.filt")),
            format!("hello {i}\n"),
        )
        .unwrap();
        fs::write(
            root.join(format!("mixed/k_{i:02}.filt")),
            format!("keep {i}\n"),
        )
        .unwrap();
    }
    fs::write(root.join("mixed/edit.filt"), b"edit v1\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial filtered commit");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();

    fs::write(&count_log, b"").unwrap();
    import_now(&mut f);
    let initial_smudges = fs::read_to_string(&count_log).unwrap().lines().count();
    assert!(
        initial_smudges >= 17,
        "initial import should smudge all 17 filtered files, got {initial_smudges}"
    );

    // Commit 2: edit only mixed/edit.filt; unchanged/ and mixed/k_*.filt must be reused.
    fs::write(root.join("mixed/edit.filt"), b"edit v2\n").unwrap();
    git(&root, &["add", "mixed/edit.filt"]);
    commit_empty(&f, "edit one filtered file");

    fs::write(&count_log, b"").unwrap();
    import_now(&mut f);
    let incremental_smudges = fs::read_to_string(&count_log).unwrap().lines().count();
    assert!(
        (1..=2).contains(&incremental_smudges),
        "incremental import should smudge only the 1 edited file (plus optional checkout move), got {incremental_smudges}"
    );
    let tip = branch_revision(&f, b"main");
    let tip_flat = flat(&f, &change(&f, &tip).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &tip_flat[b"mixed/edit.filt".as_slice()].target
        )
        .unwrap(),
        b"edit v2\n"
    );

    // Commit 3: opt out via `filter.lower.deterministic = false`; all 17 files must be re-smudged.
    git(&root, &["config", "filter.lower.deterministic", "false"]);
    fs::write(root.join("note.txt"), b"v1\n").unwrap();
    git(&root, &["add", "note.txt"]);
    commit_empty(&f, "non-deterministic opt-out");

    fs::write(&count_log, b"").unwrap();
    import_now(&mut f);
    let opt_out_smudges = fs::read_to_string(&count_log).unwrap().lines().count();
    assert!(
        opt_out_smudges >= 17,
        "deterministic = false must force re-smudging all 17 files, got {opt_out_smudges}"
    );

    // Commit 4: unset deterministic opt-out and change smudge command; reuse must invalidate.
    git(&root, &["config", "--unset", "filter.lower.deterministic"]);
    git(&root, &["config", "filter.lower.smudge", "tr A-Z N-ZA-M"]);
    fs::write(root.join("note.txt"), b"v2\n").unwrap();
    git(&root, &["add", "note.txt"]);
    commit_empty(&f, "changed smudge command");

    import_now(&mut f);
    let tip4 = branch_revision(&f, b"main");
    let tip4_flat = flat(&f, &change(&f, &tip4).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &tip4_flat[b"unchanged/u_00.filt".as_slice()].target
        )
        .unwrap(),
        b"URYYB 0\n"
    );
}
