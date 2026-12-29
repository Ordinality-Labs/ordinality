use super::{
    blob, collect_object_files, config, convert, entry, export_with_config, fs, get, git_hex, load,
    loose_object_exists, mapping, op_type, parse_commit_body, record, rehydrate_commits, store,
    take_export_git_tree_reads, tree, AttributeScratch, AttributesLoader, CliError, Conflict,
    ConflictOrigin, ConflictSide, EntryKind, Exporter, FilterState, GitSyncRecord, HashMap,
    HeadState, KernelError, ObjectId, Objects, Scratch, TreeEntry, View, FORMAT,
};
#[cfg(unix)]
use super::{EnvGuard, Git};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn export_batch_reads_staged_parent_records_and_flushes_atomically() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n"))],
    );
    let tree2 = tree(
        repo,
        vec![
            entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n")),
            entry(b"b.txt", EntryKind::File, blob(repo, b"v2\n")),
        ],
    );
    let tree3 = tree(
        repo,
        vec![
            entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n")),
            entry(b"b.txt", EntryKind::File, blob(repo, b"v2\n")),
            entry(b"c.txt", EntryKind::File, blob(repo, b"v3\n")),
        ],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    let rev3 = scratch.revision(3, &tree3, std::slice::from_ref(&rev2));
    scratch.save(&rev3, &[(b"main", &rev3)]);

    // First exercise Exporter directly on an uncommitted FsStoreBatch so
    // rev2 and rev3 must read rev1/rev2's staged GitCommitRecord via record_for.
    let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let wc = load::<View>(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap()
    .working_copy;
    let batch = scratch.fixture.repo.store().batch();
    let staged_records: Vec<ObjectId> = {
        let mut exporter = Exporter {
            objects: Objects {
                repo: &scratch.fixture.repo,
                store: &batch,
                tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(&batch),
                git: &scratch.git,
                cfg: &cfg,
                writer: scratch.writer(),
                reader: None,
                checker: None,
                verified_types: HashMap::new(),
            },
            attrs_loader: AttributesLoader::new(&scratch.fixture.repo, &cfg),
            budget_cache: HashMap::new(),
            scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
            filter_state: FilterState::load(&scratch.fixture.repo),
            driver_fingerprints: convert::compute_driver_fingerprints(
                scratch.fixture.repo.root(),
                &cfg,
            ),
            idx: &scratch.fixture.idx,
            signer: &scratch.fixture.device,
            mapping: &mapping,
            resolved: HashMap::new(),
            written: HashMap::new(),
            commits: Vec::new(),
            warnings: Vec::new(),
            verified_stats_by_commit: HashMap::new(),
        };
        let working_copies = std::collections::HashSet::from([&wc]);
        exporter.resolve(&rev3, &working_copies).unwrap();
        assert_eq!(exporter.commits.len(), 3);
        exporter.commits.iter().map(|c| c.record.clone()).collect()
    };
    for record_id in &staged_records {
        assert!(batch.contains(record_id).unwrap());
        assert!(
            !scratch.fixture.repo.store().contains(record_id).unwrap(),
            "staged GitCommitRecord must not be visible before finish()"
        );
    }
    drop(batch);

    // Now run export_with_config end-to-end and verify all 3 records are durable.
    let report = export_with_config(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        &scratch.git,
        &cfg,
        None,
    )
    .unwrap();
    assert_eq!(report.commits.len(), 3);
    for commit in &report.commits {
        assert!(scratch
            .fixture
            .repo
            .store()
            .contains(&commit.record)
            .unwrap());
    }
}

#[test]
fn aborted_export_leaves_zero_stray_temp_files_or_uncommitted_records() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let ok_tree = tree(
        repo,
        vec![entry(b"ok.txt", EntryKind::File, blob(repo, b"ok\n"))],
    );
    let ok_rev = scratch.revision(1, &ok_tree, &[]);

    // Build a second revision whose tree exceeds the depth budget so
    // ok_rev stages its GitCommitRecord into &batch, then bad_rev fails.
    let file = blob(repo, b"deep\n");
    let mut deep_tree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
    for _ in 0..300 {
        deep_tree = tree(repo, vec![entry(b"d", EntryKind::Directory, deep_tree)]);
    }
    let bad_rev = scratch.revision(2, &deep_tree, std::slice::from_ref(&ok_rev));
    scratch.save(&ok_rev, &[(b"main", &ok_rev), (b"broken", &bad_rev)]);

    let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let objects_dir = scratch.fixture.repo.dir().join("objects");
    let before_objects = collect_object_files(&objects_dir);

    let err = export_with_config(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        &scratch.git,
        &cfg,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::Kernel(KernelError::Decode(_))));

    let after_objects = collect_object_files(&objects_dir);
    assert_eq!(
        after_objects, before_objects,
        "aborted batched export must not leave uncommitted records or temp files"
    );
}

#[cfg(unix)]
#[test]
fn rehydrate_commits_reuses_batch_sessions_across_chain() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let tree2 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    let tree3 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"three\n"))],
    );
    let rev3 = scratch.revision(3, &tree3, std::slice::from_ref(&rev2));
    scratch.save(&rev3, &[(b"main", &rev3)]);

    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert_eq!(report.commits.len(), 3);
    let record_ids: Vec<ObjectId> = report.commits.iter().map(|c| c.record.clone()).collect();
    for commit in &report.commits {
        scratch.remove_object(&commit.git);
    }

    let log_path = scratch.fixture.repo.dir().join("rehydrate-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let _wrapper_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("export-rehydrate-log");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _wrapper_dir.path(),
        "git-rehydrate-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(scratch.fixture.repo.root()).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    fs::write(&log_path, b"").unwrap();

    let warnings =
        rehydrate_commits(&scratch.fixture.repo, &git, &cfg, &mapping, &record_ids).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let spawns: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let batch_check_spawns = spawns
        .iter()
        .filter(|line| line.contains("cat-file --batch-check"))
        .count();
    let full_batch_spawns = spawns
        .iter()
        .filter(|line| line.contains("cat-file --batch") && !line.contains("--batch-check"))
        .count();
    assert!(
        batch_check_spawns <= 1,
        "expected at most 1 cat-file --batch-check spawn across 3-commit chain, got {batch_check_spawns}: {spawns:?}"
    );
    assert!(
        full_batch_spawns <= 1,
        "expected at most 1 cat-file --batch spawn across 3-commit chain, got {full_batch_spawns}: {spawns:?}"
    );
    for commit in &report.commits {
        assert!(loose_object_exists(&git, &commit.git));
    }
}
#[test]
fn sequential_export_skips_parent_tree_reads_and_reloads_disk_attributes_once() {
    let mut scratch = Scratch::new();
    let dir_count = 32_usize;
    let mut subdirs: Vec<TreeEntry> = (0..dir_count)
        .map(|i| {
            let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
            let sub = tree(
                &scratch.fixture.repo,
                vec![entry(b"file.txt", EntryKind::File, file_blob)],
            );
            entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
        })
        .collect();

    let root0 = tree(&scratch.fixture.repo, subdirs.clone());
    let mut prev_rev = scratch.revision(1, &root0, &[]);
    let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
    let report0 = scratch.plan();
    scratch.remember_export(&view0, &report0);

    // Record 5 sequential Ordinality revisions without exporting yet.
    let commit_count = 5_usize;
    for step in 0..commit_count {
        let updated = blob(
            &scratch.fixture.repo,
            format!("updated {step}\n").as_bytes(),
        );
        let sub = tree(
            &scratch.fixture.repo,
            vec![entry(b"file.txt", EntryKind::File, updated)],
        );
        subdirs[step].target = sub;
        let root = tree(&scratch.fixture.repo, subdirs.clone());
        let rev = scratch.revision(
            u8::try_from(step + 2).unwrap(),
            &root,
            std::slice::from_ref(&prev_rev),
        );
        scratch.save(&rev, &[(b"main", &rev)]);
        prev_rev = rev;
    }

    let _ = take_export_git_tree_reads();
    let _ = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    let _ = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();

    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert_eq!(report.commits.len(), commit_count);

    let git_tree_reads = take_export_git_tree_reads();
    let disk_attr_reads = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    let ord_tree_decodes = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();

    // Each commit reads only its parent root + 1 changed parent directory
    // (2 reads per commit = 10 total). Unchanged sibling directories must
    // reuse via Objects::exists without calling Objects::read.
    assert_eq!(
        git_tree_reads,
        commit_count * 2,
        "unchanged directories must not read parent Git tree bodies (got {git_tree_reads})"
    );
    // Disk attributes (global + .git/info/attributes) are read once for the entire export session.
    assert!(
        disk_attr_reads <= 2,
        "disk attributes must be read once per export session (got {disk_attr_reads})"
    );
    // Base parent tree (1 + 32 = 33) was persisted to `.ord/git/tree-summary-cache`
    // by the initial export, so only the 5 new commits * (root + 1 changed dir = 2)
    // = 10 Ordinality tree objects are decoded.
    assert_eq!(
        ord_tree_decodes,
        commit_count * 2,
        "unchanged Ordinality subtrees must not be re-decoded across commits (got {ord_tree_decodes})"
    );

    let tip = &report.commits[commit_count - 1].git;
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());
}

#[test]
fn rehydrate_commits_reuses_unchanged_parent_subtrees_and_matches_tree_ids() {
    let mut scratch = Scratch::new();
    let dir_count = 32_usize;
    let mut subdirs: Vec<TreeEntry> = (0..dir_count)
        .map(|i| {
            let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
            let sub = tree(
                &scratch.fixture.repo,
                vec![entry(b"file.txt", EntryKind::File, file_blob)],
            );
            entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
        })
        .collect();

    let root0 = tree(&scratch.fixture.repo, subdirs.clone());
    let mut prev_rev = scratch.revision(1, &root0, &[]);
    let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
    let report0 = scratch.plan();
    scratch.remember_export(&view0, &report0);
    let base_git = report0.commits[0].git.clone();
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&base_git)]);

    // Export a chain of 4 commits, each modifying 1 directory.
    let commit_count = 4_usize;
    for step in 0..commit_count {
        let updated = blob(
            &scratch.fixture.repo,
            format!("rehydrate {step}\n").as_bytes(),
        );
        let sub = tree(
            &scratch.fixture.repo,
            vec![entry(b"file.txt", EntryKind::File, updated)],
        );
        subdirs[step].target = sub;
        let root = tree(&scratch.fixture.repo, subdirs.clone());
        let rev = scratch.revision(
            u8::try_from(step + 2).unwrap(),
            &root,
            std::slice::from_ref(&prev_rev),
        );
        scratch.save(&rev, &[(b"main", &rev)]);
        prev_rev = rev;
    }
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert_eq!(report.commits.len(), commit_count);

    // Prune the 4 newly exported commits and their root/changed trees from Git
    // while keeping base_git and its 32 untouched subtree objects intact.
    let mut record_ids = Vec::new();
    let mut expected_trees = Vec::new();
    for exported in &report.commits {
        let rec = scratch.record_of(exported);
        let parsed = parse_commit_body(FORMAT, &rec.body).unwrap();
        expected_trees.push(parsed.tree.clone());
        scratch.remove_object(&exported.git);
        scratch.remove_object(&parsed.tree);
        record_ids.push(exported.record.clone());
    }

    let f = &scratch.fixture;
    let cfg = config::read(&scratch.git, &f.repo).unwrap();
    let mapping = mapping::load(&f.repo, &f.idx).unwrap();

    let _ = take_export_git_tree_reads();
    let _ = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    let _ = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();

    let warnings = rehydrate_commits(&f.repo, &scratch.git, &cfg, &mapping, &record_ids).unwrap();
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    let git_tree_reads = take_export_git_tree_reads();
    let disk_attr_reads = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    let ord_tree_decodes = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();

    // Each rehydrated commit reads only its parent root + 1 changed subdir (2 reads).
    assert_eq!(
        git_tree_reads,
        commit_count * 2,
        "rehydrate_commits must reuse unchanged parent subtrees (got {git_tree_reads} reads)"
    );
    assert!(
        disk_attr_reads <= 2,
        "rehydrate_commits must load disk attributes once (got {disk_attr_reads})"
    );
    // All exported trees were persisted to `.ord/git/tree-summary-cache` during
    // the preceding export, so rehydration hits the cache with 0 tree decodes.
    assert_eq!(
        ord_tree_decodes, 0,
        "rehydrate_commits must reuse persisted Ordinality subtree summaries (got {ord_tree_decodes})"
    );

    // Verify bit-identical commit and tree IDs and full Git integrity.
    for (exported, expected_tree) in report.commits.iter().zip(&expected_trees) {
        let body = scratch.raw("commit", &exported.git);
        let parsed = parse_commit_body(FORMAT, &body).unwrap();
        assert_eq!(&parsed.tree, expected_tree);
    }
    let tip = &report.commits[commit_count - 1].git;
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());
}

#[test]
fn root_gitattributes_change_reexports_nested_subdirectories_and_preserves_overrides() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let crlf_blob = blob(repo, b"one\r\ntwo\r\n");
    let keep_blob = blob(repo, b"keep\r\nline\r\n");

    let override_dir = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, b"* -text\n")),
            entry(b"keep.txt", EntryKind::File, keep_blob.clone()),
        ],
    );
    let sub_dir = tree(
        repo,
        vec![
            entry(b"nested.txt", EntryKind::File, crlf_blob.clone()),
            entry(b"override", EntryKind::Directory, override_dir),
        ],
    );
    let tree1 = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, b"* -text\n")),
            entry(b"root.txt", EntryKind::File, crlf_blob.clone()),
            entry(b"sub", EntryKind::Directory, sub_dir.clone()),
        ],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    let sub1 = scratch.tree_of(&get(&entries1, b"sub").id);
    let override1 = scratch.tree_of(&get(&sub1, b"override").id);
    assert_eq!(
        scratch.raw("blob", &get(&entries1, b"root.txt").id),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&sub1, b"nested.txt").id),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&override1, b"keep.txt").id),
        b"keep\r\nline\r\n"
    );

    scratch.git(&["gc", "--prune=now", "--quiet"]);

    let tree2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(
                b".gitattributes",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"* text\n"),
            ),
            entry(b"root.txt", EntryKind::File, crlf_blob),
            entry(b"sub", EntryKind::Directory, sub_dir),
        ],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    let rec2 = scratch.record_of(&report2.commits[0]);
    let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    let sub2 = scratch.tree_of(&get(&entries2, b"sub").id);
    let override2 = scratch.tree_of(&get(&sub2, b"override").id);
    assert_eq!(
        scratch.raw("blob", &get(&entries2, b"root.txt").id),
        b"one\ntwo\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&sub2, b"nested.txt").id),
        b"one\ntwo\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&override2, b"keep.txt").id),
        b"keep\r\nline\r\n"
    );
    // Unaffected leaf blob under `sub/override/` still reuses its packed parent blob.
    assert_eq!(
        get(&override2, b"keep.txt").id,
        get(&override1, b"keep.txt").id
    );
    assert!(!loose_object_exists(
        &scratch.git,
        &get(&override2, b"keep.txt").id
    ));
}

#[test]
fn clean_filter_script_change_reexports_unchanged_subdirectory() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/filter.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.custom.clean", "sh tools/filter.sh"]);
    scratch.git(&["config", "filter.custom.required", "true"]);

    let repo = &scratch.fixture.repo;
    let attrs_blob = blob(repo, b"*.filt filter=custom\n");
    let filt_blob = blob(repo, b"hello\n");
    let plain_blob = blob(repo, b"plain\n");
    let sub_dir = tree(
        repo,
        vec![
            entry(b"c.filt", EntryKind::File, filt_blob),
            entry(b"d.bin", EntryKind::File, plain_blob),
        ],
    );
    let tree1 = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
            entry(b"note.txt", EntryKind::File, blob(repo, b"v1\n")),
            entry(b"sub", EntryKind::Directory, sub_dir.clone()),
        ],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    let sub1 = scratch.tree_of(&get(&entries1, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&sub1, b"c.filt").id), b"HELLO\n");

    scratch.git(&["gc", "--prune=now", "--quiet"]);
    fs::write(root.join("tools/filter.sh"), b"printf 'FILTERED\\n'\n").unwrap();

    // Leave `.gitattributes` and `sub/` unchanged in Ordinality; only touch `note.txt`.
    let tree2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs_blob),
            entry(
                b"note.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"v2\n"),
            ),
            entry(b"sub", EntryKind::Directory, sub_dir),
        ],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    let rec2 = scratch.record_of(&report2.commits[0]);
    let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    let sub2 = scratch.tree_of(&get(&entries2, b"sub").id);
    assert_eq!(
        scratch.raw("blob", &get(&sub2, b"c.filt").id),
        b"FILTERED\n"
    );
    // Unaffected sibling `sub/d.bin` still reuses its packed parent blob.
    assert_eq!(get(&sub2, b"d.bin").id, get(&sub1, b"d.bin").id);
    assert!(!loose_object_exists(&scratch.git, &get(&sub2, b"d.bin").id));
}

#[test]
fn rehydrate_commits_preserves_crlf_text_auto_parent_context() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    // Parent commit stores `a.txt` with CRLF in Git (no `text=auto` yet).
    let tree1 = tree(
        repo,
        vec![entry(
            b"a.txt",
            EntryKind::File,
            blob(repo, b"one\r\ntwo\r\n"),
        )],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    assert!(report1.warnings.is_empty());
    let rec1 = scratch.record_of(&report1.commits[0]);
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec1.id)]);
    scratch.remember_export(&view1, &report1);

    // Child commit enables `*.txt text=auto` and edits `a.txt` with CRLF.
    // Because the parent Git blob has CRLF, Git's `text=auto` preserves CRLF.
    let repo = &scratch.fixture.repo;
    let tree2 = tree(
        repo,
        vec![
            entry(
                b".gitattributes",
                EntryKind::File,
                blob(repo, b"*.txt text=auto\n"),
            ),
            entry(
                b"a.txt",
                EntryKind::File,
                blob(repo, b"one\r\ntwo\r\nthree\r\n"),
            ),
        ],
    );
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());
    let rec2 = scratch.record_of(&report2.commits[0]);
    let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
    let entries2 = scratch.tree_of(&parsed2.tree);
    assert_eq!(
        scratch.raw("blob", &get(&entries2, b"a.txt").id),
        b"one\r\ntwo\r\nthree\r\n",
        "planned export must preserve CRLF via parent context"
    );

    // Prune the unreferenced child commit while keeping refs/heads/main at parent.
    scratch.git(&["gc", "--prune=now", "--quiet"]);
    let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let commit_records: Vec<ObjectId> = report2
        .commits
        .iter()
        .map(|exported| exported.record.clone())
        .collect();
    let warnings = rehydrate_commits(
        &scratch.fixture.repo,
        &scratch.git,
        &cfg,
        &mapping,
        &commit_records,
    )
    .unwrap();
    assert!(
        warnings.is_empty(),
        "rehydrate_commits should rebuild CRLF text=auto commit without warnings: {warnings:?}"
    );
    let rebuilt_tree_hex =
        String::from_utf8(scratch.git(&["rev-parse", &format!("{}^{{tree}}", git_hex(&rec2.id))]))
            .unwrap()
            .trim()
            .to_owned();
    assert_eq!(rebuilt_tree_hex, git_hex(&parsed2.tree));
}

#[cfg(unix)]
#[test]
fn export_reuses_unchanged_filtered_parent_blobs_and_batches_clean() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "filter.upper.required", "true"]);

    let log_path = scratch.fixture.repo.dir().join("export-git.log");
    let _wrapper_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("export-wrapper-bin");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _wrapper_dir.path(),
        "git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    scratch._env.set("ORD_GIT", &wrapper);
    scratch.git = Git::find(&root).unwrap();

    let utf16le: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rules = b"*.id ident\n*.enc working-tree-encoding=UTF-16LE\n*.up filter=upper\n";
    let repo = &scratch.fixture.repo;

    // Commit 1: 11 ident files + 1 encoded + 1 filtered file -> 1 batched hash-object --stdin-paths call.
    let mut entries_v1 = vec![
        entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
        entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
        entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
    ];
    let mut ident_blobs = Vec::new();
    for i in 0..11 {
        let b = blob(
            repo,
            format!("file {i} $Id: 0000000000000000000000000000000000000000 $\n").as_bytes(),
        );
        ident_blobs.push(b.clone());
        entries_v1.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
    }
    let tree1 = tree(repo, entries_v1);
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    assert!(report1.warnings.is_empty());
    scratch.remember_export(&view1, &report1);

    let rec1 = scratch.record_of(&report1.commits[0]);
    let git_entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"doc.enc").id),
        b"hi\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"doc.up").id),
        b"HELLO\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"f_00.id").id),
        b"file 0 $Id$\n"
    );

    let log1 = fs::read_to_string(&log_path).unwrap();
    let batch_clean_1 = log1
        .lines()
        .filter(|line| line.contains("hash-object -w --stdin-paths"))
        .count();
    let single_clean_1 = log1
        .lines()
        .filter(|line| line.contains("hash-object -w --stdin "))
        .count();
    let scratch_config_1 = log1
        .lines()
        .filter(|line| line.contains("config -z --list") && !line.contains("--show-origin"))
        .count();
    assert_eq!(
        batch_clean_1, 1,
        "expected 1 batched hash-object call\n{log1}"
    );
    assert_eq!(
        single_clean_1, 0,
        "expected 0 single hash-object calls\n{log1}"
    );
    assert_eq!(
        scratch_config_1, 0,
        "expected 0 AttributeScratch config -z --list calls\n{log1}"
    );

    // Commit 2: edit 1 of the 11 ident files; 10 ident + doc.enc + doc.up are unchanged.
    fs::write(&log_path, b"").unwrap();
    let repo = &scratch.fixture.repo;
    let mut entries_v2 = vec![
        entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
        entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
        entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
    ];
    for (i, orig_blob) in ident_blobs.iter().enumerate() {
        let b = if i == 0 {
            blob(
                repo,
                b"edited 0 $Id: 1111111111111111111111111111111111111111 $\n",
            )
        } else {
            orig_blob.clone()
        };
        entries_v2.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
    }
    let tree2 = tree(repo, entries_v2);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());

    let rec2 = scratch.record_of(&report2.commits[0]);
    let git_entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&git_entries2, b"f_00.id").id),
        b"edited 0 $Id$\n"
    );
    // All 10 unchanged ident siblings, doc.enc, and doc.up reused their parent blobs.
    for i in 1..11 {
        let name = format!("f_{i:02}.id");
        assert_eq!(
            get(&git_entries2, name.as_bytes()).id,
            get(&git_entries1, name.as_bytes()).id
        );
    }
    assert_eq!(
        get(&git_entries2, b"doc.enc").id,
        get(&git_entries1, b"doc.enc").id
    );
    assert_eq!(
        get(&git_entries2, b"doc.up").id,
        get(&git_entries1, b"doc.up").id
    );

    let log2 = fs::read_to_string(&log_path).unwrap();
    let hash_object_calls_2 = log2
        .lines()
        .filter(|line| line.contains("hash-object"))
        .count();
    assert_eq!(
        hash_object_calls_2, 1,
        "expected exactly 1 hash-object call for 1-file edit\n{log2}"
    );
}

#[test]
fn export_never_writes_or_deletes_remote_tracking_refs() {
    let mut scratch = Scratch::new();
    let t1 = tree(
        &scratch.fixture.repo,
        vec![entry(
            b"a.txt",
            EntryKind::File,
            blob(&scratch.fixture.repo, b"one\n"),
        )],
    );
    let rev1 = scratch.revision(1, &t1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Simulate a remote-tracking ref present in Git and in the sync record.
    let main_git = scratch.record_of(&report1.commits[0]).id;
    let remote_ref = b"refs/remotes/origin/main".to_vec();
    let hex_id = hex::encode(main_git.bytes());
    scratch.git(&["update-ref", "refs/remotes/origin/main", &hex_id]);
    let sync_with_remote = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), main_git.clone()),
            (remote_ref.clone(), main_git.clone()),
        ],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let sync_id = scratch
        .fixture
        .repo
        .store()
        .put(&sync_with_remote.encode().unwrap())
        .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::GIT_IMPORT,
        &view1,
        &[sync_id],
        None,
    )
    .unwrap();

    // Create a new local commit on main and plan export.
    let t2 = tree(
        &scratch.fixture.repo,
        vec![entry(
            b"a.txt",
            EntryKind::File,
            blob(&scratch.fixture.repo, b"two\n"),
        )],
    );
    let rev2 = scratch.revision(2, &t2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();

    // Export plan must NEVER contain any ref update or deletion under refs/remotes/.
    assert!(
        report2
            .updates
            .iter()
            .all(|u| !u.name.starts_with(b"refs/remotes/")),
        "export unexpectedly targeted a remote-tracking ref: {:?}",
        report2.updates
    );
}

#[test]
fn warns_when_omitting_unmaterializable_conflicts() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;

    let binary_absent_current = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::absent(),
            base: ConflictSide::entry(EntryKind::File, blob(repo, b"\x00\x01")),
            other: ConflictSide::entry(EntryKind::File, blob(repo, b"\x00\x02")),
        },
    )
    .unwrap();

    let symlink_conflict = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-a")),
            base: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-base")),
            other: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-b")),
        },
    )
    .unwrap();

    let sub_dir = tree(
        repo,
        vec![entry(b"child.txt", EntryKind::File, blob(repo, b"hi\n"))],
    );
    let dir_vs_file_conflict = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::Directory, sub_dir),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::File, blob(repo, b"file\n")),
        },
    )
    .unwrap();

    let keep = blob(repo, b"kept\n");
    let root = tree(
        repo,
        vec![
            entry(b"bin.dat", EntryKind::Conflict, binary_absent_current),
            entry(b"dir_or_file", EntryKind::Conflict, dir_vs_file_conflict),
            entry(b"keep.txt", EntryKind::File, keep),
            entry(b"link", EntryKind::Conflict, symlink_conflict),
        ],
    );
    let rev = scratch.revision(1, &root, &[]);
    scratch.save(&rev, &[(b"main", &rev)]);

    let report = scratch.plan();
    assert_eq!(report.commits.len(), 1);
    let rev_hex = hex::encode(rev.digest());

    for omitted in ["bin.dat", "dir_or_file", "link"] {
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains(omitted) && w.contains(&rev_hex)),
            "expected warning naming {omitted} and {rev_hex}, got: {:?}",
            report.warnings
        );
    }

    // The exported Git tree still succeeds and keeps non-omitted entries.
    let rec = scratch.record_of(&report.commits[0]);
    let parsed = parse_commit_body(FORMAT, &rec.body).unwrap();
    let entries = scratch.tree_of(&parsed.tree);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, b"keep.txt");
}
