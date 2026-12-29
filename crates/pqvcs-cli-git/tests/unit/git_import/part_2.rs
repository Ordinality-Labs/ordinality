use super::{
    branch_revision, change, collect_object_files, commit_empty, config, current_view,
    fast_files_state, fixture, flat, flatten_tree_cached, fs, git, has_pending_import, import,
    import_now, init, init_git, isolate_git_env, load, object, prepare_import, refs, root,
    shallow_commits, start_repo, take_attribute_probe_tree_reads,
    take_checkout_move_git_tree_reads, take_checkout_move_ord_tree_loads, take_flatten_tree_calls,
    take_parsed_git_tree_misses, text, BTreeMap, CatFile, Change, CliError, EntryKind, EnvGuard,
    Git, GitObjectType, GitTreeEntry, ObjectFormat, ObjectId, ParsedGitTreeCache, Tree, TreeCache,
    TreeEntry, MAX_GIT_CONFIG_BYTES, MAX_SHALLOW_FILE_BYTES,
};
#[cfg(unix)]
use super::{latest_sync, GitCommitRecord};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn parsed_git_tree_cache_enforces_entry_and_tree_bounds() {
    let (f, _env) = start_repo("parsed-tree-cache-bounds");
    let root = root(&f);
    let writer = pqvcs_cli_git::git::objects::LooseWriter::new(
        root.join(".git").join("objects"),
        ObjectFormat::Sha1,
    );
    let blob_id = writer.write(GitObjectType::Blob, b"x").unwrap();
    let make_tree = |n: usize, tag: &str| {
        let entries: Vec<_> = (0..n)
            .map(|i| GitTreeEntry {
                mode: 0o100644,
                name: format!("{tag}_{i}").into_bytes(),
                id: blob_id.clone(),
            })
            .collect();
        writer
            .write(
                GitObjectType::Tree,
                &pqvcs_cli_git::git::objects::tree_body(&entries).unwrap(),
            )
            .unwrap()
    };
    let t1 = make_tree(2, "a");
    let t2 = make_tree(2, "b");
    let t3 = make_tree(2, "c");
    let huge = make_tree(6, "huge");
    writer.flush().unwrap();

    let git_bin = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let mut cache = ParsedGitTreeCache::with_limits(2, 5);

    let _ = take_parsed_git_tree_misses();
    assert_eq!(
        cache
            .get_or_parse(&mut reader, ObjectFormat::Sha1, &t1)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        cache
            .get_or_parse(&mut reader, ObjectFormat::Sha1, &t2)
            .unwrap()
            .len(),
        2
    );
    // Both t1 and t2 fit (2 trees, 4 entries <= 5); re-reading t1 is a cache hit.
    assert_eq!(
        cache
            .get_or_parse(&mut reader, ObjectFormat::Sha1, &t1)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(take_parsed_git_tree_misses(), 2);
    assert_eq!(cache.entries.len(), 2);
    assert_eq!(cache.total_entries, 4);

    // Inserting t3 evicts t1 (FIFO) so entries.len() stays <= 2.
    assert_eq!(
        cache
            .get_or_parse(&mut reader, ObjectFormat::Sha1, &t3)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(cache.entries.len(), 2);
    assert!(!cache.entries.contains_key(&t1));
    assert!(cache.entries.contains_key(&t2));
    assert!(cache.entries.contains_key(&t3));

    // A single tree exceeding max_entries (6 > 5) is returned without caching or evicting.
    assert_eq!(
        cache
            .get_or_parse(&mut reader, ObjectFormat::Sha1, &huge)
            .unwrap()
            .len(),
        6
    );
    assert!(!cache.entries.contains_key(&huge));
    assert_eq!(cache.entries.len(), 2);
}

#[test]
fn fast_files_state_and_shallow_commits_reject_oversized_and_non_regular_files() {
    let f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let git_bin = Git::find(&root(&f)).unwrap();

    // Oversized .git/config -> fast_files_state falls back to None.
    let cfg_path = root(&f).join(".git/config");
    let saved_cfg = fs::read(&cfg_path).unwrap();
    fs::File::create(&cfg_path)
        .unwrap()
        .set_len(MAX_GIT_CONFIG_BYTES + 1)
        .unwrap();
    assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
    fs::write(&cfg_path, &saved_cfg).unwrap();

    // Oversized .git/shallow -> shallow_commits fails closed.
    let shallow_path = root(&f).join(".git/shallow");
    fs::File::create(&shallow_path)
        .unwrap()
        .set_len(MAX_SHALLOW_FILE_BYTES + 1)
        .unwrap();
    assert!(matches!(
        shallow_commits(&git_bin, ObjectFormat::Sha1),
        Err(CliError::GitData(_))
    ));
    fs::remove_file(&shallow_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // FIFO .git/config and symlink to /dev/null -> fall back to None without blocking.
        fs::remove_file(&cfg_path).unwrap();
        pqvcs_cli_git::mkfifo_for_test(&cfg_path, "0600");
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        symlink("/dev/null", &cfg_path).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        fs::write(&cfg_path, &saved_cfg).unwrap();

        // FIFO .git/shallow and symlink to /dev/null -> fail closed without blocking.
        pqvcs_cli_git::mkfifo_for_test(&shallow_path, "0600");
        assert!(matches!(
            shallow_commits(&git_bin, ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&shallow_path).unwrap();
        symlink("/dev/null", &shallow_path).unwrap();
        assert!(matches!(
            shallow_commits(&git_bin, ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&shallow_path).unwrap();

        // Symlinked .git directory -> fast_files_state returns None.
        let moved_git = root(&f).join("moved-git");
        #[allow(clippy::disallowed_methods)]
        fs::rename(root(&f).join(".git"), &moved_git).unwrap();
        symlink(&moved_git, root(&f).join(".git")).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
    }
}

#[test]
fn prepare_import_reads_staged_writes_across_multi_commit_chain_and_head_move() {
    let (mut f, _env) = start_repo("batch-ryow-import");
    let root = root(&f);
    fs::write(root.join("init.txt"), b"init\n").unwrap();
    git(&root, &["add", "init.txt"]);
    commit_empty(&f, "init");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Build a 3-commit chain introducing .gitattributes and modifying files,
    // so commit 2 & 3 and checkout_tree_for_move must read staged parent
    // Change/Tree objects and staged .gitattributes probe trees from &batch.
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("sub/a.txt"), b"one\n").unwrap();
    git(&root, &["add", "sub/.gitattributes", "sub/a.txt"]);
    commit_empty(&f, "c1");

    fs::write(root.join("sub/a.txt"), b"two\n").unwrap();
    fs::write(root.join("sub/b.txt"), b"three\n").unwrap();
    git(&root, &["add", "sub/a.txt", "sub/b.txt"]);
    commit_empty(&f, "c2");

    fs::write(root.join("sub/b.txt"), b"four\n").unwrap();
    git(&root, &["add", "sub/b.txt"]);
    commit_empty(&f, "c3");

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let state = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();

    let batch = f.repo.store().batch();
    let prepared = prepare_import(
        &f.repo, &batch, &f.idx, &mapping, &git_bin, &cfg, &state, None,
    )
    .unwrap();
    assert_eq!(prepared.revisions.len(), 3);
    assert_eq!(prepared.commits.len(), 3);

    // Before batch.finish(), staged objects exist in &batch but not in repo.store().
    for id in prepared
        .revisions
        .iter()
        .chain(prepared.commits.iter())
        .chain(std::iter::once(&prepared.view.working_copy))
    {
        assert!(
            batch.contains(id).unwrap(),
            "staged object missing in batch"
        );
        assert!(
            !f.repo.store().contains(id).unwrap(),
            "staged object leaked to committed store before finish()"
        );
    }

    batch.finish().unwrap();

    // After batch.finish(), all objects are durable and CRLF attributes applied.
    let wc: Change = load(f.repo.store(), &prepared.view.working_copy).unwrap();
    let wc_flat = flat(&f, &wc.tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &wc_flat[b"sub/a.txt".as_slice()].target,)
            .unwrap(),
        b"two\r\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &wc_flat[b"sub/b.txt".as_slice()].target,)
            .unwrap(),
        b"four\r\n"
    );
}

#[test]
fn aborted_import_rolls_back_batch_leaving_zero_new_objects_or_temp_files() {
    let (mut f, _env) = start_repo("batch-abort-import");
    let root = root(&f);
    fs::write(root.join("base.txt"), b"base\n").unwrap();
    git(&root, &["add", "base.txt"]);
    commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Commit 1 is completely valid; commit 2 references a blob we delete from
    // .git/objects so import_impl stages commit 1's objects into FsStoreBatch
    // and then fails on commit 2.
    fs::write(root.join("first.txt"), b"unique-first-commit-payload\n").unwrap();
    git(&root, &["add", "first.txt"]);
    commit_empty(&f, "commit 1 valid");

    fs::write(root.join("second.txt"), b"unique-second-commit-payload\n").unwrap();
    git(&root, &["add", "second.txt"]);
    commit_empty(&f, "commit 2 broken");
    let broken_blob = text(&git(&root, &["rev-parse", "HEAD:second.txt"]));
    let blob_path = root
        .join(".git/objects")
        .join(&broken_blob[..2])
        .join(&broken_blob[2..]);
    fs::remove_file(&blob_path).unwrap();

    let objects_dir = f.repo.dir().join("objects");
    let before_objects = collect_object_files(&objects_dir);
    let before_ops = f.idx.ops().len();

    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(_)),
        "expected missing Git object error, got {err:?}"
    );

    // Dropping the uncommitted FsStoreBatch must clean every temp file and
    // leave zero newly published objects in .ord/objects (reverting to
    // unbatched FsStore::put would publish commit 1's objects here).
    let after_objects = collect_object_files(&objects_dir);
    assert_eq!(
        after_objects, before_objects,
        "aborted batched import must not leave published objects or temp files"
    );
    assert_eq!(f.idx.ops().len(), before_ops);
}

#[test]
fn gitattributes_change_reimports_root_and_nested_files_with_overrides() {
    let (mut f, _env) = start_repo("import-gitattributes-change");
    let root = root(&f);
    fs::create_dir_all(root.join("sub/keep")).unwrap();
    fs::write(root.join("a.txt"), b"one\ntwo\n").unwrap();
    fs::write(root.join("sub/b.txt"), b"three\nfour\n").unwrap();
    fs::write(root.join("sub/keep/.gitattributes"), b"* -text\n").unwrap();
    fs::write(root.join("sub/keep/c.txt"), b"five\nsix\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let tip1 = branch_revision(&f, b"main");
    let flat1 = flat(&f, &change(&f, &tip1).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"a.txt".as_slice()].target).unwrap(),
        b"one\ntwo\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/b.txt".as_slice()].target)
            .unwrap(),
        b"three\nfour\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/keep/c.txt".as_slice()].target)
            .unwrap(),
        b"five\nsix\n"
    );

    // Add root `.gitattributes` without touching `a.txt` or `sub/`.
    fs::write(root.join(".gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    git(&root, &["add", ".gitattributes"]);
    commit_empty(&f, "add root gitattributes");
    import_now(&mut f);

    let tip2 = branch_revision(&f, b"main");
    let flat2 = flat(&f, &change(&f, &tip2).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat2[b"a.txt".as_slice()].target).unwrap(),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat2[b"sub/b.txt".as_slice()].target)
            .unwrap(),
        b"three\r\nfour\r\n"
    );
    // Nested `sub/keep/.gitattributes` (`* -text`) override must be honored.
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat2[b"sub/keep/c.txt".as_slice()].target)
            .unwrap(),
        b"five\nsix\n"
    );

    // Removing root `.gitattributes` (reverting to Commit 1's Git tree) must reconvert back to LF.
    git(&root, &["rm", ".gitattributes"]);
    commit_empty(&f, "remove root gitattributes");
    import_now(&mut f);

    let tip3 = branch_revision(&f, b"main");
    let flat3 = flat(&f, &change(&f, &tip3).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat3[b"a.txt".as_slice()].target).unwrap(),
        b"one\ntwo\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat3[b"sub/b.txt".as_slice()].target)
            .unwrap(),
        b"three\nfour\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat3[b"sub/keep/c.txt".as_slice()].target)
            .unwrap(),
        b"five\nsix\n"
    );
}

#[test]
fn delegated_smudge_filter_reimports_unchanged_subdirectory_with_override() {
    let (mut f, _env) = start_repo("import-delegated-smudge-subdir");
    let root = root(&f);
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(root.join("tools/smudge.sh"), b"tr a-z A-Z\n").unwrap();
    git(&root, &["config", "filter.custom.clean", "cat"]);
    git(
        &root,
        &["config", "filter.custom.smudge", "sh tools/smudge.sh"],
    );
    git(&root, &["config", "filter.custom.required", "true"]);

    fs::create_dir_all(root.join("sub/override")).unwrap();
    fs::write(root.join(".gitattributes"), b"*.filt filter=custom\n").unwrap();
    fs::write(root.join("top.txt"), b"v1\n").unwrap();
    fs::write(root.join("sub/a.filt"), b"hello\n").unwrap();
    fs::write(
        root.join("sub/override/.gitattributes"),
        b"*.filt -filter\n",
    )
    .unwrap();
    fs::write(root.join("sub/override/b.filt"), b"keep\n").unwrap();
    git(&root, &["add", ".gitattributes", "top.txt", "sub"]);
    commit_empty(&f, "initial");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let tip1 = branch_revision(&f, b"main");
    let flat1 = flat(&f, &change(&f, &tip1).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"HELLO\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &flat1[b"sub/override/b.filt".as_slice()].target
        )
        .unwrap(),
        b"keep\n"
    );

    // Update the external smudge filter script and commit an unrelated top-level edit.
    fs::write(root.join("tools/smudge.sh"), b"printf 'SMUDGED\\n'\n").unwrap();
    fs::write(root.join("top.txt"), b"v2\n").unwrap();
    git(&root, &["add", "top.txt"]);
    commit_empty(&f, "unrelated edit");
    import_now(&mut f);

    let tip2 = branch_revision(&f, b"main");
    let flat2 = flat(&f, &change(&f, &tip2).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat2[b"sub/a.filt".as_slice()].target)
            .unwrap(),
        b"SMUDGED\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &flat2[b"sub/override/b.filt".as_slice()].target
        )
        .unwrap(),
        b"keep\n"
    );
}

#[test]
fn delegated_smudge_filter_only_in_pruned_subdir_reimports_after_filter_change() {
    let (mut f, _env) = start_repo("import-delegated-smudge-pruned-subdir-only");
    let root = root(&f);
    git(&root, &["config", "filter.tag.clean", "cat"]);
    git(&root, &["config", "filter.tag.smudge", "sed 's/^/v1:/'"]);
    git(&root, &["config", "filter.tag.required", "true"]);

    fs::create_dir_all(root.join("sub/override")).unwrap();
    fs::write(root.join("root.txt"), b"one\n").unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.dat filter=tag\n").unwrap();
    fs::write(root.join("sub/file.dat"), b"hello\n").unwrap();
    fs::write(root.join("sub/override/.gitattributes"), b"*.dat -filter\n").unwrap();
    fs::write(root.join("sub/override/keep.dat"), b"keep\n").unwrap();
    git(&root, &["add", "root.txt", "sub"]);
    commit_empty(&f, "initial");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let tip1 = branch_revision(&f, b"main");
    let flat1 = flat(&f, &change(&f, &tip1).tree);
    let git_v1 = git(&root, &["cat-file", "--filters", "HEAD:sub/file.dat"]);
    assert_eq!(git_v1, b"v1:hello\n");
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat1[b"sub/file.dat".as_slice()].target)
            .unwrap(),
        git_v1
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &flat1[b"sub/override/keep.dat".as_slice()].target
        )
        .unwrap(),
        b"keep\n"
    );

    // Update the smudge filter and commit an unrelated root edit so `sub/` is
    // unchanged relative to its parent tree and pruned by the initial probe.
    git(&root, &["config", "filter.tag.smudge", "sed 's/^/v2:/'"]);
    fs::write(root.join("root.txt"), b"two\n").unwrap();
    git(&root, &["add", "root.txt"]);
    commit_empty(&f, "unrelated root edit");
    import_now(&mut f);

    let tip2 = branch_revision(&f, b"main");
    let flat2 = flat(&f, &change(&f, &tip2).tree);
    let git_v2 = git(&root, &["cat-file", "--filters", "HEAD:sub/file.dat"]);
    assert_eq!(git_v2, b"v2:hello\n");
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat2[b"sub/file.dat".as_slice()].target)
            .unwrap(),
        git_v2
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &flat2[b"sub/override/keep.dat".as_slice()].target
        )
        .unwrap(),
        b"keep\n"
    );
}

#[test]
fn pruned_subdir_gitattributes_without_delegated_rules_keeps_pruned_probe_fast_path() {
    let (mut f, _env) = start_repo("import-pruned-non-delegated-fast-path");
    let root = root(&f);
    fs::write(root.join(".gitattributes"), b"*.txt text eol=lf\n").unwrap();
    fs::write(root.join("root.txt"), b"v1\n").unwrap();
    let dir_count = 32_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".gitattributes"), b"*.log text eol=lf\n").unwrap();
        fs::write(dir.join("file.log"), format!("initial {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial non-delegated attrs");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join("root.txt"), b"v2\n").unwrap();
    git(&root, &["add", "root.txt"]);
    commit_empty(&f, "unrelated root edit");

    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let reads = take_attribute_probe_tree_reads();
    // Without delegated rules in root or subdirectory `.gitattributes`,
    // incremental import must keep the pruned probe fast path and avoid an
    // unpruned re-probe that would walk all 32 unchanged subdirectories.
    assert!(
        reads < dir_count,
        "expected pruned probe fast path (< {dir_count} tree reads), got {reads}"
    );
}

#[test]
fn fallback_on_loose_annotated_tag_scans_loose_refs_only_once() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    fs::write(repo_root.join("hello.txt"), "hello\n").unwrap();
    git(&repo_root, &["add", "hello.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    init(&mut f);
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // Create a loose annotated tag so the fast ref reader returns FastRead::Fallback.
    git(
        &repo_root,
        &["tag", "-a", "v1.0", "-m", "annotated release"],
    );

    refs::reset_files_state_scan_count();
    let pending = has_pending_import(&f.repo, &f.idx).unwrap();
    assert!(
        pending,
        "annotated tag should be detected as pending import"
    );
    assert_eq!(
        refs::files_state_scan_count(),
        1,
        "has_pending_import must not scan loose refs twice on fallback"
    );

    refs::reset_files_state_scan_count();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        refs::files_state_scan_count(),
        1,
        "import_impl must not scan loose refs twice on fallback"
    );

    // Once synced, removing the ref-state-cache exercises the uncached fallback
    // on the loose annotated tag, which must still scan loose refs only once.
    let _ = fs::remove_file(f.repo.dir().join("git").join("ref-state-cache"));
    refs::reset_files_state_scan_count();
    let pending_after = has_pending_import(&f.repo, &f.idx).unwrap();
    assert!(!pending_after);
    assert_eq!(
        refs::files_state_scan_count(),
        1,
        "synced has_pending_import must not scan loose refs twice on fallback"
    );
}

#[cfg(unix)]
#[test]
fn filtered_import_batches_cat_file_and_skips_config_list() {
    let (mut f, mut env) = start_repo("batch-import-counts");
    let root = root(&f);
    fs::write(root.join(".gitattributes"), b"*.txt ident\n").unwrap();
    for i in 0..20 {
        fs::write(
            root.join(format!("file_{i:02}.txt")),
            format!("v1 {i} $Id$\n"),
        )
        .unwrap();
    }
    git(&root, &["add", "-A"]);
    commit_empty(&f, "c1: 20 ident files");

    // Second commit keeps the exact same .gitattributes and edits 2 files.
    fs::write(root.join("file_00.txt"), b"v2 0 $Id$\n").unwrap();
    fs::write(root.join("file_01.txt"), b"v2 1 $Id$\n").unwrap();
    git(&root, &["add", "-A"]);
    commit_empty(&f, "c2: same gitattributes");

    // Third commit changes .gitattributes and edits 1 file.
    fs::write(root.join(".gitattributes"), b"*.txt ident\n*.extra ident\n").unwrap();
    fs::write(root.join("file_02.txt"), b"v3 2 $Id$\n").unwrap();
    git(&root, &["add", "-A"]);
    commit_empty(&f, "c3: changed gitattributes");

    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();

    let log_path = f.repo.dir().join("git-invocations.log");
    let wrapper_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("import-wrapper-bin");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        wrapper_dir.path(),
        "git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    env.set("ORD_GIT", &wrapper);

    import_now(&mut f);

    // Verify all 20 ident files in HEAD were smudged accurately.
    let sync = latest_sync(&f);
    let head_record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
    let head_change = change(&f, &head_record.revision);
    let head_flat = flat(&f, &head_change.tree);
    for i in 0..20 {
        let name = format!("file_{i:02}.txt");
        let blob_hex = text(&git(&root, &["rev-parse", &format!("HEAD:{name}")]));
        let content =
            pqvcs_kernel::chunk::read_file(f.repo.store(), &head_flat[name.as_bytes()].target)
                .unwrap();
        let prefix = match i {
            0 => "v2 0",
            1 => "v2 1",
            2 => "v3 2",
            _ => &format!("v1 {i}"),
        };
        assert_eq!(
            content,
            format!("{prefix} $Id: {blob_hex} $\n").into_bytes()
        );
    }

    let log = fs::read_to_string(&log_path).unwrap();
    let batch_filters_count = log
        .lines()
        .filter(|line| line.contains("cat-file --batch --filters"))
        .count();
    let single_filters_count = log
        .lines()
        .filter(|line| line.contains("cat-file --filters"))
        .count();
    let scratch_config_list_count = log
        .lines()
        .filter(|line| line.contains("config -z --list") && !line.contains("--show-origin"))
        .count();

    // At most 1 batch reader per distinct .gitattributes state (2 states across 3 commits).
    assert!(
        batch_filters_count <= 2,
        "expected <= 2 cat-file --batch --filters spawns, got {batch_filters_count}\nlog:\n{log}"
    );
    assert!(
        batch_filters_count >= 1,
        "expected at least 1 cat-file --batch --filters spawn\nlog:\n{log}"
    );
    assert_eq!(
        single_filters_count, 0,
        "expected 0 per-file cat-file --filters spawns\nlog:\n{log}"
    );
    assert_eq!(
        scratch_config_list_count, 0,
        "expected 0 AttributeScratch config -z --list spawns\nlog:\n{log}"
    );
}

#[test]
fn flatten_tree_cached_reads_each_unique_tree_once() {
    use pqvcs_kernel_test_support::CountingStore;

    let f = fixture();
    let file_id = ObjectId::of_encoded(f.repo.config().hash, b"leaf");
    let shared = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"leaf.txt".to_vec(),
                kind: EntryKind::File,
                target: file_id.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root = f
        .repo
        .store()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: shared.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: shared.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let counting = CountingStore::new(f.repo.store());
    let mut cache = TreeCache::new(&counting);
    let mut out = BTreeMap::new();
    flatten_tree_cached(&mut cache, &root, b"", &mut out).unwrap();
    assert_eq!(out.get(b"a/leaf.txt".as_slice()).unwrap().target, file_id);
    assert_eq!(out.get(b"b/leaf.txt".as_slice()).unwrap().target, file_id);
    assert_eq!(
        counting.get_ids().as_slice(),
        &[root, shared],
        "each unique Tree must be read from the object store at most once"
    );
}

#[test]
fn checkout_tree_for_move_skips_unchanged_subtrees_on_single_file_head_move() {
    let (mut f, _env) = start_repo("move-read-count");
    let root = root(&f);
    let dir_count = 64_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("v1 {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    let c1 = commit_empty(&f, "c1");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join("d000/file.txt"), b"v2 0\n").unwrap();
    git(&root, &["add", "d000/file.txt"]);
    let _c2 = commit_empty(&f, "c2");
    import_now(&mut f);

    let before_wc = change(&f, &current_view(&f).working_copy);
    let before_root: Tree = object(&f, &before_wc.tree);

    // Switch HEAD back to already-mapped c1: only d000 changed.
    git(&root, &["checkout", "-q", &c1]);
    let _ = take_checkout_move_git_tree_reads();
    let _ = take_checkout_move_ord_tree_loads();
    let _ = take_flatten_tree_calls();
    import_now(&mut f);
    let git_tree_reads = take_checkout_move_git_tree_reads();
    let ord_tree_loads = take_checkout_move_ord_tree_loads();
    let flatten_calls = take_flatten_tree_calls();

    assert!(
        git_tree_reads <= 12,
        "expected O(changed directories) Git tree reads (<= 12 for {dir_count} dirs), got {git_tree_reads}"
    );
    assert!(
        ord_tree_loads <= 6,
        "expected O(changed directories) Ordinality tree loads (<= 6 for {dir_count} dirs), got {ord_tree_loads}"
    );
    assert_eq!(
        flatten_calls, 0,
        "clean working copy should perform zero flatten_tree walks in filter_wc_state"
    );

    let after_wc = change(&f, &current_view(&f).working_copy);
    let after_root: Tree = object(&f, &after_wc.tree);
    for i in 1..dir_count {
        let name = format!("d{i:03}");
        assert_eq!(
            after_root.get(name.as_bytes()).unwrap().target,
            before_root.get(name.as_bytes()).unwrap().target,
            "unchanged directory {name} should reuse its exact Ordinality ObjectId"
        );
    }
    let after_flat = flat(&f, &after_wc.tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &after_flat[b"d000/file.txt".as_slice()].target,
        )
        .unwrap(),
        b"v1 0\n"
    );
}
