//! Debug-counter regression tests for `.ord/git/tree-summary-cache` across
//! incremental Git import, standalone Git export, staged-tree rehydration,
//! corrupt-cache fallback, and `TreeBudget` enforcement.

use std::fs;
use std::path::Path;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config;
use pqvcs_cli_git::git::export::format::git_hex;
use pqvcs_cli_git::git::export::rehydrate::rehydrate_commits;
use pqvcs_cli_git::git::export::{export_with_config, store};
use pqvcs_cli_git::git::import::import;
use pqvcs_cli_git::git::import::tree_budget::take_tree_budget_reads;
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

fn run_git(root: &Path, args: &[&str]) -> String {
    let out = real_git(root, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn setup_git_repo() -> (Fixture, EnvGuard) {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);
    let root = f.repo.root();
    run_git(root, &["init", "--template=", "-qb", "main"]);
    run_git(root, &["config", "user.name", "Test User"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "core.autocrlf", "false"]);
    run_git(root, &["config", "core.filemode", "false"]);
    (f, env)
}

fn store_blob(f: &Fixture, data: &[u8]) -> ObjectId {
    f.repo
        .store()
        .put(
            &Blob {
                content: data.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
}

fn store_tree(f: &Fixture, mut entries: Vec<TreeEntry>) -> ObjectId {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    f.repo
        .store()
        .put(&Tree::new(entries).unwrap().encode().unwrap())
        .unwrap()
}

fn tree_entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind,
        target,
    }
}

#[test]
fn warm_incremental_import_scales_with_changed_dirs_and_zero_parent_ord_decodes() {
    let (mut f, _env) = setup_git_repo();
    let root = f.repo.root().to_path_buf();
    let dir_count = 48_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("base {i}\n")).unwrap();
    }
    run_git(&root, &["add", "."]);
    run_git(&root, &["commit", "-m", "initial"]);

    colocate::colocate(&f.repo).unwrap();

    // First import populates `.ord/git/tree-summary-cache`.
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    let cache_path = f.repo.dir().join("git").join("tree-summary-cache");
    assert!(
        cache_path.is_file(),
        "initial import should persist .ord/git/tree-summary-cache"
    );

    // Modify a single file in one directory and create a new Git commit.
    fs::write(root.join("d000/file.txt"), b"updated-1\n").unwrap();
    run_git(&root, &["add", "d000/file.txt"]);
    run_git(&root, &["commit", "-m", "update one file"]);

    let _ = take_tree_budget_reads();
    let _ = take_ord_attr_tree_decodes();

    // Warm incremental import in a fresh session (new ImportCaches).
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let budget_reads = take_tree_budget_reads();
    let ord_decodes = take_ord_attr_tree_decodes();

    // Warm import reads only root + 1 changed directory (2 reads for conversion,
    // plus at most 2-4 for checkout_head_move if it walks skip_invalid_names=false
    // on root/changed dir), far below the 48 unchanged sibling directories.
    assert!(
        budget_reads <= 6,
        "warm single-file import must perform O(changed dirs) Git tree budget reads (got {budget_reads} for {dir_count} dirs)"
    );
    assert_eq!(
        ord_decodes, 0,
        "warm single-file import must decode 0 unchanged parent Ordinality trees (got {ord_decodes})"
    );

    // Corrupting the cache file must fall back cleanly to full traversal.
    fs::write(&cache_path, b"corrupt-truncated").unwrap();
    fs::write(root.join("d001/file.txt"), b"updated-2\n").unwrap();
    run_git(&root, &["add", "d001/file.txt"]);
    run_git(&root, &["commit", "-m", "update after corrupt cache"]);

    let _ = take_tree_budget_reads();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    let cold_reads = take_tree_budget_reads();
    assert!(
        cold_reads >= dir_count,
        "corrupt cache must fail closed and fall back to full traversal (got {cold_reads})"
    );
}

#[test]
fn warm_standalone_export_and_rehydrate_decode_only_changed_dirs() {
    let (mut f, _env) = setup_git_repo();
    let root = f.repo.root().to_path_buf();
    colocate::colocate(&f.repo).unwrap();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &f.repo).unwrap();

    let dir_count = 36_usize;
    let mut subdirs: Vec<TreeEntry> = (0..dir_count)
        .map(|i| {
            let b = store_blob(&f, format!("init {i}\n").as_bytes());
            let sub = store_tree(&f, vec![tree_entry(b"file.txt", EntryKind::File, b)]);
            tree_entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
        })
        .collect();

    let root0 = store_tree(&f, subdirs.clone());
    let rev0 = store(
        &f.repo,
        &Change {
            id: ChangeId([1; 16]),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: root0.clone(),
            description: b"base".to_vec(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let wc0 = store(
        &f.repo,
        &Change {
            id: ChangeId([99; 16]),
            parents: vec![rev0.clone()],
            predecessors: Vec::new(),
            tree: root0,
            description: Vec::new(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let view0 = View::new(wc0.clone(), vec![(b"main".to_vec(), rev0.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &view0,
        &[rev0.clone(), wc0],
        None,
    )
    .unwrap();

    // First standalone export (snapshot_tree = None) populates `.ord/git/tree-summary-cache`.
    let mapping0 = mapping::load(&f.repo, &f.idx).unwrap();
    let report0 =
        export_with_config(&f.repo, &mut f.idx, &f.device, &mapping0, &git, &cfg, None).unwrap();
    assert_eq!(report0.commits.len(), 1);
    let base_git = report0.commits[0].git.clone();
    run_git(
        &root,
        &["update-ref", "refs/heads/main", &git_hex(&base_git)],
    );
    let sync0 = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), base_git)],
        vec![report0.commits[0].record.clone()],
        Vec::new(),
    )
    .unwrap();
    let sync0_id = store(&f.repo, &sync0).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_EXPORT,
        &view0,
        &[sync0_id],
        None,
    )
    .unwrap();

    // Save the cache snapshot containing only the base tree so we can later
    // test rehydration with only the base tree warm in cache.
    let cache_path = f.repo.dir().join("git").join("tree-summary-cache");
    let base_only_cache = fs::read(&cache_path).unwrap();

    // Create 1 new Ordinality revision modifying only directory d00.
    let updated_blob = store_blob(&f, b"updated-standalone\n");
    let updated_sub = store_tree(
        &f,
        vec![tree_entry(b"file.txt", EntryKind::File, updated_blob)],
    );
    subdirs[0].target = updated_sub;
    let root1 = store_tree(&f, subdirs);
    let rev1 = store(
        &f.repo,
        &Change {
            id: ChangeId([2; 16]),
            parents: vec![rev0],
            predecessors: Vec::new(),
            tree: root1.clone(),
            description: b"second".to_vec(),
            time: 1_700_000_001_000,
        },
    )
    .unwrap();
    let wc1 = store(
        &f.repo,
        &Change {
            id: ChangeId([98; 16]),
            parents: vec![rev1.clone()],
            predecessors: Vec::new(),
            tree: root1,
            description: Vec::new(),
            time: 1_700_000_001_000,
        },
    )
    .unwrap();
    let view1 = View::new(wc1.clone(), vec![(b"main".to_vec(), rev1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &view1,
        &[rev1, wc1],
        None,
    )
    .unwrap();

    // Warm standalone export: only root1 + d00 = 2 Ordinality tree decodes!
    let mapping1 = mapping::load(&f.repo, &f.idx).unwrap();
    let _ = take_ord_attr_tree_decodes();
    let report1 =
        export_with_config(&f.repo, &mut f.idx, &f.device, &mapping1, &git, &cfg, None).unwrap();
    assert_eq!(report1.commits.len(), 1);
    let export_decodes = take_ord_attr_tree_decodes();
    assert_eq!(
        export_decodes, 2,
        "warm standalone export must decode only root + 1 changed dir (got {export_decodes})"
    );

    // Prune the exported commit + root tree from Git, restore the base-only
    // cache (so root1/d00 are NOT yet cached, while base + 35 unchanged dirs ARE),
    // and verify rehydrate_commits decodes only root1 + d00 = 2 trees!
    let exported = &report1.commits[0];
    let rec = GitCommitRecord::decode(&f.repo.store().get(&exported.record).unwrap()).unwrap();
    let parsed = parse_commit_body(ObjectFormat::Sha1, &rec.body).unwrap();
    for git_id in [&exported.git, &parsed.tree] {
        let hex_id = git_hex(git_id);
        let obj_path = root
            .join(".git/objects")
            .join(&hex_id[..2])
            .join(&hex_id[2..]);
        let _ = fs::remove_file(obj_path);
    }
    fs::write(&cache_path, &base_only_cache).unwrap();

    let _ = take_ord_attr_tree_decodes();
    let warnings = rehydrate_commits(
        &f.repo,
        &git,
        &cfg,
        &mapping1,
        std::slice::from_ref(&exported.record),
    )
    .unwrap();
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    let rehydrate_decodes = take_ord_attr_tree_decodes();
    assert_eq!(
        rehydrate_decodes, 2,
        "warm rehydrate_commits must decode only root + 1 changed dir (got {rehydrate_decodes})"
    );
}

#[test]
fn warm_persistent_cache_still_enforces_tree_budget_depth_limit() {
    let (mut f, _env) = setup_git_repo();
    let root = f.repo.root().to_path_buf();
    colocate::colocate(&f.repo).unwrap();

    // Create a valid 200-level nested Git tree and commit it so import caches it.
    let writer = LooseWriter::new(root.join(".git/objects"), ObjectFormat::Sha1);
    let blob_id = writer.write(GitObjectType::Blob, b"leaf\n").unwrap();
    let mut deep_tree = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100644,
                name: b"leaf.txt".to_vec(),
                id: blob_id,
            }])
            .unwrap(),
        )
        .unwrap();
    for _ in 0..200 {
        deep_tree = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o040000,
                    name: b"n".to_vec(),
                    id: deep_tree,
                }])
                .unwrap(),
            )
            .unwrap();
    }
    writer.flush().unwrap();

    let commit1 = run_git(
        &root,
        &["commit-tree", &git_hex(&deep_tree), "-m", "deep-200"],
    );
    run_git(&root, &["update-ref", "refs/heads/main", &commit1]);
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // Now wrap the already-cached 200-level tree in 60 more levels (total 260 >= MAX_DEPTH 256).
    let mut too_deep = deep_tree;
    for _ in 0..60 {
        too_deep = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o040000,
                    name: b"w".to_vec(),
                    id: too_deep,
                }])
                .unwrap(),
            )
            .unwrap();
    }
    writer.flush().unwrap();

    let commit2 = run_git(
        &root,
        &[
            "commit-tree",
            &git_hex(&too_deep),
            "-p",
            &commit1,
            "-m",
            "too-deep-260",
        ],
    );
    run_git(&root, &["update-ref", "refs/heads/main", &commit2]);

    // Warm import must still reject the tree for exceeding MAX_DEPTH.
    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        err.to_string().contains("depth limit")
            || format!("{err:?}").contains("working-copy tree depth limit"),
        "expected TreeBudget depth limit error on warm cache, got: {err:?}"
    );
}
