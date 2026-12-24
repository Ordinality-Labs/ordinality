use super::*;
use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::wc::state::WcRecord;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::history::{Change, EntryKind, View};
use std::fs;
use std::io::Write;
use std::process::Command;

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new("git");
    pqvcs_cli_core::env::apply_to_command(&mut command);
    let mut child = command
        .current_dir(root)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn root(f: &pqvcs_cli_core::ops::test_support::Fixture) -> std::path::PathBuf {
    f._dir.0.clone()
}

fn init_git(f: &pqvcs_cli_core::ops::test_support::Fixture) {
    let root = root(f);
    git(&root, &["init", "-q"]);
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
}

fn commit_empty(f: &pqvcs_cli_core::ops::test_support::Fixture, message: &str) -> String {
    let root = root(f);
    git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            message,
        ],
    );
    text(&git(&root, &["rev-parse", "HEAD"]))
}

fn text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_string()
}

fn import_now(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

fn latest_sync(f: &pqvcs_cli_core::ops::test_support::Fixture) -> GitSyncRecord {
    let id = f.idx.git_syncs().last().unwrap();
    GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn object<T: Canonical>(f: &pqvcs_cli_core::ops::test_support::Fixture, id: &ObjectId) -> T {
    T::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn change(f: &pqvcs_cli_core::ops::test_support::Fixture, id: &ObjectId) -> Change {
    object(f, id)
}

fn flat(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    tree: &ObjectId,
) -> BTreeMap<Vec<u8>, Entry> {
    let mut out = BTreeMap::new();
    flatten_tree(f.repo.store(), tree, b"", &mut out).unwrap();
    out
}

fn start_repo(name: &str) -> (pqvcs_cli_core::ops::test_support::Fixture, EnvGuard) {
    let _ = name;
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);
    init_git(&f);
    (f, env)
}

fn commit_tree(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    parent: &str,
    message: &str,
) -> String {
    let root = root(f);
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    text(&git(
        &root,
        &["commit-tree", &tree, "-p", parent, "-m", message],
    ))
}

fn branch_revision(f: &pqvcs_cli_core::ops::test_support::Fixture, branch: &[u8]) -> ObjectId {
    current_view(f)
        .branches()
        .iter()
        .find(|(name, _)| name == branch)
        .map(|(_, revision)| revision.clone())
        .unwrap()
}

fn mapped_git(f: &pqvcs_cli_core::ops::test_support::Fixture, revision: &ObjectId) -> String {
    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
    hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
}

fn build_shared_subtree_dag(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
    let blob_hex = text(&git_stdin(
        root,
        &["hash-object", "-w", "--stdin"],
        b"marker\n",
    ));
    let mut tree_hex = text(&git_stdin(
        root,
        &["mktree"],
        format!("100644 blob {blob_hex}\tf.txt\n").as_bytes(),
    ));
    for _ in 0..levels {
        tree_hex = text(&git_stdin(
            root,
            &["mktree"],
            format!("040000 tree {tree_hex}\ta\n040000 tree {tree_hex}\tb\n").as_bytes(),
        ));
    }
    let commit_hex = text(&git(
        root,
        &["commit-tree", &tree_hex, "-m", "shared-subtree DAG"],
    ));
    git(root, &["update-ref", "refs/heads/main", &commit_hex]);
    (parse_git_id(&tree_hex), parse_git_id(&commit_hex))
}

fn build_nested_git_tree(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
    let mut stream = String::with_capacity(levels * 2 + 160);
    stream.push_str(
        "commit refs/heads/main\n\
         mark :1\n\
         committer Test <test@example.com> 0 +0000\n\
         data 16\n\
         deep nested tree\n\
         M 100644 inline ",
    );
    for _ in 0..levels {
        stream.push_str("d/");
    }
    stream.push_str(
        "f.txt\n\
         data 5\n\
         deep\n\
         \n\
         get-mark :1\n\
         ls :1 \"\"\n\
         done\n",
    );
    let out = text(&git_stdin(
        root,
        &["fast-import", "--quiet", "--done"],
        stream.as_bytes(),
    ));
    let mut lines = out.lines();
    let commit_hex = lines.next().expect("fast-import commit mark").trim();
    let tree_line = lines.next().expect("fast-import root tree");
    let tree_hex = tree_line
        .strip_prefix("040000 tree ")
        .expect("fast-import tree line prefix")
        .trim();
    (parse_git_id(tree_hex), parse_git_id(commit_hex))
}

fn current_view(f: &pqvcs_cli_core::ops::test_support::Fixture) -> View {
    object(f, f.idx.current_view().unwrap())
}

fn parse_git_id(hex_str: &str) -> GitId {
    let bytes = hex::decode(hex_str.trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
}

#[test]
fn import_limit_stops_at_boundary_commits() {
    let (mut f, mut env) = start_repo("limit");
    commit_empty(&f, "base");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    for message in ["c1", "c2", "c3", "c4"] {
        commit_empty(&f, message);
    }
    env.set(IMPORT_LIMIT_ENV, "2");
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 2);
    let records: Vec<GitCommitRecord> = sync.commits.iter().map(|id| object(&f, id)).collect();
    assert_eq!(
        hex::encode(records[0].id.bytes()),
        text(&git(&root(&f), &["rev-parse", "HEAD~1"]))
    );
    assert_eq!(
        hex::encode(records[1].id.bytes()),
        text(&git(&root(&f), &["rev-parse", "HEAD"]))
    );
    let older = change(&f, &records[0].revision);
    let newer = change(&f, &records[1].revision);
    assert!(
        older.parents.is_empty(),
        "commit beyond the limit is a boundary"
    );
    assert_eq!(newer.parents, vec![records[0].revision.clone()]);
}

#[test]
fn changed_tips_are_imported_before_ancestors_use_the_limit() {
    let (mut f, mut env) = start_repo("tips-before-ancestors");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let mut main = base.clone();
    let mut topic = base;
    for n in 0..3 {
        main = commit_tree(&f, &main, &format!("main {n}"));
        topic = commit_tree(&f, &topic, &format!("topic {n}"));
    }
    git(&root, &["update-ref", "refs/heads/main", &main]);
    git(&root, &["update-ref", "refs/heads/topic", &topic]);
    env.set(IMPORT_LIMIT_ENV, "3");
    import_now(&mut f);

    assert_eq!(latest_sync(&f).commits.len(), 3);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), main);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), topic);
}

#[test]
fn conversion_modes_submodules_foreign_entries_and_sor_warning() {
    let (mut f, _env) = start_repo("conversion");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    fs::write(root.join("exec"), b"#!/bin/sh\n").unwrap();
    git(&root, &["add", "exec"]);
    git(&root, &["update-index", "--chmod=+x", "exec"]);
    let blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"content",
    ));
    let link_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"target",
    ));
    let attrs_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"crlf.txt text eol=crlf\n",
    ));
    let lf_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"a\nb\n",
    ));
    for (mode, oid, path) in [
        ("100644", blob.as_str(), "file"),
        ("100644", attrs_blob.as_str(), ".gitattributes"),
        ("100644", lf_blob.as_str(), "crlf.txt"),
        ("100644", blob.as_str(), ".ord/in"),
        ("120000", link_blob.as_str(), "link"),
        ("160000", base.as_str(), "sub"),
    ] {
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
    commit_empty(&f, "tip");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 1);
    let record: GitCommitRecord = object(&f, &sync.commits[0]);
    assert_eq!(record.origin, Origin::Observed);
    let imported = change(&f, &record.revision);
    let flat = flat(&f, &imported.tree);
    assert_eq!(flat[b"file".as_slice()].kind, EntryKind::File);
    assert_eq!(flat[b"exec".as_slice()].kind, EntryKind::Executable);
    assert_eq!(flat[b"link".as_slice()].kind, EntryKind::Symlink);
    assert_eq!(flat[b"sub".as_slice()].kind, EntryKind::Submodule);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"crlf.txt".as_slice()].target)
            .unwrap(),
        b"a\r\nb\r\n"
    );
    let link: GitLink = object(&f, &flat[b"sub".as_slice()].target);
    assert_eq!(hex::encode(link.id.bytes()), base);
    assert!(!flat.contains_key(b".ord/in".as_slice()));
    assert_eq!(record.foreign_entries().len(), 1);
    assert_eq!(record.foreign_entries()[0].path, b".ord");
    let warning = foreign_warning(b".ord", &record.id).unwrap();
    assert!(warning.contains(".ord"));
    assert!(warning.contains(&hex::encode(record.id.bytes())));
}

#[test]
fn revision_reachability_follows_only_first_class_parents() {
    let f = fixture();
    let parent_change = Change {
        id: ChangeId([90; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: store(f.repo.store(), &Tree::empty()).unwrap(),
        description: b"parent".to_vec(),
        time: 0,
    };
    let parent = store(f.repo.store(), &parent_change).unwrap();
    let child = store(
        f.repo.store(),
        &Change {
            id: ChangeId([91; 16]),
            parents: vec![parent.clone()],
            predecessors: Vec::new(),
            tree: parent_change.tree.clone(),
            description: b"child".to_vec(),
            time: 0,
        },
    )
    .unwrap();
    let unrelated = store(
        f.repo.store(),
        &Change {
            id: ChangeId([92; 16]),
            parents: Vec::new(),
            predecessors: vec![parent.clone()],
            tree: parent_change.tree,
            description: b"predecessor is not ancestry".to_vec(),
            time: 0,
        },
    )
    .unwrap();
    assert!(revision_reaches(f.repo.store(), &child, &parent).unwrap());
    assert!(!revision_reaches(f.repo.store(), &unrelated, &parent).unwrap());
    assert!(revision_reaches(f.repo.store(), &parent, &parent).unwrap());
}

#[test]
fn rejects_30_level_shared_subtree_git_dag_within_budget() {
    let (mut f, _env) = start_repo("dag-30");
    let root = root(&f);
    let (tree_id, commit_id) = build_shared_subtree_dag(&root, 30);
    super::super::colocate::colocate(&f.repo).unwrap();

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    assert_eq!(
        available_commit_tree(&mut reader, &commit_id).unwrap(),
        Some(tree_id.clone())
    );
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            f.repo.store(),
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));
    let mut shape = GitTreeShape::default();
    let mut budget_cache = TreeBudgetCache::new();
    assert!(matches!(
        flatten_git_tree(
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut shape
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            ))
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn rejects_300_level_nested_git_and_ord_trees_within_budget() {
    let (mut f, _env) = start_repo("deep-300");
    let root = root(&f);
    let (tree_id, commit_id) = build_nested_git_tree(&root, 300);
    super::super::colocate::colocate(&f.repo).unwrap();

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    assert!(matches!(
        available_commit_tree(&mut reader, &commit_id),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            f.repo.store(),
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    let mut shape = GitTreeShape::default();
    let mut budget_cache = TreeBudgetCache::new();
    assert!(matches!(
        flatten_git_tree(
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut shape
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            ))
        ),
        "unexpected error: {err:?}"
    );

    let batch = f.repo.store().batch();
    let mut ord_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
    for _ in 0..300 {
        ord_tree = batch
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: ord_tree,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
    }
    batch.finish().unwrap();
    let mut flat_out = BTreeMap::new();
    assert!(matches!(
        flatten_tree(f.repo.store(), &ord_tree, b"", &mut flat_out),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
}

#[test]
fn attribute_probe_prunes_unchanged_sibling_with_gitattributes() {
    let (mut f, _env) = start_repo("probe-unchanged-sibling");
    let root = root(&f);
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta")).unwrap();
    fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("alpha/a.txt"), b"one\ntwo\n").unwrap();
    fs::write(root.join("beta/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("beta/b.txt"), b"first\nsecond\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join("beta/b.txt"), b"first\nsecond\nthird\n").unwrap();
    git(&root, &["add", "beta/b.txt"]);
    commit_empty(&f, "modify beta only");

    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let reads = take_attribute_probe_tree_reads();
    assert!(
        reads <= 6,
        "unchanged sibling directory should be pruned (expected <= 6 tree reads, got {reads})"
    );

    let tip = branch_revision(&f, b"main");
    let tip_flat = flat(&f, &change(&f, &tip).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &tip_flat[b"alpha/a.txt".as_slice()].target)
            .unwrap(),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &tip_flat[b"beta/b.txt".as_slice()].target)
            .unwrap(),
        b"first\r\nsecond\r\nthird\r\n"
    );
}

#[test]
fn checkout_tree_for_move_probes_directory_deleted_from_working_copy() {
    let (mut f, _env) = start_repo("probe-wc-delete-move");
    let root = root(&f);
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("sub/keep.txt"), b"x\ny\n").unwrap();
    fs::write(root.join("top.txt"), b"v1\n").unwrap();
    git(&root, &["add", "."]);
    let c1 = commit_empty(&f, "c1");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Create a second commit where `sub/` is unchanged relative to `c1`,
    // while `top.txt` changes.
    fs::write(root.join("top.txt"), b"v2\n").unwrap();
    git(&root, &["add", "top.txt"]);
    let c2 = commit_empty(&f, "c2");

    // Simulate a working copy that deleted `sub/` before HEAD moved from c1 to c2.
    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;
    let c2_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;

    // With `old_working_tree` missing `sub/`, `attribute_probe_tree` must NOT
    // prune `sub/` even though its Git tree ID matches `c1_tree`.
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let probe = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&empty_tree),
        &mut cache,
        &mut tree_cache,
    )
    .unwrap()
    .expect("probe must include sub/.gitattributes when parent_sor lacks sub/");
    let probe_flat = flat(&f, &probe);
    assert!(probe_flat.contains_key(b"sub/.gitattributes".as_slice()));

    // Also exercise `checkout_tree_for_move` end-to-end when `sub/` was deleted
    // in `old_working_tree` and `c2` adds a new file under `sub/`.
    fs::write(root.join("sub/added.txt"), b"hello\nworld\n").unwrap();
    git(&root, &["add", "sub/added.txt"]);
    let c3 = commit_empty(&f, "c3");
    let c3_id = GitId::new(cfg.object_format, &hex::decode(&c3).unwrap()).unwrap();
    let mut budget_cache = TreeBudgetCache::new();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);
    let wc_tree = checkout_tree_for_move(
        &f.repo,
        f.repo.store(),
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        CheckoutMove {
            old_commit: Some(&c1_id),
            new_commit: &c3_id,
            old_working_tree: &empty_tree,
            fallback_tree: &empty_tree,
        },
        &mut cache,
        &mut budget_cache,
        &mut tree_cache,
        &mut attrs_loader,
        &mut scratch,
    )
    .unwrap();
    let wc_flat = flat(&f, &wc_tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &wc_flat[b"sub/added.txt".as_slice()].target,
        )
        .unwrap(),
        b"hello\r\nworld\r\n"
    );
}

#[test]
fn incremental_import_does_not_walk_unchanged_subtrees_in_attribute_probe() {
    let (mut f, _env) = start_repo("probe-incremental-read-count");
    let root = root(&f);
    let dir_count = 64_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial 64 dirs");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Create 5 incremental commits, each modifying only 1 directory.
    let commit_count = 5_usize;
    for step in 0..commit_count {
        let target = root.join(format!("d{step:03}/file.txt"));
        fs::write(&target, format!("updated {step}\n")).unwrap();
        git(&root, &["add", &format!("d{step:03}/file.txt")]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let reads = take_attribute_probe_tree_reads();
    // Each commit visits root + parent root + 1 changed leaf dir = 3 reads,
    // plus checkout_tree_for_move at most 2 + commit_count reads.
    // Without pruning, 5 commits + checkout_tree_for_move would read > 300 trees.
    assert!(
        reads < dir_count,
        "expected O(changed_directories) tree reads (< {dir_count}), got {reads}"
    );
}

#[test]
fn attribute_probe_memoizes_full_probes_and_never_caches_pruned_results() {
    let (mut f, _env) = start_repo("probe-memoize-cache");
    let root = root(&f);
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta")).unwrap();
    fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("alpha/a.txt"), b"one\n").unwrap();
    fs::write(root.join("beta/b.txt"), b"v1\n").unwrap();
    git(&root, &["add", "."]);
    let c1 = commit_empty(&f, "c1");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c1_rev = branch_revision(&f, b"main");
    let c1_sor_tree = change(&f, &c1_rev).tree;

    fs::write(root.join("beta/b.txt"), b"v2\n").unwrap();
    git(&root, &["add", "beta/b.txt"]);
    let c2 = commit_empty(&f, "c2");

    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;
    let c2_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;

    // Pruned probe of c2 skips unchanged `alpha/` and must NOT cache `c2_tree`.
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let pruned = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&c1_sor_tree),
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert!(pruned.is_none());
    assert!(
        !cache.contains_key(&c2_tree),
        "pruned probe result must not be stored in cache"
    );

    // Full (unpruned) probe of c2 must still find `alpha/.gitattributes` and cache it.
    let full = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap()
    .expect("unpruned probe must find alpha/.gitattributes");
    let full_flat = flat(&f, &full);
    assert!(full_flat.contains_key(b"alpha/.gitattributes".as_slice()));
    assert!(cache.contains_key(&c2_tree));

    // Second unpruned probe of c2 must hit the cache with zero tree reads.
    let _ = take_attribute_probe_tree_reads();
    let cached = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert_eq!(cached, Some(full));
    assert_eq!(
        take_attribute_probe_tree_reads(),
        0,
        "cached full probe should perform zero Git tree reads"
    );
}

#[test]
fn incremental_import_does_not_reread_unchanged_subtrees_in_budget_validation() {
    let (mut f, _env) = start_repo("budget-incremental-read-count");
    let root = root(&f);
    let dir_count = 64_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial 64 dirs");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let commit_count = 5_usize;
    for step in 0..commit_count {
        let target = root.join(format!("d{step:03}/file.txt"));
        fs::write(&target, format!("updated {step}\n")).unwrap();
        git(&root, &["add", &format!("d{step:03}/file.txt")]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_tree_budget_reads();
    import_now(&mut f);
    let reads = take_tree_budget_reads();
    // First imported commit walks all 64 dirs + root (65 reads) for skip_invalid_names=true,
    // each of the remaining 4 commits walks only root + 1 changed dir (8 reads),
    // and checkout_tree_for_move's flatten_git_tree walks old + new roots plus dirs once
    // for skip_invalid_names=false (<= dir_count + commit_count + 2 reads).
    // Without cross-commit caching, 5 commits + 3 checkout walks would read > 500 trees.
    let max_expected = 2 * dir_count + 4 * commit_count + 10;
    assert!(
        reads <= max_expected,
        "unchanged subtrees should not be re-read across commits (expected <= {max_expected}, got {reads})"
    );
}

#[test]
fn cached_tree_budget_still_enforces_depth_and_path_byte_limits() {
    let (f, _env) = start_repo("budget-cached-limits");
    let root = root(&f);
    let (deep_tree, _) = build_nested_git_tree(&root, 200);

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    let mut cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();

    // Depth 200 fits at root (depth 0) and populates the cache.
    validate_git_tree_budget(
        &mut reader,
        ObjectFormat::Sha1,
        &deep_tree,
        b"",
        true,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert!(cache.contains_key(&(deep_tree.clone(), true)));

    // Reusing the cached subtree at a prefix of depth 60 exceeds MAX_DEPTH (256)
    // without performing any additional Git tree reads.
    let deep_prefix = vec!["p"; 60].join("/");
    let _ = take_tree_budget_reads();
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &deep_tree,
            deep_prefix.as_bytes(),
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    assert_eq!(take_tree_budget_reads(), 0);

    // Also verify nesting a cached subtree inside a new parent tree enforces MAX_DEPTH.
    let blob_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"x");
    let writer = super::super::objects::LooseWriter::new(
        root.join(".git").join("objects"),
        ObjectFormat::Sha1,
    );
    let _ = writer.write(GitObjectType::Blob, b"x").unwrap();
    let mut wrapped = deep_tree.clone();
    for _ in 0..60 {
        let body = super::super::objects::tree_body(&[super::super::objects::GitTreeEntry {
            mode: 0o040000,
            name: b"w".to_vec(),
            id: wrapped,
        }])
        .unwrap();
        wrapped = writer.write(GitObjectType::Tree, &body).unwrap();
    }
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wrapped,
            b"",
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    // Build a wide single-level tree (2000 entries), cache it at root, then verify
    // a large prefix still triggers the path byte limit (128 MiB) on cache hit.
    let wide_entries: Vec<_> = (0..2000)
        .map(|i| super::super::objects::GitTreeEntry {
            mode: 0o100644,
            name: format!("f{i:04}").into_bytes(),
            id: blob_id.clone(),
        })
        .collect();
    let wide_tree = writer
        .write(
            GitObjectType::Tree,
            &super::super::objects::tree_body(&wide_entries).unwrap(),
        )
        .unwrap();
    validate_git_tree_budget(
        &mut reader,
        ObjectFormat::Sha1,
        &wide_tree,
        b"",
        true,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    let huge_prefix = vec![b'a'; 70_000];
    let _ = take_tree_budget_reads();
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wide_tree,
            &huge_prefix,
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));
    assert_eq!(take_tree_budget_reads(), 0);
}

#[test]
fn sequential_import_parses_each_changed_tree_once_and_loads_disk_attributes_once() {
    let (mut f, _env) = start_repo("import-shared-parsed-tree-cache");
    let root = root(&f);
    let dir_count = 32_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        git(&root, &["add", &format!("d{i:02}")]);
    }
    let c0 = commit_empty(&f, "initial 32 dirs");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c0_rev = branch_revision(&f, b"main");
    let c0_ord_tree = change(&f, &c0_rev).tree;

    // First verify directly that attribute_probe_tree + validate_git_tree_budget +
    // Conversion::directory share ParsedGitTreeCache and read each changed Git tree once.
    fs::write(root.join("d00/file.txt"), "single-commit-edit\n").unwrap();
    git(&root, &["add", "d00/file.txt"]);
    let c1 = commit_empty(&f, "edit d00");

    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let c0_id = GitId::new(cfg.object_format, &hex::decode(&c0).unwrap()).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c0_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c0_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
    )
    .unwrap()
    .tree;

    let mut probe_cache = ProbeCache::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();

    // Warm budget_cache for the 31 unchanged sibling dirs as prior commits would have.
    validate_git_tree_budget(
        &mut reader,
        cfg.object_format,
        &c0_tree,
        b"",
        true,
        &mut budget_cache,
        &mut tree_cache,
    )
    .unwrap();
    tree_cache = ParsedGitTreeCache::default();

    let _ = take_parsed_git_tree_misses();
    let _ = super::super::attributes::take_disk_attribute_reads();
    let attrs_tree = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c1_tree,
        Some(&c0_tree),
        Some(&c0_ord_tree),
        &mut probe_cache,
        &mut tree_cache,
    )
    .unwrap()
    .unwrap_or_else(|| empty_tree.clone());
    let attrs = attrs_loader.load(&f.repo, &attrs_tree).unwrap();
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);
    let mut conversion = Conversion {
        repo: &f.repo,
        store: f.repo.store(),
        git: &git_bin,
        cfg: &cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader: &mut reader,
        budget_cache: &mut budget_cache,
        tree_cache: &mut tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
    };
    let _ = conversion
        .directory(&c1_tree, b"", Some(&c0_tree), Some(&c0_ord_tree), &c1_id)
        .unwrap();
    // Across attribute_probe_tree + validate_git_tree_budget + Conversion::directory,
    // only c1_tree, c0_tree, and the changed d00 tree + parent d00 tree (4 total)
    // are read/parsed once instead of 3x!
    assert_eq!(
        take_parsed_git_tree_misses(),
        4,
        "changed Git trees must be read and parsed at most once across probe, budget, and conversion"
    );
    let expected_disk_reads = 1 + usize::from(cfg.attributes_file.is_some());
    assert_eq!(
        super::super::attributes::take_disk_attribute_reads(),
        expected_disk_reads
    );

    // Now add 4 more sequential commits and import all 5 in one session.
    for step in 1..5_usize {
        let rel = format!("d{step:02}/file.txt");
        fs::write(root.join(&rel), format!("updated {step}\n")).unwrap();
        git(&root, &["add", &rel]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_parsed_git_tree_misses();
    let _ = super::super::attributes::take_disk_attribute_reads();
    import_now(&mut f);
    assert_eq!(
        super::super::attributes::take_disk_attribute_reads(),
        expected_disk_reads,
        "multi-commit import must read disk attributes only once per session"
    );
    // 32 base dirs + 5 commits * (root + 1 changed dir) + parent root = 43 unique trees.
    // Without ParsedGitTreeCache, 5 commits + checkout move would parse > 120 trees.
    let misses = take_parsed_git_tree_misses();
    assert!(
        misses <= dir_count + 5 * 2 + 2,
        "expected each unique Git tree to be parsed at most once (got {misses})"
    );
}

#[test]
fn parsed_git_tree_cache_enforces_entry_and_tree_bounds() {
    let (f, _env) = start_repo("parsed-tree-cache-bounds");
    let root = root(&f);
    let writer = super::super::objects::LooseWriter::new(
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
                &super::super::objects::tree_body(&entries).unwrap(),
            )
            .unwrap()
    };
    let t1 = make_tree(2, "a");
    let t2 = make_tree(2, "b");
    let t3 = make_tree(2, "c");
    let huge = make_tree(6, "huge");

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
        crate::mkfifo_for_test(&cfg_path, "0600");
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        symlink("/dev/null", &cfg_path).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        fs::write(&cfg_path, &saved_cfg).unwrap();

        // FIFO .git/shallow and symlink to /dev/null -> fail closed without blocking.
        crate::mkfifo_for_test(&shallow_path, "0600");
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
        fs::rename(root(&f).join(".git"), &moved_git).unwrap();
        symlink(&moved_git, root(&f).join(".git")).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
    }
}

fn collect_object_files(objects_dir: &std::path::Path) -> BTreeSet<std::path::PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path);
            }
        }
    }
    out
}

#[test]
fn prepare_import_reads_staged_writes_across_multi_commit_chain_and_head_move() {
    let (mut f, _env) = start_repo("batch-ryow-import");
    let root = root(&f);
    fs::write(root.join("init.txt"), b"init\n").unwrap();
    git(&root, &["add", "init.txt"]);
    commit_empty(&f, "init");
    super::super::colocate::colocate(&f.repo).unwrap();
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

    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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

    // Once synced, has_pending_import still falls back on the loose annotated tag
    // and must still scan loose refs only once.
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

    super::super::colocate::colocate(&f.repo).unwrap();

    let log_path = f.repo.dir().join("git-invocations.log");
    let wrapper_dir =
        crate::git::binary::test_support::TestDir::new_executable("import-wrapper-bin");
    let real_git_path = crate::git::binary::find_on_path().unwrap();
    let wrapper = crate::git::binary::test_support::fake_git(
        wrapper_dir.path(),
        "git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            crate::git::binary::test_support::shell_quote(&log_path),
            crate::git::binary::test_support::shell_quote(&real_git_path),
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
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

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

    let counting = CountingStore {
        inner: f.repo.store(),
        gets: std::cell::RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let mut out = BTreeMap::new();
    flatten_tree_cached(&mut cache, &root, b"", &mut out).unwrap();
    assert_eq!(out.get(b"a/leaf.txt".as_slice()).unwrap().target, file_id);
    assert_eq!(out.get(b"b/leaf.txt".as_slice()).unwrap().target, file_id);
    assert_eq!(
        counting.gets.borrow().as_slice(),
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
    super::super::colocate::colocate(&f.repo).unwrap();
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

/// Reference implementation of the flat-merge checkout semantics for parity tests.
#[allow(clippy::too_many_arguments)]
fn reference_checkout_tree_for_move(
    repo: &Repo,
    git_bin: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    old_commit: Option<&GitId>,
    new_commit: &GitId,
    old_working_tree: &ObjectId,
    fallback_tree: &ObjectId,
) -> ObjectId {
    let old_git_tree = match old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit).unwrap() else {
                return fallback_tree.clone();
            };
            Some(tree)
        }
    };
    let body = super::object(reader, new_commit, GitObjectType::Commit).unwrap();
    let parsed = parse_commit_body(new_commit.format(), &body).unwrap();
    let mut probe_cache = HashMap::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let probe = attribute_probe_tree(
        repo,
        repo.store(),
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(old_working_tree),
        &mut probe_cache,
        &mut tree_cache,
    )
    .unwrap();
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, cfg);
    let mut conversion = Conversion {
        repo,
        store: repo.store(),
        git: git_bin,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader,
        budget_cache: &mut budget_cache,
        tree_cache: &mut tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
    };
    let converted = conversion
        .directory(
            &parsed.tree,
            b"",
            old_git_tree.as_ref(),
            Some(old_working_tree),
            new_commit,
        )
        .unwrap();

    let flatten_keep = |tree_id: &ObjectId| -> BTreeMap<Vec<u8>, Entry> {
        let root: Tree = load(repo.store(), tree_id).unwrap();
        let mut out = BTreeMap::new();
        pqvcs_cli_core::wc::tree::flatten(
            repo.store(),
            &root,
            &mut out,
            None,
            pqvcs_cli_core::wc::tree::EmptyDirs::Keep,
        )
        .unwrap();
        out
    };
    let converted_flat = flatten_keep(&converted);
    let old_working_flat = flatten_keep(old_working_tree);
    let mut hybrid = old_working_flat.clone();
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut old_shape,
        )
        .unwrap();
    }
    let mut new_shape = GitTreeShape::default();
    flatten_git_tree(
        reader,
        cfg.object_format,
        &parsed.tree,
        b"",
        true,
        &mut budget_cache,
        &mut tree_cache,
        &mut new_shape,
    )
    .unwrap();

    let mut paths = BTreeSet::new();
    paths.extend(old_shape.leaves.keys().cloned());
    paths.extend(new_shape.leaves.keys().cloned());
    let mut updated_target_paths = BTreeSet::new();
    for path in paths {
        if old_shape.leaves.get(&path) == new_shape.leaves.get(&path) {
            continue;
        }
        if new_shape.leaves.contains_key(&path) {
            updated_target_paths.insert(path.clone());
        }
        if let Some(entry) = converted_flat.get(&path) {
            hybrid.insert(path.clone(), entry.clone());
        } else {
            hybrid.remove(&path);
        }
    }
    let local_only: Vec<Vec<u8>> = old_working_flat
        .into_keys()
        .filter(|p| !old_shape.leaves.contains_key(p) && !new_shape.leaves.contains_key(p))
        .collect();
    for path in local_only {
        let mut prefix = path.clone();
        prefix.push(b'/');
        let has_desc = updated_target_paths
            .range(prefix.clone()..)
            .next()
            .is_some_and(|cand| cand.starts_with(&prefix));
        let has_anc = path.iter().enumerate().any(|(i, b)| {
            *b == b'/'
                && path
                    .get(..i)
                    .is_some_and(|anc| updated_target_paths.contains(anc))
        });
        if has_desc || has_anc {
            hybrid.remove(&path);
        }
    }
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    for path in &new_shape.empty_dirs {
        let mut prefix = path.clone();
        prefix.push(b'/');
        let blocked = hybrid.contains_key(path)
            || hybrid
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(cand, _)| cand.starts_with(&prefix))
            || path.iter().enumerate().any(|(i, b)| {
                *b == b'/' && path.get(..i).is_some_and(|anc| hybrid.contains_key(anc))
            });
        if !blocked {
            hybrid.insert(
                path.clone(),
                Entry {
                    kind: EntryKind::Directory,
                    target: empty_tree.clone(),
                },
            );
        }
    }
    pqvcs_cli_core::wc::tree::build_tree(repo.store(), &hybrid).unwrap()
}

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

    // 3. Matching special record: walks tree once, keeps record, does NOT rewrite wc-state.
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
    assert_eq!(take_flatten_tree_calls(), 1);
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
    assert_eq!(take_flatten_tree_calls(), 1);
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

struct FailingSigner;

impl SignerProvider for FailingSigner {
    fn resolve(&self) -> Result<&pqvcs_cli_core::keys::Signer, CliError> {
        Err(CliError::Io {
            path: std::path::PathBuf::from("signer"),
            source: std::io::Error::other("injected signer failure"),
        })
    }
}

fn seed_special_wc_state(repo: &Repo, before: &BTreeMap<Vec<u8>, Entry>) -> Vec<u8> {
    let mut state = WcState::new(10);
    if let Some(entry) = before.get(b"same.txt".as_slice()) {
        state.records.insert(
            b"same.txt".to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: entry.clone(),
                    reason: b"keep".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        );
    }
    state.records.insert(
        b"changed.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: before[b"changed.txt".as_slice()].clone(),
                reason: b"unmat".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(before[b"pending.txt".as_slice()].clone()),
                disk: before[b"pending.txt".as_slice()].target.clone(),
                reason: b"pending".to_vec(),
            },
            size: 1,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: before[b"conflict.txt".as_slice()].target.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(repo).unwrap();
    fs::read(pqvcs_cli_core::wc::state::path(repo)).unwrap()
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
    super::super::colocate::colocate(&f.repo).unwrap();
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

    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let working = change(&f, &current_view(&f).working_copy);
    let before = flat(&f, &working.tree);
    let disk_before = seed_special_wc_state(&f.repo, &before);

    git(&root, &["symbolic-ref", "HEAD", "refs/heads/orphan"]);

    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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

    let mut ctx = crate::bridge_context::BridgeContext::default();
    let err = import_with_context(&f.repo, &mut f.idx, &FailingSigner, &mut ctx).unwrap_err();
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
    import_with_context(&f.repo, &mut f.idx, &f.device, &mut ctx).unwrap();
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

fn fast_files_state(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Option<GitState> {
    match fast_files_state_with_mapping(repo, format, None) {
        FastFilesRead::State(state) => Some(state),
        FastFilesRead::Fallback { .. } | FastFilesRead::Skipped => None,
    }
}

fn reset_lazy_import_counters() {
    let _ = crate::git::objects::take_cat_file_starts();
    let _ = take_shallow_commits_calls();
    let _ = take_reachable_from_sync_calls();
    let _ = take_latest_revisions_loads();
    let _ = take_parked_numbering_calls();
    let _ = take_parked_numbering_view_loads();
    let _ = take_import_caches_inits();
}

#[test]
fn ref_only_import_without_head_move_skips_cat_file_revisions_and_parked_numbering() {
    let (mut f, _env) = start_repo("lazy-ref-only-no-head-move");
    let root = root(&f);
    let c1 = commit_empty(&f, "c1");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c2 = commit_empty(&f, "c2");
    let c3 = commit_empty(&f, "c3");
    import_now(&mut f);
    assert!(
        f.idx.revisions().len() >= 3,
        "test fixture should have historical revisions"
    );

    // Create a branch pointing to an already-mapped commit.
    git(&root, &["branch", "topic", &c1]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(crate::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), c1);

    // Move the branch and add a tag pointing to already-mapped commits.
    git(&root, &["update-ref", "refs/heads/topic", &c2]);
    git(&root, &["tag", "v1", &c3]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(crate::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), c2);
    let view = current_view(&f);
    assert!(view.tags().iter().any(|(name, _)| name == b"v1"));

    // Delete the branch and tag.
    git(&root, &["branch", "-D", "topic"]);
    git(&root, &["tag", "-d", "v1"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(crate::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    let view = current_view(&f);
    assert!(!view.branches().iter().any(|(name, _)| name == b"topic"));
    assert!(!view.tags().iter().any(|(name, _)| name == b"v1"));
}

#[test]
fn ref_only_head_move_starts_cat_file_for_checkout_and_skips_history_scans() {
    let (mut f, _env) = start_repo("lazy-ref-only-head-move");
    let root = root(&f);
    fs::write(root.join("file.txt"), b"v1\n").unwrap();
    git(&root, &["add", "file.txt"]);
    let c1 = commit_empty(&f, "c1");
    git(&root, &["branch", "other", &c1]);

    fs::write(root.join("file.txt"), b"v2\n").unwrap();
    git(&root, &["add", "file.txt"]);
    commit_empty(&f, "c2");

    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Switch HEAD to an already-mapped branch at a different commit.
    git(&root, &["checkout", "-q", "other"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(crate::git::objects::take_cat_file_starts(), 1);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    let wc = change(&f, &current_view(&f).working_copy);
    assert_eq!(wc.parents, vec![branch_revision(&f, b"other")]);

    // Switch HEAD to an unborn branch.
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/orphan"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(crate::git::objects::take_cat_file_starts(), 1);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    let wc = change(&f, &current_view(&f).working_copy);
    assert!(wc.parents.is_empty());
}

#[test]
fn commit_import_without_drift_skips_parked_numbering() {
    let (mut f, _env) = start_repo("lazy-commit-import-no-drift");
    commit_empty(&f, "c1");
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let c2 = commit_empty(&f, "c2");
    reset_lazy_import_counters();
    import_now(&mut f);

    assert_eq!(crate::git::objects::take_cat_file_starts(), 1);
    assert_eq!(take_shallow_commits_calls(), 1);
    assert_eq!(take_reachable_from_sync_calls(), 1);
    assert!(take_latest_revisions_loads() > 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), c2);
}

#[test]
fn ref_and_head_drift_loads_parked_numbering_once_and_preserves_numbering() {
    let (mut f, _env) = start_repo("lazy-parked-numbering-on-drift");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    git(&root, &["branch", "topic", &base]);
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Record a historical parked:main:1 branch in the oplog, then remove it in
    // the current view while advancing main, topic, and working_copy on the
    // ord side so all three will drift against Git.
    let old_view = current_view(&f);
    let base_rev = branch_revision(&f, b"main");
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let repo_change = |desc: &[u8]| {
        store(
            f.repo.store(),
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![base_rev.clone()],
                predecessors: Vec::new(),
                tree: empty_tree.clone(),
                description: desc.to_vec(),
                time: SystemClock.now(),
            },
        )
        .unwrap()
    };
    let historical_parked_view = View::new_with_tags(
        old_view.working_copy.clone(),
        vec![
            (b"main".to_vec(), base_rev.clone()),
            (b"parked:main:1".to_vec(), base_rev.clone()),
            (b"topic".to_vec(), base_rev.clone()),
        ],
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &historical_parked_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &historical_parked_view,
        &[base_rev.clone(), old_view.working_copy.clone()],
        None,
    )
    .unwrap();

    let ord_main = repo_change(b"ord main");
    let ord_topic = repo_change(b"ord topic");
    let ord_wc = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![ord_main.clone()],
            predecessors: Vec::new(),
            tree: empty_tree,
            description: Vec::new(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let drifted_ord_view = View::new_with_tags(
        ord_wc.clone(),
        vec![
            (b"main".to_vec(), ord_main.clone()),
            (b"topic".to_vec(), ord_topic),
        ],
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &drifted_ord_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &drifted_ord_view,
        &[ord_main, ord_wc],
        None,
    )
    .unwrap();

    // Diverge Git's main, topic, and detached HEAD on three distinct commits.
    let git_main = commit_tree(&f, &base, "git main drift");
    let git_topic = commit_tree(&f, &base, "git topic drift");
    let git_head = commit_tree(&f, &base, "git detached head drift");
    git(&root, &["update-ref", "refs/heads/main", &git_main]);
    git(&root, &["update-ref", "refs/heads/topic", &git_topic]);
    git(&root, &["checkout", "-q", "--detach", &git_head]);

    reset_lazy_import_counters();
    let summary = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();

    assert_eq!(take_parked_numbering_calls(), 1);
    assert!(take_parked_numbering_view_loads() > 0);
    assert_eq!(
        summary.parked_refs,
        vec![
            b"refs/ord/parked/main/2".to_vec(),
            b"refs/ord/parked/topic/1".to_vec(),
            b"refs/ord/parked/HEAD/1".to_vec(),
        ]
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:main:2")),
        git_main
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:topic:1")),
        git_topic
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:HEAD:1")),
        git_head
    );
}
